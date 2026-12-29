package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const AgentInputLimit = 1 << 20

var inputImage = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]*(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$`)
var inputAlias = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Only this non-secret, exact input pin is persisted. It lets stopped/
// revoked phase cleanup reconstruct the same Pod plan without rereading
// the prompt or raw frozen environment. The actual input is never logged.
type AgentInputPin struct {
	Digest      string
	Image       string
	ModelAlias  string
	JiraEnabled bool
}

func (p AgentInputPin) Valid() bool {
	return hashValid(p.Digest, 32) && len(p.Image) <= 512 && inputImage.MatchString(p.Image) && strings.ContainsAny(strings.Split(p.Image, "/")[0], ".:") && inputAlias.MatchString(p.ModelAlias)
}
func PinnedAgentInput(w model.ExecutionWorkspace) (AgentInputPin, error) {
	p := AgentInputPin{Digest: w.AgentInputDigest, Image: w.AgentImage, ModelAlias: w.AgentModelAlias, JiraEnabled: w.AgentJiraEnabled}
	if !p.Valid() {
		return AgentInputPin{}, ErrUncertain
	}
	return p, nil
}
func validAgentInputPin(w model.ExecutionWorkspace) bool {
	if w.AgentInputDigest == "" && w.AgentImage == "" && w.AgentModelAlias == "" {
		return !w.AgentJiraEnabled
	}
	_, e := PinnedAgentInput(w)
	return e == nil
}

// AgentInputEncoder is supplied only by the trusted control-plane
// implementation (the runner canonical encoder). It is not a request
// parameter. The journal derives the resolution and prompt itself after
// authorization, verifies the exact encoded digest and records only pins.
type AgentInputEncoder func(env.Resolution, string) ([]byte, string, error)

// AgentJiraAuthorizer is a trusted controller-only policy check within the
// same scoped journal transaction, before the prompt is ever read.
type AgentJiraAuthorizer func(*gorm.DB, model.Scope, env.Resolution) error
type PreparedAgentInput struct {
	Pin  AgentInputPin
	Data []byte `json:"-"`
}

// PrepareAgentInput is a scoped, preactivation operation. Access, frozen
// environment, stage receipt/stop, original holder and allocation are all
// checked under the same journal transaction before reading the prompt.
// A lost response can be read again only at the same authorized
// preactivation boundary; changed bytes, activation or takeover fail closed.
// This operation is reserved for the trusted private controller listener.
func (j *Journal) PrepareAgentInput(ctx context.Context, r Ref, encode AgentInputEncoder) (PreparedAgentInput, error) {
	return j.prepareAgentInput(ctx, r, encode, nil, false)
}

// PrepareAgentInputWithJira accepts only an explicit trusted authorizer for
// the single approved selected native Jira connection. Unselected sessions
// stay inference-only. Never pass an authorizer supplied by an HTTP client.
func (j *Journal) PrepareAgentInputWithJira(ctx context.Context, r Ref, encode AgentInputEncoder, authorize AgentJiraAuthorizer) (PreparedAgentInput, error) {
	if authorize == nil {
		return PreparedAgentInput{}, ErrUncertain
	}
	return j.prepareAgentInput(ctx, r, encode, authorize, false)
}

// PrepareAgentInputWithTextAndJira is the explicit trusted text-catalog
// variant. Only the controller can opt in; the encoder must independently
// verify every selected text digest and never silently drop content.
func (j *Journal) PrepareAgentInputWithTextAndJira(ctx context.Context, r Ref, encode AgentInputEncoder, authorize AgentJiraAuthorizer) (PreparedAgentInput, error) {
	if authorize == nil {
		return PreparedAgentInput{}, ErrUncertain
	}
	return j.prepareAgentInput(ctx, r, encode, authorize, true)
}

func (j *Journal) prepareAgentInput(ctx context.Context, r Ref, encode AgentInputEncoder, authorize AgentJiraAuthorizer, allowText bool) (PreparedAgentInput, error) {
	var out PreparedAgentInput
	if encode == nil {
		return out, ErrUncertain
	}
	e := j.transaction(ctx, r, true, func(l *locked) error {
		all, e := l.phases()
		if e != nil {
			return e
		}
		if e = l.readyFor(Agent, all); e != nil {
			return e
		}
		if a := all[Agent]; a != nil && (a.ActivationRequestedAt != nil || a.ActivatedAt != nil || a.SecretCreateRequestedAt != nil || a.TerminalObservedAt != nil || a.NeverActivatedAt != nil || a.AbsentAt != nil) {
			return ErrStale
		}
		frozen, e := model.CheckSessionEnvironment(l.tx, l.session.ID, l.scope)
		if e != nil || frozen.ManifestDigest != l.row.EnvironmentDigest || frozen.ResolutionDigest != l.row.ResolutionDigest {
			return ErrStale
		}
		jira := len(frozen.Manifest.MCP) == 1
		if _, e = env.WorkspaceTextRefs(frozen.Manifest); e != nil ||
			!allowText && len(frozen.Manifest.Instructions)+len(frozen.Manifest.Skills) != 0 ||
			len(frozen.Manifest.MCP) > 1 || jira && (authorize == nil || authorize(l.tx, l.scope, frozen) != nil) {
			return ErrStale
		}
		var s model.Session
		if e = l.scope.Rows(l.tx).Select("id", "owner_id", "team_id", "prompt", "model", "environment_digest").Take(&s, "id = ?", l.session.ID).Error; e != nil || s.EnvironmentDigest != frozen.ManifestDigest || s.Model != frozen.Manifest.ModelAlias {
			return ErrStale
		}
		raw, digest, e := encode(frozen, s.Prompt)
		pin := AgentInputPin{Digest: digest, Image: frozen.Manifest.Image, ModelAlias: frozen.Manifest.ModelAlias, JiraEnabled: jira}
		sum := sha256.Sum256(raw)
		if e != nil || len(raw) == 0 || len(raw) > AgentInputLimit || !pin.Valid() || hex.EncodeToString(sum[:]) != digest {
			clear(raw)
			return ErrUncertain
		}
		if l.row.AgentInputDigest != "" {
			old, e := PinnedAgentInput(*l.row)
			if e != nil || old != pin {
				clear(raw)
				return ErrStale
			}
		} else if e = l.update(map[string]any{"agent_input_digest": pin.Digest, "agent_image": pin.Image, "agent_model_alias": pin.ModelAlias, "agent_jira_enabled": pin.JiraEnabled}); e != nil {
			clear(raw)
			return e
		}
		out = PreparedAgentInput{Pin: pin, Data: raw}
		return nil
	})
	if e != nil {
		clear(out.Data)
		return PreparedAgentInput{}, e
	}
	return out, nil
}
