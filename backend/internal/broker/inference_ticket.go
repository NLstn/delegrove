package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const inferenceTicketLife = 10 * time.Minute

// WorkloadProof comes only from a mutually authenticated TLS connection,
// never from request headers, a source IP, or the bearer token. A private
// workload CA must issue this specific URI for the verified Pod and attempt;
// do not trust a general-purpose public/Web PKI client certificate.
type WorkloadProof struct {
	ExecutionID          uuid.UUID
	PodUID               string
	Binding              string
	CertificateExpiresAt time.Time
	CertificateDigest    string
}

func verifiedWorkload(r *http.Request) (WorkloadProof, error) {
	var proof WorkloadProof
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return proof, ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(r.TLS.VerifiedChains[0]) < 2 || !bytes.Equal(r.TLS.VerifiedChains[0][0].Raw, leaf.Raw) || len(leaf.URIs) != 1 {
		return proof, ErrDenied
	}
	uri := leaf.URIs[0]
	if uri.Scheme != "spiffe" || uri.Host != "delegrove" || uri.User != nil || uri.RawPath != "" || uri.RawQuery != "" || uri.ForceQuery || uri.Fragment != "" {
		return proof, ErrDenied
	}
	pieces := strings.Split(uri.Path, "/")
	if len(pieces) != 7 || pieces[0] != "" || pieces[1] != "installation" || pieces[3] != "pod" || pieces[5] != "execution" {
		return proof, ErrDenied
	}
	binding := "sha256:" + pieces[2]
	pod, e := uuid.Parse(pieces[4])
	if e != nil || pod == uuid.Nil || pod.String() != pieces[4] || !model.ValidExecutionBinding(binding) {
		return proof, ErrDenied
	}
	exec, e := uuid.Parse(pieces[6])
	if e != nil || exec == uuid.Nil || exec.String() != pieces[6] {
		return proof, ErrDenied
	}
	d := sha256.Sum256(leaf.Raw)
	return WorkloadProof{ExecutionID: exec, PodUID: pod.String(), Binding: binding, CertificateExpiresAt: leaf.NotAfter.UTC(), CertificateDigest: hex.EncodeToString(d[:])}, nil
}

type ticketAuthorization struct {
	ticket   model.InferenceTicket
	approved approved
	target   string
	now      time.Time
}

// IssueInferenceTicket is an in-process trusted-controller operation. The
// bearer is not a gateway credential; it is only usable on the dedicated
// mTLS workload handler by this live workload. The ordinary issuance
// method grants inference only, including for legacy tickets.
func (b *Broker) IssueInferenceTicket(ctx context.Context, ref ExecutionRef, connection string) (string, error) {
	return b.issueWorkloadTicket(ctx, ref, connection, false)
}

// IssueJiraFixtureTicket explicitly opts the trusted synthetic controller
// into the approved Jira tool. Legacy inference-only tickets remain narrow.
func (b *Broker) IssueJiraFixtureTicket(ctx context.Context, ref ExecutionRef, connection string) (string, error) {
	return b.issueWorkloadTicket(ctx, ref, connection, true)
}
func (b *Broker) issueWorkloadTicket(ctx context.Context, ref ExecutionRef, connection string, jira bool) (string, error) {
	if !namePattern.MatchString(connection) {
		return "", ErrInvalid
	}
	var token string
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		live, e := b.liveForInference(tx, ref)
		if e != nil {
			return e
		}
		if live.lease.Adapter == model.WorkspaceAdapter {
			return ErrDenied
		}
		token, e = b.issueInferenceTicket(tx, ref, live, connection, live.lease.Deadline, jira)
		return e
	})
	if e != nil {
		return "", e
	}
	return token, nil
}

// issueInferenceTicket shares the locked live execution with the trusted
// provisioner, so a credential is never returned after a failed transaction.
func (b *Broker) issueInferenceTicket(tx *gorm.DB, ref ExecutionRef, live liveExecution, connection string, maxExpiry time.Time, jira bool) (string, error) {
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", ErrUnavailable
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	digest, _ := grantDigest(token)
	c, g, a, e := b.loadActive(tx, live.scope, connection)
	if e != nil {
		return "", e
	}
	if a.binding.Provider != "litellm" {
		return "", ErrDenied
	}
	r, e := model.CheckSessionEnvironment(tx, ref.SessionID, live.scope)
	if e != nil {
		return "", ErrDenied
	}
	alias := r.Manifest.ModelAlias
	if _, ok := a.binding.ModelAliases[alias]; !ok {
		return "", ErrDenied
	}
	expiry := live.now.Add(inferenceTicketLife)
	for _, limit := range []time.Time{live.lease.Deadline, maxExpiry} {
		if limit.Before(expiry) {
			expiry = limit
		}
	}
	if !live.now.Before(expiry) {
		return "", ErrDenied
	}
	ticket := model.InferenceTicket{Digest: digest, ConnectionID: c.ID, ConnectionRevision: c.Revision, GenerationID: g.ID, PolicyDigest: a.digest, AccessRevision: live.revision, OwnerID: live.scope.Owner, TeamID: live.scope.Team, ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, PodUID: ref.PodUID, ExecutionBinding: ref.Binding, ModelAlias: alias, ExpiresAt: expiry}
	if live.lease.Adapter == model.WorkspaceAdapter {
		// Only the private workspace provisioner reaches this adapter.
		// Derive the capability from the durable preactivation pin and
		// current frozen approval, never from a caller-selected flag.
		var row model.ExecutionWorkspace
		if jira || tx.Take(&row, "execution_id = ?", ref.ExecutionID).Error != nil {
			return "", ErrDenied
		}
		pin, e := workspace.PinnedAgentInput(row)
		if e != nil || pin.RunMode != "" || len(r.Manifest.MCP) > 1 || pin.JiraEnabled != (len(r.Manifest.MCP) == 1) {
			return "", ErrDenied
		}
		jira = pin.JiraEnabled
	}
	if jira {
		if live.lease.Adapter != model.KubernetesOpenCodeAdapter && live.lease.Adapter != model.WorkspaceAdapter {
			return "", ErrDenied
		}
		selected, e := b.jiraSelectionLocked(tx, ref, live)
		if e != nil {
			return "", e
		}
		if selected == nil {
			return "", ErrDenied
		}
		c, g := selected.connection.ID, selected.generation.ID
		ticket.JiraConnectionID = &c
		ticket.JiraGenerationID = &g
		ticket.JiraConnectionRevision = selected.connection.Revision
		ticket.JiraPolicyDigest = selected.approval.digest
	}
	if e := tx.Create(&ticket).Error; e != nil {
		return "", e
	}
	return token, nil
}

func (b *Broker) authorizeInference(tx *gorm.DB, digest string, proof WorkloadProof, alias string) (ticketAuthorization, error) {
	var auth ticketAuthorization
	var t model.InferenceTicket
	if e := tx.Take(&t, "digest = ?", digest).Error; e != nil {
		return auth, ErrDenied
	}
	if t.ExecutionID != proof.ExecutionID || t.PodUID != proof.PodUID || t.ExecutionBinding != proof.Binding {
		return auth, ErrDenied
	}
	if alias != "" && alias != t.ModelAlias {
		return auth, ErrDenied
	}
	ref := ExecutionRef{ExecutionID: t.ExecutionID, SessionID: t.SessionID, HolderID: t.HolderID, Fence: t.Fence, PodUID: t.PodUID, Binding: t.ExecutionBinding}
	live, e := b.liveForInference(tx, ref)
	if e != nil {
		return auth, e
	}
	if live.lease.Adapter == model.WorkspaceAdapter {
		if e = workspace.New(tx).CheckAgentCredential(tx.Statement.Context, workspace.Ref{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, Binding: ref.Binding}, ref.PodUID, proof.CertificateDigest, proof.CertificateExpiresAt); e != nil {
			return auth, ErrDenied
		}
	}

	if live.scope.Owner != t.OwnerID || live.scope.Team != t.TeamID || live.revision != t.AccessRevision || !live.now.Before(t.ExpiresAt) || !live.now.Before(proof.CertificateExpiresAt) {
		return auth, ErrDenied
	}
	var c model.Connection
	if e = tx.Take(&c, "id = ? AND owner_id = ? AND team_id = ?", t.ConnectionID, t.OwnerID, t.TeamID).Error; e != nil {
		return auth, ErrDenied
	}
	c, g, a, e := b.loadActive(tx, live.scope, c.Name)
	if e != nil {
		return auth, e
	}
	if c.ID != t.ConnectionID || c.Revision != t.ConnectionRevision || g.ID != t.GenerationID || a.digest != t.PolicyDigest || a.binding.Provider != "litellm" {
		return auth, ErrDenied
	}
	r, e := model.CheckSessionEnvironment(tx, t.SessionID, live.scope)
	if e != nil || r.Manifest.ModelAlias != t.ModelAlias {
		return auth, ErrDenied
	}
	target, ok := a.binding.ModelAliases[t.ModelAlias]
	if !ok {
		return auth, ErrDenied
	}
	return ticketAuthorization{ticket: t, approved: a, target: target, now: live.now}, nil
}

func (b *Broker) inferenceCheck(ctx context.Context, digest string, proof WorkloadProof, alias string) (ticketAuthorization, error) {
	var auth ticketAuthorization
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var e error
		auth, e = b.authorizeInference(tx, digest, proof, alias)
		return e
	})
	return auth, e
}
func (b *Broker) beginAttempt(ctx context.Context, digest string, proof WorkloadProof, alias string) (ticketAuthorization, model.InferenceAttempt, error) {
	var auth ticketAuthorization
	var attempt model.InferenceAttempt
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var e error
		auth, e = b.authorizeInference(tx, digest, proof, alias)
		if e != nil {
			return e
		}
		t := auth.ticket
		connection, generation := t.ConnectionID, t.GenerationID
		attempt = model.InferenceAttempt{ID: uuid.New(), OwnerID: t.OwnerID, TeamID: t.TeamID, SessionID: t.SessionID, ExecutionID: t.ExecutionID, ModelAlias: t.ModelAlias, State: "authorized", StartedAt: auth.now, ConnectionID: &connection, ConnectionRevision: t.ConnectionRevision, GenerationID: &generation, PolicyDigest: t.PolicyDigest, GatewayAudienceDigest: digestKey(auth.approved.binding.Audience), GatewayUser: auth.approved.identity.Subject, GatewayTeam: auth.approved.identity.Team, GatewayTarget: auth.target}
		return tx.Create(&attempt).Error
	})
	return auth, attempt, e
}
func (b *Broker) recordGatewayCall(ctx context.Context, id, call uuid.UUID, keyDigest string) error {
	if id == uuid.Nil || call == uuid.Nil || !digestPattern.MatchString(keyDigest) {
		return ErrInvalid
	}
	// Serialize attribution changes with reconciliation under the same policy
	// lock. A reused call ID on the same gateway and key is ambiguous for both
	// attempts, not a second charge. Retain the receipts, invalidate metrics.
	return b.trustedTx(ctx, func(tx *gorm.DB) error {
		var attempt model.InferenceAttempt
		if e := tx.Take(&attempt, "id = ? AND state = ? AND gateway_call_id IS NULL", id, "authorized").Error; e != nil {
			return ErrUnavailable
		}
		if !digestPattern.MatchString(attempt.GatewayAudienceDigest) || attempt.GatewayKeyDigest != "" || attempt.ConnectionID == nil || attempt.GenerationID == nil {
			return ErrUnavailable
		}
		result := tx.Model(&model.InferenceAttempt{}).Where("id = ? AND state = ? AND gateway_call_id IS NULL", id, "authorized").Updates(map[string]any{"gateway_call_id": call, "gateway_key_digest": keyDigest})
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrUnavailable
		}
		matches := func() *gorm.DB {
			return tx.Session(&gorm.Session{NewDB: true}).Model(&model.InferenceAttempt{}).Where("gateway_audience_digest = ? AND gateway_key_digest = ? AND gateway_call_id = ?", attempt.GatewayAudienceDigest, keyDigest, call)
		}
		var count int64
		if e := matches().Count(&count).Error; e != nil {
			return e
		}
		if count > 1 {
			return tx.Model(&model.InferenceUsage{}).Where("attempt_id IN (?)", matches().Select("id")).Updates(map[string]any{"spend_usd": nil, "prompt_tokens": nil, "completion_tokens": nil, "total_tokens": nil, "observed_at": nil, "check_status": model.ModelUsageAmbiguous, "next_check_at": nil, "check_lease_id": nil, "check_lease_until": nil, "last_checked_at": time.Now().UTC()}).Error
		}
		return nil
	})
}
func (b *Broker) finishAttempt(id uuid.UUID, state string) {
	if id == uuid.Nil {
		return
	}
	switch state {
	case "completed", "denied", "throttled", "budget_exceeded", "unavailable", "cancelled", "invalid_response":
	default:
		state = "unavailable"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = b.db.WithContext(ctx).Model(&model.InferenceAttempt{}).Where("id = ? AND state = ?", id, "authorized").Updates(map[string]any{"state": state, "finished_at": time.Now().UTC()}).Error
}
