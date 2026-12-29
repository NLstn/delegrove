package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestPrivateInteractiveAgentModePin(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		encoder := func(mode string) AgentInputEncoder {
			return func(r env.Resolution, prompt string) ([]byte, string, error) {
				raw, err := json.Marshal(struct {
					RunMode    string         `json:"runMode,omitempty"`
					Resolution env.Resolution `json:"resolution"`
					Prompt     string         `json:"prompt"`
				}{mode, r, prompt})
				d := sha256.Sum256(raw)
				return raw, hex.EncodeToString(d[:]), err
			}
		}
		calls := 0
		guard := func(_ *gorm.DB, scope model.Scope, _ env.Resolution) error {
			calls++
			if scope != f.scope {
				return ErrUncertain
			}
			return nil
		}
		if _, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, encoder(env.WorkspaceInteractiveV1), guard); e == nil {
			t.Fatal("pre-stage pin authorized")
		}
		f.stageDone()
		if _, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, encoder(env.WorkspaceInteractiveV1), nil); e == nil {
			t.Fatal("unguarded mode pin")
		}
		if _, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, encoder(env.WorkspaceInteractiveV1), func(*gorm.DB, model.Scope, env.Resolution) error { return ErrStale }); e == nil {
			t.Fatal("denied mode pin")
		}
		if _, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, encoder(""), guard); e == nil {
			t.Fatal("one-shot bytes pinned as interactive")
		}
		if _, e := f.j.PrepareAgentInput(f.ctx, f.ref, encoder(env.WorkspaceInteractiveV1)); e == nil {
			t.Fatal("interactive bytes pinned by one-shot path")
		}
		w, _, e := f.j.Inspect(f.ctx, f.ref)
		ok(t, e)
		if w.AgentInputDigest != "" || w.AgentRunMode != "" {
			t.Fatal("rejected pin left durable state")
		}
		input, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, encoder(env.WorkspaceInteractiveV1), guard)
		ok(t, e)
		if input.Pin.RunMode != env.WorkspaceInteractiveV1 || calls < 2 {
			t.Fatal("authorized mode not pinned")
		}
		var got struct {
			RunMode string `json:"runMode"`
			Prompt  string `json:"prompt"`
		}
		ok(t, json.Unmarshal(input.Data, &got))
		if got.RunMode != env.WorkspaceInteractiveV1 || got.Prompt != "Synthetic only" {
			t.Fatal("exact approved input mismatch")
		}
		replay, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, encoder(env.WorkspaceInteractiveV1), guard)
		ok(t, e)
		if replay.Pin != input.Pin || !bytes.Equal(replay.Data, input.Data) {
			t.Fatal("changed retry")
		}
		if _, e = f.j.PrepareAgentInput(f.ctx, f.ref, encoder("")); e == nil {
			t.Fatal("interactive mode silently changed to one-shot")
		}
		stale := f.ref
		stale.Fence++
		if _, e = f.j.PrepareInteractiveAgentInput(f.ctx, stale, encoder(env.WorkspaceInteractiveV1), guard); e == nil {
			t.Fatal("stale pin authorized")
		}
		p, _ := f.phase(Agent)
		if e = f.j.PlanPhase(f.ctx, f.ref, p); e == nil {
			t.Fatal("reserved mode passed legacy planner")
		}
		if e = f.j.RequestPhaseCreate(f.ctx, f.ref, p); e == nil {
			t.Fatal("reserved mode passed legacy create")
		}
		w, phases, e := f.j.Inspect(f.ctx, f.ref)
		ok(t, e)
		pin, e := PinnedAgentInput(w)
		ok(t, e)
		if pin != input.Pin {
			t.Fatal("mode pin changed")
		}
		for _, p := range phases {
			if p.Phase == Agent {
				t.Fatal("legacy agent phase persisted")
			}
		}
	})
}
