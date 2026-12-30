package broker

// A synthetic native model drives actual tools rather than substituting a
// fake runner or modifying the workspace from outside the agent. The same
// gateway hook and exact fixture owner sequence are used for the local
// native process and disposable installed qualification.
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

const interactivePilotFollowUp = "Synthetic follow-up: report the completed edit without using tools."
const interactivePilotEdited = "Synthetic interactive read and edit verified."
const interactivePilotFinished = "Synthetic interactive follow-up verified."
const interactivePilotResumeFollowUp = "Synthetic resumed follow-up: read the previous edit, append the second marker, and report both."
const interactivePilotResumed = "Synthetic restored history and second edit verified."

type interactivePilotModel struct {
	initial, path, source, edit                      string
	reads, writes, initialCalls, followups, failures atomic.Int32
	resumeEdit                                       string
	resumeStarts, resumeReads, resumeWrites          atomic.Int32
}

func (m *interactivePilotModel) hook(w http.ResponseWriter, doc map[string]json.RawMessage, target string) {
	var messages []struct {
		Role    string
		Content json.RawMessage
	}
	var tools []struct {
		Function struct {
			Name       string
			Parameters struct{ Properties map[string]json.RawMessage }
		}
	}
	deny := func() { m.failures.Add(1); w.WriteHeader(422) }
	if json.Unmarshal(doc["messages"], &messages) != nil || json.Unmarshal(doc["tools"], &tools) != nil {
		deny()
		return
	}
	var prompt string
	var outputs []string
	sawOrigin, sawEdit := false, false
	for _, msg := range messages {
		if msg.Role == "user" && strings.Contains(string(msg.Content), m.initial) {
			sawOrigin = true
		}
		if msg.Role == "assistant" && strings.Contains(string(msg.Content), interactivePilotEdited) {
			sawEdit = true
		}
		if msg.Role == "user" {
			prompt = string(msg.Content)
			outputs = nil
		}
		if msg.Role == "tool" {
			outputs = append(outputs, string(msg.Content))
		}
	}
	finish := "stop"
	delta := map[string]any{"role": "assistant", "content": interactivePilotEdited}
	tool := func(name string, args map[string]string) bool {
		for _, v := range tools {
			if v.Function.Name != name {
				continue
			}
			field := "path"
			if _, ok := v.Function.Parameters.Properties["filePath"]; ok {
				field = "filePath"
			}
			args[field] = m.path
			raw, e := json.Marshal(args)
			if e != nil {
				return false
			}
			delta = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"index": 0, "id": "call_interactive_" + name, "type": "function", "function": map[string]string{"name": name, "arguments": string(raw)}}}}
			finish = "tool_calls"
			return true
		}
		return false
	}
	if strings.Contains(prompt, interactivePilotResumeFollowUp) {
		// The actual provider request must see the imported prior user and
		// assistant history, but the latest owner request must be the new one.
		// The new read tool must observe the old physical workspace edit.
		if m.resumeEdit == "" || !sawOrigin || !sawEdit {
			deny()
			return
		}
		switch len(outputs) {
		case 0:
			if !tool("read", map[string]string{}) {
				deny()
				return
			}
			m.resumeStarts.Add(1)
		case 1:
			if !strings.Contains(outputs[0], strings.TrimSpace(m.edit)) || !tool("write", map[string]string{"content": m.resumeEdit}) {
				deny()
				return
			}
			m.resumeReads.Add(1)
		case 2:
			if !strings.Contains(outputs[0], strings.TrimSpace(m.edit)) || strings.Contains(strings.ToLower(outputs[1]), "error") {
				deny()
				return
			}
			m.resumeWrites.Add(1)
			delta = map[string]any{"role": "assistant", "content": interactivePilotResumed}
		default:
			deny()
			return
		}
	} else if strings.Contains(prompt, interactivePilotFollowUp) {
		if len(outputs) != 0 {
			deny()
			return
		}
		m.followups.Add(1)
		delta = map[string]any{"role": "assistant", "content": interactivePilotFinished}
	} else if strings.Contains(prompt, m.initial) {
		switch len(outputs) {
		case 0:
			if !tool("read", map[string]string{}) {
				deny()
				return
			}
			m.initialCalls.Add(1)
		case 1:
			if !strings.Contains(outputs[0], m.source) || !tool("write", map[string]string{"content": m.edit}) {
				deny()
				return
			}
			m.reads.Add(1)
		case 2:
			if !strings.Contains(outputs[0], m.source) || strings.Contains(strings.ToLower(outputs[1]), "error") {
				deny()
				return
			}
			m.writes.Add(1)
		default:
			deny()
			return
		}
	} else {
		deny()
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	for _, choice := range []map[string]any{{"index": 0, "delta": delta, "finish_reason": nil}, {"index": 0, "delta": map[string]any{}, "finish_reason": finish}} {
		raw, _ := json.Marshal(map[string]any{"id": "chatcmpl-interactive-pilot", "object": "chat.completion.chunk", "created": 1, "model": target, "choices": []map[string]any{choice}})
		fmt.Fprintf(w, "data: %s\n\n", raw)
		w.(http.Flusher).Flush()
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
	w.(http.Flusher).Flush()
}

// Qualify the restored hosted model test oracle independently of Kubernetes.
// A resumed request without imported history or the prior edit must fail.
func TestInteractiveRestoredPilotModelOracle(t *testing.T) {
	m := &interactivePilotModel{initial: "synthetic original prompt", path: "/workspace/source/nested/source.txt", edit: "BEFORE\n", resumeEdit: "BEFORE\nAFTER\n"}
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	history := []message{{"user", m.initial}, {"assistant", interactivePilotEdited}, {"user", interactivePilotResumeFollowUp}}
	tools := []map[string]any{{"function": map[string]any{"name": "read", "parameters": map[string]any{"properties": map[string]any{"path": map[string]string{"type": "string"}}}}}, {"function": map[string]any{"name": "write", "parameters": map[string]any{"properties": map[string]any{"path": map[string]string{"type": "string"}, "content": map[string]string{"type": "string"}}}}}}
	call := func(messages []message) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		a, e := json.Marshal(messages)
		combinedMust(t, e)
		b, e := json.Marshal(tools)
		combinedMust(t, e)
		m.hook(r, map[string]json.RawMessage{"messages": a, "tools": b}, "synthetic-model")
		return r
	}
	if v := call(history[2:]); v.Code != 422 {
		t.Fatal("missing prior native history accepted")
	}
	if v := call(history); v.Code != 200 || !strings.Contains(v.Body.String(), "call_interactive_read") {
		t.Fatal("restored model first read missing")
	}
	if v := call(append(append([]message(nil), history...), message{"tool", "WRONG FILE"})); v.Code != 422 {
		t.Fatal("wrong restored file accepted")
	}
	if v := call(append(append([]message(nil), history...), message{"tool", "1: BEFORE"})); v.Code != 200 || !strings.Contains(v.Body.String(), "call_interactive_write") || !strings.Contains(v.Body.String(), "AFTER") {
		t.Fatal("restored model second edit missing")
	}
	if v := call(append(append([]message(nil), history...), message{"tool", "1: BEFORE"}, message{"tool", "write complete"})); v.Code != 200 || !strings.Contains(v.Body.String(), interactivePilotResumed) {
		t.Fatal("restored final output missing")
	}
	if m.resumeStarts.Load() != 1 || m.resumeReads.Load() != 1 || m.resumeWrites.Load() != 1 || m.failures.Load() != 2 || m.initialCalls.Load() != 0 {
		t.Fatal("incorrect model oracle counters")
	}
}

type interactiveFixtureOwnerDrive struct {
	decision, followup, firstReady, finish uuid.UUID
}

// Step uses a *test-only* trusted owner guard; not a browser authorization
// endpoint. The journal and live workload still independently check exact
// scope, fence, grant, source and current lease. No real account data.
func (d *interactiveFixtureOwnerDrive) step(t *testing.T, ctx context.Context, admin *gorm.DB, j *interactive.Journal, scope interactive.Scope, canaries [][]byte, foreign model.Scope) {
	t.Helper()
	owner := fixtureMessageOwner(scope)
	if d.decision == uuid.Nil {
		var rows []model.InteractivePermission
		combinedMust(t, admin.Where("execution_id = ?", scope.ExecutionID).Find(&rows).Error)
		if len(rows) > 1 {
			t.Fatal("unexpected additional native permission")
		}
		if len(rows) == 1 {
			p, e := j.GetReadPermission(ctx, owner, rows[0].ID, canaries)
			combinedMust(t, e)
			if p.State != "pending" || p.Action != "read" || len(p.Resources) != 1 || p.Resources[0] != "nested/source.txt" {
				t.Fatal("unexpected native read projection")
			}
			other := scope
			other.OwnerID, other.TeamID = foreign.Owner, foreign.Team
			if _, e = j.GetReadPermission(ctx, fixtureMessageOwner(other), p.ID, canaries); !errors.Is(e, interactive.ErrDenied) {
				t.Fatal("foreign owner read pending permission", e)
			}
			id := uuid.New()
			if _, e = j.AdmitPermissionDecision(ctx, fixtureMessageOwner(other), p.ID, id, "once", canaries); !errors.Is(e, interactive.ErrDenied) {
				t.Fatal("foreign owner approved permission", e)
			}
			decision, e := j.AdmitPermissionDecision(ctx, owner, p.ID, id, "once", canaries)
			combinedMust(t, e)
			if decision.State != "queued" || decision.Sequence != 2 {
				t.Fatal("permission ordering")
			}
			d.decision = id
		}
		return
	}
	finished, e := j.ReadFinishStatus(ctx, owner)
	if errors.Is(e, interactive.ErrDenied) || errors.Is(e, interactive.ErrConflict) {
		return
	}
	combinedMust(t, e)
	if finished == nil || finished.State != "ready" {
		return
	}
	replay, e := j.Replay(ctx, scope, 0, fixtureOwner)
	combinedMust(t, e)
	if replay.Gap || len(replay.Items) == 0 {
		t.Fatal("ready checkpoint has no durable assistant output")
	}
	last := replay.Items[len(replay.Items)-1].Event.Text
	if d.followup == uuid.Nil {
		if last != interactivePilotEdited {
			t.Fatal("initial native output not exact")
		}
		d.firstReady = finished.ReadyID
		id := uuid.New()
		queued, e := j.AdmitMessage(ctx, owner, id, interactivePilotFollowUp)
		combinedMust(t, e)
		if queued.Sequence != 3 || queued.State != "queued" {
			t.Fatal("follow-up ordering")
		}
		d.followup = id
		if _, e = j.RequestFinish(ctx, owner, d.firstReady, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
			t.Fatal("stale finish readiness accepted", e)
		}
		return
	}
	if d.finish == uuid.Nil && finished.ReadyID != d.firstReady {
		if last != interactivePilotFinished {
			t.Fatal("follow-up native output not exact")
		}
		other := scope
		other.OwnerID, other.TeamID = foreign.Owner, foreign.Team
		if _, e = j.RequestFinish(ctx, fixtureMessageOwner(other), finished.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign finish accepted", e)
		}
		id := uuid.New()
		requested, e := j.RequestFinish(ctx, owner, finished.ReadyID, id)
		combinedMust(t, e)
		if requested.State != "requested" {
			t.Fatal("explicit owner finish not admitted")
		}
		d.finish = id
	}
}

// This local pinned-native witness uses the real private owner operations.
// Its trusted identity callback and readiness polling are test fixtures,
// not an installed OIDC management authenticator.
func (d *interactiveFixtureOwnerDrive) stepAuthorized(t *testing.T, ctx context.Context, admin *gorm.DB, j *interactive.Journal, b *Broker, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, foreign model.Scope) {
	t.Helper()
	s := proof.scope
	bad := proof
	bad.scope.OwnerID, bad.scope.TeamID = foreign.Owner, foreign.Team
	if d.decision == uuid.Nil {
		var pending int64
		combinedMust(t, admin.Model(&model.InteractivePermission{}).Where("execution_id = ? AND decision_id IS NULL", s.ExecutionID).Count(&pending).Error)
		if pending == 0 {
			return
		}
		list, e := b.ownerPendingPermissions(ctx, j, keys, proof)
		if errors.Is(e, interactive.ErrDenied) {
			return
		} // exact initial acknowledgement may still be in flight
		combinedMust(t, e)
		if len(list) != 1 || list[0].State != "pending" || list[0].Action != "read" || len(list[0].Resources) != 1 || list[0].Resources[0] != "nested/source.txt" {
			t.Fatal("incorrect bounded owner permission list")
		}
		if list, e := b.ownerPendingPermissions(ctx, j, keys, bad); !errors.Is(e, interactive.ErrDenied) || len(list) != 0 {
			t.Fatal("foreign owner permission list", e)
		}
		p, e := b.ownerReadPermission(ctx, j, keys, proof, list[0].ID)
		combinedMust(t, e)
		if p.ID != list[0].ID || len(p.Resources) != 1 || p.Resources[0] != list[0].Resources[0] {
			t.Fatal("permission projection differs")
		}
		if _, e = b.ownerDecidePermission(ctx, j, keys, bad, p.ID, uuid.New(), "once"); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner permission decision", e)
		}
		id := uuid.New()
		decision, e := b.ownerDecidePermission(ctx, j, keys, proof, p.ID, id, "once")
		combinedMust(t, e)
		if decision.Sequence != 2 || decision.State != "queued" {
			t.Fatal("actual owner permission not queued in order")
		}
		d.decision = id
		return
	}
	var ready model.InteractiveFinish
	e := admin.Where("execution_id = ? AND state = ?", s.ExecutionID, "ready").Take(&ready).Error
	if errors.Is(e, gorm.ErrRecordNotFound) {
		return
	}
	combinedMust(t, e)
	if d.followup != uuid.Nil && ready.ReadyID == d.firstReady {
		return
	}
	status, e := b.ownerReadFinish(ctx, j, keys, proof)
	if errors.Is(e, interactive.ErrDenied) || errors.Is(e, interactive.ErrConflict) {
		return
	}
	combinedMust(t, e)
	if status == nil || status.State != "ready" {
		return
	}
	replay, e := b.replayInteractiveOwner(ctx, j, proof, 0)
	combinedMust(t, e)
	if replay.Gap || len(replay.Items) == 0 {
		t.Fatal("owner checkpoint has no durable assistant output")
	}
	last := replay.Items[len(replay.Items)-1].Event.Text
	if d.followup == uuid.Nil {
		if last != interactivePilotEdited {
			t.Fatal("wrong owner initial response")
		}
		d.firstReady = status.ReadyID
		id := uuid.New()
		message, e := b.admitInteractiveOwnerMessage(ctx, j, keys, proof, id, interactivePilotFollowUp)
		combinedMust(t, e)
		if message.Sequence != 3 || message.State != "queued" {
			t.Fatal("wrong owner followup order")
		}
		d.followup = id
		return
	}
	if status.ReadyID != d.firstReady {
		if last != interactivePilotFinished {
			t.Fatal("wrong owner followup response")
		}
		msg, e := b.ownerMessageStatus(ctx, j, proof, d.followup)
		combinedMust(t, e)
		if msg.Sequence != 3 || msg.State != "acknowledged" {
			t.Fatal("exact owner command status missing")
		}
		if _, e = b.ownerMessageStatus(ctx, j, bad, d.followup); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner command status", e)
		}
		if _, e = b.ownerRequestFinish(ctx, j, keys, bad, status.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner finish", e)
		}
		id := uuid.New()
		requested, e := b.ownerRequestFinish(ctx, j, keys, proof, status.ReadyID, id)
		combinedMust(t, e)
		if requested.State != "requested" {
			t.Fatal("actual owner finish not admitted")
		}
		d.finish = id
	}
}
