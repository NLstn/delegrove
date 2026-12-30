package interactive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// Deterministic stored-proof fixture: all transfer/ACK timestamps are
// already in the past, but the original live grant and retention remain
// current. This tests local historical evidence, not network authority.
func TestNativeResumeActivationProofAfterAckDeadline(t *testing.T) {
	for _, pg := range []bool{false, true} {
		name := "sqlite"
		if pg {
			name = "postgres"
		}
		t.Run(name, func(t *testing.T) {
			db := checkpointStoreFixture(t, pg)
			k, _, scope, _ := fixture(t)
			now := time.Now().UTC()
			issued := now.Add(-3 * time.Minute)
			expires := now.Add(3 * time.Minute)
			binding := runtimegrant.RuntimeBinding{Scope: runtimegrant.Scope(scope), HolderID: uuid.New(), PodID: uuid.New(), Installation: "sha256:" + strings.Repeat("a", 64), InputDigest: strings.Repeat("b", 64), PhasePlanDigest: strings.Repeat("c", 64), CertificateDigest: strings.Repeat("d", 64), AccessEpoch: 0, Mode: env.WorkspaceInteractiveV1}
			live := runtimegrant.RuntimeGrantPin{Binding: binding, Generation: uuid.New(), KeyID: "fixture", IssuedMillis: issued.UnixMilli(), ExpiresMillis: expires.UnixMilli()}
			pin := model.InteractiveModelPin{ConnectionID: uuid.New(), GenerationID: uuid.New(), ConnectionRevision: 1, PolicyDigest: strings.Repeat("e", 64), Alias: "fixture"}
			owner, team := scope.OwnerID, scope.TeamID
			pr := model.Profile{ID: uuid.New(), Name: "Fixture", Model: "fixture", Version: 1, SharedDefault: true}
			grant := model.InteractiveRuntimeGrant{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: owner, TeamID: team, HolderID: binding.HolderID, PodID: binding.PodID, Fence: scope.Fence, Installation: binding.Installation, InputDigest: binding.InputDigest, PhasePlanDigest: binding.PhasePlanDigest, CertificateDigest: binding.CertificateDigest, AccessEpoch: binding.AccessEpoch, Mode: binding.Mode, Generation: live.Generation, KeyID: live.KeyID, IssuedMillis: live.IssuedMillis, ExpiresMillis: live.ExpiresMillis}
			grant.BindModel(pin)
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			for _, row := range []any{
				&model.User{ID: owner, Issuer: "https://fixture.example.test", Subject: "fixture", Email: "fixture@example.test"},
				&model.Team{ID: team, Slug: "fixture", Name: "Fixture"},
				&model.Membership{UserID: owner, TeamID: team, ManualRole: model.TeamMember},
				&model.AccessPolicy{ID: 1}, &pr,
				&model.Session{ID: scope.SessionID, OwnerID: &owner, TeamID: &team, ProfileID: pr.ID, RunnerMode: "shared", ExecutionAdapter: model.WorkspaceAdapter, ExecutionBinding: binding.Installation, Status: model.Running},
				&model.Execution{ID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: &owner, TeamID: &team, Status: model.Running, StartedAt: &issued},
				&model.WorkerLease{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: &owner, TeamID: &team, HolderID: binding.HolderID, Fence: scope.Fence, Adapter: model.WorkspaceAdapter, Binding: binding.Installation, Phase: "executing", ExpiresAt: expires, Deadline: expires}, &grant,
			} {
				must(db.Session(&gorm.Session{SkipHooks: true}).Create(row).Error)
			}
			var epoch model.AccessEpoch
			must(db.Take(&epoch, "key = ?", "global").Error)
			if epoch.Revision != 0 {
				t.Fatal("unexpected initial epoch")
			}
			t0 := issued.Add(5 * time.Second).UnixMilli()
			intent := model.InteractiveResumeIntent{PredecessorExecutionID: uuid.New(), SuccessorExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: owner, TeamID: team, PredecessorFence: 1, GrantGeneration: uuid.New(), CheckpointID: uuid.New(), RequestID: uuid.New(), SegmentOrdinal: 1, EventSequence: 4, CommandSequence: 2, AccessEpoch: binding.AccessEpoch, Installation: binding.Installation, ReceiptTag: strings.Repeat("1", 64), ReservationTag: strings.Repeat("2", 64), NativeContentTag: strings.Repeat("3", 64), KeyID: k.active, CreatedMillis: t0, ExpiresMillis: now.Add(time.Hour).UnixMilli()}
			suspend := model.InteractiveSuspendIntent{ExecutionID: intent.PredecessorExecutionID, SessionID: intent.SessionID, OwnerID: owner, TeamID: team, Fence: intent.PredecessorFence, GrantGeneration: intent.GrantGeneration, ReadyID: uuid.New(), RequestID: uuid.New(), CheckpointID: intent.CheckpointID, NativeRevision: 3, EventSequence: intent.EventSequence, CommandSequence: intent.CommandSequence, KeyID: k.active, CheckpointTag: strings.Repeat("8", 64), ReadyMillis: t0 - 20, ReadyExpiresMillis: t0 + 1, ReservedMillis: t0 - 5, CaptureByMillis: t0 + 10, RetainUntilMillis: intent.ExpiresMillis}
			suspend.IntentTag = k.suspendTag(suspend, pin)
			intent.ReservationTag = suspend.IntentTag
			intent.IntentTag = k.resumeTag(intent, pin)
			d := model.InteractiveResumeDelivery{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: owner, TeamID: team, Fence: scope.Fence, PredecessorExecutionID: intent.PredecessorExecutionID, CheckpointID: intent.CheckpointID, GrantGeneration: live.Generation, DeliveryID: uuid.New(), IntentTag: intent.IntentTag, NativeContentTag: intent.NativeContentTag, InputDigest: binding.InputDigest, StageDigest: strings.Repeat("4", 64), WireSHA256: strings.Repeat("5", 64), WireBytes: 123, KeyID: k.active, ReservedMillis: t0 + 1, ExpiresMillis: t0 + 10000}
			d.DeliveryTag = k.resumeDeliveryTag(d, pin)
			s := model.InteractiveResumeDeliverySent{ExecutionID: d.ExecutionID, SessionID: d.SessionID, OwnerID: owner, TeamID: team, Fence: scope.Fence, GrantGeneration: live.Generation, CheckpointID: d.CheckpointID, DeliveryID: d.DeliveryID, DeliveryTag: d.DeliveryTag, HeaderSHA256: strings.Repeat("6", 64), KeyID: k.active, SentMillis: t0 + 2, ConfirmByMillis: t0 + 20000}
			s.SentTag = k.resumeSentTag(s, pin)
			p := model.InteractiveResumeImportProof{ExecutionID: d.ExecutionID, SessionID: d.SessionID, OwnerID: owner, TeamID: team, Fence: scope.Fence, GrantGeneration: live.Generation, CheckpointID: d.CheckpointID, DeliveryID: d.DeliveryID, DeliveryTag: d.DeliveryTag, SentTag: s.SentTag, HeaderSHA256: s.HeaderSHA256, NativeContentTag: d.NativeContentTag, ReExportSHA256: strings.Repeat("7", 64), ReExportBytes: 123, ImportedMillis: t0 + 3, KeyID: k.active}
			p.ImportTag = k.resumeImportTag(p, pin)
			native, e := k.sealNative(model.InteractiveNativeSession{ExecutionID: d.ExecutionID, SessionID: d.SessionID, OwnerID: owner, TeamID: team, Fence: scope.Fence, GrantGeneration: live.Generation, CreationID: d.DeliveryID, State: "bound", Revision: 2, LastEventSequence: intent.EventSequence, CreatedMillis: t0 + 4, RetainUntilMillis: t0 + 4 + maxRetention}, nativePayload{RuntimeID: "ses_fixture", Anchor: "msg_fixture"})
			must(e)
			r := model.InteractiveResumeActivationProof{ExecutionID: d.ExecutionID, SessionID: d.SessionID, OwnerID: owner, TeamID: team, Fence: scope.Fence, GrantGeneration: live.Generation, PredecessorExecutionID: d.PredecessorExecutionID, CheckpointID: d.CheckpointID, DeliveryID: d.DeliveryID, IntentTag: d.IntentTag, ImportTag: p.ImportTag, Ordinal: 2, OriginSequence: intent.EventSequence, OriginCommandSequence: intent.CommandSequence, InitialNativeTag: native.PayloadTag, NativeCreatedMillis: native.CreatedMillis, NativeRetainUntilMillis: native.RetainUntilMillis, ActivatedMillis: t0 + 5, KeyID: k.active}
			r.ActivationTag = k.resumeActivationTag(r, live, pin)
			for _, row := range []any{&suspend, &intent, &d, &s, &p, &native, &r} {
				must(db.Create(row).Error)
			}
			if raw, e := json.Marshal(r); e != nil || string(raw) != "{}" {
				t.Fatal("private activation evidence exposed")
			}
			must(db.Transaction(func(tx *gorm.DB) error {
				got, e := k.CheckNativeResumeActivationProofInTransaction(tx, live, pin)
				if e != nil || got != r {
					t.Fatal("timely historical activation proof lost after ACK expiry")
				}
				if k.CheckNativeResumeImportProofInTransaction(tx, d, s, p, live, pin) == nil {
					t.Fatal("activation extended ACK deadline")
				}
				return nil
			}))
			// Materialize valid synthetic journal rows from both exact
			// execution scopes. The local inspector must accept an
			// ongoing successor past the ACK deadline and preserve the
			// old root's exact authenticated prompt history.
			old := resumeScope(intent).Scope
			root := model.InteractiveCursor{ExecutionID: &old.ExecutionID, SessionID: scope.SessionID, OwnerID: owner, TeamID: team, Fence: old.Fence, Ordinal: 1, LastSequence: r.OriginSequence, LastCommandSequence: r.OriginCommandSequence}
			current := model.InteractiveCursor{ExecutionID: &scope.ExecutionID, SessionID: scope.SessionID, OwnerID: owner, TeamID: team, Fence: scope.Fence, Ordinal: 2, PredecessorExecutionID: &old.ExecutionID, CheckpointID: &r.CheckpointID, OriginSequence: r.OriginSequence, OriginCommandSequence: r.OriginCommandSequence, ReplayFloor: r.OriginSequence, LastSequence: r.OriginSequence + 1, LastCommandSequence: r.OriginCommandSequence + 1}
			must(db.Create(&root).Error)
			atOrigin := current
			atOrigin.LastSequence = atOrigin.OriginSequence
			atOrigin.LastCommandSequence = atOrigin.OriginCommandSequence
			must(db.Create(&atOrigin).Error)
			for i := int64(1); i <= current.OriginSequence; i++ {
				eventScope := old
				if i > current.OriginSequence {
					eventScope = scope
				}
				event, e := k.SealCompletedText(eventScope, i, fmt.Sprintf("assistant-message:msg_fixture_%d", i), issued, expires, []string{"synthetic text"}, [][]byte{[]byte("synthetic-nonsecret-canary")})
				must(e)
				row := toModel(event)
				must(db.Create(&row).Error)
			}
			oldCanaries := [][]byte{[]byte("synthetic-nonsecret-canary")}
			oldRequest := ReadPermission{RuntimeID: "per_fixture_old", Resources: []string{"marker.txt"}}
			oldPermission, e := k.sealReadPermission(old, uuid.New(), issued, issued.Add(permissionLife), oldRequest, oldCanaries)
			must(e)
			oldDecision, e := k.sealPermissionDecision(old, uuid.New(), 2, issued, issued.Add(messageLife), oldPermission, "once")
			must(e)
			oldDecision = acknowledged(oldDecision)
			oldPermissionRow := permissionModel(oldPermission)
			oldPermissionRow.DecisionID = &oldDecision.ID
			must(db.Create(&oldPermissionRow).Error)
			must(db.Create(&oldDecision).Error)
			for i := int64(1); i <= current.OriginCommandSequence; i++ {
				if i == 2 {
					continue
				}
				commandScope := old
				if i > current.OriginCommandSequence {
					commandScope = scope
				}
				id := uuid.New()
				if i == 1 {
					id = InitialMessageID(old)
				}
				command, e := k.sealMessage(commandScope, id, i, issued, issued.Add(30*time.Second), fmt.Sprintf("synthetic prompt %d", i))
				must(e)
				command.State = "acknowledged"
				command.ClaimedMillis = command.CreatedMillis
				command.AcknowledgedMillis = command.CreatedMillis + 1
				must(db.Create(&command).Error)
			}
			// A genuine imported origin (no successor rows) can gain a
			// fresh positive idle revision after the ACK deadline
			// without inventing a message or moving its anchor.
			originJournal, e := NewActivatedResumeMessageJournal(db, k, func(*gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) { return live, pin, nil })
			must(e)
			originGuard := func(*gorm.DB) (NativeScope, error) { return NativeScope{scope, live.Generation}, nil }
			originWitness := NativeOriginIdleWitness{Revision: 2, EventSequence: r.OriginSequence, CommandSequence: r.OriginCommandSequence, Anchor: "msg_fixture"}
			badOrigin := originWitness
			badOrigin.Anchor = "msg_wrong"
			if _, e := originJournal.ConfirmActivatedOriginIdle(context.Background(), originGuard, "ses_fixture", badOrigin); e == nil {
				t.Fatal("wrong origin anchor accepted")
			}
			origin, e := originJournal.ConfirmActivatedOriginIdle(context.Background(), originGuard, "ses_fixture", originWitness)
			must(e)
			if origin.Revision != 3 || origin.LastEventSequence != r.OriginSequence || origin.Anchor != originWitness.Anchor {
				t.Fatal("origin idle invented history")
			}
			repeatedOrigin, e := originJournal.ConfirmActivatedOriginIdle(context.Background(), originGuard, "ses_fixture", originWitness)
			must(e)
			if repeatedOrigin != origin {
				t.Fatal("duplicate origin witness advanced again")
			}
			originProbe, e := originJournal.ProbeFinish(context.Background(), originGuard, "ses_fixture")
			must(e)
			if originProbe == nil || originProbe.Challenge.NativeRevision != 3 || originProbe.Challenge.EventSequence != r.OriginSequence {
				t.Fatal("origin finish unavailable")
			}
			// Materialize new synthetic scoped rows after confirming
			// the idle origin; the origin-only witness stays closed.
			newInitial, e := k.SealCompletedText(scope, current.LastSequence, fmt.Sprintf("assistant-message:msg_fixture_%d", current.LastSequence), issued, expires, []string{"synthetic text"}, oldCanaries)
			must(e)
			newInitialRow := toModel(newInitial)
			must(db.Create(&newInitialRow).Error)
			currentCommand, e := k.sealMessage(scope, uuid.New(), current.LastCommandSequence, issued, issued.Add(30*time.Second), fmt.Sprintf("synthetic prompt %d", current.LastCommandSequence))
			must(e)
			currentCommand = acknowledged(currentCommand)
			must(db.Create(&currentCommand).Error)
			must(db.Model(&model.InteractiveCursor{}).Where("execution_id = ?", scope.ExecutionID).Updates(map[string]any{"last_sequence": current.LastSequence, "last_command_sequence": current.LastCommandSequence}).Error)
			if _, e = originJournal.ConfirmActivatedOriginIdle(context.Background(), originGuard, "ses_fixture", originWitness); e == nil {
				t.Fatal("origin re-observed after new activity")
			}
			inspect := func() error {
				return db.Transaction(func(tx *gorm.DB) error {
					got, e := k.InspectActivatedResumeLineageInTransaction(tx, live, pin)
					if e != nil {
						return e
					}
					if got.ExecutionID != scope.ExecutionID || got.LastSequence != current.LastSequence || got.LastCommandSequence != current.LastCommandSequence || got.OriginSequence != root.LastSequence || got.OriginCommandSequence != root.LastCommandSequence {
						t.Fatal("wrong activated lineage")
					}
					return nil
				})
			}
			must(inspect())
			history, e := k.reconstructCheckpointPromptScope(db, old, r.OriginCommandSequence, now, true)
			must(e)
			if len(history.Prompts) != 1 || history.Prompts[0].Text != "synthetic prompt 1" {
				t.Fatal("successor prompt mixed into root checkpoint")
			}
			if _, e = k.reconstructCheckpointPrompts(db, old, r.OriginCommandSequence, now); e == nil {
				t.Fatal("ordinary reconstruction accepted mixed segments")
			}
			must(db.Model(&model.InteractiveEvent{}).Where("session_id = ? AND sequence = ?", scope.SessionID, current.LastSequence).Update("fence", scope.Fence+1).Error)
			if inspect() == nil {
				t.Fatal("foreign fence accepted")
			}
			must(db.Model(&model.InteractiveEvent{}).Where("session_id = ? AND sequence = ?", scope.SessionID, current.LastSequence).Update("fence", scope.Fence).Error)
			must(inspect())
			must(db.Model(&model.InteractiveCursor{}).Where("execution_id = ?", scope.ExecutionID).Update("last_sequence", current.LastSequence+1).Error)
			if inspect() == nil {
				t.Fatal("missing sequence accepted")
			}
			must(db.Model(&model.InteractiveCursor{}).Where("execution_id = ?", scope.ExecutionID).Update("last_sequence", current.LastSequence).Error)
			must(inspect())
			// This local persistence fixture uses a trusted synthetic
			// activation/owner/runtime guard, not a network bearer.
			// The separate broker integration checks real current
			// source, certificate and grant in the preceding stage.
			active := true
			journal, e := NewActivatedResumeMessageJournal(db, k, func(*gorm.DB) (runtimegrant.RuntimeGrantPin, model.InteractiveModelPin, error) {
				if !active {
					return runtimegrant.RuntimeGrantPin{}, model.InteractiveModelPin{}, ErrDenied
				}
				return live, pin, nil
			})
			must(e)
			ctx := context.Background()
			guard := func(*gorm.DB) (Scope, error) { return scope, nil }
			ownerGuard := func(*gorm.DB, model.Scope, uuid.UUID) error { return nil }
			if delivery, e := journal.ClaimMessage(ctx, guard); e != nil || delivery != nil {
				t.Fatal("resumed journal redispatched retained old command", e)
			}
			for _, id := range []uuid.UUID{InitialMessageID(scope), InitialMessageID(old)} {
				if _, e := journal.AdmitMessage(ctx, guard, id, "must not replay"); e == nil {
					t.Fatal("initial ID admitted as resumed message")
				}
			}
			if _, e := journal.journal.AdmitInitialMessage(ctx, func(*gorm.DB) (Scope, string, error) { return scope, "must not replay", nil }); e == nil {
				t.Fatal("resumed initial prompt admitted")
			}
			id := uuid.New()
			status, e := journal.AdmitMessage(ctx, guard, id, "synthetic resumed follow-up")
			must(e)
			if status.Sequence != current.LastCommandSequence+1 || status.State != "queued" {
				t.Fatal("resumed command did not continue sequence")
			}
			duplicate, e := journal.AdmitMessage(ctx, guard, id, "synthetic resumed follow-up")
			must(e)
			if duplicate != status {
				t.Fatal("idempotent resumed command changed")
			}
			if _, e := journal.AdmitMessage(ctx, guard, id, "different text"); e == nil {
				t.Fatal("conflicting duplicate admitted")
			}
			delivery, e := journal.ClaimMessage(ctx, guard)
			must(e)
			if delivery == nil || delivery.ID != id || delivery.Sequence != status.Sequence || delivery.Text != "synthetic resumed follow-up" {
				t.Fatal("wrong resumed command delivered")
			}
			if _, e := journal.ClaimMessage(ctx, guard); !errors.Is(e, ErrAmbiguous) {
				t.Fatal("ambiguous claim re-delivered", e)
			}
			must(journal.CheckMessageClaim(ctx, guard, id))
			if journal.CheckMessageClaim(ctx, guard, InitialMessageID(old)) == nil {
				t.Fatal("old command reused")
			}
			claimed, e := journal.ClaimedMessage(ctx, guard)
			must(e)
			if claimed == nil || claimed.ID != id || claimed.RuntimeMessageID != delivery.RuntimeMessageID {
				t.Fatal("wrong claim reconciliation identity")
			}
			if _, e := journal.ObserveMessageAdmission(ctx, guard, id, delivery.RuntimeMessageID, "incorrect"); e == nil {
				t.Fatal("wrong native admission acknowledged")
			}
			ack, e := journal.ObserveMessageAdmission(ctx, guard, id, delivery.RuntimeMessageID, delivery.Text)
			must(e)
			if ack.State != "acknowledged" || ack.Sequence != status.Sequence {
				t.Fatal("wrong resumed acknowledgement")
			}
			read, e := journal.GetMessageStatus(ctx, scope, id, ownerGuard)
			must(e)
			if read != ack {
				t.Fatal("wrong owner command status")
			}
			if _, e := journal.GetMessageStatus(ctx, scope, InitialMessageID(old), ownerGuard); e == nil {
				t.Fatal("resumed owner status opened root command")
			}
			ordinary, e := NewJournal(db, k)
			must(e)
			if _, e := ordinary.AdmitMessage(ctx, guard, uuid.New(), "ordinary mixed history"); e == nil {
				t.Fatal("ordinary journal now admits successor")
			}
			canaries := [][]byte{[]byte("synthetic-nonsecret-canary")}
			if _, e := journal.AppendCompleted(ctx, guard, "assistant-message:msg_fixture_1", []string{"synthetic text"}, canaries); e == nil {
				t.Fatal("prior imported assistant source admitted again")
			}
			currentDuplicate, e := journal.AppendCompleted(ctx, guard, "assistant-message:msg_fixture_5", []string{"synthetic text"}, canaries)
			must(e)
			if !currentDuplicate.Duplicate || currentDuplicate.Sequence != current.LastSequence {
				t.Fatal("current assistant dedupe lost")
			}
			newEvent, e := journal.AppendCompleted(ctx, guard, "assistant-message:msg_resume_6", []string{"synthetic new output"}, canaries)
			must(e)
			if newEvent.Sequence != current.LastSequence+1 || newEvent.Duplicate {
				t.Fatal("resumed event did not continue sequence")
			}
			newDup, e := journal.AppendCompleted(ctx, guard, "assistant-message:msg_resume_6", []string{"synthetic new output"}, canaries)
			must(e)
			if newDup.Sequence != newEvent.Sequence || !newDup.Duplicate {
				t.Fatal("resumed event duplicated")
			}
			foreignGuard := func(*gorm.DB) (Scope, error) { return old, nil }
			if _, e := journal.AppendCompleted(ctx, foreignGuard, "assistant-message:msg_foreign", []string{"foreign"}, canaries); e == nil {
				t.Fatal("root scope accepted for resumed append")
			}
			unexpected := suspend
			unexpected.ExecutionID, unexpected.GrantGeneration, unexpected.CheckpointID, unexpected.RequestID, unexpected.ReadyID = scope.ExecutionID, live.Generation, uuid.New(), uuid.New(), uuid.New()
			unexpected.IntentTag = k.suspendTag(unexpected, pin)
			must(db.Create(&unexpected).Error)
			if _, e := journal.AdmitMessage(ctx, guard, uuid.New(), "current suspension"); e == nil {
				t.Fatal("current suspend reservation did not freeze activity")
			}
			must(db.Delete(&unexpected).Error)
			active = false
			if _, e := journal.AdmitMessage(ctx, guard, uuid.New(), "revoked"); e == nil {
				t.Fatal("revoked source accepted")
			}
			active = true
			current.LastSequence, current.LastCommandSequence = newEvent.Sequence, ack.Sequence
			must(inspect())
			page, e := journal.ReplayActivated(ctx, scope, 0, ownerGuard)
			must(e)
			if page.Gap || page.LastSequence != newEvent.Sequence || len(page.Items) != int(newEvent.Sequence) || page.Items[len(page.Items)-1].Event.Text != "synthetic new output" {
				t.Fatal("wrong global replay")
			}
			page, e = journal.ReplayActivated(ctx, scope, r.OriginSequence, ownerGuard)
			must(e)
			if len(page.Items) != int(newEvent.Sequence-r.OriginSequence) || page.Items[0].Sequence != r.OriginSequence+1 {
				t.Fatal("last-ID replay skipped or repeated predecessor")
			}
			if _, e := journal.ReplayActivated(ctx, old, 0, ownerGuard); e == nil {
				t.Fatal("old scope authorized whole resumed history")
			}
			active = false
			if page, e := journal.ReplayActivated(ctx, scope, 0, ownerGuard); e == nil || len(page.Items) != 0 {
				t.Fatal("revoked source read replay")
			}
			active = true

			if _, e := journal.RegisterReadPermission(ctx, guard, oldRequest, canaries); e == nil {
				t.Fatal("historical imported permission registered again")
			}
			if _, e := journal.GetReadPermission(ctx, guard, oldPermission.ID, canaries); e == nil {
				t.Fatal("old permission exposed under resumed scope")
			}
			if _, e := journal.AdmitPermissionDecision(ctx, guard, oldPermission.ID, uuid.New(), "once", canaries); e == nil {
				t.Fatal("old permission decision renewed")
			}
			pendingRequest := ReadPermission{RuntimeID: "per_fixture_new", Resources: []string{"nested/source.txt"}}
			pending, e := journal.RegisterReadPermission(ctx, guard, pendingRequest, canaries)
			must(e)
			if pending.State != "pending" || pending.ID == uuid.Nil {
				t.Fatal("new permission not recorded")
			}
			repeated, e := journal.RegisterReadPermission(ctx, guard, pendingRequest, canaries)
			must(e)
			if repeated.ID != pending.ID {
				t.Fatal("permission registration duplicated")
			}
			list, e := journal.ListPendingReadPermissions(ctx, guard, canaries)
			must(e)
			if len(list) != 1 || list[0].ID != pending.ID || len(list[0].Resources) != 1 || list[0].Resources[0] != "nested/source.txt" {
				t.Fatal("resumed pending permission wrong scope")
			}
			decisionID := uuid.New()
			decision, e := journal.AdmitPermissionDecision(ctx, guard, pending.ID, decisionID, "once", canaries)
			must(e)
			if decision.Sequence != current.LastCommandSequence+1 || decision.State != "queued" {
				t.Fatal("resumed permission decision reset sequence")
			}
			if _, e := journal.AdmitPermissionDecision(ctx, guard, pending.ID, uuid.New(), "once", canaries); e == nil {
				t.Fatal("duplicate permission decision admitted")
			}
			deliveryWithPermission, e := journal.ClaimCommand(ctx, guard, canaries)
			must(e)
			if deliveryWithPermission == nil || deliveryWithPermission.Permission == nil || deliveryWithPermission.Permission.ID != decisionID || deliveryWithPermission.Permission.PermissionID != pending.ID || deliveryWithPermission.Permission.Request.RuntimeID != pendingRequest.RuntimeID || deliveryWithPermission.Permission.Decision != "once" {
				t.Fatal("wrong new permission delivered")
			}
			must(journal.CheckPermissionClaim(ctx, guard, decisionID))
			if journal.CheckPermissionClaim(ctx, guard, oldDecision.ID) == nil {
				t.Fatal("old permission claim accepted")
			}
			observedDecision, e := journal.ObservePermissionAdmission(ctx, guard, decisionID, pending.ID, pendingRequest, "once")
			must(e)
			if observedDecision.State != "acknowledged" {
				t.Fatal("resumed permission not positively acknowledged")
			}
			current.LastCommandSequence = observedDecision.Sequence
			must(inspect())
			nativeGuard := func(*gorm.DB) (NativeScope, error) { return NativeScope{scope, live.Generation}, nil }
			importedNative, e := journal.NativeSession(ctx, nativeGuard)
			must(e)
			if importedNative == nil || importedNative.RuntimeID != "ses_fixture" || importedNative.Anchor != "msg_fixture" || importedNative.CreationID != r.DeliveryID || importedNative.Revision != 3 || importedNative.LastEventSequence != r.OriginSequence {
				t.Fatal("resumed native identity/anchor was replaced")
			}
			if _, e := journal.journal.BeginNativeSession(ctx, nativeGuard); e == nil {
				t.Fatal("activated native creation allowed")
			}
			if _, e := journal.journal.BindNativeSession(ctx, nativeGuard, r.DeliveryID, "ses_fixture"); e == nil {
				t.Fatal("activated native re-bind allowed")
			}
			advance := NativeAdvance{Revision: importedNative.Revision, OldAnchor: importedNative.Anchor, NewAnchor: "msg_resume_idle", Receipts: []NativeEventReceipt{{MessageID: "msg_fixture_5", Sequence: r.OriginSequence + 1}, {MessageID: "msg_resume_6", Sequence: r.OriginSequence + 2}}}
			if _, e := journal.AdvanceBoundNativeAnchor(ctx, nativeGuard, "ses_other", advance); e == nil {
				t.Fatal("foreign restored native ID accepted")
			}
			forgedAdvance := advance
			forgedAdvance.Receipts = append([]NativeEventReceipt(nil), advance.Receipts...)
			forgedAdvance.Receipts[0].MessageID = "msg_fixture_1"
			if _, e := journal.AdvanceBoundNativeAnchor(ctx, nativeGuard, importedNative.RuntimeID, forgedAdvance); e == nil {
				t.Fatal("old root receipt accepted as successor")
			}
			advanced, e := journal.AdvanceBoundNativeAnchor(ctx, nativeGuard, importedNative.RuntimeID, advance)
			must(e)
			if advanced.Revision != 4 || advanced.Anchor != advance.NewAnchor || advanced.LastEventSequence != current.LastSequence {
				t.Fatal("wrong resumed anchor advance")
			}
			retry, e := journal.AdvanceBoundNativeAnchor(ctx, nativeGuard, importedNative.RuntimeID, advance)
			must(e)
			if retry != advanced {
				t.Fatal("duplicate anchor receipt advanced again")
			}
			probe, e := journal.ProbeFinish(ctx, nativeGuard, advanced.RuntimeID)
			must(e)
			if probe == nil || probe.Status != nil || probe.Challenge.EventSequence != current.LastSequence || probe.Challenge.CommandSequence != current.LastCommandSequence {
				t.Fatal("resumed finish did not see exact current settled watermarks")
			}
			ready, e := journal.ObserveIdle(ctx, nativeGuard, advanced.RuntimeID, probe.Challenge)
			must(e)
			finish, e := journal.ReadFinishStatus(ctx, guard)
			must(e)
			if finish == nil || finish.State != "ready" || finish.ReadyID != ready.ReadyID {
				t.Fatal("wrong resumed ready state")
			}
			finishID := uuid.New()
			requested, e := journal.RequestFinish(ctx, guard, ready.ReadyID, finishID)
			must(e)
			if requested.State != "requested" {
				t.Fatal("resumed finish not requested")
			}
			if _, e := journal.AdmitMessage(ctx, guard, uuid.New(), "too late"); e == nil {
				t.Fatal("new prompt admitted after resumed finish request")
			}
			accepted, e := journal.AcceptFinish(ctx, nativeGuard, advanced.RuntimeID, probe.Challenge, ready.ReadyID, finishID)
			must(e)
			if accepted.State != "accepted" {
				t.Fatal("resumed finish not positively accepted")
			}
			var finishProof model.InteractiveFinishProof
			must(db.Take(&finishProof, "execution_id = ?", scope.ExecutionID).Error)
			if finishProof.ExecutionID != scope.ExecutionID || finishProof.GrantGeneration != live.Generation {
				t.Fatal("finish evidence bound to wrong execution")
			}
			late := r
			late.ActivatedMillis = s.ConfirmByMillis
			late.ActivationTag = k.resumeActivationTag(late, live, pin)
			if k.validResumeActivation(late, d, s, p, intent, live, pin) {
				t.Fatal("even correctly signed late activation accepted")
			}
			bad := live
			bad.Binding.CertificateDigest = strings.Repeat("f", 64)
			if _, e := k.CheckNativeResumeActivationProofInTransaction(db, bad, pin); e == nil {
				t.Fatal("different grant accepted")
			}
			must(db.Model(&model.AccessEpoch{}).Where("key = ?", "global").Update("revision", 1).Error)
			if _, e := k.CheckNativeResumeActivationProofInTransaction(db, live, pin); e == nil {
				t.Fatal("revoked access epoch accepted")
			}
		})
	}
}
