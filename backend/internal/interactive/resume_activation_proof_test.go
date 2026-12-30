package interactive

import (
	"encoding/json"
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
			for _, row := range []any{&intent, &d, &s, &p, &native, &r} {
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
