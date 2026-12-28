package broker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func dispatchUsageAttempt(t *testing.T, x *inferenceFixture, scope model.Scope) model.InferenceAttempt {
	t.Helper()
	ref := x.f.executionAdapter(t, scope, model.KubernetesOpenCodeAdapter)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	ticket, e := x.broker.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	r, e := proxyRequest(t, client, server.URL, ticket, "POST", "/v1/chat/completions", chatBody)
	readProxy(t, r, e, 200)
	var a model.InferenceAttempt
	if e = x.f.db.Take(&a, "execution_id = ? AND state = ?", ref.ExecutionID, "completed").Error; e != nil || a.GatewayCallID == nil || a.FinishedAt == nil || a.ConnectionID == nil || a.GenerationID == nil {
		t.Fatal("missing attributed dispatch receipt", e)
	}
	return a
}
func expectationFrom(a model.InferenceAttempt) usageExpectation {
	return usageExpectation{CallID: *a.GatewayCallID, ExecutionID: a.ExecutionID, SessionID: a.SessionID, TeamID: a.TeamID, KeyDigest: a.GatewayKeyDigest, GatewayUser: a.GatewayUser, GatewayTeam: a.GatewayTeam, ModelAlias: a.ModelAlias, Target: a.GatewayTarget, StartedAt: a.StartedAt, FinishedAt: *a.FinishedAt}
}
func mountUsageRows(x *inferenceFixture, attempts []model.InferenceAttempt, mode *atomic.Int64, reads *atomic.Int64) {
	expected := map[string]usageExpectation{}
	for _, a := range attempts {
		v := expectationFrom(a)
		expected[v.CallID.String()] = v
	}
	x.usageHandler.Store(func(w http.ResponseWriter, r *http.Request, key string) {
		reads.Add(1)
		v, ok := expected[r.URL.Query().Get("request_id")]
		if !ok || digestKey(key) != v.KeyDigest || r.URL.Query().Get("api_key") != v.KeyDigest {
			w.WriteHeader(403)
			return
		}
		switch mode.Load() {
		case 1:
			_, _ = w.Write(usageEnvelope([]map[string]any{}))
			return
		case 2:
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(429)
			return
		}
		row := syntheticUsageRow(v)
		if mode.Load() == 3 {
			row["spend"] = json.Number("0.000002")
		}
		_, _ = w.Write(usageEnvelope([]map[string]any{row}))
	})
}

func TestReconciliationPersistsExactUsageAndPreservesHistoricalObservation(t *testing.T) {
	x := makeInferenceFixture(t)
	a := dispatchUsageAttempt(t, x, x.f.alice)
	if a.GatewayKeyDigest != digestKey(aliceKey) || a.GatewayUser != "alice-upstream" || a.GatewayTeam != "alpha" || a.GatewayTarget != "gateway-small" {
		t.Fatal("incorrect dispatch attribution")
	}
	var mode, reads atomic.Int64
	mountUsageRows(x, []model.InferenceAttempt{a}, &mode, &reads)
	before := x.f.v.readCount()
	if _, e := x.broker.ReconcileInferenceUsage(t.Context(), x.f.bob, a.ID); !errors.Is(e, ErrDenied) || x.f.v.readCount() != before || reads.Load() != 0 {
		t.Fatal("foreign scope reached credentials", e)
	}
	row, e := x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, a.ID)
	if e != nil || row.CheckStatus != model.ModelUsageObserved || row.SpendUSD == nil || *row.SpendUSD != "0.00000123" || row.TotalTokens == nil || *row.TotalTokens != 20 || row.ObservedAt == nil || row.CheckLeaseID != nil || row.NextCheckAt != nil {
		t.Fatal("observation not persisted", e, row.CheckStatus)
	}
	mode.Store(3)
	row, e = x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, a.ID)
	if e != nil || *row.SpendUSD != "0.000002" || row.CheckCount != 2 {
		t.Fatal("gateway correction was added rather than replaced", e)
	}
	var count int64
	if e = x.f.db.Model(&model.InferenceUsage{}).Count(&count).Error; e != nil || count != 1 {
		t.Fatal("retries duplicated usage row", e, count)
	}
	mode.Store(1)
	row, e = x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, a.ID)
	if e != nil || row.CheckStatus != model.ModelUsageMissing || row.SpendUSD == nil || *row.SpendUSD != "0.000002" || row.ObservedAt == nil || row.NextCheckAt == nil {
		t.Fatal("missing refresh overwrote prior verified observation", e)
	}
	if _, e = x.broker.Put(t.Context(), x.f.alice, "litellm-personal", 1, rotatedKey); e != nil {
		t.Fatal(e)
	}
	before = x.f.v.readCount()
	n := reads.Load()
	row, e = x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, a.ID)
	if e != nil || row.CheckStatus != model.ModelUsageConnectionUnavailable || row.SpendUSD == nil || *row.SpendUSD != "0.000002" || x.f.v.readCount() != before || reads.Load() != n {
		t.Fatal("rotated receipt read a newer key or lost history", e)
	}
}
func TestReconciliationLeaseAndRevocationDuringUsage(t *testing.T) {
	x := makeInferenceFixture(t)
	x.mode.Store(5)
	a := dispatchUsageAttempt(t, x, x.f.alice)
	b := dispatchUsageAttempt(t, x, x.f.alice)
	entered, release := make(chan struct{}), make(chan struct{})
	expected := expectationFrom(a)
	x.usageHandler.Store(func(w http.ResponseWriter, r *http.Request, key string) {
		if r.URL.Query().Get("request_id") != expected.CallID.String() {
			w.WriteHeader(403)
			return
		}
		close(entered)
		<-release
		_, _ = w.Write(usageEnvelope([]map[string]any{syntheticUsageRow(expected)}))
	})
	done := make(chan error, 1)
	go func() { _, e := x.broker.ReconcileInferenceUsage(context.Background(), x.f.alice, a.ID); done <- e }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("usage request never reached upstream")
	}
	if _, e := x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, a.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("same attempt concurrently claimed", e)
	}
	if _, e := x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, b.ID); !errors.Is(e, ErrConflict) {
		t.Fatal("same key concurrently claimed", e)
	}
	if e := x.f.db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		return tx.Model(&model.User{}).Where("id = ?", x.f.alice.Owner).Update("suspended", true).Error
	}); e != nil {
		t.Fatal(e)
	}
	close(release)
	select {
	case e := <-done:
		if !errors.Is(e, ErrDenied) {
			t.Fatal("revoked membership retained usage access", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reconcile did not finish")
	}
	var row model.InferenceUsage
	if e := x.f.db.Take(&row, "attempt_id = ?", a.ID).Error; e != nil || row.ObservedAt != nil || row.SpendUSD != nil {
		t.Fatal("revoked read persisted data", e)
	}
}
func TestDuplicateGatewayCallCannotDoubleCountOrExposeObservation(t *testing.T) {
	x := makeInferenceFixture(t)
	a := dispatchUsageAttempt(t, x, x.f.alice)
	var mode, reads atomic.Int64
	mountUsageRows(x, []model.InferenceAttempt{a}, &mode, &reads)
	row, e := x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, a.ID)
	if e != nil || row.ObservedAt == nil {
		t.Fatal(e)
	}
	b := dispatchUsageAttempt(t, x, x.f.alice)
	if *a.GatewayCallID != *b.GatewayCallID {
		t.Fatal("fixture did not reuse call ID")
	}
	row = model.InferenceUsage{}
	if e = x.f.db.Take(&row, "attempt_id = ?", a.ID).Error; e != nil || row.CheckStatus != model.ModelUsageAmbiguous || row.SpendUSD != nil || row.ObservedAt != nil {
		t.Fatal("duplicate retained prior ambiguous amount", e, row)
	}
	before := reads.Load()
	for _, id := range []uuid.UUID{a.ID, b.ID} {
		row, e = x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, id)
		if e != nil || row.CheckStatus != model.ModelUsageAmbiguous || row.SpendUSD != nil {
			t.Fatal("duplicate reconciled", e)
		}
	}
	if reads.Load() != before {
		t.Fatal("duplicate receipt queried gateway")
	}
}
func TestUsageBatchRespectsKeyCooldownAndUnknownLegacy(t *testing.T) {
	x := makeInferenceFixture(t)
	x.mode.Store(5)
	a := dispatchUsageAttempt(t, x, x.f.alice)
	b := dispatchUsageAttempt(t, x, x.f.alice)
	var mode, reads atomic.Int64
	mode.Store(2)
	mountUsageRows(x, []model.InferenceAttempt{a, b}, &mode, &reads)
	if e := x.broker.ReconcileDueUsage(t.Context()); e != nil {
		t.Fatal(e)
	}
	if reads.Load() != 1 {
		t.Fatal("rate-limited key received repeated queries", reads.Load())
	}
	var row model.InferenceUsage
	if e := x.f.db.Take(&row, "check_status = ?", model.ModelUsageRateLimited).Error; e != nil || row.NextCheckAt == nil || time.Until(*row.NextCheckAt) < 110*time.Second {
		t.Fatal("gateway Retry-After ignored", e, row)
	}
	if e := x.broker.ReconcileDueUsage(t.Context()); e != nil || reads.Load() != 1 {
		t.Fatal("cooldown bypassed by another receipt", e)
	}
	if e := x.f.db.Model(&row).Update("next_check_at", time.Now().UTC().Add(-time.Second)).Error; e != nil {
		t.Fatal(e)
	}
	mode.Store(0)
	if e := x.broker.ReconcileDueUsage(t.Context()); e != nil {
		t.Fatal(e)
	}
	var known int64
	if e := x.f.db.Model(&model.InferenceUsage{}).Where("check_status = ?", model.ModelUsageObserved).Count(&known).Error; e != nil || known != 2 {
		t.Fatal("due receipts did not recover", e, known)
	}
	legacy := model.InferenceAttempt{ID: uuid.New(), OwnerID: a.OwnerID, TeamID: a.TeamID, SessionID: a.SessionID, ExecutionID: a.ExecutionID, ModelAlias: "small", State: "completed", StartedAt: a.StartedAt, FinishedAt: a.FinishedAt, GatewayCallID: func() *uuid.UUID { v := uuid.New(); return &v }()}
	if e := x.f.db.Create(&legacy).Error; e != nil {
		t.Fatal(e)
	}
	before := x.f.v.readCount()
	n := reads.Load()
	old, e := x.broker.ReconcileInferenceUsage(t.Context(), x.f.alice, legacy.ID)
	if e != nil || old.CheckStatus != model.ModelUsageUnattributed || old.SpendUSD != nil || reads.Load() != n || x.f.v.readCount() != before {
		t.Fatal("legacy receipt inferred new credential or zero", e)
	}
}

// A real migration of the old receipt schema must leave all dispatch
// attribution absent, not fabricate a key binding for historical calls.
type legacyInferenceAttempt struct {
	ID            uuid.UUID  `gorm:"type:uuid;primaryKey"`
	OwnerID       uuid.UUID  `gorm:"type:uuid;not null;index:idx_inference_owner,priority:1"`
	TeamID        uuid.UUID  `gorm:"type:uuid;not null;index:idx_inference_owner,priority:2"`
	ExecutionID   uuid.UUID  `gorm:"type:uuid;not null;index"`
	SessionID     uuid.UUID  `gorm:"type:uuid;not null"`
	ModelAlias    string     `gorm:"not null"`
	State         string     `gorm:"not null"`
	GatewayCallID *uuid.UUID `gorm:"type:uuid;index"`
	StartedAt     time.Time
	FinishedAt    *time.Time
}

func (legacyInferenceAttempt) TableName() string { return "inference_attempts" }
func TestInferenceUsageMigrationPreservesUnknownLegacyReceipts(t *testing.T) {
	db := brokerDB(t)
	// brokerDB creates only a disposable isolated SQLite file or PostgreSQL
	// schema. Reproduce the old table exactly and migrate it in that fixture.
	if e := db.Migrator().DropTable(&model.InferenceAttempt{}); e != nil {
		t.Fatal(e)
	}
	if e := db.AutoMigrate(&legacyInferenceAttempt{}); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	call := uuid.New()
	old := legacyInferenceAttempt{ID: uuid.New(), OwnerID: uuid.New(), TeamID: uuid.New(), ExecutionID: uuid.New(), SessionID: uuid.New(), ModelAlias: "small", State: "completed", GatewayCallID: &call, StartedAt: now.Add(-time.Second), FinishedAt: &now}
	if e := db.Create(&old).Error; e != nil {
		t.Fatal(e)
	}
	if e := model.Migrate(db); e != nil {
		t.Fatal(e)
	}
	var got model.InferenceAttempt
	if e := db.Take(&got, "id = ?", old.ID).Error; e != nil || got.GatewayCallID == nil || *got.GatewayCallID != call || got.ConnectionID != nil || got.GenerationID != nil || got.GatewayKeyDigest != "" || got.GatewayAudienceDigest != "" || got.GatewayUser != "" || got.PolicyDigest != "" {
		t.Fatal("migration fabricated or lost historical attribution", e)
	}
	var count int64
	if e := db.Model(&model.InferenceUsage{}).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("migration invented usage", e)
	}
}
