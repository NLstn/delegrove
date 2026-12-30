package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

type managementNativeFixture struct {
	client              *mw.Client
	login, foreignLogin model.ManagementLogin
	scope, foreignScope mw.Scope
	followup            uuid.UUID
}

// This private loopback witness uses actual role-restricted journal reads,
// mTLS and signed per-operation owner claims. Browser login rows here are
// synthetic; the actual cookie/OIDC API qualification is separate.
func setupManagementNativeFixture(t *testing.T, admin *gorm.DB, b *Broker, role, binding string, scope interactive.Scope, foreign model.Scope, controller, legacy, phase, runtime workloadCA, keys *runtimegrant.RuntimeCapabilityKeyring, journalKeys *interactive.Keyring) *managementNativeFixture {
	t.Helper()
	combinedMust(t, admin.Exec("GRANT SELECT ON management_login_sessions TO "+role).Error)
	mgmt := makeWorkloadCA(t)
	v, e := mw.NewVerifier(binding, mgmt.cert, controller.cert, legacy.cert, phase.cert, runtime.cert)
	combinedMust(t, e)
	cipher, e := artifact.NewWorkspaceCheckpointCipher(artifact.ResultKeyring{Active: "result", Keys: map[string][]byte{"result": bytes.Repeat([]byte{39}, 32)}})
	combinedMust(t, e)
	handler, e := b.newResumeCapableManagementOwnerHandler(role, v, &resumeStageKeys{runtime: keys, native: journalKeys, workspace: cipher}, t.TempDir())
	combinedMust(t, e)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: mgmt.pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cred := managementTestIdentity(t, mgmt, binding)
	client, e := mw.NewClient(server.URL, binding, roots, cred)
	combinedMust(t, e)
	t.Cleanup(client.Close)
	if _, e := mw.NewClient("https://external.example.test:443", binding, roots, cred); e == nil {
		t.Fatal("unapproved management origin")
	}
	signIn := func(owner uuid.UUID) model.ManagementLogin {
		t.Helper()
		var u model.User
		combinedMust(t, admin.Take(&u, "id = ?", owner).Error)
		id := uuid.New()
		expires := time.Now().Add(time.Hour)
		combinedMust(t, admin.Create(&model.BrowserSession{TokenDigest: "fixture-" + uuid.NewString(), ManagementID: &id, UserID: owner, SessionVersion: u.SessionVersion, ExpiresAt: expires}).Error)
		return model.ManagementLogin{ID: id, UserID: owner, SessionVersion: u.SessionVersion, ExpiresAt: expires}
	}
	s := mw.Scope{OwnerID: scope.OwnerID, TeamID: scope.TeamID, SessionID: scope.SessionID, ExecutionID: scope.ExecutionID, Fence: scope.Fence}
	bad := s
	bad.OwnerID = foreign.Owner
	bad.TeamID = foreign.Team
	f := &managementNativeFixture{client: client, scope: s, foreignScope: bad, login: signIn(s.OwnerID), foreignLogin: signIn(bad.OwnerID)}
	if _, e := client.Message(t.Context(), f.login, s, uuid.New(), "too early"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("management command passed before native initial acknowledgement", e)
	}
	return f
}

func (d *interactiveFixtureOwnerDrive) stepManagement(t *testing.T, ctx context.Context, admin *gorm.DB, m *managementNativeFixture) {
	t.Helper()
	s, l, c := m.scope, m.login, m.client
	if d.decision == uuid.Nil {
		var pending int64
		combinedMust(t, admin.Model(&model.InteractivePermission{}).Where("execution_id = ? AND decision_id IS NULL", s.ExecutionID).Count(&pending).Error)
		if pending == 0 {
			return
		}
		list, e := c.PendingPermissions(ctx, l, s)
		if errors.Is(e, interactive.ErrDenied) {
			return
		}
		combinedMust(t, e)
		if len(list.Items) != 1 || list.Items[0].State != "pending" || list.Items[0].Action != "read" || len(list.Items[0].Resources) != 1 || list.Items[0].Resources[0] != "nested/source.txt" {
			t.Fatal("wrong management permission projection")
		}
		if bad, e := c.PendingPermissions(ctx, m.foreignLogin, m.foreignScope); !errors.Is(e, interactive.ErrDenied) || len(bad.Items) != 0 {
			t.Fatal("foreign owner management permission list", e)
		}
		p, e := c.Permission(ctx, l, s, list.Items[0].ID)
		combinedMust(t, e)
		if len(p.Resources) != 1 || p.Resources[0] != list.Items[0].Resources[0] {
			t.Fatal("management permission changed")
		}
		if _, e := c.DecidePermission(ctx, m.foreignLogin, m.foreignScope, p.ID, uuid.New(), "once"); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner management decision", e)
		}
		id := uuid.New()
		decision, e := c.DecidePermission(ctx, l, s, p.ID, id, "once")
		combinedMust(t, e)
		if decision.Sequence != 2 || decision.State != "queued" {
			t.Fatal("management permission order")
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
	response, e := c.FinishStatus(ctx, l, s)
	if errors.Is(e, interactive.ErrDenied) || errors.Is(e, interactive.ErrConflict) {
		return
	}
	combinedMust(t, e)
	if response.Status == nil || response.Status.State != "ready" {
		return
	}
	status := response.Status
	page, e := c.Replay(ctx, l, s, 0)
	combinedMust(t, e)
	if page.Gap || len(page.Items) == 0 {
		t.Fatal("management replay empty")
	}
	last := page.Items[len(page.Items)-1].Text
	if d.followup == uuid.Nil {
		if last != interactivePilotEdited {
			t.Fatal("management initial text mismatch")
		}
		d.firstReady = status.ReadyID
		id := uuid.New()
		msg, e := c.Message(ctx, l, s, id, interactivePilotFollowUp)
		combinedMust(t, e)
		if msg.Sequence != 3 || msg.State != "queued" {
			t.Fatal("management follow-up order")
		}
		d.followup = id
		m.followup = id
		return
	}
	if status.ReadyID != d.firstReady {
		if last != interactivePilotFinished {
			t.Fatal("management follow-up text mismatch")
		}
		msg, e := c.MessageStatus(ctx, l, s, d.followup)
		combinedMust(t, e)
		if msg.Sequence != 3 || msg.State != "acknowledged" {
			t.Fatal("management command status mismatch")
		}
		if _, e := c.MessageStatus(ctx, m.foreignLogin, m.foreignScope, d.followup); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner management status", e)
		}
		id := uuid.New()
		if _, e := c.Finish(ctx, m.foreignLogin, m.foreignScope, status.ReadyID, id); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner management finish", e)
		}
		requested, e := c.Finish(ctx, l, s, status.ReadyID, id)
		combinedMust(t, e)
		if requested.State != "requested" {
			t.Fatal("management finish not admitted")
		}
		d.finish = id
	}
}
func (m *managementNativeFixture) verifyRetained(t *testing.T, ctx context.Context, admin *gorm.DB, f *githubBrokerFixture) {
	t.Helper()
	s, l, c := m.scope, m.login, m.client
	if _, e := c.Message(ctx, l, s, uuid.New(), "stopped"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stopped management command", e)
	}
	page, e := c.Replay(ctx, l, s, 0)
	combinedMust(t, e)
	if page.Gap || len(page.Items) != 2 || page.Items[0].Text != interactivePilotEdited || page.Items[1].Text != interactivePilotFinished {
		t.Fatal("retained management replay mismatch")
	}
	if page, e = c.Replay(ctx, m.foreignLogin, m.foreignScope, 0); !errors.Is(e, interactive.ErrDenied) || len(page.Items) != 0 {
		t.Fatal("foreign replay", e)
	}
	if status, e := c.MessageStatus(ctx, l, s, m.followup); e != nil || status.State != "acknowledged" {
		t.Fatal("retained management status", e)
	}
	// Simulate actual logout (delete row under the policy lock) on the
	// second upstream authorization, after the replay read and before
	// delivery. No plaintext may reach the caller.
	var calls atomic.Int32
	var revokeFailure atomic.Bool
	onPath := func(path string) {
		if path != "/user" {
			return
		}
		if calls.Add(1) == 2 {
			if err := admin.Transaction(func(tx *gorm.DB) error {
				if e := model.LockAccessPolicy(tx); e != nil {
					return e
				}
				return tx.Where("management_id = ?", l.ID).Delete(&model.BrowserSession{}).Error
			}); err != nil {
				revokeFailure.Store(true)
			}
		}
	}
	f.onPath.Store(&onPath)
	page, e = c.Replay(ctx, l, s, 0)
	f.onPath.Store(nil)
	if revokeFailure.Load() {
		t.Fatal("synthetic login revocation failed")
	}
	if !errors.Is(e, interactive.ErrDenied) || len(page.Items) != 0 {
		t.Fatal("logout during management replay exposed content", e)
	}
	if page, e = c.Replay(ctx, l, s, 0); !errors.Is(e, interactive.ErrDenied) || len(page.Items) != 0 {
		t.Fatal("logged-out management login still active", e)
	}
	t.Log("Actual private management mTLS owner operations, foreign denials, retained replay and logout during delivery passed")
}
