package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/publicationwire"
	"gorm.io/gorm"
)

func publicationProxyIdentity(t *testing.T, ca managementProxyCA, binding string, role model.PublicationRole) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/publication/v1/" + string(role))
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(5 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, ca.cert.Raw}, PrivateKey: key}
}
func TestPublicationBrowserProxyAuthenticatesExactReviewAndExplicitApproval(t *testing.T) {
	f := newFixture(t)
	db, e := ownershipTestDB(t)
	if e != nil {
		t.Fatal(e)
	}
	if db.Dialector.Name() == "postgres" {
		e = model.MigrateManaged(db)
	} else {
		e = model.Migrate(db)
	}
	if e != nil {
		t.Fatal(e)
	}
	s := newTestService(t, f, db, f.URL)
	login := func(code string) (*http.Cookie, uuid.UUID) {
		t.Helper()
		a, state := startLogin(t, s.Handler(), f)
		c := finishLogin(t, s.Handler(), a, state, code, "/")
		return c, uuid.MustParse(whoAmI(t, s.Handler(), c).ID)
	}
	alice, aid := login("valid")
	bob, bid := login("same-email")
	if e = s.access.Bootstrap(t.Context(), "test", f.URL, "alice"); e != nil {
		t.Fatal(e)
	}
	team, e := s.access.CreateTeam(t.Context(), aid, "publication", "Publication fixture")
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []uuid.UUID{aid, bid} {
		if e = s.access.SetManualRole(t.Context(), aid, team.ID, id, model.TeamMember); e != nil {
			t.Fatal(e)
		}
	}
	binding := "sha256:" + strings.Repeat("a", 64)
	session, execution := uuid.New(), uuid.New()
	now := time.Now().UTC()
	started := now.Add(-time.Minute)
	rows := db.Session(&gorm.Session{SkipHooks: true})
	profile := model.Profile{ID: uuid.New(), Name: "fixture", Model: "fixture", Version: 1, SharedDefault: true}
	if e = rows.Create(&profile).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Create(&model.Session{ID: session, ProfileID: profile.ID, ProfileVersion: 1, OwnerID: &aid, TeamID: &team.ID, RunnerMode: "shared", ExecutionAdapter: model.WorkspaceAdapter, ExecutionBinding: binding, Title: "fixture", Status: model.Succeeded}).Error; e != nil {
		t.Fatal(e)
	}
	if e = rows.Create(&model.Execution{ID: execution, SessionID: session, OwnerID: &aid, TeamID: &team.ID, StartedAt: &started, FinishedAt: &now, Status: model.Succeeded}).Error; e != nil {
		t.Fatal(e)
	}
	cas := make([]managementProxyCA, 7)
	for i := range cas {
		cas[i] = managementProxyRoot(t)
	}
	digest := strings.Repeat("a", 64)
	reqID := uuid.New()
	var calls, approvals atomic.Int64
	var logoutOnReply atomic.Bool
	makeClient := func(role model.PublicationRole, idx int) *artifact.PublicationOwnerClient {
		t.Helper()
		ca := cas[idx]
		v, e := publicationwire.NewVerifier(binding, role, ca.cert, cas[1-idx].cert, cas[2].cert, cas[3].cert, cas[4].cert, cas[5].cert, cas[6].cert)
		if e != nil {
			t.Fatal(e)
		}
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proof, body, e := v.Verify(r)
			if e != nil {
				t.Error("private proof failed", e)
				w.WriteHeader(403)
				return
			}
			calls.Add(1)
			if proof.Scope() != (publicationwire.Scope{OwnerID: aid, TeamID: team.ID, ExecutionID: execution}) {
				t.Error("foreign browser scope signed")
				w.WriteHeader(403)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			var out any
			switch proof.Path() {
			case publicationwire.ReviewPath:
				out = artifact.PublicationReviewView{ExecutionID: execution, Repository: "example/project", BaseBranch: "main", HeadBranch: "delegrove/" + execution.String(), BaseCommit: strings.Repeat("b", 40), ResultTree: strings.Repeat("c", 40), PatchSHA256: strings.Repeat("d", 64), ReviewDigest: digest, ArtifactExpiresAt: now.Add(time.Hour), Draft: true, Title: "Delegrove: reviewed changes", BodyDescription: "The draft description identifies the requesting GitHub user and publishing GitHub App by numeric ID, the reviewed patch SHA-256, and the approval request ID. It contains no prompts, test output, or private session history."}
			case publicationwire.ApprovePath:
				if body != (publicationwire.ApprovalRequest{RequestID: reqID, ReviewDigest: digest}) {
					t.Error("unexpected approval body")
					w.WriteHeader(400)
					return
				}
				approvals.Add(1)
				out = artifact.PublicationApprovalView{RequestID: reqID, ExecutionID: execution, ReviewDigest: digest, ExpiresAt: now.Add(time.Minute), State: "approval_recorded"}
			case publicationwire.StatusPath:
				out = artifact.PublicationStatus{State: "awaiting_approval", CanApprove: true}
			case publicationwire.InspectPath:
				out = artifact.PublicationInspection{State: "branch_observed", ObservedAt: time.Now().UTC(), CommitSHA: strings.Repeat("b", 40)}
			default:
				t.Error("unexpected operation")
				w.WriteHeader(400)
				return
			}
			if logoutOnReply.Load() {
				// Delete the actual authenticated login under the same policy lock
				// so the browser proxy must withhold the result after the RPC.
				if e = db.Transaction(func(tx *gorm.DB) error {
					if e := model.LockAccessPolicy(tx); e != nil {
						return e
					}
					return tx.Delete(&model.BrowserSession{}, "management_id=?", proof.LoginID()).Error
				}); e != nil {
					t.Error(e)
				}
			}
			raw, e := json.Marshal(out)
			if e != nil {
				t.Error(e)
				w.WriteHeader(500)
				return
			}
			_, _ = w.Write(raw)
		})
		server := httptest.NewUnstartedServer(handler)
		pool := x509.NewCertPool()
		pool.AddCert(ca.cert)
		server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
		server.StartTLS()
		t.Cleanup(server.Close)
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		client, e := artifact.NewPublicationOwnerClient(server.URL, binding, role, roots, publicationProxyIdentity(t, ca, binding, role))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(client.Close)
		return client
	}
	approver, status := makeClient(model.PublicationApprover, 0), makeClient(model.PublicationPublisher, 1)
	h := s.PublicationHandler(approver, status)
	base := "/artifacts/" + execution.String() + "/publication"
	call := func(handler http.Handler, method, path, body, origin string, c *http.Cookie, teamID uuid.UUID, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if c != nil {
			r.AddCookie(c)
		}
		r.Header.Set("X-Delegrove-Team", teamID.String())
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s expected %d got %d: %s", method, path, want, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	call(h, "GET", base, "", "", nil, team.ID, 401)
	call(h, "GET", base, "", "", bob, team.ID, 404)
	call(h, "GET", base, "", "", alice, uuid.New(), 403)
	call(s.PublicationHandler(nil, status), "GET", base, "", "", alice, team.ID, 404)
	if calls.Load() != 0 {
		t.Fatal("denied or disabled request reached private service")
	}
	var review artifact.PublicationReviewView
	if e = json.Unmarshal(call(h, "GET", base, "", "", alice, team.ID, 200), &review); e != nil || review.ReviewDigest != digest || !review.Draft {
		t.Fatal("incorrect review", e)
	}
	approvalBody := `{"confirmation":"create-draft-pr","reviewDigest":"` + digest + `","requestId":"` + reqID.String() + `"}`
	call(h, "POST", base+"/approve", approvalBody, "https://wrong.example", alice, team.ID, 403)
	call(h, "POST", base+"/approve", strings.Replace(approvalBody, "create-draft-pr", "merge-pr", 1), s.origin, alice, team.ID, 400)
	call(h, "POST", base+"/approve", strings.Replace(approvalBody, `"confirmation":`, `"confirmation":"create-draft-pr","confirmation":`, 1), s.origin, alice, team.ID, 400)
	call(h, "POST", base+"/approve", strings.Replace(approvalBody, `{"confirmation"`, `{"ownerId":"`+bid.String()+`","confirmation"`, 1), s.origin, alice, team.ID, 400)
	call(h, "GET", base+"?repo=evil", "", "", alice, team.ID, 400)
	if approvals.Load() != 0 || calls.Load() != 1 {
		t.Fatal("malformed approval reached private service")
	}
	var approved artifact.PublicationApprovalView
	if e = json.Unmarshal(call(h, "POST", base+"/approve", approvalBody, s.origin, alice, team.ID, 200), &approved); e != nil || approved.State != "approval_recorded" || approved.RequestID != reqID {
		t.Fatal("wrong approval response", e)
	}
	if approvals.Load() != 1 {
		t.Fatal("approval not sent exactly once")
	}
	call(h, "GET", base+"/status", "", "", alice, team.ID, 200)
	var inspected artifact.PublicationInspection
	if e = json.Unmarshal(call(h, "GET", base+"/inspect", "", "", alice, team.ID, 200), &inspected); e != nil || inspected.State != "branch_observed" {
		t.Fatal("wrong inspection projection", e)
	}
	call(h, "GET", base+"/inspect", "", "", bob, team.ID, 404)
	logoutOnReply.Store(true)
	call(h, "GET", base, "", "", alice, team.ID, 401)
	call(h, "GET", base, "", "", alice, team.ID, 401)
}
