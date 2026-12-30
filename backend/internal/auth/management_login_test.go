package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestManagementLoginFromBrowser(t *testing.T) {
	f := newFixture(t)
	db, err := ownershipTestDB(t)
	if err != nil {
		t.Fatal(err)
	}
	if db.Dialector.Name() == "postgres" {
		err = model.MigrateManaged(db)
	} else {
		err = model.Migrate(db)
	}
	if err != nil {
		t.Fatal(err)
	}
	s := newTestService(t, f, db, f.URL)
	h := s.Handler()
	attempt, state := startLogin(t, h, f)
	alice := finishLogin(t, h, attempt, state, "valid", "/")
	aid := uuid.MustParse(whoAmI(t, h, alice).ID)
	attempt, state = startLogin(t, h, f)
	bob := finishLogin(t, h, attempt, state, "same-email", "/")
	bid := uuid.MustParse(whoAmI(t, h, bob).ID)
	if err = s.access.Bootstrap(t.Context(), "test", f.URL, "alice"); err != nil {
		t.Fatal(err)
	}
	team, err := s.access.CreateTeam(t.Context(), aid, "fixture", "Fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{aid, bid} {
		if err = s.access.SetManualRole(t.Context(), aid, team.ID, id, model.TeamMember); err != nil {
			t.Fatal(err)
		}
	}
	var got model.ManagementLogin
	proxy := s.Tasks(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, e := s.CurrentManagementLogin(r)
		if e != nil {
			http.Error(w, "sign in again", 401)
			return
		}
		got = v
		w.WriteHeader(204)
	}))
	request := func(c *http.Cookie, status int) model.ManagementLogin {
		t.Helper()
		got = model.ManagementLogin{}
		req := httptest.NewRequest("GET", "/internal-fixture", nil)
		req.AddCookie(c)
		req.Header.Set("X-Delegrove-Team", team.ID.String())
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("private login response %d; expected %d", w.Code, status)
		}
		if w.Body.Len() > 0 && strings.Contains(w.Body.String(), got.ID.String()) {
			t.Fatal("login ID exposed")
		}
		return got
	}
	al, bl := request(alice, 204), request(bob, 204)
	if al.ID == uuid.Nil || bl.ID == uuid.Nil || al.ID == bl.ID || al.UserID != aid || bl.UserID != bid || !al.ExpiresAt.After(time.Now()) {
		t.Fatal("invalid private login projection")
	}
	if data, e := json.Marshal(al); e != nil || string(data) != "{}" {
		t.Fatal("management login leaked via JSON", e)
	}
	req := httptest.NewRequest("GET", "/internal-fixture", nil)
	req.AddCookie(alice)
	if _, e := s.CurrentManagementLogin(req); !errors.Is(e, model.ErrManagementLogin) {
		t.Fatal("unscoped login admitted")
	}
	req = req.WithContext(model.WithScope(req.Context(), model.Scope{Owner: bid, Team: team.ID}))
	if _, e := s.CurrentManagementLogin(req); !errors.Is(e, model.ErrManagementLogin) {
		t.Fatal("foreign owner login admitted")
	}
	// Legacy browser functionality remains, but cannot create private authority.
	if e := db.Model(&model.BrowserSession{}).Where("token_digest = ?", digest(bob.Value)).Update("management_id", nil).Error; e != nil {
		t.Fatal(e)
	}
	if whoAmI(t, h, bob) == nil {
		t.Fatal("legacy sign-in invalidated")
	}
	request(bob, 401)
	// New callback with the old cookie replaces only that browser login.
	attempt, state = startLogin(t, h, f)
	path := "/auth/callback?" + url.Values{"state": {state}, "code": {"valid"}}.Encode()
	res := authRequest(h, http.MethodGet, path, "", attempt, alice)
	res.Body.Close()
	var fresh *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == sessionCookie {
			fresh = c
		}
	}
	if res.StatusCode != 303 || fresh == nil {
		t.Fatal("replacement callback failed")
	}
	fl := request(fresh, 204)
	if fl.ID == al.ID || fl.UserID != aid {
		t.Fatal("replacement re-used attestation identity")
	}
	request(alice, 401)
	if whoAmI(t, h, bob) == nil {
		t.Fatal("another browser unexpectedly revoked")
	}
	scope := model.Scope{Owner: aid, Team: team.ID}
	if db.Dialector.Name() == "postgres" {
		check := func(login model.ManagementLogin, expected error) {
			t.Helper()
			err := db.Transaction(func(tx *gorm.DB) error {
				if e := model.LockAccessPolicy(tx); e != nil {
					return e
				}
				return model.CheckManagementLoginLocked(tx, login.ID, scope, login.SessionVersion)
			})
			if !errors.Is(err, expected) {
				t.Fatalf("login check %v expected %v", err, expected)
			}
		}
		check(al, model.ErrManagementLogin)
		check(fl, nil)
		// Hold a current authority transaction, then issue real logout.
		// It cannot commit between the locked positive check and the journal write.
		ready, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			done <- db.Transaction(func(tx *gorm.DB) error {
				if e := model.LockAccessPolicy(tx); e != nil {
					return e
				}
				if e := model.CheckManagementLoginLocked(tx, fl.ID, scope, fl.SessionVersion); e != nil {
					return e
				}
				close(ready)
				<-release
				return model.CheckManagementLoginLocked(tx, fl.ID, scope, fl.SessionVersion)
			})
		}()
		select {
		case <-ready:
		case e := <-done:
			t.Fatal(e)
		case <-time.After(5 * time.Second):
			t.Fatal("policy lock unavailable")
		}
		loggedOut := make(chan int, 1)
		go func() {
			resp := authRequest(h, http.MethodPost, "/auth/logout", testOrigin, fresh)
			resp.Body.Close()
			loggedOut <- resp.StatusCode
		}()
		select {
		case code := <-loggedOut:
			close(release)
			t.Fatalf("logout crossed authority lock: %d", code)
		case <-time.After(100 * time.Millisecond):
		}
		close(release)
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		select {
		case code := <-loggedOut:
			if code != 303 {
				t.Fatal("logout failed", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("logout blocked")
		}
		check(fl, model.ErrManagementLogin)
	} else {
		res := authRequest(h, http.MethodPost, "/auth/logout", testOrigin, fresh)
		res.Body.Close()
		if res.StatusCode != 303 {
			t.Fatal("logout failed")
		}
	}
	request(fresh, 401)
}
