package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/nlstn/delegrove/backend/internal/model"
	"golang.org/x/oauth2"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

const testOrigin = "https://delegrove.example.test"

type oidcFixture struct {
	*httptest.Server
	mu                sync.Mutex
	expectedChallenge string
	expectedNonce     string
	tokenRequests     int
}

func newFixture(t *testing.T) *oidcFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       key,
	}, (&jose.SignerOptions{}).WithHeader("kid", "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	f := &oidcFixture{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		origin := "https://" + r.Host
		reply := func(value any) { _ = json.NewEncoder(w).Encode(value) }
		switch path := r.URL.Path; {
		case strings.HasSuffix(path, "/.well-known/openid-configuration"):
			issuer := origin + strings.TrimSuffix(path, "/.well-known/openid-configuration")
			reply(map[string]any{
				"issuer": issuer, "authorization_endpoint": origin + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": origin + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case path == "/keys":
			reply(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "fixture", Use: "sig"}}})
		case strings.HasSuffix(path, "/token"):
			f.mu.Lock()
			defer f.mu.Unlock()
			f.tokenRequests++
			if err := r.ParseForm(); err != nil || r.Form.Get("redirect_uri") != testOrigin+"/auth/callback" ||
				oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != f.expectedChallenge {
				w.WriteHeader(http.StatusBadRequest)
				reply(map[string]string{"error": "invalid_grant"})
				return
			}
			client, secret, ok := r.BasicAuth()
			if !ok || client != "delegrove-client" || secret != "development-test" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			claims := map[string]any{
				"iss": origin + strings.TrimSuffix(path, "/token"), "aud": "delegrove-client", "sub": "alice",
				"nonce": f.expectedNonce, "email": "alice@example.test", "email_verified": true,
				"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
			}
			code := r.Form.Get("code")
			switch code {
			case "issuer":
				claims["iss"] = "https://other.example.test"
			case "audience":
				claims["aud"] = "other-client"
			case "party":
				claims["aud"] = []string{"delegrove-client", "other-client"}
				claims["azp"] = "other-client"
			case "nonce":
				claims["nonce"] = "other-nonce"
			case "expired":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			case "renamed":
				claims["email"] = "alice-renamed@example.test"
			case "unverified":
				claims["email_verified"] = false
			case "unknown":
				claims["email"] = "unknown@example.test"
			case "same-email":
				claims["sub"] = "other-alice"
			case "outsider":
				claims["sub"] = "third-account"
			case "bob":
				claims["sub"] = "bob"
				claims["email"] = "bob@example.test"
			case "eve":
				claims["sub"] = "eve"
				claims["email"] = "eve@example.test"
			}
			body, _ := json.Marshal(claims)
			signed, err := signer.Sign(body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			token, err := signed.CompactSerialize()
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if code == "signature" {
				parts := strings.Split(token, ".")
				parts[2] = strings.Repeat("A", len(parts[2]))
				token = strings.Join(parts, ".")
			}
			reply(map[string]string{"access_token": "fixture-only", "token_type": "Bearer", "id_token": token})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func newTestService(t *testing.T, f *oidcFixture, db *gorm.DB, issuer string) *Service {
	t.Helper()
	service, err := newService(t.Context(), db, Config{
		Issuer: issuer, ClientID: "delegrove-client", ClientSecret: "development-test",
		Origin: testOrigin, AllowEmails: "alice@example.test",
	}, f.Client())
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func authRequest(handler http.Handler, method, path, origin string, cookies ...*http.Cookie) *http.Response {
	req := httptest.NewRequest(method, path, nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w.Result()
}

func startLogin(t *testing.T, handler http.Handler, f *oidcFixture) (*http.Cookie, string) {
	t.Helper()
	res := authRequest(handler, http.MethodPost, "/auth/login", testOrigin)
	defer res.Body.Close()
	location, err := res.Location()
	if err != nil || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login response: %d %v", res.StatusCode, err)
	}
	q := location.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expectedNonce = q.Get("nonce")
	f.expectedChallenge = q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || f.expectedChallenge == "" || q.Get("state") == "" ||
		f.expectedNonce == "" || q.Get("scope") != "openid email" {
		t.Fatalf("incomplete authorization request: %s", location)
	}
	cookies := res.Cookies()
	if len(cookies) != 1 || cookies[0].Name != attemptCookie || !safeCookie(cookies[0]) {
		t.Fatal("login attempt cookie is missing or has incorrect attributes")
	}
	return cookies[0], q.Get("state")
}

func safeCookie(cookie *http.Cookie) bool {
	return cookie.Secure && cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode &&
		cookie.Path == "/" && cookie.Domain == "" && cookie.MaxAge > 0
}

func finishLogin(t *testing.T, handler http.Handler, attempt *http.Cookie, state, code, want string) *http.Cookie {
	t.Helper()
	path := "/auth/callback?" + url.Values{"state": {state}, "code": {code}}.Encode()
	res := authRequest(handler, http.MethodGet, path, "", attempt)
	defer res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != want {
		t.Fatalf("%s callback: got %d %q, want 303 %q", code, res.StatusCode, res.Header.Get("Location"), want)
	}
	for _, cookie := range res.Cookies() {
		if cookie.Name == sessionCookie {
			if want != "/" || !safeCookie(cookie) {
				t.Fatal("unexpected browser session cookie")
			}
			return cookie
		}
	}
	if want == "/" {
		t.Fatal("successful login did not set a browser session")
	}
	return nil
}

func whoAmI(t *testing.T, handler http.Handler, cookie *http.Cookie) *sessionUser {
	t.Helper()
	var cookies []*http.Cookie
	if cookie != nil {
		cookies = append(cookies, cookie)
	}
	res := authRequest(handler, http.MethodGet, "/auth/session", "", cookies...)
	defer res.Body.Close()
	var status sessionStatus
	if err := json.NewDecoder(res.Body).Decode(&status); res.StatusCode != 200 || err != nil || status.Mode != "oidc" ||
		res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected browser session response: %d %v", res.StatusCode, err)
	}
	return status.User
}

func TestOIDCBrowserSession(t *testing.T) {
	f := newFixture(t)
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "auth.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := model.Migrate(db); err != nil {
		t.Fatal(err)
	}
	handler := newTestService(t, f, db, f.URL).Handler()
	if whoAmI(t, handler, nil) != nil {
		t.Fatal("anonymous client has a user")
	}

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, path := range []string{"/auth/login", "/auth/logout"} {
			res := authRequest(handler, method, path, "https://elsewhere.example.test")
			res.Body.Close()
			if (method == http.MethodGet && res.StatusCode != http.StatusMethodNotAllowed) ||
				(method == http.MethodPost && res.StatusCode != http.StatusForbidden) {
				t.Fatalf("unexpected %s %s result: %d", method, path, res.StatusCode)
			}
		}
	}

	attempt, state := startLogin(t, handler, f)
	finishLogin(t, handler, attempt, "incorrect-state", "valid", "/?auth=expired")
	f.mu.Lock()
	tokenRequests := f.tokenRequests
	f.mu.Unlock()
	if tokenRequests != 0 {
		t.Fatal("state mismatch reached the token endpoint")
	}
	if err := db.Model(&model.LoginAttempt{}).Where("token_digest = ?", digest(attempt.Value)).
		Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	finishLogin(t, handler, attempt, state, "valid", "/?auth=expired")

	for _, code := range []string{"issuer", "audience", "party", "nonce", "expired", "signature"} {
		t.Run(code, func(t *testing.T) {
			attempt, state := startLogin(t, handler, f)
			finishLogin(t, handler, attempt, state, code, "/?auth=provider")
		})
	}
	for _, code := range []string{"unknown", "unverified"} {
		t.Run(code, func(t *testing.T) {
			attempt, state := startLogin(t, handler, f)
			finishLogin(t, handler, attempt, state, code, "/?auth=denied")
		})
	}

	attempt, state = startLogin(t, handler, f)
	cookie := finishLogin(t, handler, attempt, state, "valid", "/")
	user := whoAmI(t, handler, cookie)
	if user == nil || user.Email != "alice@example.test" || user.ID == "" {
		t.Fatalf("unexpected onboarded user: %#v", user)
	}
	finishLogin(t, handler, attempt, state, "valid", "/?auth=expired")

	attempt, state = startLogin(t, handler, f)
	renamed := finishLogin(t, handler, attempt, state, "renamed", "/")
	if account := whoAmI(t, handler, renamed); account == nil || account.ID != user.ID || account.Email != "alice-renamed@example.test" {
		t.Fatalf("verified email change altered identity: %#v", account)
	}
	attempt, state = startLogin(t, handler, f)
	sameEmail := finishLogin(t, handler, attempt, state, "same-email", "/")
	if account := whoAmI(t, handler, sameEmail); account == nil || account.ID == user.ID {
		t.Fatalf("same email and different subject resolved to the original account: %#v", account)
	}

	other := newTestService(t, f, db, f.URL+"/other").Handler()
	if whoAmI(t, other, cookie) != nil {
		t.Fatal("second issuer accepted the first issuer's browser session")
	}
	attempt, state = startLogin(t, other, f)
	otherCookie := finishLogin(t, other, attempt, state, "valid", "/")
	if account := whoAmI(t, other, otherCookie); account == nil || account.ID == user.ID {
		t.Fatalf("second issuer inherited access to original account: %#v", account)
	}
	if err := db.Model(&model.BrowserSession{}).Where("token_digest = ?", digest(otherCookie.Value)).
		Update("expires_at", time.Now().Add(-time.Minute)).Error; err != nil {
		t.Fatal(err)
	}
	if whoAmI(t, other, otherCookie) != nil {
		t.Fatal("expired browser session has an active user")
	}

	res := authRequest(handler, http.MethodPost, "/auth/logout", testOrigin, renamed)
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || whoAmI(t, handler, renamed) != nil {
		t.Fatal("logout did not end the server-side browser session")
	}

	if err := db.Model(&model.User{}).Where("id = ?", user.ID).
		Updates(map[string]any{"suspended": true, "session_version": 1}).Error; err != nil {
		t.Fatal(err)
	}
	if whoAmI(t, handler, cookie) != nil {
		t.Fatal("suspended account has an active session")
	}
	attempt, state = startLogin(t, handler, f)
	finishLogin(t, handler, attempt, state, "valid", "/?auth=denied")
	if err := db.Model(&model.User{}).Where("id = ?", user.ID).Update("suspended", false).Error; err != nil {
		t.Fatal(err)
	}
	if whoAmI(t, handler, cookie) != nil {
		t.Fatal("restoring an account reactivated its old session")
	}
}
