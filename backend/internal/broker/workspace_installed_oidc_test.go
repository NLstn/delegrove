package broker

// Disposable OIDC identity provider for the installed pilot. Its test-only
// account selector is never in the API image or any production login route.
import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"golang.org/x/oauth2"
)

const installedPublicOrigin = "https://delegrove.example.test"
const installedOIDCClient = "installed-synthetic-preview"

type installedOIDCCode struct {
	user, nonce, challenge string
	expiry                 time.Time
}
type installedOIDC struct {
	server *httptest.Server
	client *http.Client
	secret string
}

func makeInstalledOIDC(t *testing.T, host string, root workloadCA) *installedOIDC {
	t.Helper()
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	combinedMust(t, e)
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "installed-fixture"))
	combinedMust(t, e)
	f := &installedOIDC{secret: uuid.NewString() + uuid.NewString()}
	var lock sync.Mutex
	codes := map[string]installedOIDCCode{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		reply := func(value any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(value)
		}
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method + " " + r.URL.Path {
		case "GET /.well-known/openid-configuration":
			reply(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "GET /keys":
			reply(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "installed-fixture", Use: "sig", Algorithm: "RS256"}}})
		case "GET /authorize":
			q := r.URL.Query()
			user := q.Get("fixture_user")
			if (user != "alice" && user != "bob") || q.Get("client_id") != installedOIDCClient || q.Get("response_type") != "code" || q.Get("redirect_uri") != installedPublicOrigin+"/auth/callback" || q.Get("scope") != "openid email" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || len(q.Get("nonce")) < 20 || len(q.Get("state")) < 20 {
				http.Error(w, "invalid synthetic authorization request", 400)
				return
			}
			code := uuid.NewString()
			lock.Lock()
			if len(codes) >= 16 {
				lock.Unlock()
				http.Error(w, "fixture code limit", 429)
				return
			}
			codes[code] = installedOIDCCode{user: user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), expiry: time.Now().Add(time.Minute)}
			lock.Unlock()
			http.Redirect(w, r, installedPublicOrigin+"/auth/callback?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), 303)
		case "POST /token":
			client, secret, ok := r.BasicAuth()
			if !ok || client != installedOIDCClient || subtle.ConstantTimeCompare([]byte(secret), []byte(f.secret)) != 1 {
				w.WriteHeader(401)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
			if r.ParseForm() != nil || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("redirect_uri") != installedPublicOrigin+"/auth/callback" {
				w.WriteHeader(400)
				return
			}
			lock.Lock()
			code, ok := codes[r.Form.Get("code")]
			delete(codes, r.Form.Get("code"))
			lock.Unlock()
			if !ok || !time.Now().Before(code.expiry) || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != code.challenge {
				w.WriteHeader(400)
				return
			}
			claims, e := json.Marshal(map[string]any{"iss": issuer, "aud": installedOIDCClient, "sub": code.user, "email": code.user + "@example.test", "email_verified": true, "nonce": code.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()})
			if e != nil {
				w.WriteHeader(500)
				return
			}
			signed, e := signer.Sign(claims)
			if e != nil {
				w.WriteHeader(500)
				return
			}
			token, e := signed.CompactSerialize()
			if e != nil {
				w.WriteHeader(500)
				return
			}
			reply(map[string]string{"access_token": "synthetic-oidc-only", "token_type": "Bearer", "id_token": token})
		default:
			http.NotFound(w, r)
		}
	})
	f.server, _ = installedProviderServer(t, host, "", root, handler)
	f.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: root.pool, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(f.client.CloseIdleConnections)
	return f
}

// Drive the test provider's real HTTPS redirect path without any callback
// shortcuts. Only the test can select one of its two synthetic principals.
func (f *installedOIDC) authorize(t *testing.T, location *url.URL, user string) *url.URL {
	t.Helper()
	if location.Scheme+"://"+location.Host != f.server.URL || location.Path != "/authorize" || location.User != nil {
		t.Fatal("login did not use the exact installed synthetic issuer")
	}
	q := location.Query()
	q.Set("fixture_user", user)
	location.RawQuery = q.Encode()
	res, e := f.client.Get(location.String())
	combinedMust(t, e)
	defer res.Body.Close()
	callback, e := res.Location()
	combinedMust(t, e)
	if res.StatusCode != 303 || callback.Scheme+"://"+callback.Host != installedPublicOrigin || callback.Path != "/auth/callback" || callback.Query().Get("state") != q.Get("state") {
		t.Fatal("invalid synthetic provider redirect")
	}
	return callback
}

func TestInstalledOIDCFixtureQualified(t *testing.T) {
	f := makeInstalledOIDC(t, "127.0.0.1", makeWorkloadCA(t))
	verifier := strings.Repeat("x", 43)
	getCode := func(user string) string {
		u, e := url.Parse(f.server.URL + "/authorize?" + url.Values{"client_id": {installedOIDCClient}, "response_type": {"code"}, "redirect_uri": {installedPublicOrigin + "/auth/callback"}, "scope": {"openid email"}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "nonce": {strings.Repeat("n", 32)}, "state": {strings.Repeat("s", 32)}}.Encode())
		combinedMust(t, e)
		return f.authorize(t, u, user).Query().Get("code")
	}
	token := func(code, v, secret string, want int) map[string]string {
		body := url.Values{"code": {code}, "code_verifier": {v}, "grant_type": {"authorization_code"}, "redirect_uri": {installedPublicOrigin + "/auth/callback"}}
		req, e := http.NewRequest("POST", f.server.URL+"/token", strings.NewReader(body.Encode()))
		combinedMust(t, e)
		req.SetBasicAuth(installedOIDCClient, secret)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, e := f.client.Do(req)
		combinedMust(t, e)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("fixture token status=%d want %d", res.StatusCode, want)
		}
		result := map[string]string{}
		if want == 200 {
			combinedMust(t, json.NewDecoder(res.Body).Decode(&result))
		}
		return result
	}
	code := getCode("alice")
	token(code, verifier, "wrong", 401)
	a := token(code, verifier, f.secret, 200)
	token(code, verifier, f.secret, 400)
	b := token(getCode("bob"), verifier, f.secret, 200)
	if a["id_token"] == "" || b["id_token"] == "" || a["id_token"] == b["id_token"] {
		t.Fatal("synthetic user tokens not distinct")
	}
	code = getCode("alice")
	token(code, strings.Repeat("y", 43), f.secret, 400)
	token(code, verifier, f.secret, 400)
}
