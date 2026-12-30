package artifact

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/nlstn/delegrove/backend/internal/model"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrPublicationUncertain = errors.New("publication provider response uncertain")
var errPublicationAbsent = errors.New("publication object not observed")
var ErrPublicationConflict = errors.New("publication provider state differs from reviewed plan")
var installationTokenPattern = regexp.MustCompile(`^ghs_[A-Za-z0-9_]+$`)

func validInstallationToken(v string) bool {
	return len(v) >= 12 && len(v) <= 8192 && installationTokenPattern.MatchString(v)
}

// A separate trusted App key may sign only its own short-lived JWT. The
// key is never attached to an execution, agent, HTTP response or intent.
// This reserved issuer is not configured by any installed executable.
type publicationAppSigner struct {
	appID int64
	key   *rsa.PrivateKey
}

func newPublicationAppSigner(appID int64, key *rsa.PrivateKey) (*publicationAppSigner, error) {
	if appID <= 0 || key == nil || key.N == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.Validate() != nil {
		return nil, ErrRepositoryAccess
	}
	return &publicationAppSigner{appID, key}, nil
}
func (s *publicationAppSigner) jwt(now time.Time) (string, error) {
	if s == nil || s.key == nil || s.appID <= 0 || now.Unix() <= 30 {
		return "", ErrRepositoryAccess
	}
	body, e := json.Marshal(struct {
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Iss string `json:"iss"`
	}{now.Unix() - 30, now.Unix() + 300, strconv.FormatInt(s.appID, 10)})
	if e != nil {
		return "", ErrGitHubUnavailable
	}
	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(body)
	sum := sha256.Sum256([]byte(unsigned))
	sig, e := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if e != nil {
		return "", ErrGitHubUnavailable
	}
	return unsigned + "." + enc.EncodeToString(sig), nil
}

// The installation credential is deliberately nonserializable and never
// returned to owner/API or agent code. Its local lifetime is bounded by the
// exact durable approval, not the longer provider token expiry.
type publicationInstallation struct {
	token   string
	binding GitHubBinding
	actor   publicationAppIdentity
	until   time.Time
}

func (p publicationInstallation) String() string   { return "[private publication installation]" }
func (p publicationInstallation) GoString() string { return p.String() }
func (p publicationInstallation) valid(now time.Time, b GitHubBinding) bool {
	return validInstallationToken(p.token) && p.binding == b && p.actor.AppID == b.AppID && p.actor.BotUserID > 0 && publicationAppSlug.MatchString(p.actor.Slug) && now.Before(p.until)
}

// Separate HTTP transport reuses only the fixed origin/TLS/no-proxy/no-
// redirect configuration from the read materializer, never its user token
// authority. All endpoints are built by typed private callers.
type publicationGitHub struct {
	origin string
	client *http.Client
}

func newPublicationGitHub(origin string, roots *x509.CertPool) *publicationGitHub {
	m := newGitHubMaterializer(origin, roots)
	if m == nil {
		return nil
	}
	// Do not allow implicit retries on reused stale connections, including
	// after an ambiguous response. In particular every POST has GetBody=nil.
	if tr, ok := m.client.Transport.(*http.Transport); ok {
		tr.DisableKeepAlives = true
	}
	return &publicationGitHub{m.origin, m.client}
}
func (p *publicationGitHub) Close() {
	if p != nil {
		p.client.CloseIdleConnections()
	}
}

func (p *publicationGitHub) request(ctx context.Context, guard func(context.Context) error, method, path, token string, body any, expected int, limit int64, out any) error {
	if p == nil || p.client == nil || guard == nil || token == "" || len(token) > 8192 || strings.ContainsAny(token, "\r\n \t") || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || limit <= 0 || (method != http.MethodGet && method != http.MethodPost) {
		return ErrRepositoryAccess
	}
	if e := guard(ctx); e != nil {
		return e
	}
	var reader io.Reader
	if body != nil {
		raw, e := json.Marshal(body)
		if e != nil || len(raw) > 16<<20 {
			return ErrLimit
		}
		defer clear(raw)
		reader = bytes.NewReader(raw)
	}
	req, e := http.NewRequestWithContext(ctx, method, p.origin+path, reader)
	if e != nil {
		return ErrGitHubUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", "Delegrove-private-publisher")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept-Encoding", "identity")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, e := p.client.Do(req)
	if e != nil {
		if method == http.MethodPost {
			return ErrPublicationUncertain
		}
		return ErrGitHubUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != expected {
		if res.StatusCode == 429 || res.StatusCode == 403 && (res.Header.Get("X-RateLimit-Remaining") == "0" || res.Header.Get("Retry-After") != "") {
			return ErrGitHubRateLimit
		}
		if res.StatusCode == 404 && method == http.MethodGet {
			// A negative read is never proof an uncertain POST did not happen.
			// Only the typed object/ref/PR verifier may interpret absence.
			if e = guard(ctx); e != nil {
				return e
			}
			return errPublicationAbsent
		}
		if res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 404 {
			return ErrRepositoryAccess
		}
		if method == http.MethodPost {
			return ErrPublicationUncertain
		}
		return ErrGitHubUnavailable
	}
	media, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || (media != "application/json" && media != "application/vnd.github+json") || res.Header.Get("Content-Encoding") != "" && res.Header.Get("Content-Encoding") != "identity" || res.ContentLength > limit {
		if method == http.MethodPost {
			return ErrPublicationUncertain
		}
		return ErrGitHubUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	defer clear(raw)
	if e != nil || int64(len(raw)) > limit || !utf8.Valid(raw) {
		if method == http.MethodPost {
			return ErrPublicationUncertain
		}
		return ErrGitHubUnavailable
	}
	scan := json.NewDecoder(bytes.NewReader(raw))
	e = scanGitHubJSON(scan, 0)
	if e == nil {
		_, e = scan.Token()
		if e == io.EOF {
			e = nil
		} else {
			e = ErrGitHubUnavailable
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if e != nil || decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		if method == http.MethodPost {
			return ErrPublicationUncertain
		}
		return ErrGitHubUnavailable
	}
	return guard(ctx)
}

type installationAccessRequest struct {
	RepositoryIDs []int64           `json:"repository_ids"`
	Permissions   map[string]string `json:"permissions"`
}
type installationAccessResponse struct {
	Token               string             `json:"token"`
	ExpiresAt           time.Time          `json:"expires_at"`
	Permissions         map[string]string  `json:"permissions"`
	RepositorySelection string             `json:"repository_selection"`
	Repositories        []githubRepository `json:"repositories"`
}

func validPublicationInstallationResponse(r installationAccessResponse, b GitHubBinding, now time.Time) bool {
	return validInstallationToken(r.Token) && r.ExpiresAt.After(now) && !r.ExpiresAt.After(now.Add(65*time.Minute)) && installationPermissions(r.Permissions, true) && r.RepositorySelection == "selected" && len(r.Repositories) == 1 && repositoryMatches(b, r.Repositories[0])
}

// Mint only after the independent current user/write authorization and
// exclusive claim. The trusted guard must recheck the exact approval and
// generation before and after each request. Request a single numeric repo
// and only contents/PR write + metadata read; independently verify the
// actual response and installation repository list before using the token.
// No repository object/ref/PR writes occur in this operation.
func (p *publicationGitHub) issueInstallation(ctx context.Context, signer *publicationAppSigner, intent PublicationIntent, guard func(context.Context) error) (publicationInstallation, error) {
	var empty publicationInstallation
	if p == nil || signer == nil || guard == nil || signer.appID != intent.Write.AppID || !intent.MatchesCurrent(intent.Review.Scope, intent.Review, intent.Write, intent.Credential, intent.AccessEpoch, time.Now()) {
		return empty, ErrRepositoryAccess
	}
	b := intent.Write
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(intent.ExpiresMillis))
	defer cancel()
	jwt, e := signer.jwt(time.Now())
	if e != nil {
		return empty, e
	}
	var app struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
	}
	if e = p.request(ctx, guard, http.MethodGet, "/app", jwt, nil, 200, 1<<20, &app); e != nil {
		return empty, e
	}
	if app.ID != b.AppID || !publicationAppSlug.MatchString(app.Slug) {
		return empty, ErrRepositoryAccess
	}
	path := "/app/installations/" + strconv.FormatInt(b.InstallationID, 10)
	var install githubInstallation
	if e = p.request(ctx, guard, http.MethodGet, path, jwt, nil, 200, 1<<20, &install); e != nil {
		return empty, e
	}
	if install.ID != b.InstallationID || install.AppID != b.AppID || install.Account.ID != b.OwnerID || install.TargetID != b.OwnerID || !bytes.Equal(bytes.TrimSpace(install.Suspended), []byte("null")) || !installationPermissions(install.Permissions, true) {
		return empty, ErrRepositoryAccess
	}
	request := installationAccessRequest{RepositoryIDs: []int64{b.RepositoryID}, Permissions: map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write"}}
	var issued installationAccessResponse
	if e = p.request(ctx, guard, http.MethodPost, path+"/access_tokens", jwt, request, 201, 2<<20, &issued); e != nil {
		return empty, e
	}
	if !validPublicationInstallationResponse(issued, b, time.Now()) {
		return empty, ErrRepositoryAccess
	}
	var repos struct {
		Total int                `json:"total_count"`
		Items []githubRepository `json:"repositories"`
	}
	if e = p.request(ctx, guard, http.MethodGet, "/installation/repositories?per_page=100&page=1", issued.Token, nil, 200, 2<<20, &repos); e != nil {
		return empty, e
	}
	if repos.Total != 1 || len(repos.Items) != 1 || !repositoryMatches(b, repos.Items[0]) {
		return empty, ErrRepositoryAccess
	}
	// The actual App bot identity, not any user-supplied author name or email,
	// pins deterministic attribution. The scoped token is not a user token.
	var bot struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Type  string `json:"type"`
	}
	if e = p.request(ctx, guard, http.MethodGet, "/users/"+url.PathEscape(app.Slug+"[bot]"), issued.Token, nil, 200, 1<<20, &bot); e != nil {
		return empty, e
	}
	if bot.ID <= 0 || bot.ID == b.UserID || bot.Login != app.Slug+"[bot]" || bot.Type != "Bot" {
		return empty, ErrRepositoryAccess
	}
	until := time.UnixMilli(intent.ExpiresMillis)
	if issued.ExpiresAt.Before(until) {
		until = issued.ExpiresAt
	}
	out := publicationInstallation{token: issued.Token, binding: b, actor: publicationAppIdentity{AppID: app.ID, BotUserID: bot.ID, Slug: app.Slug}, until: until}
	if !out.valid(time.Now(), b) {
		return empty, ErrRepositoryAccess
	}
	return out, nil
}

// issueClaimedInstallation binds the otherwise private issuer to a currently
// persisted exact publication claim. Repeat the live user entitlement and
// source verification, then guard every App request against that claim.
// This is still only reserved infrastructure; no installed executable can
// acquire a real App key or invoke it.
func (s *PublicationStore) issueClaimedInstallation(ctx context.Context, p claimedPublicationPlan, provider *publicationGitHub, signer *publicationAppSigner) (publicationInstallation, error) {
	var empty publicationInstallation
	if s == nil || (s.role != "" && s.role != model.PublicationPublisher) || provider == nil || signer == nil || signer.appID != p.intent.Write.AppID {
		return empty, ErrArtifactDenied
	}
	ctx, e := p.intent.withDurableLogin(ctx)
	if e != nil {
		return empty, e
	}
	if e := s.recheckClaimed(ctx, p); e != nil {
		return empty, e
	}
	current, e := s.qualify(ctx, p.intent.Review.Scope, p.intent.Review.ExecutionID, p.intent.ReviewDigest)
	if e != nil {
		return empty, e
	}
	q := p.qualification
	if !sameArtifact(q.row, current.row) || q.finished != current.finished || q.review != current.review || q.readRef != current.readRef || q.writeRef != current.writeRef || q.write != current.write || q.epoch != current.epoch {
		return empty, ErrArtifactDenied
	}
	guard := func(c context.Context) error { return s.recheckClaimed(c, p) }
	return provider.issueInstallation(ctx, signer, p.intent, guard)
}
