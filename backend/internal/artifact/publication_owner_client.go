package artifact

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/publicationwire"
)

// PublicationOwnerClient belongs only to the trusted browser API. Fixed
// numeric private HTTPS, purpose-specific mTLS, no environment proxy,
// redirect, cookie forwarding or automatic retries.
type PublicationOwnerClient struct {
	origin string
	role   model.PublicationRole
	signer *publicationwire.Signer
	http   *http.Client
}

func (*PublicationOwnerClient) String() string   { return "[private publication owner client]" }
func (*PublicationOwnerClient) GoString() string { return "[private publication owner client]" }
func NewPublicationOwnerClient(origin, binding string, role model.PublicationRole, roots *x509.CertPool, identity tls.Certificate) (*PublicationOwnerClient, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || roots == nil {
		return nil, ErrArtifactUnavailable
	}
	ip := net.ParseIP(u.Hostname())
	port, e := strconv.Atoi(u.Port())
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || e != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort(ip.String(), strconv.Itoa(port)) {
		return nil, ErrArtifactUnavailable
	}
	s, e := publicationwire.NewSigner(binding, role, identity)
	if e != nil {
		return nil, ErrArtifactUnavailable
	}
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone(), Certificates: []tls.Certificate{identity}}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 95 * time.Second, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true, DisableKeepAlives: true, MaxConnsPerHost: 4}
	return &PublicationOwnerClient{origin: origin, role: role, signer: s, http: &http.Client{Transport: tr, Timeout: 98 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *PublicationOwnerClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *PublicationOwnerClient) Role() model.PublicationRole {
	if c == nil {
		return ""
	}
	return c.role
}
func (c *PublicationOwnerClient) call(ctx context.Context, login model.ManagementLogin, scope publicationwire.Scope, path string, body, out any) error {
	if c == nil || c.http == nil || !publicationwire.ValidPath(c.role, path) {
		return ErrArtifactDenied
	}
	raw, e := c.signer.Sign(login, scope, path, body)
	if e != nil {
		return ErrArtifactDenied
	}
	defer clear(raw)
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+path, bytes.NewReader(raw))
	if e != nil {
		return ErrArtifactUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return ErrArtifactUnavailable
	}
	defer res.Body.Close()
	if len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return ErrArtifactUnavailable
	}
	if res.StatusCode != 200 {
		var p publicationProblem
		if publicationwire.DecodeCanonical(res.Body, &p) != nil {
			return ErrArtifactUnavailable
		}
		switch {
		case res.StatusCode == 403 && p.Code == "denied":
			return ErrArtifactDenied
		case res.StatusCode == 409 && p.Code == "conflict":
			return ErrPublicationClaimed
		default:
			return ErrArtifactUnavailable
		}
	}
	if publicationwire.DecodeCanonical(res.Body, out) != nil {
		return ErrArtifactUnavailable
	}
	return nil
}
func validPublicationRepoName(name string) bool {
	parts := strings.Split(name, "/")
	return len(parts) == 2 && githubOwnerPattern.MatchString(parts[0]) && githubRepoPattern.MatchString(parts[1]) && parts[1] != "." && parts[1] != ".."
}
func (v PublicationReviewView) valid(id uuid.UUID, now time.Time) bool {
	return id != uuid.Nil && v.ExecutionID == id && validPublicationRepoName(v.Repository) && validGithubBranch(v.BaseBranch) && v.HeadBranch == "delegrove/"+id.String() && v.BaseBranch != v.HeadBranch && hashPattern.MatchString(v.BaseCommit) && hashPattern.MatchString(v.ResultTree) && validSHA256Digest(v.PatchSHA256) && validSHA256Digest(v.ReviewDigest) && v.ArtifactExpiresAt.After(now) && v.Draft && v.Title == publicationDraftTitle && v.BodyDescription == publicationBodyDescription
}
func (v PublicationApprovalView) valid(id, request uuid.UUID, digest string, now time.Time) bool {
	return id != uuid.Nil && request != uuid.Nil && v.ExecutionID == id && v.RequestID == request && validSHA256Digest(digest) && v.ReviewDigest == digest && v.State == "approval_recorded" && v.ExpiresAt.After(now) && !v.ExpiresAt.After(now.Add(publicationApprovalWindow))
}
func (v PublicationStatus) valid(now time.Time) bool {
	if v.CanInspect && (v.CanApprove || (v.State != "reconciliation_required" && v.State != "approval_expired" && v.State != "approval_revoked")) {
		return false
	}
	if v.State == "draft_created" {
		if v.CanApprove || v.ApprovalExpiresAt != nil || v.ObservedAt == nil || v.ObservedAt.IsZero() || v.ObservedAt.After(now.Add(2*time.Second)) || v.PullNumber <= 0 || !hashPattern.MatchString(v.CommitSHA) {
			return false
		}
		return validPublicationPullURL(v.PullURL, v.PullNumber)
	}
	if v.ObservedAt != nil || v.PullNumber != 0 || v.PullURL != "" || v.CommitSHA != "" {
		return false
	}
	switch v.State {
	case "awaiting_approval":
		return v.CanApprove && v.ApprovalExpiresAt == nil
	case "approval_expired", "approval_revoked":
		return v.ApprovalExpiresAt != nil && !v.ApprovalExpiresAt.IsZero()
	case "approval_recorded", "claimed", "publishing", "reconciliation_required":
		return !v.CanApprove && v.ApprovalExpiresAt != nil && !v.ApprovalExpiresAt.IsZero()
	default:
		return false
	}
}
func (c *PublicationOwnerClient) Review(ctx context.Context, login model.ManagementLogin, scope publicationwire.Scope) (PublicationReviewView, error) {
	var out PublicationReviewView
	if e := c.call(ctx, login, scope, publicationwire.ReviewPath, publicationwire.Empty{}, &out); e != nil {
		return PublicationReviewView{}, e
	}
	if !out.valid(scope.ExecutionID, time.Now()) {
		return PublicationReviewView{}, ErrArtifactUnavailable
	}
	return out, nil
}
func (c *PublicationOwnerClient) Approve(ctx context.Context, login model.ManagementLogin, scope publicationwire.Scope, request uuid.UUID, digest string) (PublicationApprovalView, error) {
	var out PublicationApprovalView
	if e := c.call(ctx, login, scope, publicationwire.ApprovePath, publicationwire.ApprovalRequest{RequestID: request, ReviewDigest: digest}, &out); e != nil {
		return PublicationApprovalView{}, e
	}
	if !out.valid(scope.ExecutionID, request, digest, time.Now()) {
		return PublicationApprovalView{}, ErrArtifactUnavailable
	}
	return out, nil
}
func (c *PublicationOwnerClient) Status(ctx context.Context, login model.ManagementLogin, scope publicationwire.Scope) (PublicationStatus, error) {
	var out PublicationStatus
	if e := c.call(ctx, login, scope, publicationwire.StatusPath, publicationwire.Empty{}, &out); e != nil {
		return PublicationStatus{}, e
	}
	if !out.valid(time.Now()) {
		return PublicationStatus{}, ErrArtifactUnavailable
	}
	return out, nil
}

func validPublicationPullURL(raw string, number int64) bool {
	u, e := url.Parse(raw)
	if number <= 0 || e != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	p := strings.Split(u.Path, "/")
	return len(p) == 5 && p[0] == "" && validPublicationRepoName(p[1]+"/"+p[2]) && p[3] == "pull" && p[4] == strconv.FormatInt(number, 10) && u.String() == raw
}
func (v PublicationInspection) valid(now time.Time) bool {
	if v.ObservedAt.IsZero() || v.ObservedAt.After(now.Add(2*time.Second)) {
		return false
	}
	switch v.State {
	case "draft_observed":
		return hashPattern.MatchString(v.CommitSHA) && validPublicationPullURL(v.PullURL, v.PullNumber)
	case "branch_observed":
		return hashPattern.MatchString(v.CommitSHA) && v.PullURL == "" && v.PullNumber == 0
	case "not_confirmed", "different_remote_state":
		return v.CommitSHA == "" && v.PullURL == "" && v.PullNumber == 0
	default:
		return false
	}
}
func (c *PublicationOwnerClient) Inspect(ctx context.Context, login model.ManagementLogin, scope publicationwire.Scope) (PublicationInspection, error) {
	var out PublicationInspection
	if e := c.call(ctx, login, scope, publicationwire.InspectPath, publicationwire.Empty{}, &out); e != nil {
		return PublicationInspection{}, e
	}
	if !out.valid(time.Now()) {
		return PublicationInspection{}, ErrArtifactUnavailable
	}
	return out, nil
}
