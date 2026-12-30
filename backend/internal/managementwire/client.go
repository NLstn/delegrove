package managementwire

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// Client is owned by the trusted API only. Its origin is fixed private
// numeric HTTPS with a dedicated certificate trust root; never derived from
// a URL in a request or model output. Each call creates a fresh bound
// attestation. No cookies, generic provider relay or automatic retries.
type Client struct {
	origin string
	signer *Signer
	http   *http.Client
}

func (*Client) String() string   { return "[private management client]" }
func (*Client) GoString() string { return "[private management client]" }
func NewClient(origin, binding string, roots *x509.CertPool, identity tls.Certificate) (*Client, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || roots == nil {
		return nil, ErrInvalid
	}
	ip := net.ParseIP(u.Hostname())
	port, e := strconv.Atoi(u.Port())
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || e != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort(ip.String(), strconv.Itoa(port)) {
		return nil, ErrInvalid
	}
	s, e := NewSigner(binding, identity)
	if e != nil {
		return nil, e
	}
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone(), Certificates: []tls.Certificate{identity}}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 95 * time.Second, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true, DisableKeepAlives: true, MaxConnsPerHost: 4}
	return &Client{origin: origin, signer: s, http: &http.Client{Transport: tr, Timeout: 98 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}
func (c *Client) call(ctx context.Context, login model.ManagementLogin, scope Scope, path string, body, out any) error {
	if c == nil || c.http == nil {
		return interactive.ErrUnavailable
	}
	raw, e := c.signer.Sign(login, scope, path, body)
	if e != nil {
		return e
	}
	defer clear(raw)
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+path, bytes.NewReader(raw))
	if e != nil {
		return ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return interactive.ErrUnavailable
	}
	defer res.Body.Close()
	if len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return interactive.ErrUnavailable
	}
	if res.StatusCode != 200 {
		var fail Failure
		if DecodeCanonical(res.Body, &fail, MaxBody) != nil {
			return interactive.ErrUnavailable
		}
		if path == ResumePath {
			if block := NewResumeBlock(res.StatusCode, fail.Code); block != nil {
				return block
			}
		}
		switch {
		case res.StatusCode == 403 && fail.Code == "denied":
			return interactive.ErrDenied
		case res.StatusCode == 409 && fail.Code == "conflict":
			return interactive.ErrConflict
		case res.StatusCode == 409 && fail.Code == "ambiguous":
			return interactive.ErrAmbiguous
		case res.StatusCode == 429 && fail.Code == "capacity":
			return interactive.ErrCapacity
		case res.StatusCode == 400 && fail.Code == "invalid":
			return ErrInvalid
		default:
			return interactive.ErrUnavailable
		}
	}
	if DecodeCanonical(res.Body, out, MaxBody) != nil {
		return interactive.ErrUnavailable
	}
	return nil
}
func (c *Client) Replay(ctx context.Context, l model.ManagementLogin, s Scope, after int64) (ReplayResponse, error) {
	var out ReplayResponse
	if e := c.call(ctx, l, s, ReplayPath, ReplayRequest{After: after}, &out); e != nil {
		return ReplayResponse{}, e
	}
	if !out.Valid(after) {
		return ReplayResponse{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) Message(ctx context.Context, l model.ManagementLogin, s Scope, id uuid.UUID, text string) (MessageStatus, error) {
	var out MessageStatus
	if e := c.call(ctx, l, s, MessagePath, MessageRequest{ID: id, Text: text}, &out); e != nil {
		return MessageStatus{}, e
	}
	if !out.Valid(id) {
		return MessageStatus{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) MessageStatus(ctx context.Context, l model.ManagementLogin, s Scope, id uuid.UUID) (MessageStatus, error) {
	var out MessageStatus
	if e := c.call(ctx, l, s, MessageStatusPath, IDRequest{ID: id}, &out); e != nil {
		return MessageStatus{}, e
	}
	if !out.Valid(id) {
		return MessageStatus{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) PendingPermissions(ctx context.Context, l model.ManagementLogin, s Scope) (PendingPermissions, error) {
	var out PendingPermissions
	if e := c.call(ctx, l, s, PendingPermissionsPath, Empty{}, &out); e != nil {
		return PendingPermissions{}, e
	}
	if !out.Valid() {
		return PendingPermissions{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) Permission(ctx context.Context, l model.ManagementLogin, s Scope, id uuid.UUID) (Permission, error) {
	var out Permission
	if e := c.call(ctx, l, s, ReadPermissionPath, IDRequest{ID: id}, &out); e != nil {
		return Permission{}, e
	}
	if !out.Valid(id) {
		return Permission{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) DecidePermission(ctx context.Context, l model.ManagementLogin, s Scope, permission, id uuid.UUID, decision string) (MessageStatus, error) {
	var out MessageStatus
	if e := c.call(ctx, l, s, DecidePermissionPath, DecisionRequest{PermissionID: permission, ID: id, Decision: decision}, &out); e != nil {
		return MessageStatus{}, e
	}
	if !out.Valid(id) {
		return MessageStatus{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) FinishStatus(ctx context.Context, l model.ManagementLogin, s Scope) (FinishResponse, error) {
	var out FinishResponse
	if e := c.call(ctx, l, s, FinishStatusPath, Empty{}, &out); e != nil {
		return FinishResponse{}, e
	}
	if out.Status != nil && !out.Status.Valid() {
		return FinishResponse{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) Finish(ctx context.Context, l model.ManagementLogin, s Scope, ready, id uuid.UUID) (FinishStatus, error) {
	var out FinishStatus
	if e := c.call(ctx, l, s, FinishPath, FinishRequest{ReadyID: ready, ID: id}, &out); e != nil {
		return FinishStatus{}, e
	}
	if !out.Valid() || out.ReadyID != ready || out.RequestID == nil || *out.RequestID != id {
		return FinishStatus{}, interactive.ErrUnavailable
	}
	return out, nil
}

func (c *Client) Suspend(ctx context.Context, l model.ManagementLogin, s Scope, ready, id uuid.UUID) (SuspendAccepted, error) {
	var out SuspendAccepted
	if e := c.call(ctx, l, s, SuspendPath, FinishRequest{ReadyID: ready, ID: id}, &out); e != nil {
		return SuspendAccepted{}, e
	}
	if !out.Valid(id) {
		return SuspendAccepted{}, interactive.ErrUnavailable
	}
	return out, nil
}
func (c *Client) Resume(ctx context.Context, l model.ManagementLogin, s Scope, id uuid.UUID) (ResumeAccepted, error) {
	var out ResumeAccepted
	if e := c.call(ctx, l, s, ResumePath, IDRequest{ID: id}, &out); e != nil {
		return ResumeAccepted{}, e
	}
	if !out.Valid(id, s.ExecutionID) {
		return ResumeAccepted{}, interactive.ErrUnavailable
	}
	return out, nil
}
