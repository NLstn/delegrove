package interactivewire

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
)

// Client belongs only to the independently isolated trusted bridge. The
// native agent must never receive its client private key or purpose bearer.
// Its destination, methods and paths are fixed and typed, never selected
// by an agent, prompt, source event or browser.
type Client struct {
	origin, bearer, sessionID string
	http                      *http.Client
	resumeAttempt             *resumeTransferAttempt
}

func (*Client) String() string   { return "[private interactive bridge client]" }
func (*Client) GoString() string { return "[private interactive bridge client]" }

func NewClient(origin string, roots *x509.CertPool, identity tls.Certificate, bearer string) (*Client, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || roots == nil || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return nil, ErrInvalid
	}
	ip := net.ParseIP(u.Hostname())
	port, e := strconv.Atoi(u.Port())
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || e != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort(ip.String(), strconv.Itoa(port)) {
		return nil, ErrInvalid
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(bearer)
	if e != nil || len(raw) != 32 || len(bearer) != 43 {
		clear(raw)
		return nil, ErrInvalid
	}
	clear(raw)
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone(), Certificates: []tls.Certificate{identity}},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 80 * time.Second, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true,
		// Prefer a new authenticated connection to implicit stale-socket
		// retry for this first private command transport.
		DisableKeepAlives: true, MaxConnsPerHost: 4}
	return &Client{origin: origin, bearer: bearer, resumeAttempt: &resumeTransferAttempt{}, http: &http.Client{Transport: tr, Timeout: 85 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *Client) call(ctx context.Context, path string, p, out any) error {
	if c == nil || c.http == nil {
		return interactive.ErrUnavailable
	}
	switch path {
	case NativeBeginPath, NativeBindPath, NativeReadPath, NativeResumeActivatePath:
	default:
		if !nativeSession.MatchString(c.sessionID) {
			return ErrInvalid
		}
		p = Bound{SessionID: c.sessionID, Request: p}
	}
	raw, e := json.Marshal(p)
	defer clear(raw)
	limit := MaxBody
	if path == SuspendCapturePath {
		limit = MaxCaptureBody
	}
	if e != nil || len(raw) > limit {
		return ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+path, bytes.NewReader(raw))
	if e != nil {
		return ErrInvalid
	}
	// A lost receipt remains ambiguous; no request body replay even if a
	// future transport implementation would otherwise consider retry.
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+c.bearer)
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
		var failure Failure
		if DecodeCanonical(res.Body, &failure) != nil {
			return interactive.ErrUnavailable
		}
		switch {
		case res.StatusCode == 401 || res.StatusCode == 403:
			return interactive.ErrDenied
		case res.StatusCode == 409 && failure.Code == "ambiguous":
			return interactive.ErrAmbiguous
		case res.StatusCode == 409 && failure.Code == "conflict":
			return interactive.ErrConflict
		case res.StatusCode == 429 && failure.Code == "capacity":
			return interactive.ErrCapacity
		case res.StatusCode == 400 || res.StatusCode == 413 || res.StatusCode == 415:
			return ErrInvalid
		default:
			return interactive.ErrUnavailable
		}
	}
	if DecodeCanonical(res.Body, out) != nil {
		return interactive.ErrUnavailable
	}
	return nil
}
func runtimeMessageID(id uuid.UUID) string {
	return "msg_dg_" + strings.ReplaceAll(id.String(), "-", "")
}
func (c *Client) Append(ctx context.Context, p Completed) (Appended, error) {
	var out Appended
	if !p.Valid() {
		return out, ErrInvalid
	}
	e := c.call(ctx, CompletedPath, p, &out)
	if e == nil && out.Sequence <= 0 {
		e = interactive.ErrUnavailable
	}
	if e != nil {
		return Appended{}, e
	}
	return out, nil
}
func validDelivery(d *Delivery) bool {
	if d == nil {
		return true
	}
	if (d.Message == nil) == (d.Permission == nil) {
		return false
	}
	if m := d.Message; m != nil {
		return m.ID != uuid.Nil && m.Sequence > 0 && m.RuntimeMessageID == runtimeMessageID(m.ID) && len(m.Text) > 0 && len(m.Text) <= interactive.TextLimit && utf8.ValidString(m.Text) && m.ExpiresMillis > 0
	}
	p := d.Permission
	return p.ID != uuid.Nil && p.PermissionID != uuid.Nil && p.Sequence > 0 && p.ExpiresMillis > 0 && validRead(p.Request) && (p.Decision == "once" || p.Decision == "reject")
}
func validRead(p ReadRequest) bool {
	if p.Action != "read" || len(p.RuntimeID) == 0 || len(p.RuntimeID) > 128 || !utf8.ValidString(p.RuntimeID) || len(p.Resources) == 0 || len(p.Resources) > 16 {
		return false
	}
	total := 0
	for _, r := range p.Resources {
		if len(r) == 0 || len(r) > 512 || !utf8.ValidString(r) {
			return false
		}
		total += len(r)
	}
	return total <= 4096
}
func (c *Client) Claim(ctx context.Context) (*Delivery, error) {
	var out ClaimResponse
	e := c.call(ctx, ClaimPath, Empty{}, &out)
	if e != nil {
		return nil, e
	}
	if !validDelivery(out.Command) {
		return nil, interactive.ErrUnavailable
	}
	return out.Command, nil
}
func (c *Client) ClaimedMessage(ctx context.Context) (*ClaimedRef, error) {
	var out ClaimedResponse
	e := c.call(ctx, ClaimedMessagePath, Empty{}, &out)
	if e != nil {
		return nil, e
	}
	if m := out.Message; m != nil && (m.ID == uuid.Nil || m.RuntimeMessageID != runtimeMessageID(m.ID) || m.ExpiresMillis <= 0 || (m.State != "claimed" && m.State != "indeterminate")) {
		return nil, interactive.ErrUnavailable
	}
	return out.Message, nil
}
func (c *Client) CheckClaim(ctx context.Context, p ClaimCheck) error {
	if !p.Valid() {
		return ErrInvalid
	}
	return c.call(ctx, CheckClaimPath, p, &Empty{})
}
func validStatus(s Status, id uuid.UUID) bool {
	return s.ID == id && s.Sequence > 0 && s.ExpiresMillis > 0 && s.State == "acknowledged"
}
func (c *Client) ObserveMessage(ctx context.Context, p MessageReceipt) (Status, error) {
	var out Status
	if p.ID == uuid.Nil || p.RuntimeMessageID != runtimeMessageID(p.ID) || len(p.Text) == 0 || len(p.Text) > interactive.TextLimit || !utf8.ValidString(p.Text) {
		return out, ErrInvalid
	}
	e := c.call(ctx, MessageReceiptPath, p, &out)
	if e == nil && !validStatus(out, p.ID) {
		e = interactive.ErrUnavailable
	}
	if e != nil {
		return Status{}, e
	}
	return out, nil
}
func (c *Client) RegisterPermission(ctx context.Context, p ReadRequest) (Registered, error) {
	var out Registered
	if !validRead(p) {
		return out, ErrInvalid
	}
	e := c.call(ctx, PermissionPath, p, &out)
	if e == nil {
		switch out.State {
		case "pending", "queued", "claimed", "acknowledged", "expired", "indeterminate":
		default:
			e = interactive.ErrUnavailable
		}
		if out.ID == uuid.Nil || out.ExpiresMillis <= 0 {
			e = interactive.ErrUnavailable
		}
	}
	if e != nil {
		return Registered{}, e
	}
	return out, nil
}
func (c *Client) ObservePermission(ctx context.Context, p PermissionReceipt) (Status, error) {
	var out Status
	if p.ID == uuid.Nil || p.PermissionID == uuid.Nil || !validRead(p.Request) || (p.Decision != "once" && p.Decision != "reject") {
		return out, ErrInvalid
	}
	e := c.call(ctx, PermissionReceiptPath, p, &out)
	if e == nil && !validStatus(out, p.ID) {
		e = interactive.ErrUnavailable
	}
	if e != nil {
		return Status{}, e
	}
	return out, nil
}
