package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nlstn/delegrove/backend/internal/environment"
)

// This client implements the observed OpenCode 2.2.0 private server contract.
// It is intentionally not wired to public admission or an execution driver.
// The eventual caller must enforce lease, owner/team, policy and workload
// identity independently; loopback authentication is not tenant authorization.
const (
	openCodeServerContractVersion = "2.2.0"
	openCodeRequestLimit          = 1 << 20
	openCodeEventLimit            = 256 << 10
	openCodeTextLimit             = 64 << 10
)

var (
	errOpenCodeProtocol = errors.New("invalid or unsupported private OpenCode response")
	openCodeIDChars     = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	openCodeAction      = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
)

func validOpenCodeID(id, prefix string) bool {
	return strings.HasPrefix(id, prefix) && len(id) > len(prefix) && openCodeIDChars.MatchString(id)
}

type openCodeHTTPStatus int

func (e openCodeHTTPStatus) Error() string {
	return fmt.Sprintf("private OpenCode HTTP status %d", int(e))
}

// All destinations and routes are fixed. No browser-facing/general HTTP
// proxy, redirects, ambient proxy settings or arbitrary runtime endpoints.
type openCodeServerClient struct {
	origin, password, model string
	http                    *http.Client
}
type openCodeServerSession struct {
	client *openCodeServerClient
	id     string
}

func newOpenCodeServerClient(origin, password, model string) (*openCodeServerClient, error) {
	// The trusted launcher must verify the executable itself. A future pin
	// change must also update and requalify this version-specific transport.
	if environment.OpenCodeVersion != openCodeServerContractVersion {
		return nil, errors.New("private OpenCode server version not qualified")
	}
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || !validCapability(password) || !modelAliasPattern.MatchString(model) {
		return nil, errors.New("invalid private OpenCode endpoint")
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
		return nil, errors.New("invalid private OpenCode port")
	}
	transport := &http.Transport{
		Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 32 << 10,
		IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 8,
		DisableCompression: true,
	}
	return &openCodeServerClient{origin: origin, password: password, model: model, http: &http.Client{
		Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}
func (c *openCodeServerClient) close() { c.http.CloseIdleConnections() }

func (c *openCodeServerClient) request(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		raw, e := json.Marshal(body)
		if e != nil || len(raw) > openCodeRequestLimit {
			return nil, errOpenCodeProtocol
		}
		r = bytes.NewReader(raw)
	}
	req, e := http.NewRequestWithContext(ctx, method, c.origin+path, r)
	if e != nil {
		return nil, errOpenCodeProtocol
	}
	req.SetBasicAuth("opencode", c.password)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path == "/api/event" {
		req.Header.Set("Accept", "text/event-stream")
	}
	res, e := c.http.Do(req)
	if e != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Avoid URL, credentials or response body in errors.
		return nil, errors.New("private OpenCode transport unavailable")
	}
	return res, nil
}
func openCodeContentType(res *http.Response, want string) bool {
	typ, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	return e == nil && typ == want
}
func (c *openCodeServerClient) jsonCall(ctx context.Context, method, path string, body any, status int, out any) error {
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	res, e := c.request(ctx, method, path, body)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		return openCodeHTTPStatus(res.StatusCode)
	}
	if status == http.StatusNoContent {
		// A 204 response has no authority-bearing body.
		return nil
	}
	if !openCodeContentType(res, "application/json") || out == nil {
		return errOpenCodeProtocol
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, openCodeRequestLimit+1))
	if e != nil || len(raw) > openCodeRequestLimit || !utf8.Valid(raw) || json.Unmarshal(raw, out) != nil {
		return errOpenCodeProtocol
	}
	return nil
}

func (c *openCodeServerClient) create(ctx context.Context) (*openCodeServerSession, error) {
	var res struct {
		Data struct {
			ID    string
			Model struct{ ID, ProviderID string }
		}
	}
	// Delegrove already owns the user-facing title. A fixed local title avoids
	// unnecessary model title generation (and its additional inference).
	body := map[string]any{"title": "Delegrove task", "model": map[string]string{"providerID": "delegrove", "id": c.model}}
	if e := c.jsonCall(ctx, "POST", "/api/session", body, 200, &res); e != nil {
		return nil, e
	}
	if !validOpenCodeID(res.Data.ID, "ses_") || res.Data.Model.ProviderID != "delegrove" || res.Data.Model.ID != c.model {
		return nil, errOpenCodeProtocol
	}
	return &openCodeServerSession{client: c, id: res.Data.ID}, nil
}

// Use an already assigned immutable runtime session ID. Never derive it
// from a browser request or an event's claimed ID.
func (s *openCodeServerSession) path() string { return "/api/session/" + s.id }

func (s *openCodeServerSession) prompt(ctx context.Context, id, content string) error {
	if !validOpenCodeID(id, "msg_") || len(content) == 0 || len(content) > openCodeTextLimit || !utf8.ValidString(content) {
		return errors.New("invalid private OpenCode prompt")
	}
	var res struct {
		Data struct {
			ID, SessionID, Type string
			Payload             struct{ Text string }
		}
	}
	if e := s.client.jsonCall(ctx, "POST", s.path()+"/prompt", map[string]string{"id": id, "text": content}, 200, &res); e != nil {
		return e
	}
	if res.Data.ID != id || res.Data.SessionID != s.id || res.Data.Type != "user" || res.Data.Payload.Text != content {
		// The pinned server may return a prior conflicting payload for the
		// same ID. Delegrove still needs durable idempotency before calling.
		return errOpenCodeProtocol
	}
	return nil
}

// Only a previously assigned Delegrove command ID is eligible for this
// private read. A 404 is "not observed", never proof that it is safe to
// submit the prompt again. The pinned inbox route can return 404 after
// delivery; the exact session/message GET is the positive receipt.
var openCodeCommandID = regexp.MustCompile(`^msg_dg_[0-9a-f]{32}$`)

type openCodePromptReceipt struct {
	id, text string
}

func (s *openCodeServerSession) readAdmittedPrompt(ctx context.Context, id string) (*openCodePromptReceipt, error) {
	if !openCodeCommandID.MatchString(id) || id == "msg_dg_"+strings.Repeat("0", 32) {
		return nil, errors.New("invalid private command receipt ID")
	}
	var res struct {
		Data struct {
			ID, Type string
			Text     *string
		}
	}
	err := s.client.jsonCall(ctx, "GET", s.path()+"/message/"+id, nil, 200, &res)
	if errors.Is(err, openCodeHTTPStatus(http.StatusNotFound)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if res.Data.ID != id || res.Data.Type != "user" || res.Data.Text == nil ||
		len(*res.Data.Text) == 0 || len(*res.Data.Text) > openCodeTextLimit || !utf8.ValidString(*res.Data.Text) {
		return nil, errOpenCodeProtocol
	}
	// The receipt is raw private user text: use only for exact keyed
	// comparison against an already durably claimed command. Never
	// include it in a source event, display, log, or generic snapshot.
	return &openCodePromptReceipt{id: id, text: *res.Data.Text}, nil
}

type openCodePending struct {
	id, action string
	// Private runtime-local information; must not be sent to a browser or
	// persisted without policy-aware normalization and credential redaction.
	resources []string
}

func (s *openCodeServerSession) pending(ctx context.Context) ([]openCodePending, error) {
	var res struct {
		Data []struct {
			ID, SessionID, Action string
			Resources             []string
		}
	}
	if e := s.client.jsonCall(ctx, "GET", s.path()+"/permission", nil, 200, &res); e != nil {
		return nil, e
	}
	if res.Data == nil || len(res.Data) > 128 {
		return nil, errOpenCodeProtocol
	}
	out := make([]openCodePending, 0, len(res.Data))
	seen := map[string]bool{}
	for _, r := range res.Data {
		if r.SessionID != s.id || !validOpenCodeID(r.ID, "per_") || seen[r.ID] || !openCodeAction.MatchString(r.Action) || len(r.Resources) > 128 {
			return nil, errOpenCodeProtocol
		}
		for _, v := range r.Resources {
			if len(v) > 4096 || !utf8.ValidString(v) {
				return nil, errOpenCodeProtocol
			}
		}
		seen[r.ID] = true
		out = append(out, openCodePending{id: r.ID, action: r.Action, resources: append([]string(nil), r.Resources...)})
	}
	return out, nil
}

// Only single-request once/reject are representable. The runtime's "always"
// can save wildcard grants and is intentionally not exposed. The trusted
// broker/worker must still recheck policy, expiry and the execution fence.
func (s *openCodeServerSession) reply(ctx context.Context, id, decision string) error {
	if !validOpenCodeID(id, "per_") || (decision != "once" && decision != "reject") {
		return errors.New("invalid private OpenCode permission decision")
	}
	return s.client.jsonCall(ctx, "POST", s.path()+"/permission/"+id+"/reply", map[string]string{"decision": decision}, 204, nil)
}
func (s *openCodeServerSession) interrupt(ctx context.Context) (bool, error) {
	var res struct{ Interrupted *bool }
	if e := s.client.jsonCall(ctx, "POST", s.path()+"/interrupt", nil, 200, &res); e != nil {
		return false, e
	}
	if res.Interrupted == nil {
		return false, errOpenCodeProtocol
	}
	return *res.Interrupted, nil
}

// A bounded, recent source snapshot is a reconciliation input, never a
// replay cursor or proof that a session has no older messages. The 2.2
// endpoint returns reverse chronological messages with an opaque cursor.
// Retain only stable IDs, final assistant text and known idle outcomes.
type openCodeRecentMessage struct {
	id, kind, outcome string
	finalText         []string
}

func (s *openCodeServerSession) recentMessages(ctx context.Context) ([]openCodeRecentMessage, error) {
	var res struct {
		Data []struct {
			ID, Type, Outcome string
			Model             *struct{ ID, ProviderID string }
			Time              struct{ Completed int64 }
			Content           []json.RawMessage
		}
	}
	if e := s.client.jsonCall(ctx, "GET", s.path()+"/message?limit=32", nil, 200, &res); e != nil {
		return nil, e
	}
	if res.Data == nil || len(res.Data) > 32 {
		return nil, errOpenCodeProtocol
	}
	out := make([]openCodeRecentMessage, 0, len(res.Data))
	seen := map[string]bool{}
	for _, r := range res.Data {
		if !validOpenCodeID(r.ID, "msg_") || seen[r.ID] {
			return nil, errOpenCodeProtocol
		}
		seen[r.ID] = true
		msg := openCodeRecentMessage{id: r.ID, kind: r.Type}
		switch r.Type {
		case "user":
			// The application already knows its own submitted text.
		case "idle":
			switch r.Outcome {
			case "succeeded", "failed", "interrupted":
				msg.outcome = r.Outcome
			default:
				// Keep an opaque marker so reconciliation never silently
				// advances past an unrecognized runtime state.
				msg.kind = "unknown"
			}
		case "assistant":
			if r.Model == nil || r.Model.ProviderID != "delegrove" || r.Model.ID != s.client.model {
				return nil, errOpenCodeProtocol
			}
			if r.Time.Completed <= 0 {
				// The contents of an incomplete assistant turn must never
				// be treated as a completed message or silently skipped.
				msg.kind = "incomplete"
				break
			}
			size := 0
			for _, raw := range r.Content {
				var part struct{ Type string }
				if json.Unmarshal(raw, &part) != nil {
					return nil, errOpenCodeProtocol
				}
				if part.Type != "text" {
					continue
				}
				var text struct{ Text *string }
				if json.Unmarshal(raw, &text) != nil || text.Text == nil || !utf8.ValidString(*text.Text) {
					return nil, errOpenCodeProtocol
				}
				size += len(*text.Text)
				if size > openCodeTextLimit || len(msg.finalText) >= 128 {
					return nil, errOpenCodeProtocol
				}
				msg.finalText = append(msg.finalText, *text.Text)
			}
		default:
			msg.kind = "unknown"
		}
		out = append(out, msg)
	}
	return out, nil
}

// The global runtime subscription may contain other sessions and arbitrary
// untrusted payloads. The returned event is session-bound and allowlisted.
// These runtime-local, unexported fields are NOT an API or persistence format.
type openCodeRuntimeEvent struct {
	id, kind, sessionID                     string
	sourceSeq, sourceVersion                int64
	inboxID, permissionID, decision, action string
	// Final text only; do not forward raw deltas (secrets can span chunks).
	// A trusted normalization/encryption boundary is still required.
	finalText string
}

func parseOpenCodeRuntimeEvent(raw []byte, sessionID string) (*openCodeRuntimeEvent, error) {
	var envelope struct {
		ID, Type string
		Data     json.RawMessage
		Durable  *struct {
			AggregateID  string
			Seq, Version int64
		}
	}
	if !utf8.Valid(raw) || json.Unmarshal(raw, &envelope) != nil {
		return nil, errOpenCodeProtocol
	}
	switch envelope.Type {
	case "server.connected":
		if !validOpenCodeID(envelope.ID, "evt_") {
			return nil, errOpenCodeProtocol
		}
		return &openCodeRuntimeEvent{id: envelope.ID, kind: envelope.Type}, nil
	case "session.inbox.enqueued", "session.inbox.delivered", "session.execution.started", "session.execution.succeeded", "session.execution.failed", "session.execution.interrupted", "session.tool.called", "session.tool.success", "session.tool.failed", "session.text.ended", "permission.asked", "permission.replied":
	default:
		// Never project arbitrary credential, reasoning, filesystem,
		// configuration or unknown event data into the normalized stream.
		return nil, nil
	}
	var base struct{ SessionID string }
	if json.Unmarshal(envelope.Data, &base) != nil || !validOpenCodeID(base.SessionID, "ses_") {
		return nil, errOpenCodeProtocol
	}
	if base.SessionID != sessionID {
		return nil, nil
	}
	if !validOpenCodeID(envelope.ID, "evt_") {
		return nil, errOpenCodeProtocol
	}
	out := &openCodeRuntimeEvent{id: envelope.ID, kind: envelope.Type, sessionID: sessionID}
	if d := envelope.Durable; d != nil {
		if d.AggregateID != sessionID || d.Seq < 1 || d.Version < 1 {
			return nil, errOpenCodeProtocol
		}
		out.sourceSeq, out.sourceVersion = d.Seq, d.Version
	}
	switch envelope.Type {
	case "session.inbox.enqueued", "session.inbox.delivered":
		var d struct{ InboxID string }
		if json.Unmarshal(envelope.Data, &d) != nil || !validOpenCodeID(d.InboxID, "msg_") {
			return nil, errOpenCodeProtocol
		}
		out.inboxID = d.InboxID
	case "permission.asked":
		var d struct{ ID, Action string }
		if json.Unmarshal(envelope.Data, &d) != nil || !validOpenCodeID(d.ID, "per_") || !openCodeAction.MatchString(d.Action) {
			return nil, errOpenCodeProtocol
		}
		out.permissionID, out.action = d.ID, d.Action
	case "permission.replied":
		var d struct{ RequestID, Reply string }
		if json.Unmarshal(envelope.Data, &d) != nil || !validOpenCodeID(d.RequestID, "per_") || (d.Reply != "once" && d.Reply != "reject") {
			return nil, errOpenCodeProtocol
		}
		out.permissionID, out.decision = d.RequestID, d.Reply
	case "session.text.ended":
		var d struct{ Text *string }
		if json.Unmarshal(envelope.Data, &d) != nil || d.Text == nil || len(*d.Text) > openCodeTextLimit || !utf8.ValidString(*d.Text) {
			return nil, errOpenCodeProtocol
		}
		out.finalText = *d.Text
	}
	return out, nil
}

// Context cancellation closes the source connection. EOF/failure is an
// observable loss of subscription, never a successful terminal event. The
// runtime's replay is not a trusted contract; the caller must reconcile
// scoped state and maintain a separate durable cursor.
type openCodeRuntimeStream struct {
	body      io.ReadCloser
	scanner   *bufio.Scanner
	sessionID string
	terminal  error // next has exactly one consumer
}

func (s *openCodeServerSession) events(ctx context.Context) (*openCodeRuntimeStream, error) {
	res, e := s.client.request(ctx, "GET", "/api/event", nil)
	if e != nil {
		return nil, e
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, openCodeHTTPStatus(res.StatusCode)
	}
	if !openCodeContentType(res, "text/event-stream") {
		res.Body.Close()
		return nil, errOpenCodeProtocol
	}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 4096), openCodeEventLimit)
	return &openCodeRuntimeStream{body: res.Body, scanner: sc, sessionID: s.id}, nil
}
func (s *openCodeRuntimeStream) close() error {
	if s.body == nil {
		return nil
	}
	return s.body.Close()
}
func (s *openCodeRuntimeStream) end(err error) (*openCodeRuntimeEvent, error) {
	s.terminal = err
	_ = s.close()
	return nil, err
}
func (s *openCodeRuntimeStream) next() (*openCodeRuntimeEvent, error) {
	if s.terminal != nil {
		return nil, s.terminal
	}
	var data []byte
	for s.scanner.Scan() {
		line := s.scanner.Bytes()
		if len(line) == 0 {
			if len(data) == 0 {
				continue
			}
			e, err := parseOpenCodeRuntimeEvent(data, s.sessionID)
			data = nil
			if err != nil {
				return s.end(err)
			}
			if e != nil {
				return e, nil
			}
			continue
		}
		if line[0] == ':' {
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		if string(field) != "data" {
			continue
		}
		value = bytes.TrimPrefix(value, []byte(" "))
		if len(data)+len(value)+1 > openCodeEventLimit {
			return s.end(errOpenCodeProtocol)
		}
		if len(data) > 0 {
			data = append(data, '\n')
		}
		data = append(data, value...)
	}
	if s.scanner.Err() != nil {
		return s.end(errors.New("private OpenCode stream interrupted"))
	}
	if len(data) != 0 {
		return s.end(errOpenCodeProtocol)
	}
	return s.end(io.EOF)
}
