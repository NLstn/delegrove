package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrivateOpenCodeEndpointAndRoutes(t *testing.T) {
	pass := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	for _, origin := range []string{"https://127.0.0.1:1234", "http://localhost:1234", "http://127.0.0.2:1234", "http://127.0.0.1:0", "http://127.0.0.1:1234/", "http://127.0.0.1:1234?", "http://127.0.0.1:1234#x", "http://user@127.0.0.1:1234", "http://127.0.0.1:1234/%2e", "http://127.0.0.1:01234", "http://127.0.0.1:65536"} {
		if c, e := newOpenCodeServerClient(origin, pass, "small"); e == nil {
			c.close()
			t.Fatal("invalid origin accepted")
		}
	}
	var calls []string
	var callsMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, ok := r.BasicAuth()
		if !ok || user != "opencode" || pw != pass {
			w.WriteHeader(401)
			return
		}
		callsMu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		callsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /api/session":
			var body map[string]any
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || body["title"] != "Delegrove task" {
				w.WriteHeader(400)
				return
			}
			model, ok := body["model"].(map[string]any)
			if !ok || model["providerID"] != "delegrove" || model["id"] != "small" || len(model) != 2 {
				w.WriteHeader(400)
				return
			}
			fmt.Fprint(w, `{"data":{"id":"ses_own","model":{"providerID":"delegrove","id":"small"}}}`)
		case "POST /api/session/ses_own/prompt":
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 {
				w.WriteHeader(400)
				return
			}
			fmt.Fprint(w, `{"data":{"id":"msg_valid","sessionID":"ses_own","type":"user","payload":{"text":"synthetic text"}}}`)
		case "GET /api/session/ses_own/message":
			if r.URL.RawQuery != "limit=32" {
				w.WriteHeader(400)
				return
			}
			fmt.Fprint(w, `{"data":[{"id":"msg_partial","type":"assistant","model":{"id":"small","providerID":"delegrove"},"time":{"completed":0},"content":[{"type":"text","text":"PRIVATE"}]},{"id":"msg_unknown","type":"unrecognized","payload":"PRIVATE"},{"id":"msg_done","type":"idle","outcome":"succeeded"},{"id":"msg_agent","type":"assistant","model":{"id":"small","providerID":"delegrove"},"time":{"completed":1},"content":[{"type":"tool","state":{"input":{"token":"PRIVATE"},"content":[{"type":"text","text":"PRIVATE"}]}},{"type":"reasoning","text":"PRIVATE"},{"type":"text","text":"visible"}]},{"id":"msg_valid","type":"user","text":"PRIVATE"}]}`)
		case "GET /api/session/ses_own/permission":
			fmt.Fprint(w, `{"data":[{"id":"per_1","sessionID":"ses_own","action":"read","resources":["marker.txt"],"save":["*"],"metadata":{"private":"x"}}]}`)
		case "POST /api/session/ses_own/permission/per_1/reply":
			var b map[string]string
			if json.NewDecoder(r.Body).Decode(&b) != nil || len(b) != 1 || b["decision"] != "once" {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(204)
		case "POST /api/session/ses_own/interrupt":
			fmt.Fprint(w, `{"interrupted":true}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	if c, e := newOpenCodeServerClient(server.URL, "short", "small"); e == nil {
		c.close()
		t.Fatal("bad password accepted")
	}
	if c, e := newOpenCodeServerClient(server.URL, pass, "arbitrary/other"); e == nil {
		c.close()
		t.Fatal("bad model accepted")
	}
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	c, e := newOpenCodeServerClient(server.URL, pass, "small")
	if e != nil {
		t.Fatal(e)
	}
	defer c.close()
	s, e := c.create(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if s.id != "ses_own" {
		t.Fatal("wrong session")
	}
	if e = s.prompt(ctx, "msg_valid", "synthetic text"); e != nil {
		t.Fatal(e)
	}
	if e = s.prompt(ctx, "msg_valid", "different"); !errors.Is(e, errOpenCodeProtocol) {
		t.Fatal("conflicting response accepted", e)
	}
	if e = s.prompt(ctx, "msg_/../../evil", "a"); e == nil {
		t.Fatal("unvalidated prompt ID")
	}
	if e = s.prompt(ctx, "msg_valid", strings.Repeat("x", openCodeTextLimit+1)); e == nil {
		t.Fatal("oversized prompt accepted")
	}
	messages, e := s.recentMessages(ctx)
	if e != nil || len(messages) != 5 || messages[0].kind != "incomplete" || messages[1].kind != "unknown" || messages[2].outcome != "succeeded" || len(messages[3].finalText) != 1 || messages[3].finalText[0] != "visible" || strings.Contains(fmt.Sprintf("%+v", messages), "PRIVATE") {
		t.Fatal("unexpected message projection", e)
	}
	p, e := s.pending(ctx)
	if e != nil || len(p) != 1 || p[0].id != "per_1" || p[0].action != "read" || len(p[0].resources) != 1 {
		t.Fatal("wrong pending result", e)
	}
	if e = s.reply(ctx, "per_1", "always"); e == nil {
		t.Fatal("persistent grant accepted")
	}
	if e = s.reply(ctx, "per_/../../evil", "once"); e == nil {
		t.Fatal("unvalidated permission ID")
	}
	if e = s.reply(ctx, "per_1", "once"); e != nil {
		t.Fatal(e)
	}
	if interrupted, e := s.interrupt(ctx); e != nil || !interrupted {
		t.Fatal("interrupt", e)
	}
	want := []string{"POST /api/session", "POST /api/session/ses_own/prompt", "POST /api/session/ses_own/prompt", "GET /api/session/ses_own/message", "GET /api/session/ses_own/permission", "POST /api/session/ses_own/permission/per_1/reply", "POST /api/session/ses_own/interrupt"}
	callsMu.Lock()
	defer callsMu.Unlock()
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatal("unapproved endpoint call")
	}
}

func TestPrivateOpenCodeResponseBounds(t *testing.T) {
	pass := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	for _, tc := range []struct {
		name, contentType, body string
		status                  int
	}{
		{"redirect", "text/html", "", http.StatusFound}, {"not-json", "text/html", `{"data":{"id":"ses_own"}}`, 200}, {"too-large", "application/json", strings.Repeat("x", openCodeRequestLimit+1), 200}, {"malformed", "application/json", `{"data":{"id":"/bad"}}`, 200}, {"wrong-model", "application/json", `{"data":{"id":"ses_own","model":{"providerID":"other","id":"small"}}}`, 200}, {"trailing", "application/json", `{"data":{"id":"ses_own"}} {}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", tc.contentType)
				if tc.status == 302 {
					w.Header().Set("Location", "/credential")
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			c, e := newOpenCodeServerClient(server.URL, pass, "small")
			if e != nil {
				t.Fatal(e)
			}
			defer c.close()
			if _, e = c.create(t.Context()); e == nil {
				t.Fatal("bad create response accepted")
			}
			if calls.Load() != 1 {
				t.Fatal("redirect followed")
			}
		})
	}
}

func TestPrivateOpenCodeEventProjection(t *testing.T) {
	frames := []string{
		": heartbeat\n\n",
		"data: {\"id\":\"evt_connection\",\"type\":\"server.connected\",\"data\":{}}\n\n",
		"data: {\"id\":\"evt_foreign\",\"type\":\"session.text.ended\",\"data\":{\"sessionID\":\"ses_foreign\",\"text\":\"FOREIGN\"}}\n\n",
		"data: {\"id\":\"evt_sensitive\",\"type\":\"session.reasoning.delta\",\"data\":{\"sessionID\":\"ses_own\",\"delta\":\"PRIVATE\"}}\n\n",
		"data: {\"id\":\"evt_credential\",\"type\":\"credential.updated\",\"data\":{\"key\":\"PRIVATE\"}}\n\n",
		"data: {\"id\":\"evt_delta\",\"type\":\"session.text.delta\",\"data\":{\"sessionID\":\"ses_own\",\"delta\":\"PRIVATE\"}}\n\n",
		"data: {\"id\":\"evt_permission\",\"type\":\"permission.asked\",\n" + "data: \"data\":{\"sessionID\":\"ses_own\",\"id\":\"per_1\",\"action\":\"read\",\"resources\":[\"/private/path\"],\"save\":[\"*\"],\"metadata\":{\"token\":\"PRIVATE\"}}}\n\n",
		"data: {\"id\":\"evt_tool\",\"type\":\"session.tool.called\",\"location\":{\"directory\":\"/private/path\"},\"data\":{\"sessionID\":\"ses_own\",\"input\":{\"token\":\"PRIVATE\"}}}\n\n",
		"data: {\"id\":\"evt_final\",\"type\":\"session.text.ended\",\"data\":{\"sessionID\":\"ses_own\",\"text\":\"visible final\"},\"durable\":{\"aggregateID\":\"ses_own\",\"seq\":5,\"version\":1}}\n\n",
	}
	sc := bufio.NewScanner(strings.NewReader(strings.Join(frames, "")))
	sc.Buffer(make([]byte, 4096), openCodeEventLimit)
	s := openCodeRuntimeStream{scanner: sc, sessionID: "ses_own"}
	for _, want := range []string{"server.connected", "permission.asked", "session.tool.called", "session.text.ended"} {
		ev, e := s.next()
		if e != nil || ev.kind != want {
			t.Fatal("wrong event", e)
		}
		if strings.Contains(fmt.Sprintf("%+v", ev), "PRIVATE") || strings.Contains(fmt.Sprintf("%+v", ev), "/private/path") {
			t.Fatal("raw private fields projected")
		}
		if want == "permission.asked" && (ev.permissionID != "per_1" || ev.action != "read") {
			t.Fatal("permission identity missing")
		}
		if want == "session.text.ended" && (ev.finalText != "visible final" || ev.sourceSeq != 5 || ev.sourceVersion != 1) {
			t.Fatal("final event data missing")
		}
	}
	if _, e := s.next(); !errors.Is(e, io.EOF) {
		t.Fatal("disconnect not surfaced", e)
	}
	for _, bad := range []string{
		"data: malformed\n\n",
		"data: {\"id\":\"evt_bad\",\"type\":\"session.execution.started\",\"data\":{\"sessionID\":\"ses_own\"},\"durable\":{\"aggregateID\":\"ses_other\",\"seq\":1,\"version\":1}}\n\n",
		"data: {\"id\":\"evt_bad\",\"type\":\"permission.replied\",\"data\":{\"sessionID\":\"ses_own\",\"requestID\":\"per_1\",\"reply\":\"always\"}}\n\n",
		"data: " + strings.Repeat("X", openCodeEventLimit+1) + "\n\n",
		"data: partial",
	} {
		sc := bufio.NewScanner(strings.NewReader(bad + "\n\ndata: " + `{"id":"evt_later","type":"server.connected","data":{}}` + "\n\n"))
		sc.Buffer(make([]byte, 4096), openCodeEventLimit)
		s := openCodeRuntimeStream{scanner: sc, sessionID: "ses_own"}
		if _, e := s.next(); e == nil || errors.Is(e, io.EOF) {
			t.Fatal("malformed frame did not fail closed")
		}
		if _, e := s.next(); e == nil {
			t.Fatal("malformed stream recovered without reconciling")
		}
	}
}

func TestPrivateOpenCodeCommandReceiptBounds(t *testing.T) {
	id := "msg_dg_11111111111141118111111111111111"
	pass := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	for _, tc := range []struct {
		name, body string
		status     int
		want       bool
	}{
		{"exact", `{"data":{"id":"` + id + `","type":"user","text":"exact synthetic"}}`, 200, true},
		{"foreign", `{"data":{"id":"msg_dg_22222222222242228222222222222222","type":"user","text":"foreign"}}`, 200, false},
		{"assistant", `{"data":{"id":"` + id + `","type":"assistant","text":"private"}}`, 200, false},
		{"missing-text", `{"data":{"id":"` + id + `","type":"user"}}`, 200, false},
		{"oversize", `{"data":{"id":"` + id + `","type":"user","text":"` + strings.Repeat("x", openCodeTextLimit+1) + `"}}`, 200, false},
		{"unobserved", "", 404, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/api/session/ses_own/message/"+id || r.URL.RawQuery != "" {
					t.Error("wrong receipt route")
					w.WriteHeader(400)
					return
				}
				user, pw, ok := r.BasicAuth()
				if !ok || user != "opencode" || pw != pass {
					w.WriteHeader(401)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			c, e := newOpenCodeServerClient(server.URL, pass, "small")
			if e != nil {
				t.Fatal(e)
			}
			defer c.close()
			s := &openCodeServerSession{client: c, id: "ses_own"}
			if _, e := s.readAdmittedPrompt(t.Context(), "msg_/../../bad"); e == nil {
				t.Fatal("invalid receipt ID")
			}
			receipt, e := s.readAdmittedPrompt(t.Context(), id)
			if tc.want {
				if e != nil || receipt == nil || receipt.id != id || receipt.text != "exact synthetic" {
					t.Fatal("valid receipt rejected", e)
				}
			} else if receipt != nil || (tc.status != 404 && e == nil) || (tc.status == 404 && e != nil) {
				t.Fatal("invalid/unobserved receipt accepted", e)
			}
		})
	}
}
