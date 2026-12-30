package runner

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/interactive"
)

func TestPrivateNativeCheckpointHTTPBounds(t *testing.T) {
	inner := []byte(`{"info":{},"messages":[]}`)
	got, e := unwrapNativeCheckpoint(append(append([]byte(`{"data":`), inner...), '}'))
	if e != nil || !bytes.Equal(got, inner) {
		t.Fatal("wrapper changed data", e)
	}
	for _, raw := range [][]byte{
		[]byte(`{"data":{},"data":{}}`), []byte(`{"data":{},"unknown":0}`), []byte(`{"Data":{}}`), []byte(`{"data":[]}`), []byte(`{"data":{}}{}`), bytes.Repeat([]byte("x"), interactive.NativeCheckpointLimit+129),
	} {
		if _, e = unwrapNativeCheckpoint(raw); e == nil {
			t.Fatal("bad export wrapper accepted")
		}
	}
	pass := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	for _, tc := range []struct {
		name     string
		status   int
		encoding string
		body     []byte
		want     bool
	}{
		{"valid", 200, "", []byte(`{"data":{"info":{},"messages":[]}}`), true},
		{"redirect", 302, "", nil, false}, {"forbidden", 403, "", nil, false},
		{"encoded", 200, "gzip", []byte(`{"data":{}}`), false},
		{"oversize", 200, "", bytes.Repeat([]byte("x"), interactive.NativeCheckpointLimit+129), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits++
				user, password, ok := r.BasicAuth()
				if !ok || user != "opencode" || password != pass || r.Method != "GET" || r.URL.Path != "/api/experimental/session/ses_fixture/export" || r.URL.RawQuery != "" {
					t.Error("wrong native export route or auth")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/unexpected")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			defer h.Close()
			c, e := newOpenCodeServerClient(h.URL, pass, "small")
			if e != nil {
				t.Fatal(e)
			}
			defer c.close()
			s := &openCodeServerSession{client: c, id: "ses_fixture"}
			raw, e := s.exportCheckpoint(context.Background())
			defer clear(raw)
			if (e == nil) != tc.want || hits != 1 {
				t.Fatal(fmt.Sprintf("native HTTP result wrong, hits=%d error=%v", hits, e))
			}
			s.id = "ses_fixture/other"
			if _, e = s.exportCheckpoint(context.Background()); e == nil || hits != 1 {
				t.Fatal("arbitrary native path accepted")
			}
		})
	}
}
