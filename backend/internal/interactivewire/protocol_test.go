package interactivewire

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/interactive"
)

func TestPrivateInteractiveCanonicalProtocol(t *testing.T) {
	p := Completed{MessageID: "msg_fixture", Parts: []string{"text < & >", " second"}}
	encoded, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	var got Completed
	if e = DecodeCanonical(bytes.NewReader(encoded), &got); e != nil || !got.Valid() {
		t.Fatal("canonical request rejected", e)
	}
	for _, bad := range []string{
		`{"messageId":"msg_fixture","parts":["text"],"parts":["other"]}`,
		`{"MessageID":"msg_fixture","parts":["text"]}`,
		`{"messageId":"msg_fixture","parts":["text"],"scope":"foreign"}`,
		`{"parts":["text"],"messageId":"msg_fixture"}`,
		`{"messageId":"msg_fixture","parts":["text"]}{}`,
		`{"messageId":"msg_fixture","parts":["text"]} `,
		strings.Repeat("x", MaxBody+1),
	} {
		var q Completed
		if DecodeCanonical(strings.NewReader(bad), &q) == nil {
			t.Fatal("ambiguous request accepted")
		}
	}
	for _, bad := range []Completed{
		{MessageID: "msg_dg_11111111111141118111111111111111", Parts: []string{"user"}},
		{MessageID: "msg_fixture", Parts: []string{string([]byte{0xff})}},
		{MessageID: "msg_fixture", Parts: nil},
		{MessageID: "msg_fixture", Parts: []string{strings.Repeat("x", interactive.TextLimit+1)}},
	} {
		if bad.Valid() {
			t.Fatal("invalid completed event")
		}
	}
}

func TestPrivateInteractiveClientNeverRedirectsOrReplays(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Add(1); w.WriteHeader(500) }))
	defer target.Close()
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	var requests atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "POST" || r.URL.Path != ClaimPath || r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(400)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 100))
		if string(raw) != `{"sessionId":"ses_fixture","request":{}}` {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", target.URL+ClaimPath)
		w.WriteHeader(307)
	}))
	defer source.Close()
	pool := x509.NewCertPool()
	pool.AddCert(source.Certificate())
	pool.AddCert(target.Certificate())
	// This fixture intentionally does not authenticate client certificates;
	// actual pinned dedicated mTLS is covered by the broker contract.
	identity := tls.Certificate{Certificate: source.TLS.Certificates[0].Certificate, PrivateKey: source.TLS.Certificates[0].PrivateKey}
	client, e := NewClient(source.URL, pool, identity, token)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	client, e = client.ForNativeSession("ses_fixture")
	if e != nil {
		t.Fatal(e)
	}
	if d, e := client.Claim(t.Context()); d != nil || !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("redirect accepted", e)
	}
	if reached.Load() != 0 || requests.Load() != 1 {
		t.Fatal("private claim was redirected or retried")
	}
	for _, bad := range []string{"http://127.0.0.1:8081", "https://public.example.test:443", source.URL + "/other", source.URL + "?scope=foreign", "https://127.0.0.1:0"} {
		if _, e = NewClient(bad, pool, identity, token); e == nil {
			t.Fatal("unqualified destination accepted")
		}
	}
}
