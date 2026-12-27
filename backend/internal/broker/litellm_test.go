package broker

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestLiteLLMSelfKeyAndDiscovery(t *testing.T) {
	const secret = "sk-synthetic-fixture-key-not-real"
	var mode atomic.Int64
	var calls atomic.Int64
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/key/info":
			sum := sha256.Sum256([]byte(secret))
			id := hex.EncodeToString(sum[:])
			info := map[string]any{"user_id": "alice", "team_id": "alpha", "status": "active", "blocked": false, "expires": nil, "models": []string{"gateway-small"}, "metadata": map[string]string{"unrelated": "private"}}
			switch mode.Load() {
			case 1:
				info["user_id"] = "bob"
			case 2:
				info["team_id"] = "beta"
			case 3:
				info["status"] = "revoked"
			case 4:
				info["blocked"] = true
			case 5:
				info["expires"] = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
			case 6:
				id = "foreign-key"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"key": id, "info": info})
		case "/v1/models":
			if mode.Load() == 7 {
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "forbidden"}}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]string{{"id": "gateway-small"}, {"id": "gateway-extra"}, {"id": "forbidden"}}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer gateway.Close()
	roots := x509.NewCertPool()
	roots.AddCert(gateway.Certificate())
	scope := model.Scope{Owner: uuid.New(), Team: uuid.New()}
	binding := Binding{Name: "litellm-personal", Provider: "litellm", Label: "LiteLLM", Audience: gateway.URL, ModelAliases: map[string]string{"small": "gateway-small", "large": "gateway-large"}, Mappings: []Mapping{{OwnerID: scope.Owner, TeamID: scope.Team, Subject: "alice", Team: "alpha"}}}
	policy := Policy{Bindings: []Binding{binding}}
	if e := policy.validate(); e != nil {
		t.Fatal(e)
	}
	a, e := policy.approval(scope, binding.Name)
	if e != nil {
		t.Fatal(e)
	}
	h := client(trustedTransport(roots))
	if e = verifyIdentity(t.Context(), h, a, secret); e != nil {
		t.Fatal(e)
	}
	models, e := liteLLMModels(t.Context(), h, a, secret)
	if e != nil || len(models) != 1 || models["small"] != "gateway-small" {
		t.Fatal("model intersection incorrect", e)
	}
	for m := int64(1); m <= 7; m++ {
		mode.Store(m)
		if e = verifyIdentity(t.Context(), h, a, secret); !errors.Is(e, ErrIdentity) {
			t.Fatal("unverified virtual key or models accepted", m, e)
		}
	}
	bad := binding
	bad.Operations = map[string]string{"admin": "/key/generate"}
	if (Policy{Bindings: []Binding{bad}}).validate() == nil {
		t.Fatal("LiteLLM arbitrary operation allowed")
	}
	if calls.Load() == 0 {
		t.Fatal("fixture not exercised")
	}
}
