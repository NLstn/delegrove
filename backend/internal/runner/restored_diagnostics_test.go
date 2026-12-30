package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
)

func TestRestoredDiagnosticsNeverExposeRawCause(t *testing.T) {
	e := restoredFailure("bridge-import", fmt.Errorf("synthetic sensitive text: %w", interactive.ErrDenied))
	if !errors.Is(e, interactive.ErrDenied) || RestoredRuntimeFailureCode(e) != "bridge-import-denied" || strings.Contains(e.Error(), "synthetic sensitive text") {
		t.Fatal("unsafe or lost diagnostic classification")
	}
	if got := RestoredRuntimeFailureCode(errors.New("synthetic sensitive value")); got != "configuration-failed" {
		t.Fatal("untrusted message escaped", got)
	}
}
func TestRestoredDiscoveryAllowsBrokerVerificationBudget(t *testing.T) {
	// Simulate fresh provider authorization requiring more than the ordinary
	// local 3s timeout. The response remains authenticated and exact.
	// The capability format has canonical base64url padding bits.
	cap := strings.Repeat("A", 43)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/models" || r.Header.Get("Authorization") != "Bearer "+cap {
			w.WriteHeader(403)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(4 * time.Second):
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"small"}]}`))
	}))
	defer server.Close()
	if e := waitWorkspaceInferenceWithBudget(context.Background(), server.URL, cap, "small", 10*time.Second, 6*time.Second); e != nil {
		t.Fatal("aligned model readiness budget did not permit authenticated response", e)
	}
}
