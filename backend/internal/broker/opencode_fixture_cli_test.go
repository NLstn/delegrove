package broker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/model"
)

// A fast local supplement to actual sandbox CI: exercise the exact pinned
// CLI and the fixed synthetic gateway mode used by the Kubernetes fixture.
func TestOpenCodeFixtureCLI(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE_BINARY")
	if binary == "" {
		t.Skip("provide checked pinned OpenCode 2.2 CLI")
	}
	x := makeInferenceFixture(t)
	work := t.TempDir()
	t.Setenv("DELEGROVE_TEST_OPENCODE_WORK", work)
	x.fixturePath.Store(filepath.Join(work, "marker.txt"))
	x.mode.Store(5)
	ref := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	cert := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, cert)
	client := inferenceClient(t, server, cert.credential(t, ref))
	ticket, e := x.broker.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	runPinnedCLI(t, binary, client, server.URL, ticket, liveKeys{Alice: aliceKey, Bob: bobKey, Throttled: "synthetic-unused-throttle", Budget: "synthetic-unused-budget"})
	var receipts []model.InferenceAttempt
	if e = x.f.db.Where("execution_id = ? AND state = ?", ref.ExecutionID, "completed").Find(&receipts).Error; e != nil || len(receipts) < 2 {
		t.Fatal("missing attributed tool round trip", e)
	}
}
