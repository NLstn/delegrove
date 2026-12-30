package runner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
)

func TestPrivateRestoredInputProjection(t *testing.T) {
	original := agentInputFixture(t)
	binding := env.WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 1, PredecessorExecutionID: uuid.New(), PredecessorFence: 2, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}
	raw, digest, e := env.EncodeWorkspaceResumeInput(env.WorkspaceResumeInput{Kind: env.WorkspaceResumeInputKind, Resolution: original.Resolution, Binding: binding})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	dir := t.TempDir()
	path := filepath.Join(dir, "input.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	read, e := ReadPrivateRestoredInputProjection(path, digest)
	if e != nil || !bytes.Equal(read, raw) {
		t.Fatal("exact restore pin rejected", e)
	}
	clear(read)
	if _, e = ReadPrivateRestoredInputProjection(path, strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong digested input accepted")
	}
	if _, e = ReadPrivateRestoredInputProjection(dir, digest); e == nil {
		t.Fatal("directory accepted")
	}
	ordinary, ordinaryDigest, e := EncodeWorkspaceAgentInput(original)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(ordinary)
	if e = os.WriteFile(path, ordinary, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ReadPrivateRestoredInputProjection(path, ordinaryDigest); e == nil {
		t.Fatal("ordinary input accepted")
	}
	if e = os.WriteFile(path, bytes.Repeat([]byte("x"), env.WorkspaceResumeInputLimit+1), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = ReadPrivateRestoredInputProjection(path, digest); e == nil {
		t.Fatal("oversized input accepted")
	}
}
