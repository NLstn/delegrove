package environment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"github.com/google/uuid"
)

// WorkspaceResumeInputKind is a different canonical input contract, not
// a prompt or caller-selectable run mode. Legacy input decoders reject it.
const WorkspaceResumeInputKind = "workspace-resume-v1"
const WorkspaceResumeInputLimit = 1 << 20

var errResumeInput = errors.New("private workspace resume input is invalid")

// WorkspaceResumeBinding contains nonsecret provenance only. It binds the
// input to one positively restored stage and exact authenticated lineage.
// Neither these identifiers nor the digest confer any workload authority.
type WorkspaceResumeBinding struct {
	SessionID              uuid.UUID `json:"sessionId"`
	ExecutionID            uuid.UUID `json:"executionId"`
	Fence                  int64     `json:"fence"`
	PredecessorExecutionID uuid.UUID `json:"predecessorExecutionId"`
	PredecessorFence       int64     `json:"predecessorFence"`
	CheckpointID           uuid.UUID `json:"checkpointId"`
	IntentTag              string    `json:"intentTag"`
	StageID                uuid.UUID `json:"stageId"`
	StageDigest            string    `json:"stageDigest"`
	BaseCommit             string    `json:"baseCommit"`
	BaseTree               string    `json:"baseTree"`
	RestoredTree           string    `json:"restoredTree"`
	RestoredWireSHA256     string    `json:"restoredWireSha256"`
}

func workspaceResumeHex(s string, n int) bool {
	raw, e := hex.DecodeString(s)
	return e == nil && len(raw) == n && hex.EncodeToString(raw) == s
}

func (b WorkspaceResumeBinding) Valid() bool {
	return b.SessionID != uuid.Nil && b.ExecutionID != uuid.Nil && b.PredecessorExecutionID != uuid.Nil &&
		b.ExecutionID != b.PredecessorExecutionID && b.Fence > 0 && b.PredecessorFence > 0 &&
		b.CheckpointID != uuid.Nil && b.StageID != uuid.Nil &&
		workspaceResumeHex(b.IntentTag, 32) && workspaceResumeHex(b.StageDigest, 32) &&
		ValidateCommit(b.BaseCommit) && workspaceResumeHex(b.BaseTree, 20) &&
		workspaceResumeHex(b.RestoredTree, 20) && workspaceResumeHex(b.RestoredWireSHA256, 32)
}

// WorkspaceResumeInput intentionally has no prompt, command history,
// permission decision, provider credential, plaintext native export or
// caller-chosen filesystem path. Native import is a separate guarded step.
type WorkspaceResumeInput struct {
	Kind       string                 `json:"kind"`
	Resolution Resolution             `json:"resolution"`
	Binding    WorkspaceResumeBinding `json:"binding"`
}

func (WorkspaceResumeInput) String() string   { return "[private workspace resume input]" }
func (WorkspaceResumeInput) GoString() string { return "[private workspace resume input]" }

func EncodeWorkspaceResumeInput(in WorkspaceResumeInput) ([]byte, string, error) {
	if in.Kind != WorkspaceResumeInputKind || !in.Binding.Valid() {
		return nil, "", errResumeInput
	}
	r := in.Resolution
	m := r.Manifest
	if len(m.MCP)+len(m.Instructions)+len(m.Skills)+len(m.Plugins) != 0 {
		return nil, "", errResumeInput
	}
	if _, e := Preview(r); e != nil {
		return nil, "", errResumeInput
	}
	d, e := digest(struct {
		ManifestDigest string
		Sources        []Source
	}{r.ManifestDigest, r.Sources})
	if e != nil || d != r.ResolutionDigest {
		return nil, "", errResumeInput
	}
	raw, e := json.Marshal(in)
	if e != nil || len(raw) > WorkspaceResumeInputLimit {
		clear(raw)
		return nil, "", errResumeInput
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

func DecodeWorkspaceResumeInput(raw []byte, expected string) (WorkspaceResumeInput, error) {
	var out WorkspaceResumeInput
	sum := sha256.Sum256(raw)
	if len(raw) == 0 || len(raw) > WorkspaceResumeInputLimit || hex.EncodeToString(sum[:]) != expected {
		return out, errResumeInput
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&out) != nil || dec.Decode(new(any)) != io.EOF {
		return WorkspaceResumeInput{}, errResumeInput
	}
	canonical, d, e := EncodeWorkspaceResumeInput(out)
	defer clear(canonical)
	if e != nil || d != expected || !bytes.Equal(canonical, raw) {
		return WorkspaceResumeInput{}, errResumeInput
	}
	return out, nil
}
