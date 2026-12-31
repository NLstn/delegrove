package artifact

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

var (
	ErrArtifactDenied      = errors.New("artifact not available to the requesting owner")
	ErrArtifactUnavailable = errors.New("artifact service unavailable")
	ErrArtifactConflict    = errors.New("execution already has a retained artifact")
)

const maxArtifactCiphertext = 64 << 20
const maximumChangedPathBytes = 1 << 20

func validChanges(changes []Change) bool {
	if len(changes) > 32768 {
		return false
	}
	total := 0
	var previous string
	for _, c := range changes {
		if !validPath(c.Path) || (previous != "" && c.Path <= previous) {
			return false
		}
		switch c.Kind {
		case "added", "modified", "deleted":
		default:
			return false
		}
		total += len(c.Path)
		if total > maximumChangedPathBytes {
			return false
		}
		previous = c.Path
	}
	return true
}

var keyIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

// A result keyring is supplied by the trusted operator, never by the runner
// or API request. Keys are independent 32-byte AES keys, not provider tokens.
// Retain old keys until all dependent retained artifacts, interactive
// history, checkpoints, authenticated lineage and backup references are
// safely retired under the operator policy. Removing an old key fails
// closed for ciphertext encrypted with that key.
type ResultKeyring struct {
	Active string
	Keys   map[string][]byte
}

type resultCipher struct {
	active string
	keys   map[string]cipher.AEAD
}

// ValidateResultKeyring uses the exact result cipher constructor without
// persisting or opening an artifact. Private deployment config checks use it.
func ValidateResultKeyring(k ResultKeyring) error { _, e := newResultCipher(k); return e }

func newResultCipher(k ResultKeyring) (*resultCipher, error) {
	if len(k.Keys) == 0 || len(k.Keys) > 8 || !keyIDPattern.MatchString(k.Active) {
		return nil, ErrArtifactUnavailable
	}
	out := &resultCipher{active: k.Active, keys: make(map[string]cipher.AEAD, len(k.Keys))}
	for id, key := range k.Keys {
		if !keyIDPattern.MatchString(id) || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
			return nil, ErrArtifactUnavailable
		}
		block, e := aes.NewCipher(key)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		// Random 96-bit nonce from the standard library, prepended to the
		// ciphertext. Rotate keys well before 2^32 encryptions per key.
		aead, e := cipher.NewGCMWithRandomNonce(block)
		if e != nil {
			return nil, ErrArtifactUnavailable
		}
		out.keys[id] = aead
	}
	if out.keys[out.active] == nil {
		return nil, ErrArtifactUnavailable
	}
	return out, nil
}

// Authenticate every plaintext index field along with the envelope format.
// Moving ciphertext to another user/team/session/execution, changing key ID,
// or modifying creation/expiry timestamps invalidates authentication.
// ArtifactDigest binds the encrypted record, including every indexed identity
// and retention field, to the private workspace journal.
func ArtifactDigest(r model.ExecutionArtifact) string {
	h := sha256.New()
	h.Write(artifactAAD(r))
	h.Write(r.Ciphertext)
	return hex.EncodeToString(h.Sum(nil))
}

func artifactAAD(r model.ExecutionArtifact) []byte {
	aad := struct {
		Format                                  string
		ExecutionID, SessionID, OwnerID, TeamID uuid.UUID
		KeyID                                   string
		CreatedMillis, ExpiresMillis            int64
	}{"delegrove:execution-result:v1", r.ExecutionID, r.SessionID, r.OwnerID, r.TeamID, r.KeyID, r.CreatedMillis, r.ExpiresMillis}
	out, _ := json.Marshal(aad)
	return out
}

type sealedResult struct {
	Binding                  GitHubBinding `json:"binding"`
	BaseCommit               string        `json:"baseCommit"`
	BaseTree                 string        `json:"baseTree"`
	ResultTree               string        `json:"resultTree"`
	Changes                  []Change      `json:"changes"`
	Patch                    []byte        `json:"patch"`
	TestOutput               string        `json:"testOutput"`
	TestOutputRedacted       bool          `json:"testOutputRedacted"`
	ExitCode                 int32         `json:"exitCode"`
	TerminalFence            int64         `json:"terminalFence"`
	TerminalDigest           string        `json:"terminalDigest"`
	WorkloadBinding          string        `json:"workloadBinding"`
	PodUID                   string        `json:"podUid"`
	FinishedMillis           int64         `json:"finishedMillis"`
	WorkspaceCollectorDigest string        `json:"workspaceCollectorDigest,omitempty"`
	WorkspaceStageID         *uuid.UUID    `json:"workspaceStageId,omitempty"`
	WorkspaceResumeDigest    string        `json:"workspaceResumeDigest,omitempty"`
}

func (c *resultCipher) seal(row *model.ExecutionArtifact, payload sealedResult) error {
	if !validChanges(payload.Changes) || len(payload.Patch) > 32<<20 || len(payload.TestOutput) > maximumTestOutput {
		return ErrLimit
	}
	row.KeyID = c.active
	plain, e := json.Marshal(payload)
	if e != nil {
		return ErrArtifactUnavailable
	}
	defer clear(plain)
	aead := c.keys[c.active]
	if len(plain) > maxArtifactCiphertext-aead.Overhead() {
		return ErrLimit
	}
	row.Ciphertext = aead.Seal(nil, nil, plain, artifactAAD(*row))
	return nil
}
func (c *resultCipher) open(row model.ExecutionArtifact) (sealedResult, error) {
	var out sealedResult
	key := c.keys[row.KeyID]
	if key == nil || len(row.Ciphertext) > maxArtifactCiphertext || len(row.Ciphertext) < key.Overhead() || row.CreatedMillis <= 0 || row.ExpiresMillis <= row.CreatedMillis || row.ExpiresMillis-row.CreatedMillis > int64(30*24*time.Hour/time.Millisecond) {
		return out, ErrArtifactUnavailable
	}
	plain, e := key.Open(nil, nil, row.Ciphertext, artifactAAD(row))
	if e != nil {
		return out, ErrArtifactUnavailable
	}
	defer clear(plain)
	if e = json.Unmarshal(plain, &out); e != nil {
		return sealedResult{}, ErrArtifactUnavailable
	}
	if !out.Binding.valid() || !hashPattern.MatchString(out.BaseCommit) || !hashPattern.MatchString(out.BaseTree) || !hashPattern.MatchString(out.ResultTree) || len(out.Patch) > 32<<20 || !validChanges(out.Changes) || len(out.TestOutput) > maximumTestOutput || out.ExitCode < 0 || out.ExitCode > 255 || out.TerminalFence < 1 || !validSHA256Digest(out.TerminalDigest) || !model.ValidExecutionBinding(out.WorkloadBinding) || out.PodUID == "" || out.FinishedMillis <= 0 || (len(out.Changes) == 0) != (len(out.Patch) == 0) {
		return sealedResult{}, ErrArtifactUnavailable
	}
	if (out.WorkspaceStageID == nil) != (out.WorkspaceCollectorDigest == "") ||
		(out.WorkspaceStageID != nil && (*out.WorkspaceStageID == uuid.Nil || !validSHA256Digest(out.WorkspaceCollectorDigest))) ||
		(out.WorkspaceResumeDigest != "" && (out.WorkspaceStageID == nil || !validSHA256Digest(out.WorkspaceResumeDigest))) {
		return sealedResult{}, ErrArtifactUnavailable
	}
	return out, nil
}
