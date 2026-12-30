package interactive

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
)

func TestNativeCheckpointEnvelopeAuthenticatesExactPrivateState(t *testing.T) {
	k, root, _, now := fixture(t)
	x, v, c := checkpointFixture()
	raw := cpJSON(t, v)
	sealed, e := k.SealNativeCheckpoint(raw, x, now, now.Add(time.Hour), c)
	if e != nil {
		t.Fatal(e)
	}
	second, e := k.SealNativeCheckpoint(raw, x, now, now.Add(time.Hour), c)
	if e != nil || bytes.Equal(sealed.Ciphertext, second.Ciphertext) || sealed.ContentTag != second.ContentTag {
		t.Fatal("checkpoint encryption nonce or exact content identity mismatch", e)
	}
	encoded, e := json.Marshal(sealed)
	if e != nil {
		t.Fatal(e)
	}
	for _, private := range []string{x.RuntimeID, x.Anchor, x.Prompts[0].ID, x.Prompts[0].Text, x.WorkspaceDirectory, "Synthetic read verified"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("private value indexed outside ciphertext")
		}
	}
	opened, e := k.OpenNativeCheckpoint(sealed, x, now, c)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(opened)
	want, e := QualifyNativeCheckpoint(raw, x, c)
	if e != nil || !bytes.Equal(want, opened) {
		t.Fatal("exact qualified payload lost", e)
	}
	defer clear(want)
	if !k.MatchesNativeCheckpoint(sealed, raw, x, now, c) || !k.MatchesNativeCheckpoint(sealed, opened, x, now, c) {
		t.Fatal("same canonical checkpoint not recognized")
	}
	cpMap(cpMsg(v, 2)["content"].([]any)[0])["text"] = "different assistant output"
	if k.MatchesNativeCheckpoint(sealed, cpJSON(t, v), x, now, c) {
		t.Fatal("changed content recognized as same checkpoint")
	}
	domain := k.keys[sealed.KeyID]
	if _, e = domain.nativeCipher.Open(nil, nil, sealed.Ciphertext, checkpointAAD(sealed)); e == nil {
		t.Fatal("native session encryption domain reused for checkpoint")
	}
	if _, e = domain.cipher.Open(nil, nil, sealed.Ciphertext, checkpointAAD(sealed)); e == nil {
		t.Fatal("event encryption domain reused for checkpoint")
	}
	// The record may be retained under an old key; retirement fails closed.
	root.Active = "rotated"
	root.Keys["rotated"] = bytes.Repeat([]byte{28}, 32)
	rotated, e := NewKeyring(root)
	if e != nil {
		t.Fatal(e)
	}
	if !rotated.MatchesNativeCheckpoint(sealed, raw, x, now, c) {
		t.Fatal("retained key no longer authenticates checkpoint")
	}
	latest, e := rotated.SealNativeCheckpoint(raw, x, now, now.Add(time.Hour), c)
	if e != nil || latest.KeyID != "rotated" || latest.ContentTag == sealed.ContentTag {
		t.Fatal("new checkpoint did not use independent active key", e)
	}
	retired, e := NewKeyring(artifact.ResultKeyring{Active: "rotated", Keys: map[string][]byte{"rotated": root.Keys["rotated"]}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = retired.OpenNativeCheckpoint(sealed, x, now, c); !errors.Is(e, ErrUnavailable) {
		t.Fatal("retired key allowed plaintext")
	}
	if retired.MatchesNativeCheckpoint(sealed, raw, x, now, c) {
		t.Fatal("retired key accepted idempotent retry")
	}
}

func TestNativeCheckpointEnvelopeRejectsTamperScopeAndExpiry(t *testing.T) {
	k, _, _, now := fixture(t)
	x, v, c := checkpointFixture()
	raw := cpJSON(t, v)
	r, e := k.SealNativeCheckpoint(raw, x, now, now.Add(time.Hour), c)
	if e != nil {
		t.Fatal(e)
	}
	changes := map[string]func(*NativeCheckpointRecord, *NativeCheckpointExpectation){
		"owner": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Scope.Scope.OwnerID = uuid.New()
			x.Scope = r.Scope
		},
		"team": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Scope.Scope.TeamID = uuid.New()
			x.Scope = r.Scope
		},
		"session": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Scope.Scope.SessionID = uuid.New()
			x.Scope = r.Scope
		},
		"execution": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Scope.Scope.ExecutionID = uuid.New()
			x.Scope = r.Scope
		},
		"fence": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Scope.Scope.Fence++
			x.Scope = r.Scope
		},
		"generation": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Scope.Generation = uuid.New()
			x.Scope = r.Scope
		},
		"checkpoint": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.CheckpointID = uuid.New()
			x.CheckpointID = r.CheckpointID
		},
		"key": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) { r.KeyID = "another" },
		"tag": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.ContentTag = strings.Repeat("a", 64)
		},
		"created": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) { r.CreatedMillis-- },
		"expires": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) { r.ExpiresMillis++ },
		"ciphertext": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Ciphertext = bytes.Clone(r.Ciphertext)
			r.Ciphertext[len(r.Ciphertext)-1] ^= 1
		},
		"invalid ciphertext size": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			r.Ciphertext = bytes.Repeat([]byte{1}, NativeCheckpointLimit+65)
		},
		"expected native ID":   func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) { x.RuntimeID = "ses_other" },
		"expected idle anchor": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) { x.Anchor = "msg_other" },
		"expected workspace": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			x.WorkspaceDirectory = "/workspace/other"
		},
		"expected model": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) { x.ModelAlias = "other" },
		"expected exact prompt": func(r *NativeCheckpointRecord, x *NativeCheckpointExpectation) {
			x.Prompts = append([]CheckpointPrompt(nil), x.Prompts...)
			x.Prompts[0].Text = "changed"
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			bad, expect := r, x
			change(&bad, &expect)
			if got, e := k.OpenNativeCheckpoint(bad, expect, now, c); !errors.Is(e, ErrUnavailable) || len(got) != 0 {
				t.Fatal("tampered checkpoint yielded data", e)
			}
			if k.MatchesNativeCheckpoint(bad, raw, expect, now, c) {
				t.Fatal("tampered checkpoint accepted as retry")
			}
		})
	}
	for _, at := range []time.Time{now.Add(-time.Millisecond), now.Add(time.Hour), now.Add(2 * time.Hour)} {
		if _, e = k.OpenNativeCheckpoint(r, x, at, c); !errors.Is(e, ErrUnavailable) {
			t.Fatal("not-yet-valid or expired checkpoint opened")
		}
	}
	for _, expires := range []time.Time{now, now.Add(-time.Second), now.Add(8 * 24 * time.Hour)} {
		if _, e = k.SealNativeCheckpoint(raw, x, now, expires, c); !errors.Is(e, ErrUnavailable) {
			t.Fatal("invalid retention accepted")
		}
	}
	if _, e = k.OpenNativeCheckpoint(r, x, now, nil); !errors.Is(e, ErrUnavailable) {
		t.Fatal("missing current canaries accepted")
	}
	if _, e = k.OpenNativeCheckpoint(r, x, now, append(c, []byte("Synthetic read verified"))); !errors.Is(e, ErrUnavailable) {
		t.Fatal("newly discovered credential canary did not block restore")
	}
	cpMap(cpMsg(v, 2)["content"].([]any)[0])["text"] = string(c[0])
	if _, e = k.SealNativeCheckpoint(cpJSON(t, v), x, now, now.Add(time.Hour), c); !errors.Is(e, ErrCheckpointSecret) {
		t.Fatal("credential-bearing checkpoint encrypted", e)
	}
}

func TestRestoredNativeCheckpointPermitsOnlyMonotonicImportTimestamp(t *testing.T) {
	k, _, _, now := fixture(t)
	x, v, c := checkpointFixture()
	raw := cpJSON(t, v)
	r, e := k.SealNativeCheckpoint(raw, x, now, now.Add(time.Hour), c)
	if e != nil {
		t.Fatal(e)
	}
	if !k.VerifyRestoredNativeCheckpoint(r, raw, x, now, c) {
		t.Fatal("unchanged restored export denied")
	}
	times := cpMap(cpMap(v["info"])["time"])
	times["updated"] = 100
	imported := cpJSON(t, v)
	if !k.VerifyRestoredNativeCheckpoint(r, imported, x, now, c) {
		t.Fatal("qualified monotonic import timestamp denied")
	}
	if k.MatchesNativeCheckpoint(r, imported, x, now, c) {
		t.Fatal("restore metadata relaxation changed exact capture idempotency")
	}
	times["updated"] = 18
	if k.VerifyRestoredNativeCheckpoint(r, cpJSON(t, v), x, now, c) {
		t.Fatal("backward import timestamp accepted")
	}
	times["updated"] = 100
	cpMap(cpMap(v["info"])["location"])["directory"] = "/workspace/other"
	if k.VerifyRestoredNativeCheckpoint(r, cpJSON(t, v), x, now, c) {
		t.Fatal("moved project accepted")
	}
	cpMap(cpMap(v["info"])["location"])["directory"] = x.WorkspaceDirectory
	cpMap(v["info"])["projectID"] = strings.Repeat("b", 40)
	if k.VerifyRestoredNativeCheckpoint(r, cpJSON(t, v), x, now, c) {
		t.Fatal("different native project accepted")
	}
	cpMap(v["info"])["projectID"] = strings.Repeat("a", 40)
	cpMap(cpMsg(v, 2)["content"].([]any)[0])["text"] = "changed content"
	if k.VerifyRestoredNativeCheckpoint(r, cpJSON(t, v), x, now, c) {
		t.Fatal("altered restored transcript accepted")
	}
	if k.VerifyRestoredNativeCheckpoint(r, raw, x, now.Add(time.Hour), c) {
		t.Fatal("expired restored checkpoint accepted")
	}
}
