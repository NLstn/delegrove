package environment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestWorkspaceResumeInputCanonical(t *testing.T) {
	p, team, _, _ := fixture()
	p.Defaults.Instructions = []AssetRef{}
	team.Defaults.Skills = []AssetRef{}
	r, e := Resolve(p, team, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	b := WorkspaceResumeBinding{SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 1, PredecessorExecutionID: uuid.New(), PredecessorFence: 2, CheckpointID: uuid.New(), IntentTag: strings.Repeat("a", 64), StageID: uuid.New(), StageDigest: strings.Repeat("b", 64), BaseCommit: strings.Repeat("c", 40), BaseTree: strings.Repeat("d", 40), RestoredTree: strings.Repeat("e", 40), RestoredWireSHA256: strings.Repeat("f", 64)}
	in := WorkspaceResumeInput{Kind: WorkspaceResumeInputKind, Resolution: r, Binding: b}
	raw, d, e := EncodeWorkspaceResumeInput(in)
	if e != nil {
		t.Fatal(e)
	}
	decoded, e := DecodeWorkspaceResumeInput(raw, d)
	if e != nil || decoded.Binding != b || decoded.Resolution.ResolutionDigest != r.ResolutionDigest {
		t.Fatal("canonical input mismatch", e)
	}
	raw2, d2, e := EncodeWorkspaceResumeInput(decoded)
	if e != nil || d2 != d || !bytes.Equal(raw2, raw) {
		t.Fatal("unstable encoding", e)
	}
	if _, e = DecodeWorkspaceResumeInput(raw, strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong pin accepted")
	}
	for name, bad := range map[string][]byte{
		"unknown prompt":     append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"prompt":"forbidden"}`)...),
		"duplicate kind":     append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"kind":"workspace-resume-v1"}`)...),
		"noncanonical space": append([]byte(" "), raw...),
		"unknown run mode":   append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"runMode":"interactive-v1"}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			sum := sha256.Sum256(bad)
			if _, e := DecodeWorkspaceResumeInput(bad, hex.EncodeToString(sum[:])); e == nil {
				t.Fatal("invalid resume input accepted")
			}
		})
	}
	for name, change := range map[string]func(*WorkspaceResumeInput){
		"same execution":     func(v *WorkspaceResumeInput) { v.Binding.PredecessorExecutionID = v.Binding.ExecutionID },
		"zero fence":         func(v *WorkspaceResumeInput) { v.Binding.Fence = 0 },
		"missing checkpoint": func(v *WorkspaceResumeInput) { v.Binding.CheckpointID = uuid.Nil },
		"bad proof":          func(v *WorkspaceResumeInput) { v.Binding.RestoredWireSHA256 = "bad" },
		"unknown kind":       func(v *WorkspaceResumeInput) { v.Kind = "interactive-v1" },
		"changed resolution": func(v *WorkspaceResumeInput) { v.Resolution.ResolutionDigest = "sha256:" + strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := in
			change(&bad)
			if _, _, e := EncodeWorkspaceResumeInput(bad); e == nil {
				t.Fatal("invalid binding accepted")
			}
		})
	}
	p, team, user, repo := fixture()
	withAssets, e := Resolve(p, team, user, repo)
	if e != nil {
		t.Fatal(e)
	}
	in.Resolution = withAssets
	if _, _, e = EncodeWorkspaceResumeInput(in); e == nil {
		t.Fatal("unqualified selected assets accepted")
	}
}
