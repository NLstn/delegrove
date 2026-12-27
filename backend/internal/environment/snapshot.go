package environment

import (
	"fmt"
	"reflect"
)

// AuthorizeSnapshot rechecks a frozen resolution against current approvals.
// Changed defaults alone do not modify an accepted snapshot. Removed or
// revoked assets, a changed executable approval, model denial or changed
// runtime pin invalidate it. Callers must also verify current identity,
// repository, materialized asset hashes and broker access before launch.
func AuthorizeSnapshot(r Resolution, platform PlatformPolicy, team TeamPolicy) error {
	if _, err := Preview(r); err != nil {
		return err
	}
	d, err := digest(struct {
		ManifestDigest string
		Sources        []Source
	}{r.ManifestDigest, r.Sources})
	if err != nil || d != r.ResolutionDigest {
		return fmt.Errorf("resolution digest mismatch")
	}
	if len(r.Sources) < 2 || len(r.Sources) > 4 || r.Sources[0].Scope != "platform" ||
		r.Sources[0].ID != platform.ID || r.Sources[1].Scope != "team" || r.Sources[1].ID != team.ID {
		return fmt.Errorf("resolution policy scope mismatch")
	}
	last := 0
	order := map[string]int{"platform": 1, "team": 2, "user": 3, "repository": 4}
	for _, source := range r.Sources {
		i := order[source.Scope]
		if i <= last || !validIdentity(source.ID, source.Version) || !sha256Ref.MatchString(source.Digest) ||
			(source.Scope == "repository" && !commitRef.MatchString(source.Commit)) || (source.Scope != "repository" && source.Commit != "") {
			return fmt.Errorf("invalid resolution provenance")
		}
		last = i
	}
	m := r.Manifest
	s := m.Settings
	refs := func(approvals []Approval) []AssetRef {
		out := make([]AssetRef, 0, len(approvals))
		for _, a := range approvals {
			out = append(out, a.Ref)
		}
		return out
	}
	// Explicitly replace every effective preference. Current defaults are
	// still structurally validated but do not rewrite the frozen snapshot.
	v := Revision{Scope: "user", ID: "snapshot-check", Version: 1, Preferences: Preferences{
		Model: &m.ModelAlias, DefaultAgent: &s.DefaultAgent, Snapshots: &s.Snapshots,
		MaxOutputLines: &s.MaxOutputLines, MaxOutputBytes: &s.MaxOutputBytes,
		Instructions: refs(m.Instructions), Skills: refs(m.Skills), Plugins: refs(m.Plugins), MCP: refs(m.MCP),
	}}
	current, err := Resolve(platform, team, &v, nil)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current.Manifest, m) {
		return fmt.Errorf("frozen manifest no longer matches approved runtime or assets")
	}
	return nil
}

// ValidateCommit is shared by the submission and approved repository import
// boundaries. It recognizes an exact Git object ID, never a branch or tag.
func ValidateCommit(commit string) bool { return commitRef.MatchString(commit) }
