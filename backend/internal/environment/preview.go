package environment

import (
	"encoding/json"
	"fmt"
)

// Preview renders only the non-executable pinned OpenCode V2 settings.
// Provider/integration policies are deny-all, sharing and updates disabled.
// No plugin/MCP/skill/remote instruction is loaded by the preview. The
// compiled manifest separately lists approved assets and logical credentials;
// real provisioning, broker access and asset materialization happen later.
func Preview(r Resolution) ([]byte, error) {
	if r.Manifest.SchemaVersion != 1 || r.Manifest.CLI != OpenCodeVersion || !identifier.MatchString(r.Manifest.ModelAlias) {
		return nil, fmt.Errorf("invalid preview manifest")
	}
	d, err := digest(r.Manifest)
	if err != nil || d != r.ManifestDigest {
		return nil, fmt.Errorf("manifest digest mismatch")
	}
	s := r.Manifest.Settings
	p := Preferences{DefaultAgent: &s.DefaultAgent, MaxOutputLines: &s.MaxOutputLines, MaxOutputBytes: &s.MaxOutputBytes}
	if err = validatePreferences(p); err != nil {
		return nil, err
	}
	type rule struct {
		Action   string `json:"action"`
		Resource string `json:"resource"`
		Effect   string `json:"effect"`
	}
	type output struct {
		MaxLines int `json:"max_lines"`
		MaxBytes int `json:"max_bytes"`
	}
	type config struct {
		Model        string `json:"model"`
		DefaultAgent string `json:"default_agent"`
		Update       string `json:"update"`
		Share        string `json:"share"`
		Snapshots    bool   `json:"snapshots"`
		ToolOutput   output `json:"tool_output"`
		Policies     []rule `json:"policies"`
	}
	return json.Marshal(config{Model: "delegrove/" + r.Manifest.ModelAlias, DefaultAgent: s.DefaultAgent,
		Update: "disable", Share: "disabled", Snapshots: s.Snapshots, ToolOutput: output{s.MaxOutputLines, s.MaxOutputBytes},
		Policies: []rule{{"provider.use", "*", "deny"}, {"integration.use", "*", "deny"}}})
}
