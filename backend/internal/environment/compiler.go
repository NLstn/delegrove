// Package environment is a deterministic, non-executing compiler for
// approved OpenCode environment manifests. It does not retrieve assets,
// connect a provider, install plugins, read user credentials or launch an
// agent. Policy and preferences are distinct; a later trusted provisioner
// must revalidate revocation and materialized content before execution.
package environment

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const OpenCodeVersion = "2.2.0"
const maxDocument = 1024 * 1024

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
var sha256Ref = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var imageRef = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]*(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$`)
var packageRef = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*@[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$`)
var commitRef = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

type Kind string

const (
	Instruction Kind = "instruction"
	Skill       Kind = "skill"
	Plugin      Kind = "plugin"
	MCP         Kind = "mcp"
)

type AssetRef struct {
	Kind   Kind   `json:"kind"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

// An approval freezes the content digest. Packages are exact npm versions
// with verified integrity; MCP bindings and credentials are only logical
// names, never URLs, PATs, key values, commands or headers.
type Approval struct {
	Ref            AssetRef `json:"ref"`
	Revoked        bool     `json:"revoked,omitempty"`
	Package        string   `json:"package,omitempty"`
	Integrity      string   `json:"integrity,omitempty"`
	Binding        string   `json:"binding,omitempty"`
	CredentialName string   `json:"credentialName,omitempty"`
}

// Nil means inherit; an explicitly empty asset list replaces previous
// preferences. No arbitrary JSON settings map or loader exists.
type Preferences struct {
	Model          *string    `json:"model"`
	DefaultAgent   *string    `json:"defaultAgent"`
	Snapshots      *bool      `json:"snapshots"`
	MaxOutputLines *int       `json:"maxOutputLines"`
	MaxOutputBytes *int       `json:"maxOutputBytes"`
	Instructions   []AssetRef `json:"instructions"`
	Skills         []AssetRef `json:"skills"`
	Plugins        []AssetRef `json:"plugins"`
	MCP            []AssetRef `json:"mcp"`
}

type PlatformPolicy struct {
	ID            string      `json:"id"`
	Version       int64       `json:"version"`
	Image         string      `json:"image"`
	CLI           string      `json:"cli"`
	AllowedModels []string    `json:"allowedModels"`
	Assets        []Approval  `json:"assets"`
	Defaults      Preferences `json:"defaults"`
}

type TeamPolicy struct {
	ID            string      `json:"id"`
	Version       int64       `json:"version"`
	AllowedModels []string    `json:"allowedModels"`
	AllowedAssets []AssetRef  `json:"allowedAssets"`
	Defaults      Preferences `json:"defaults"`
}

// A trusted caller supplies the approved immutable user/repository revisions,
// not raw request payloads or as-yet-unreviewed repository files. Repository
// preferences must refer to an explicitly identified commit.
type Revision struct {
	Scope       string      `json:"scope"`
	ID          string      `json:"id"`
	Version     int64       `json:"version"`
	Commit      string      `json:"commit,omitempty"`
	Preferences Preferences `json:"preferences"`
}

type Settings struct {
	DefaultAgent   string `json:"defaultAgent"`
	Snapshots      bool   `json:"snapshots"`
	MaxOutputLines int    `json:"maxOutputLines"`
	MaxOutputBytes int    `json:"maxOutputBytes"`
}

type Manifest struct {
	SchemaVersion int        `json:"schemaVersion"`
	Image         string     `json:"image"`
	CLI           string     `json:"cli"`
	ModelAlias    string     `json:"modelAlias"`
	Settings      Settings   `json:"settings"`
	Instructions  []Approval `json:"instructions"`
	Skills        []Approval `json:"skills"`
	Plugins       []Approval `json:"plugins"`
	MCP           []Approval `json:"mcp"`
}

type Source struct {
	Scope   string `json:"scope"`
	ID      string `json:"id"`
	Version int64  `json:"version"`
	Commit  string `json:"commit,omitempty"`
	Digest  string `json:"digest"`
}

type Resolution struct {
	Manifest         Manifest `json:"manifest"`
	ManifestDigest   string   `json:"manifestDigest"`
	Sources          []Source `json:"sources"`
	ResolutionDigest string   `json:"resolutionDigest"`
}

func digest(v any) (string, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	hash := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(hash[:]), nil
}
func validKind(k Kind) bool { return k == Instruction || k == Skill || k == Plugin || k == MCP }
func validRef(r AssetRef) bool {
	return validKind(r.Kind) && identifier.MatchString(r.Name) && sha256Ref.MatchString(r.Digest)
}
func validIdentity(id string, v int64) bool { return identifier.MatchString(id) && v > 0 }

func validApproval(a Approval) bool {
	if !validRef(a.Ref) {
		return false
	}
	switch a.Ref.Kind {
	case Instruction, Skill:
		return a.Package == "" && a.Integrity == "" && a.Binding == "" && a.CredentialName == ""
	case Plugin:
		if len(a.Package) > 214 || !packageRef.MatchString(a.Package) || !strings.HasPrefix(a.Integrity, "sha512-") || a.Binding != "" || a.CredentialName != "" {
			return false
		}
		d, e := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(a.Integrity, "sha512-"))
		return e == nil && len(d) == 64
	case MCP:
		return a.Package == "" && a.Integrity == "" && identifier.MatchString(a.Binding) &&
			(a.CredentialName == "" || identifier.MatchString(a.CredentialName))
	}
	return false
}

func validatePreferences(p Preferences) error {
	if p.Model != nil && !identifier.MatchString(*p.Model) {
		return fmt.Errorf("invalid logical model alias")
	}
	if p.DefaultAgent != nil && *p.DefaultAgent != "build" && *p.DefaultAgent != "plan" {
		return fmt.Errorf("unsupported default agent")
	}
	if p.MaxOutputLines != nil && (*p.MaxOutputLines < 100 || *p.MaxOutputLines > 100000) {
		return fmt.Errorf("invalid line limit")
	}
	if p.MaxOutputBytes != nil && (*p.MaxOutputBytes < 1024 || *p.MaxOutputBytes > 16*1024*1024) {
		return fmt.Errorf("invalid byte limit")
	}
	for _, list := range []struct {
		k    Kind
		refs []AssetRef
	}{{Instruction, p.Instructions}, {Skill, p.Skills}, {Plugin, p.Plugins}, {MCP, p.MCP}} {
		if len(list.refs) > 128 {
			return fmt.Errorf("too many assets")
		}
		seen := map[string]bool{}
		for _, r := range list.refs {
			if !validRef(r) || r.Kind != list.k || seen[r.Name] {
				return fmt.Errorf("invalid or duplicate %s asset selection", list.k)
			}
			seen[r.Name] = true
		}
	}
	return nil
}

func overlay(a, b Preferences) Preferences {
	if b.Model != nil {
		a.Model = b.Model
	}
	if b.DefaultAgent != nil {
		a.DefaultAgent = b.DefaultAgent
	}
	if b.Snapshots != nil {
		a.Snapshots = b.Snapshots
	}
	if b.MaxOutputLines != nil {
		a.MaxOutputLines = b.MaxOutputLines
	}
	if b.MaxOutputBytes != nil {
		a.MaxOutputBytes = b.MaxOutputBytes
	}
	if b.Instructions != nil {
		a.Instructions = b.Instructions
	}
	if b.Skills != nil {
		a.Skills = b.Skills
	}
	if b.Plugins != nil {
		a.Plugins = b.Plugins
	}
	if b.MCP != nil {
		a.MCP = b.MCP
	}
	return a
}

func source(scope, id string, version int64, commit string, value any) (Source, error) {
	d, err := digest(value)
	if err != nil {
		return Source{}, err
	}
	return Source{Scope: scope, ID: id, Version: version, Commit: commit, Digest: d}, nil
}

// Resolve compiles platform defaults -> team defaults -> immutable personal
// revision -> approved repository revision. Final asset/model authorization is
// independent and cannot be widened by preference precedence.
func Resolve(platform PlatformPolicy, team TeamPolicy, user, repo *Revision) (Resolution, error) {
	fail := func(message string) (Resolution, error) {
		return Resolution{}, fmt.Errorf("environment policy: %s", message)
	}
	if !validIdentity(platform.ID, platform.Version) || !validIdentity(team.ID, team.Version) ||
		!imageRef.MatchString(platform.Image) || len(platform.Image) > 512 || !strings.ContainsAny(strings.Split(platform.Image, "/")[0], ".:") || platform.CLI != OpenCodeVersion {
		return fail("invalid platform image/CLI or revision identity")
	}
	if len(platform.AllowedModels) == 0 || len(platform.AllowedModels) > 128 || len(platform.Assets) > 1024 || len(team.AllowedModels) > 128 || len(team.AllowedAssets) > 1024 {
		return fail("invalid catalog size")
	}
	models := map[string]bool{}
	for _, m := range platform.AllowedModels {
		if !identifier.MatchString(m) || models[m] {
			return fail("invalid or duplicate model alias")
		}
		models[m] = true
	}
	assets := map[AssetRef]Approval{}
	for _, a := range platform.Assets {
		if !validApproval(a) {
			return fail("invalid approved asset")
		}
		if _, ok := assets[a.Ref]; ok {
			return fail("duplicate approved asset revision")
		}
		assets[a.Ref] = a
	}
	teamModels := map[string]bool{}
	for _, m := range team.AllowedModels {
		if !models[m] || teamModels[m] {
			return fail("team model policy cannot widen platform approval")
		}
		teamModels[m] = true
	}
	teamAssets := map[AssetRef]bool{}
	for _, r := range team.AllowedAssets {
		if _, ok := assets[r]; !ok || teamAssets[r] {
			return fail("team asset policy cannot widen platform approval")
		}
		teamAssets[r] = true
	}
	if err := validatePreferences(platform.Defaults); err != nil {
		return Resolution{}, err
	}
	if err := validatePreferences(team.Defaults); err != nil {
		return Resolution{}, err
	}
	preferences := overlay(platform.Defaults, team.Defaults)
	pSource, e := source("platform", platform.ID, platform.Version, "", platform)
	if e != nil {
		return Resolution{}, e
	}
	tSource, e := source("team", team.ID, team.Version, "", team)
	if e != nil {
		return Resolution{}, e
	}
	sources := []Source{pSource, tSource}
	for _, entry := range []struct {
		scope    string
		revision *Revision
	}{{"user", user}, {"repository", repo}} {
		r := entry.revision
		if r == nil {
			continue
		}
		if r.Scope != entry.scope || !validIdentity(r.ID, r.Version) || (entry.scope == "repository" && !commitRef.MatchString(r.Commit)) || (entry.scope == "user" && r.Commit != "") {
			return fail("invalid scoped immutable revision")
		}
		if err := validatePreferences(r.Preferences); err != nil {
			return Resolution{}, err
		}
		preferences = overlay(preferences, r.Preferences)
		src, err := source(r.Scope, r.ID, r.Version, r.Commit, *r)
		if err != nil {
			return Resolution{}, err
		}
		sources = append(sources, src)
	}
	if preferences.Model == nil || !models[*preferences.Model] || (team.AllowedModels != nil && !teamModels[*preferences.Model]) {
		return fail("selected model is not approved")
	}
	resolveAssets := func(refs []AssetRef) ([]Approval, error) {
		out := make([]Approval, 0, len(refs))
		for _, r := range refs {
			a, ok := assets[r]
			if !ok || a.Revoked || (team.AllowedAssets != nil && !teamAssets[r]) {
				return nil, fmt.Errorf("selected %s asset %s revision is missing, denied or revoked", r.Kind, r.Name)
			}
			out = append(out, a)
		}
		return out, nil
	}
	manifest := Manifest{SchemaVersion: 1, Image: platform.Image, CLI: platform.CLI, ModelAlias: *preferences.Model,
		Settings: Settings{DefaultAgent: "build", Snapshots: false, MaxOutputLines: 1000, MaxOutputBytes: 100000}}
	if preferences.DefaultAgent != nil {
		manifest.Settings.DefaultAgent = *preferences.DefaultAgent
	}
	if preferences.Snapshots != nil {
		manifest.Settings.Snapshots = *preferences.Snapshots
	}
	if preferences.MaxOutputLines != nil {
		manifest.Settings.MaxOutputLines = *preferences.MaxOutputLines
	}
	if preferences.MaxOutputBytes != nil {
		manifest.Settings.MaxOutputBytes = *preferences.MaxOutputBytes
	}
	if manifest.Instructions, e = resolveAssets(preferences.Instructions); e != nil {
		return Resolution{}, e
	}
	if manifest.Skills, e = resolveAssets(preferences.Skills); e != nil {
		return Resolution{}, e
	}
	if manifest.Plugins, e = resolveAssets(preferences.Plugins); e != nil {
		return Resolution{}, e
	}
	if manifest.MCP, e = resolveAssets(preferences.MCP); e != nil {
		return Resolution{}, e
	}
	content, e := digest(manifest)
	if e != nil {
		return Resolution{}, e
	}
	result := Resolution{Manifest: manifest, ManifestDigest: content, Sources: sources}
	result.ResolutionDigest, e = digest(struct {
		ManifestDigest string
		Sources        []Source
	}{content, sources})
	return result, e
}

// DecodeStrict is the boundary for typed configuration imports. Reject
// duplicate keys, unknown fields, oversized documents and trailing JSON.
func DecodeStrict[T any](r io.Reader) (T, error) {
	var value T
	b, err := io.ReadAll(io.LimitReader(r, maxDocument+1))
	if err != nil {
		return value, err
	}
	if len(b) > maxDocument {
		return value, fmt.Errorf("environment document too large")
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(b) {
		return value, fmt.Errorf("environment document must be a UTF-8 JSON object")
	}
	check := json.NewDecoder(bytes.NewReader(b))
	if err = scanJSON(check, 0); err != nil {
		return value, err
	}
	if _, err = check.Token(); err != io.EOF {
		return value, fmt.Errorf("trailing environment document")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&value); err != nil {
		return value, err
	}
	return value, nil
}

func scanJSON(d *json.Decoder, depth int) error {
	if depth > 64 {
		return fmt.Errorf("environment document nested too deeply")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || !asciiKey(name) || seen[strings.ToLower(name)] {
				return fmt.Errorf("invalid or duplicate environment document key")
			}
			seen[strings.ToLower(name)] = true
			if err = scanJSON(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return fmt.Errorf("invalid environment document object")
		}
	case json.Delim('['):
		for d.More() {
			if err = scanJSON(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return fmt.Errorf("invalid environment document array")
		}
	}
	return nil
}

// The import schema has only ASCII field names. encoding/json applies
// Unicode case folding when matching fields; exclude lookalike keys before
// checking duplicates in the ASCII case-insensitive namespace.
func asciiKey(name string) bool {
	for _, r := range name {
		if r > 127 {
			return false
		}
	}
	return true
}
