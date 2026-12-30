package interactive

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
)

// NativeCheckpointLimit is the initial narrow, version-pinned checkpoint
// limit. It is not a storage quota or permission to expose native export.
const NativeCheckpointLimit = 512 << 10
const maxCheckpointMessages = 256
const maxCheckpointPrompts = 64
const maxCheckpointParts = 32
const maxCheckpointJSONTokens = 32768

var ErrCheckpointUnsupported = errors.New("native checkpoint is not a supported quiet export")
var ErrCheckpointSecret = errors.New("native checkpoint contains unsafe or credential-shaped content")
var nativeProjectID = regexp.MustCompile(`^[a-f0-9]{40}$`)
var nativeToolCallID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
var checkpointModelAlias = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

// CheckpointPrompt is the exact admitted user message from trusted control,
// not a value taken from the export. It has no public serialization contract.
type CheckpointPrompt struct{ ID, Text string }

func (CheckpointPrompt) String() string   { return "[private checkpoint prompt]" }
func (CheckpointPrompt) GoString() string { return "[private checkpoint prompt]" }

// NativeCheckpointExpectation is supplied only by trusted control after
// authenticating the current native session, frozen manifest, durable idle
// anchor and admitted prompts. It does NOT itself establish authorization.
// WorkspaceDirectory is a trusted comparison string, never opened as a path.
type NativeCheckpointExpectation struct {
	Scope                                             NativeScope
	CheckpointID                                      uuid.UUID
	RuntimeID, Anchor, ModelAlias, WorkspaceDirectory string
	Prompts                                           []CheckpointPrompt
}

func (NativeCheckpointExpectation) String() string { return "[private native checkpoint expectation]" }
func (NativeCheckpointExpectation) GoString() string {
	return "[private native checkpoint expectation]"
}
func (x NativeCheckpointExpectation) valid() bool {
	if !x.Scope.valid() || x.CheckpointID == uuid.Nil || !nativeSessionID.MatchString(x.RuntimeID) || !nativeMessageID.MatchString(x.Anchor) || strings.HasPrefix(x.Anchor, "msg_dg_") || !checkpointModelAlias.MatchString(x.ModelAlias) || !checkpointDirectory(x.WorkspaceDirectory) || len(x.Prompts) == 0 || len(x.Prompts) > maxCheckpointPrompts {
		return false
	}
	seen := map[string]bool{}
	total := 0
	for _, p := range x.Prompts {
		if !nativeMessageID.MatchString(p.ID) || p.ID == x.Anchor || seen[p.ID] || !checkpointText(p.Text, TextLimit, false) {
			return false
		}
		total += len(p.Text)
		if total > NativeCheckpointLimit {
			return false
		}
		seen[p.ID] = true
	}
	return true
}
func checkpointDirectory(s string) bool {
	return len(s) > 1 && len(s) <= 4096 && path.IsAbs(s) && path.Clean(s) == s && checkpointText(s, 4096, false) && !strings.ContainsAny(s, "\\\n\t")
}
func checkpointToolPath(s, directory string) bool {
	if !checkpointDirectory(s) || !strings.HasPrefix(s, directory+"/") {
		return false
	}
	rel := strings.TrimPrefix(s, directory+"/")
	if !safeReadResource(rel) {
		return false
	}
	for _, part := range strings.Split(rel, "/") {
		if strings.EqualFold(part, ".git") {
			return false
		}
	}
	return true
}
func checkpointText(s string, limit int, allowEmpty bool) bool {
	if len(s) > limit || (!allowEmpty && len(s) == 0) || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == unicode.ReplacementChar || unicode.In(r, unicode.Cf) || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			return false
		}
	}
	return true
}

// Parse with duplicate-key and depth limits before schema validation. Go's
// ordinary Unmarshal silently accepts duplicate or case-insensitive struct
// fields, which is not an allowed checkpoint interpretation. JSON strings
// with invalid UTF-8 or unpaired escaped surrogates are not accepted.
func checkpointJSON(raw []byte) (any, error) {
	if len(raw) == 0 || len(raw) > NativeCheckpointLimit || !utf8.Valid(raw) {
		return nil, ErrCheckpointUnsupported
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	count := 0
	var value func(int) (any, error)
	value = func(depth int) (any, error) {
		count++
		if depth > 12 || count > maxCheckpointJSONTokens {
			return nil, ErrCheckpointUnsupported
		}
		t, e := d.Token()
		if e != nil {
			return nil, ErrCheckpointUnsupported
		}
		switch v := t.(type) {
		case json.Delim:
			switch v {
			case '{':
				m := map[string]any{}
				for d.More() {
					key, e := d.Token()
					k, ok := key.(string)
					if e != nil || !ok || !checkpointText(k, 64, false) {
						return nil, ErrCheckpointUnsupported
					}
					if _, present := m[k]; present {
						return nil, ErrCheckpointUnsupported
					}
					count++
					if count > maxCheckpointJSONTokens {
						return nil, ErrCheckpointUnsupported
					}
					x, e := value(depth + 1)
					if e != nil {
						return nil, e
					}
					m[k] = x
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return nil, ErrCheckpointUnsupported
				}
				return m, nil
			case '[':
				xs := make([]any, 0)
				for d.More() {
					if len(xs) >= maxCheckpointMessages {
						return nil, ErrCheckpointUnsupported
					}
					x, e := value(depth + 1)
					if e != nil {
						return nil, e
					}
					xs = append(xs, x)
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return nil, ErrCheckpointUnsupported
				}
				return xs, nil
			default:
				return nil, ErrCheckpointUnsupported
			}
		case string:
			if !checkpointText(v, TextLimit, true) {
				return nil, ErrCheckpointUnsupported
			}
			return v, nil
		case json.Number, bool, nil:
			return v, nil
		default:
			return nil, ErrCheckpointUnsupported
		}
	}
	x, e := value(0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, ErrCheckpointUnsupported
	}
	return x, nil
}
func checkpointObject(v any, keys ...string) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != len(keys) {
		return nil, false
	}
	for _, k := range keys {
		if _, present := m[k]; !present {
			return nil, false
		}
	}
	return m, true
}
func checkpointArray(v any, min, max int) ([]any, bool) {
	xs, ok := v.([]any)
	return xs, ok && len(xs) >= min && len(xs) <= max
}
func checkpointString(v any) (string, bool)   { s, ok := v.(string); return s, ok }
func checkpointEqual(v any, want string) bool { s, ok := checkpointString(v); return ok && s == want }
func checkpointInt(v any, min, max int64) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, e := n.Int64()
	return i, e == nil && i >= min && i <= max
}
func checkpointCost(v any) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	f, e := n.Float64()
	return e == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 && f <= 1e12
}
func checkpointTokens(v any) bool {
	m, ok := checkpointObject(v, "input", "output", "reasoning", "cache")
	if !ok {
		return false
	}
	cache, ok := checkpointObject(m["cache"], "read", "write")
	if !ok {
		return false
	}
	for _, n := range []any{m["input"], m["output"], m["reasoning"], cache["read"], cache["write"]} {
		if _, ok := checkpointInt(n, 0, 1e12); !ok {
			return false
		}
	}
	return true
}
func checkpointModel(v any, alias string) bool {
	m, ok := checkpointObject(v, "id", "providerID", "variant")
	return ok && checkpointEqual(m["id"], alias) && checkpointEqual(m["providerID"], "delegrove") && checkpointEqual(m["variant"], "default")
}
func checkpointTimes(v any, keys ...string) ([]int64, bool) {
	m, ok := checkpointObject(v, keys...)
	if !ok {
		return nil, false
	}
	out := make([]int64, 0, len(keys))
	for _, k := range keys {
		t, ok := checkpointInt(m[k], 1, math.MaxInt64)
		if !ok {
			return nil, false
		}
		out = append(out, t)
	}
	return out, true
}

// Only the two actual pinned completed local read/write shapes have been
// qualified. Their typed input fields are data, not commands to replay.
func checkpointToolPart(p map[string]any, directory string, assistantTimes []int64, seen map[string]bool, joined *bytes.Buffer) bool {
	if _, ok := checkpointObject(p, "type", "id", "name", "executed", "state", "time"); !ok || p["executed"] != false {
		return false
	}
	name, ok := checkpointString(p["name"])
	if !ok || (name != "read" && name != "write") {
		return false
	}
	id, ok := checkpointString(p["id"])
	if !ok || !nativeToolCallID.MatchString(id) || seen[id] {
		return false
	}
	times, ok := checkpointTimes(p["time"], "created", "ran", "completed")
	if !ok || times[0] < assistantTimes[0] || times[1] < times[0] || times[2] < times[1] || times[2] > assistantTimes[2] {
		return false
	}
	state, ok := checkpointObject(p["state"], "status", "input", "content", "metadata")
	if !ok || !checkpointEqual(state["status"], "completed") {
		return false
	}
	var input map[string]any
	if name == "read" {
		input, ok = checkpointObject(state["input"], "path")
	} else {
		input, ok = checkpointObject(state["input"], "path", "content")
	}
	if !ok {
		return false
	}
	file, ok := checkpointString(input["path"])
	if !ok || !checkpointToolPath(file, directory) {
		return false
	}
	if name == "write" {
		text, ok := checkpointString(input["content"])
		if !ok || !checkpointText(text, TextLimit, true) {
			return false
		}
		joined.WriteString(text)
	}
	metadata, ok := checkpointObject(state["metadata"], "truncated")
	if !ok || metadata["truncated"] != false {
		return false
	}
	content, ok := checkpointArray(state["content"], 1, maxCheckpointParts)
	if !ok {
		return false
	}
	for _, piece := range content {
		part, ok := checkpointObject(piece, "type", "text")
		if !ok || !checkpointEqual(part["type"], "text") {
			return false
		}
		text, ok := checkpointString(part["text"])
		if !ok || !checkpointText(text, TextLimit, false) {
			return false
		}
		joined.WriteString(text)
	}
	seen[id] = true
	return true
}

// A first explicitly qualified subset: successful idle turns, default
// pinned build/model, complete text and completed local read/write tool parts.
// Other tools, provider-executed calls, reasoning, attachments, unknown
// fields, failed/interrupted/active state and truncated output fail closed.
// The native boolean executed is NOT a completion proof (the actual local
// read fixture returns false even after a completed result).
func checkpointNativeShape(v any, x NativeCheckpointExpectation) ([]byte, error) {
	m, ok := checkpointObject(v, "info", "messages")
	if !ok {
		return nil, ErrCheckpointUnsupported
	}
	info, ok := checkpointObject(m["info"], "id", "projectID", "model", "cost", "tokens", "outcome", "time", "title", "location")
	if !ok || !checkpointEqual(info["id"], x.RuntimeID) || !checkpointModel(info["model"], x.ModelAlias) || !checkpointCost(info["cost"]) || !checkpointTokens(info["tokens"]) || !checkpointEqual(info["outcome"], "succeeded") {
		return nil, ErrCheckpointUnsupported
	}
	project, ok := checkpointString(info["projectID"])
	if !ok || !nativeProjectID.MatchString(project) {
		return nil, ErrCheckpointUnsupported
	}
	title, ok := checkpointString(info["title"])
	if !ok || !checkpointText(title, 256, false) {
		return nil, ErrCheckpointUnsupported
	}
	location, ok := checkpointObject(info["location"], "directory")
	if !ok || !checkpointEqual(location["directory"], x.WorkspaceDirectory) {
		return nil, ErrCheckpointUnsupported
	}
	times, ok := checkpointTimes(info["time"], "created", "updated", "idle")
	if !ok || times[1] < times[0] || times[2] < times[0] {
		return nil, ErrCheckpointUnsupported
	}
	messages, ok := checkpointArray(m["messages"], 3, maxCheckpointMessages)
	if !ok {
		return nil, ErrCheckpointUnsupported
	}
	var joined bytes.Buffer // ordered text-only witness also catches split canaries
	fail := func() ([]byte, error) { clear(joined.Bytes()); return nil, ErrCheckpointUnsupported }
	seen := map[string]bool{}
	toolIDs := map[string]bool{}
	promptIndex := 0
	phase := "user"
	lastCreated := times[0]
	for _, item := range messages {
		msg, ok := item.(map[string]any)
		if !ok {
			return fail()
		}
		id, ok := checkpointString(msg["id"])
		if !ok || !nativeMessageID.MatchString(id) || seen[id] {
			return fail()
		}
		seen[id] = true
		kind, ok := checkpointString(msg["type"])
		if !ok {
			return fail()
		}
		switch kind {
		case "user":
			if _, ok = checkpointObject(msg, "id", "type", "time", "text"); !ok || phase != "user" || promptIndex >= len(x.Prompts) || id != x.Prompts[promptIndex].ID || !checkpointEqual(msg["text"], x.Prompts[promptIndex].Text) {
				return fail()
			}
			tm, ok := checkpointTimes(msg["time"], "created")
			if !ok || tm[0] < lastCreated || tm[0] > times[2] {
				return fail()
			}
			lastCreated = tm[0]
			joined.WriteString(x.Prompts[promptIndex].Text)
			promptIndex++
			phase = "assistant"
		case "assistant":
			if _, ok = checkpointObject(msg, "id", "type", "time", "agent", "model", "content", "finish", "rawFinish", "cost", "tokens"); !ok || phase != "assistant" || strings.HasPrefix(id, "msg_dg_") || !checkpointEqual(msg["agent"], "build") || !checkpointModel(msg["model"], x.ModelAlias) || !checkpointCost(msg["cost"]) || !checkpointTokens(msg["tokens"]) {
				return fail()
			}
			tm, ok := checkpointTimes(msg["time"], "created", "streamed", "completed")
			if !ok || tm[0] < lastCreated || tm[1] < tm[0] || tm[2] < tm[1] || tm[2] > times[2] {
				return fail()
			}
			lastCreated = tm[2]
			parts, ok := checkpointArray(msg["content"], 1, maxCheckpointParts)
			if !ok {
				return fail()
			}
			hasTool, hasText := false, false
			for _, part := range parts {
				p, ok := part.(map[string]any)
				if !ok {
					return fail()
				}
				switch {
				case checkpointEqual(p["type"], "text"):
					if _, ok = checkpointObject(p, "type", "text"); !ok {
						return fail()
					}
					s, ok := checkpointString(p["text"])
					if !ok || !checkpointText(s, TextLimit, false) {
						return fail()
					}
					joined.WriteString(s)
					hasText = true
				case checkpointEqual(p["type"], "tool"):
					if !checkpointToolPart(p, x.WorkspaceDirectory, tm, toolIDs, &joined) {
						return fail()
					}
					hasTool = true
				default:
					return fail()
				}
			}
			if hasTool {
				if !checkpointEqual(msg["finish"], "tool-calls") || !checkpointEqual(msg["rawFinish"], "tool_calls") {
					return fail()
				}
			} else {
				if !hasText || !checkpointEqual(msg["finish"], "stop") || !checkpointEqual(msg["rawFinish"], "stop") {
					return fail()
				}
				phase = "idle"
			}
		case "idle":
			if _, ok = checkpointObject(msg, "id", "type", "time", "outcome"); !ok || phase != "idle" || strings.HasPrefix(id, "msg_dg_") || !checkpointEqual(msg["outcome"], "succeeded") {
				return fail()
			}
			tm, ok := checkpointTimes(msg["time"], "created")
			if !ok || tm[0] < lastCreated || tm[0] > times[2] {
				return fail()
			}
			lastCreated = tm[0]
			phase = "user"
		default:
			return fail()
		}
	}
	last, ok := messages[len(messages)-1].(map[string]any)
	if !ok || phase != "user" || promptIndex != len(x.Prompts) || !checkpointEqual(last["id"], x.Anchor) || !checkpointEqual(last["type"], "idle") || lastCreated != times[2] {
		return fail()
	}
	return joined.Bytes(), nil
}

// QualifyNativeCheckpoint returns canonical JSON only for the narrow pinned
// export profile. Compare raw and decoded content against trusted current
// credential canaries and conservative credential shapes; do not silently
// redact context. It is neither an authorization proof nor proof that every
// possible secret representation is absent. Caller must clear plaintext.
func QualifyNativeCheckpoint(raw []byte, x NativeCheckpointExpectation, canaries [][]byte) ([]byte, error) {
	if !x.valid() || len(canaries) == 0 {
		return nil, ErrCheckpointUnsupported
	}
	v, e := checkpointJSON(raw)
	if e != nil {
		return nil, e
	}
	joined, e := checkpointNativeShape(v, x)
	if e != nil {
		return nil, e
	}
	defer clear(joined)
	// The exact decoded strings, including metadata and paths, catch escaped
	// canaries missed by scanning the JSON serialization. Join actual text
	// separately to catch a credential split across completed content parts.
	var stringsBuffer bytes.Buffer
	var collect func(any)
	collect = func(v any) {
		switch q := v.(type) {
		case string:
			stringsBuffer.WriteString(q)
			stringsBuffer.WriteByte('\n')
		case map[string]any:
			keys := make([]string, 0, len(q))
			for k := range q {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				stringsBuffer.WriteString(k)
				stringsBuffer.WriteByte('\n')
				collect(q[k])
			}
		case []any:
			for _, item := range q {
				collect(item)
			}
		}
	}
	collect(v)
	defer clear(stringsBuffer.Bytes())
	for _, data := range [][]byte{raw, stringsBuffer.Bytes(), joined} {
		if len(data) == 0 {
			continue
		}
		safe, changed, e := artifact.SanitizeWorkspaceOutput(data, canaries)
		if e != nil || changed || safe != string(data) {
			return nil, ErrCheckpointSecret
		}
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if e = encoder.Encode(v); e != nil || buf.Len() > NativeCheckpointLimit+1 {
		clear(buf.Bytes())
		return nil, ErrCheckpointUnsupported
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	return out, nil
}
