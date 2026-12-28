package artifact

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maximumTestOutput = 1 << 20
const redactionMarker = "[REDACTED]"

// Catch commonly shaped tokens in addition to the known credential
// canaries. This is intentionally conservative and is not a universal secret
// detector; the sandbox must not receive reusable credentials in the first
// place. Patch export fails rather than silently breaking exact applicability.
var credentialPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:gh[pousr]_[a-z0-9_]{8,}|github_pat_[a-z0-9_]{8,}|sk-[a-z0-9_-]{16,}|xox[baprs]-[a-z0-9_-]{8,})`),
	regexp.MustCompile(`(?i)bearer[ \t]+[a-z0-9._~+/-]{12,}={0,2}`),
	regexp.MustCompile(`-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----`),
}

func looksLikeCredential(data []byte) bool {
	for _, p := range credentialPatterns {
		if p.Match(data) {
			return true
		}
	}
	return false
}

// Derive bounded common representations for known secrets; never include
// any of them in a response or report. Original raw canaries are also passed
// to the snapshot/patch collector. Encodings beyond this list are not proof
// of absence, hence the fail-closed runner isolation requirement.
func representations(canaries [][]byte) [][]byte {
	seen := map[string]bool{}
	out := [][]byte{}
	for _, c := range canaries {
		for _, x := range []string{string(c), base64.StdEncoding.EncodeToString(c), base64.RawStdEncoding.EncodeToString(c), base64.URLEncoding.EncodeToString(c), base64.RawURLEncoding.EncodeToString(c), hex.EncodeToString(c), strings.ToUpper(hex.EncodeToString(c)), url.QueryEscape(string(c)), url.PathEscape(string(c))} {
			if len(x) >= 8 && !seen[x] {
				seen[x] = true
				out = append(out, []byte(x))
			}
		}
	}
	return out
}

// Merged matching intervals avoid leaking suffixes of overlapping
// known values. A private-key marker or a residual token shape causes the
// entire log to be withheld, since key bodies may span lines.
func redactTestOutput(raw []byte, canaries [][]byte) (string, bool, error) {
	if len(raw) > maximumTestOutput || !canariesValid(canaries) {
		return "", false, ErrLimit
	}
	reps := representations(canaries)
	clean := func(data []byte) ([]byte, bool) {
		// Record a union of overlapping matches, rather than sequential
		// replacements that can leave pieces of a longer overlapping token.
		type interval struct{ start, end int }
		matches := make([]interval, 0)
		for _, needle := range reps {
			for at := 0; at < len(data); {
				i := bytes.Index(data[at:], needle)
				if i < 0 {
					break
				}
				pos := at + i
				matches = append(matches, interval{pos, pos + len(needle)})
				if len(matches) > 65536 {
					return []byte("[Test output withheld because it may contain a credential.]"), true
				}
				at = pos + 1
			}
		}
		if len(matches) == 0 {
			return data, false
		}
		sort.Slice(matches, func(i, j int) bool { return matches[i].start < matches[j].start })
		out := make([]byte, 0, len(data))
		cursor := 0
		for i := 0; i < len(matches); {
			start, end := matches[i].start, matches[i].end
			i++
			for i < len(matches) && matches[i].start <= end {
				if matches[i].end > end {
					end = matches[i].end
				}
				i++
			}
			out = append(out, data[cursor:start]...)
			out = append(out, redactionMarker...)
			cursor = end
		}
		out = append(out, data[cursor:]...)
		return out, true
	}
	data, redacted := clean(raw)
	// Render as inert UTF-8 plain text; remove C0/C1 and format controls
	// (ESC, backspace, bidi overrides, zero-width characters). Normalize
	// CRLF to newline; never interpret terminal sequences.
	text := strings.ToValidUTF8(string(data), "\uFFFD")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r == '\r' {
			return '\n'
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, text)
	again, more := clean([]byte(text))
	redacted = redacted || more || !bytes.Equal(again, raw)
	if looksLikeCredential(again) || containsCanary(again, reps) {
		return "[Test output withheld because it may contain a credential.]", true, nil
	}
	if len(again) > maximumTestOutput || !utf8.Valid(again) {
		return "", false, ErrLimit
	}
	return string(again), redacted, nil
}

func checkArtifactSecretMaterial(ctx context.Context, base, result Snapshot, patch Patch, canaries [][]byte) error {
	reps := representations(canaries)
	changed := make(map[string]bool, len(patch.Changes))
	for _, c := range patch.Changes {
		changed[c.Path] = true
	}
	for _, s := range []Snapshot{base, result} {
		for path, obj := range s.files {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if containsCanary([]byte(path), reps) || containsCanary(obj.data, reps) {
				return ErrSecret
			}
			// Generic patterns are intentionally conservative on changed
			// files, including binary patches, but must not block unrelated
			// changes in repositories containing unchanged test fixtures.
			if changed[path] && (looksLikeCredential([]byte(path)) || looksLikeCredential(obj.data)) {
				return ErrSecret
			}
		}
	}
	if containsCanary(patch.Data, reps) || looksLikeCredential(patch.Data) {
		return ErrSecret
	}
	return nil
}
