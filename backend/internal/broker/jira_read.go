package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const jiraIssueOperation = "jira-get-issue"
const jiraResponseLimit = 256 << 10

var (
	jiraKeyPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,15}-[1-9][0-9]{0,11}$`)
	jiraProjectPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,15}$`)
	jiraIDPattern      = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	ErrJiraRateLimited = errors.New("Jira read rate limited")
)

func validJiraProjects(projects map[string]string) bool {
	if len(projects) == 0 || len(projects) > 32 {
		return false
	}
	seen := map[string]bool{}
	for key, id := range projects {
		if !jiraProjectPattern.MatchString(key) || !jiraIDPattern.MatchString(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}
func jiraProject(a approved, key string) (string, string, bool) {
	if a.binding.Provider != "jira-dc" || !jiraKeyPattern.MatchString(key) {
		return "", "", false
	}
	project, _, _ := strings.Cut(key, "-")
	id, ok := a.jiraProjects[project]
	return project, id, ok && jiraIDPattern.MatchString(id)
}
func grantArgumentDigest(argument string) string {
	if argument == "" {
		return ""
	}
	d := sha256.Sum256([]byte("delegrove:jira-issue-key:v1\x00" + argument))
	return hex.EncodeToString(d[:])
}
func grantOperationApproved(a approved, operation, argument string) bool {
	if a.binding.Provider == "jira-dc" {
		_, _, ok := jiraProject(a, argument)
		return operation == jiraIssueOperation && ok
	}
	if a.binding.Provider != "" || argument != "" {
		return false
	}
	_, ok := a.binding.Operations[operation]
	return ok
}

type JiraIssueArgs struct {
	Key string `json:"key"`
}

// DecodeJiraIssueArgs accepts only one exact canonical issue key, not a URL,
// query, JQL, arbitrary field selection or extra tool arguments.
func DecodeJiraIssueArgs(raw []byte) (JiraIssueArgs, error) {
	if len(raw) > 256 {
		return JiraIssueArgs{}, ErrInvalid
	}
	a, e := env.DecodeStrict[JiraIssueArgs](bytes.NewReader(raw))
	if e != nil || !jiraKeyPattern.MatchString(a.Key) {
		return JiraIssueArgs{}, ErrInvalid
	}
	// The strict decoder rejects duplicate/case-variant pairs but Go's field
	// matching is case-insensitive; require exact spelling of the sole key.
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil || len(keys) != 1 || keys["key"] == nil {
		return JiraIssueArgs{}, ErrInvalid
	}
	return a, nil
}

// Jira's native representation has more fields than requested (e.g. self,
// icons and avatars). Strictly inspect the exact selected object fields,
// rejecting duplicate/case-variant keys and trailing JSON. Unknown fields
// can be present but are never used, followed or returned.
func jiraObject(data []byte) (map[string]json.RawMessage, error) {
	if len(data) > jiraResponseLimit || !utf8.Valid(data) {
		return nil, ErrUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(data))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, ErrUnavailable
	}
	out := map[string]json.RawMessage{}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		name, ok := token.(string)
		if e != nil || !ok || len(name) > 128 || seen[strings.ToLower(name)] || len(out) >= 256 {
			return nil, ErrUnavailable
		}
		for _, c := range name {
			if c > 127 || unicode.IsControl(c) {
				return nil, ErrUnavailable
			}
		}
		seen[strings.ToLower(name)] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil {
			return nil, ErrUnavailable
		}
		out[name] = value
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') {
		return nil, ErrUnavailable
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, ErrUnavailable
	}
	return out, nil
}
func jiraText(obj map[string]json.RawMessage, key string, max int, allowEmpty, multiline bool) (string, error) {
	v, ok := obj[key]
	if !ok {
		return "", ErrUnavailable
	}
	if allowEmpty && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
		return "", nil
	}
	var text string
	if json.Unmarshal(v, &text) != nil || len(text) > max || (!allowEmpty && strings.TrimSpace(text) == "") {
		return "", ErrUnavailable
	}
	for _, c := range text {
		if multiline && (c == '\t' || c == '\r' || c == '\n') {
			continue
		}
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf) {
			return "", ErrUnavailable
		}
	}
	return text, nil
}
func jiraGet(ctx context.Context, h *http.Client, a approved, path, secret string) (map[string]json.RawMessage, error) {
	if a.binding.Provider != "jira-dc" || !validSecret(secret) || len(secret) < 16 {
		return nil, ErrDenied
	}
	// Path/query are constructed only by the two native adapter functions.
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, a.binding.Audience+a.binding.JiraContextPath+path, nil)
	if e != nil {
		return nil, ErrUnavailable
	}
	r.Header.Set("Authorization", "Bearer "+secret)
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Cache-Control", "no-store")
	res, e := h.Do(r)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return nil, ErrDenied
	case http.StatusTooManyRequests:
		return nil, ErrJiraRateLimited
	default:
		return nil, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, jiraResponseLimit+1))
	if e != nil || len(raw) > jiraResponseLimit {
		return nil, ErrUnavailable
	}
	return jiraObject(raw)
}
func verifyJiraDCIdentity(ctx context.Context, h *http.Client, a approved, secret string) error {
	obj, e := jiraGet(ctx, h, a, "/rest/api/2/myself", secret)
	if errors.Is(e, ErrJiraRateLimited) {
		return e
	}
	if e != nil {
		return ErrIdentity
	}
	key, e := jiraText(obj, "key", 256, false, false)
	var active bool
	if e != nil || key != a.identity.Subject || json.Unmarshal(obj["active"], &active) != nil || !active || a.identity.Team != "" {
		return ErrIdentity
	}
	return nil
}

// JiraIssue contains bounded inert text only. It is untrusted issue content,
// never an instruction to invoke another tool or follow a URL.
type JiraIssue struct {
	Key         string `json:"key"`
	Project     string `json:"project"`
	Summary     string `json:"summary"`
	Status      string `json:"status"`
	IssueType   string `json:"issueType"`
	Description string `json:"description"`
	Untrusted   bool   `json:"untrusted"`
}

func fetchJiraDCIssue(ctx context.Context, h *http.Client, a approved, key, secret string) (JiraIssue, error) {
	var out JiraIssue
	project, id, ok := jiraProject(a, key)
	if !ok {
		return out, ErrDenied
	}
	fields := url.Values{"fields": {"project,summary,status,issuetype,description"}}
	obj, e := jiraGet(ctx, h, a, "/rest/api/2/issue/"+key+"?"+fields.Encode(), secret)
	if e != nil {
		return out, e
	}
	// Jira may resolve an issue moved to another project or case-variant
	// key without redirect. Never expose the returned different issue.
	returned, e := jiraText(obj, "key", 40, false, false)
	if e != nil || returned != key {
		return out, ErrDenied
	}
	f, e := jiraObject(obj["fields"])
	if e != nil {
		return out, e
	}
	p, e := jiraObject(f["project"])
	if e != nil {
		return out, e
	}
	actualProject, e := jiraText(p, "key", 16, false, false)
	if e != nil || actualProject != project {
		return out, ErrDenied
	}
	actualID, e := jiraText(p, "id", 18, false, false)
	if e != nil || actualID != id {
		return out, ErrDenied
	}
	summary, e := jiraText(f, "summary", 1000, false, false)
	if e != nil {
		return out, e
	}
	description, e := jiraText(f, "description", 16<<10, true, true)
	if e != nil {
		return out, e
	}
	st, e := jiraObject(f["status"])
	if e != nil {
		return out, e
	}
	status, e := jiraText(st, "name", 256, false, false)
	if e != nil {
		return out, e
	}
	it, e := jiraObject(f["issuetype"])
	if e != nil {
		return out, e
	}
	issueType, e := jiraText(it, "name", 256, false, false)
	if e != nil {
		return out, e
	}
	// Even an upstream issue deliberately containing the broker's bearer
	// must not cause it to be projected to the runner. Check common encodings
	// too; this is not a universal detector of arbitrary transformed secrets.
	canaries := []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), base64.RawStdEncoding.EncodeToString([]byte(secret)), base64.URLEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(secret)), hex.EncodeToString([]byte(secret)), strings.ToUpper(hex.EncodeToString([]byte(secret))), url.QueryEscape(secret), url.PathEscape(secret)}
	for _, value := range []string{summary, description, status, issueType} {
		for _, canary := range canaries {
			if strings.Contains(value, canary) {
				return out, ErrDenied
			}
		}
	}
	return JiraIssue{Key: key, Project: project, Summary: summary, Status: status, IssueType: issueType, Description: description, Untrusted: true}, nil
}

// Only the trusted fenced controller may mint a grant after a strict tool
// argument decode. The durable one-use receipt binds the canonical key hash,
// not merely the operation; generic legacy grants cannot invoke this adapter.
func (b *Broker) MintJiraIssue(ctx context.Context, ref ExecutionRef, name string, args JiraIssueArgs) (string, error) {
	if !jiraKeyPattern.MatchString(args.Key) {
		return "", ErrInvalid
	}
	return b.mintScoped(ctx, ref, name, jiraIssueOperation, args.Key)
}
func (b *Broker) UseJiraIssue(ctx context.Context, ref ExecutionRef, token string, args JiraIssueArgs) (JiraIssue, error) {
	return b.useJiraIssue(ctx, ref, token, args, nil)
}

type jiraGrantGuard func(*gorm.DB, model.ConnectionGrant, approved) error

func (b *Broker) useJiraIssue(ctx context.Context, ref ExecutionRef, token string, args JiraIssueArgs, guard jiraGrantGuard) (JiraIssue, error) {
	var empty JiraIssue
	if !jiraKeyPattern.MatchString(args.Key) {
		return empty, ErrInvalid
	}
	digest, e := grantDigest(token)
	if e != nil {
		return empty, e
	}
	var grant model.ConnectionGrant
	var a approved
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	e = b.trustedTx(work, func(tx *gorm.DB) error {
		var e error
		grant, a, e = b.checkScopedGrant(tx, ref, digest, jiraIssueOperation, args.Key, false)
		if e == nil && guard != nil {
			return guard(tx, grant, a)
		}
		return e
	})
	if e != nil {
		return empty, e
	}
	recheck := func() error {
		return b.trustedTx(work, func(tx *gorm.DB) error {
			g, a, e := b.checkScopedGrant(tx, ref, digest, jiraIssueOperation, args.Key, true)
			if e == nil && guard != nil {
				return guard(tx, g, a)
			}
			return e
		})
	}
	if e = recheck(); e != nil {
		return empty, e
	}
	secret, e := b.vault.Read(work, grant.GenerationID)
	if e != nil {
		return empty, ErrUnavailable
	}
	if e = recheck(); e != nil {
		return empty, e
	}
	if e = verifyJiraDCIdentity(work, b.http, a, secret); e != nil {
		return empty, e
	}
	if e = recheck(); e != nil {
		return empty, e
	}
	out, e := fetchJiraDCIssue(work, b.http, a, args.Key, secret)
	if e != nil {
		return empty, e
	}
	if e = recheck(); e != nil {
		return empty, e
	}
	if e = verifyJiraDCIdentity(work, b.http, a, secret); e != nil {
		return empty, e
	}
	if e = recheck(); e != nil {
		return empty, e
	}
	return out, nil
}
