package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

var errUsageRateLimited = errors.New("gateway usage lookup rate limited")
var errUsageAmbiguous = errors.New("gateway usage attribution is missing or ambiguous")
var errUsageBudget = errors.New("gateway budget prevents usage lookup")

type usageRateLimitError struct{ after time.Duration }

func (e usageRateLimitError) Error() string { return errUsageRateLimited.Error() }
func (e usageRateLimitError) Unwrap() error { return errUsageRateLimited }
func usageRetryAfter(value string) time.Duration {
	if value == "" {
		return 0
	}
	if n, e := strconv.ParseInt(value, 10, 64); e == nil {
		if n <= 0 {
			return 0
		}
		if n > 30*24*3600 {
			return 31 * 24 * time.Hour
		}
		return time.Duration(n) * time.Second
	}
	if at, e := http.ParseTime(value); e == nil {
		d := time.Until(at)
		if d > 30*24*time.Hour {
			return 31 * 24 * time.Hour
		}
		if d > 0 {
			return d
		}
	}
	return 0
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// usageExpectation is trusted receipt data, never a browser request or an
// arbitrary model log ID. The private persisted receipt binds the exact
// connection generation, key digest and gateway identity at dispatch.
// The reconciler also checks current local authorization before each request.
type usageExpectation struct {
	CallID, ExecutionID, SessionID, TeamID                  uuid.UUID
	KeyDigest, GatewayUser, GatewayTeam, ModelAlias, Target string
	StartedAt, FinishedAt                                   time.Time
}
type usageObservation struct {
	Known                                       bool
	ModelAlias                                  string
	SpendUSD                                    string
	PromptTokens, CompletionTokens, TotalTokens int64
	ObservedAt                                  time.Time
}

func digestKey(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}
func (x usageExpectation) valid(a approved, secret string) bool {
	if x.CallID == uuid.Nil || x.ExecutionID == uuid.Nil || x.SessionID == uuid.Nil || x.TeamID == uuid.Nil || !digestPattern.MatchString(x.KeyDigest) || !validSecret(secret) || subtle.ConstantTimeCompare([]byte(digestKey(secret)), []byte(x.KeyDigest)) != 1 || a.binding.Provider != "litellm" || a.identity.Subject != x.GatewayUser || a.identity.Team != x.GatewayTeam || !validText(x.GatewayUser, 256) || !validText(x.GatewayTeam, 256) || !validText(x.Target, 200) || a.binding.ModelAliases[x.ModelAlias] != x.Target || x.StartedAt.IsZero() || x.FinishedAt.Before(x.StartedAt) || x.FinishedAt.Sub(x.StartedAt) > 10*time.Minute {
		return false
	}
	return true
}
func usagePath(x usageExpectation) string {
	q := url.Values{"request_id": {x.CallID.String()}, "api_key": {x.KeyDigest}, "start_date": {x.StartedAt.UTC().Add(-2 * time.Minute).Format("2006-01-02 15:04:05")}, "end_date": {x.FinishedAt.UTC().Add(2 * time.Minute).Format("2006-01-02 15:04:05")}, "page": {"1"}, "page_size": {"2"}, "group_by_session": {"false"}}
	return "/spend/logs/v2?" + q.Encode()
}

// readLiteLLMUsage uses the verified key itself, not a master key, and an
// exact hashed-key/call-ID/date query. A missing row is unknown, never zero
// spend; duplicates/conflicting identities fail closed. All gateway response
// fields except validated typed spend/usage are discarded. No retries here.
func readLiteLLMUsage(ctx context.Context, h *http.Client, a approved, secret string, x usageExpectation) (usageObservation, error) {
	return readLiteLLMUsageChecked(ctx, h, a, secret, x, nil)
}

func readLiteLLMUsageChecked(ctx context.Context, h *http.Client, a approved, secret string, x usageExpectation, recheck func(context.Context) error) (usageObservation, error) {
	unknown := usageObservation{ModelAlias: x.ModelAlias}
	guard := func() error {
		if recheck != nil {
			return recheck(ctx)
		}
		return nil
	}
	if h == nil || h.Transport == nil || !x.valid(a, secret) {
		return unknown, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	client := &http.Client{Transport: h.Transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if e := guard(); e != nil {
		return unknown, e
	}
	if e := verifyLiteLLMKey(ctx, client, a, secret); e != nil {
		return unknown, e
	}
	if e := guard(); e != nil {
		return unknown, e
	}
	req, e := http.NewRequestWithContext(ctx, "GET", a.binding.Audience+usagePath(x), nil)
	if e != nil {
		return unknown, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	res, e := client.Do(req)
	if e != nil {
		return unknown, ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 429:
		return unknown, usageRateLimitError{after: usageRetryAfter(res.Header.Get("Retry-After"))}
	case 403:
		if res.Header.Get("Retry-After") != "" || res.Header.Get("X-RateLimit-Remaining") == "0" {
			return unknown, usageRateLimitError{after: usageRetryAfter(res.Header.Get("Retry-After"))}
		}
		return unknown, ErrDenied
	case 401:
		return unknown, ErrDenied
	case 402:
		return unknown, errUsageBudget
	case 200:
	default:
		return unknown, ErrUnavailable
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 262145))
	if e != nil || len(data) > 262144 {
		return unknown, ErrUnavailable
	}
	parsed, e := parseLiteLLMUsage(data, x)
	if e != nil {
		return unknown, e
	}
	// The caller must additionally recheck local membership/connection revision
	// before a vault read, before dispatch and after response. Upstream key
	// identity is checked again to fail closed on mid-request key revocation.
	if e = guard(); e != nil {
		return unknown, e
	}
	if e = verifyLiteLLMKey(ctx, client, a, secret); e != nil {
		return unknown, e
	}
	if e = guard(); e != nil {
		return unknown, e
	}
	if parsed.Known {
		parsed.ObservedAt = time.Now().UTC()
	}
	return parsed, nil
}

type usageLogRow struct {
	RequestID  string          `json:"request_id"`
	CallID     string          `json:"litellm_call_id"`
	KeyDigest  string          `json:"api_key"`
	User       string          `json:"user"`
	Team       string          `json:"team_id"`
	ModelGroup string          `json:"model_group"`
	Start      string          `json:"startTime"`
	End        string          `json:"endTime"`
	Spend      json.RawMessage `json:"spend"`
	Prompt     *int64          `json:"prompt_tokens"`
	Completion *int64          `json:"completion_tokens"`
	Total      *int64          `json:"total_tokens"`
	Meta       struct {
		CallID string `json:"litellm_call_id"`
		User   string `json:"user_api_key_user_id"`
		Team   string `json:"user_api_key_team_id"`
		Stamp  struct {
			Execution string `json:"delegrove_execution"`
			Session   string `json:"delegrove_session"`
			Team      string `json:"delegrove_team"`
		} `json:"spend_logs_metadata"`
	} `json:"metadata"`
}

func parseLiteLLMUsage(data []byte, x usageExpectation) (usageObservation, error) {
	unknown := usageObservation{ModelAlias: x.ModelAlias}
	_, e := env.DecodeStrict[map[string]json.RawMessage](bytes.NewReader(data))
	if e != nil {
		return unknown, ErrUnavailable
	}
	var page struct {
		Data       []usageLogRow `json:"data"`
		Total      *int          `json:"total"`
		Page       int           `json:"page"`
		PageSize   int           `json:"page_size"`
		TotalPages *int          `json:"total_pages"`
		Capped     *bool         `json:"total_is_capped"`
	}
	// DecodeStrict validated the entire JSON object, including duplicates. The
	// typed pass keeps only the specific safe fields; extra gateway metadata
	// (prompts, headers, raw traces, provider details) never leaves this function.
	if json.Unmarshal(data, &page) != nil || page.Data == nil || page.Total == nil || page.TotalPages == nil || page.Capped == nil || *page.Capped || page.Page != 1 || page.PageSize != 2 {
		return unknown, fmt.Errorf("%w: page contract", errUsageAmbiguous)
	}
	if *page.Total == 0 && *page.TotalPages == 0 && len(page.Data) == 0 {
		return unknown, nil
	}
	if *page.Total != 1 || *page.TotalPages != 1 || len(page.Data) != 1 {
		return unknown, fmt.Errorf("%w: cardinality", errUsageAmbiguous)
	}
	row := page.Data[0]
	stamp := row.Meta.Stamp
	// The gateway's request_id may be the provider response ID rather than the
	// call ID. Use the actual litellm_call_id, plus exact key and both owner/team
	// columns and metadata, not request_id or execution metadata alone.
	if !validText(row.RequestID, 512) || row.Meta.CallID != x.CallID.String() || (row.CallID != "" && row.CallID != x.CallID.String()) {
		return unknown, fmt.Errorf("%w: call identity", errUsageAmbiguous)
	}
	if row.KeyDigest != x.KeyDigest || row.User != x.GatewayUser || row.Team != x.GatewayTeam || row.Meta.User != x.GatewayUser || row.Meta.Team != x.GatewayTeam {
		return unknown, fmt.Errorf("%w: key owner identity", errUsageAmbiguous)
	}
	if row.ModelGroup != x.Target {
		return unknown, fmt.Errorf("%w: model identity", errUsageAmbiguous)
	}
	if stamp.Execution != x.ExecutionID.String() || stamp.Session != x.SessionID.String() || stamp.Team != x.TeamID.String() {
		return unknown, fmt.Errorf("%w: execution identity", errUsageAmbiguous)
	}
	start, e := usageTime(row.Start)
	if e != nil {
		return unknown, fmt.Errorf("%w: start time", errUsageAmbiguous)
	}
	end, e := usageTime(row.End)
	if e != nil || end.Before(start) || start.Before(x.StartedAt.Add(-2*time.Minute)) || end.After(x.FinishedAt.Add(2*time.Minute)) {
		return unknown, fmt.Errorf("%w: time window", errUsageAmbiguous)
	}
	if !validTokens(row.Prompt) || !validTokens(row.Completion) || !validTokens(row.Total) {
		return unknown, fmt.Errorf("%w: token counters", errUsageAmbiguous)
	}
	spend, e := usageSpend(row.Spend)
	if e != nil {
		return unknown, e
	}
	return usageObservation{Known: true, ModelAlias: x.ModelAlias, SpendUSD: spend, PromptTokens: *row.Prompt, CompletionTokens: *row.Completion, TotalTokens: *row.Total}, nil
}
func validTokens(n *int64) bool { return n != nil && *n >= 0 && *n <= 1<<40 }
func usageTime(s string) (time.Time, error) {
	if len(s) > 64 {
		return time.Time{}, errUsageAmbiguous
	}
	if x, e := time.Parse(time.RFC3339Nano, s); e == nil {
		return x, nil
	}
	// LiteLLM's Postgres raw timestamp column is UTC even when the JSON
	// serialiser emits no explicit zone; do not use the server's local TZ.
	return time.Parse("2006-01-02T15:04:05.999999999", s)
}
func usageSpend(raw json.RawMessage) (string, error) {
	s := string(raw)
	if _, ok := model.ParseReportedUSD(s); !ok {
		return "", errUsageAmbiguous
	}
	return s, nil
}
