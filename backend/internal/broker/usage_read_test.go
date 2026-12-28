package broker

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func syntheticUsageExpectation() usageExpectation {
	now := time.Now().UTC()
	return usageExpectation{CallID: uuid.New(), ExecutionID: uuid.New(), SessionID: uuid.New(), TeamID: uuid.New(), KeyDigest: digestKey(aliceKey), GatewayUser: "alice-upstream", GatewayTeam: "alpha", ModelAlias: "small", Target: "gateway-small", StartedAt: now.Add(-time.Second), FinishedAt: now}
}
func syntheticUsageRow(x usageExpectation) map[string]any {
	return map[string]any{"request_id": "synthetic-provider-id", "litellm_call_id": x.CallID.String(), "api_key": x.KeyDigest, "user": x.GatewayUser, "team_id": x.GatewayTeam, "model_group": x.Target, "startTime": x.StartedAt.Format(time.RFC3339Nano), "endTime": x.FinishedAt.Format(time.RFC3339Nano), "spend": json.Number("0.00000123"), "prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20, "metadata": map[string]any{"litellm_call_id": x.CallID.String(), "user_api_key_user_id": x.GatewayUser, "user_api_key_team_id": x.GatewayTeam, "spend_logs_metadata": map[string]string{"delegrove_execution": x.ExecutionID.String(), "delegrove_session": x.SessionID.String(), "delegrove_team": x.TeamID.String()}, "prompt": "discard synthetic canary"}, "response": "never returned"}
}
func usageEnvelope(rows []map[string]any) []byte {
	pages := 0
	if len(rows) > 0 {
		pages = 1
	}
	result, _ := json.Marshal(map[string]any{"data": rows, "total": len(rows), "page": 1, "page_size": 2, "total_pages": pages, "total_is_capped": false})
	return result
}
func TestLiteLLMUsageTypedAttribution(t *testing.T) {
	x := syntheticUsageExpectation()
	row := syntheticUsageRow(x)
	v, e := parseLiteLLMUsage(usageEnvelope([]map[string]any{row}), x)
	if e != nil || !v.Known || v.SpendUSD != "0.00000123" || v.PromptTokens != 12 || v.CompletionTokens != 8 || v.TotalTokens != 20 || v.ModelAlias != "small" {
		t.Fatal("wrong usage observation", e, v)
	}
	row["spend"] = json.Number("0")
	v, e = parseLiteLLMUsage(usageEnvelope([]map[string]any{row}), x)
	if e != nil || !v.Known || v.SpendUSD != "0" {
		t.Fatal("observed zero not represented")
	}
	v, e = parseLiteLLMUsage(usageEnvelope([]map[string]any{}), x)
	if e != nil || v.Known || v.SpendUSD != "" {
		t.Fatal("missing data represented as zero", e)
	}
	if _, e = parseLiteLLMUsage(usageEnvelope([]map[string]any{row, row}), x); !errors.Is(e, errUsageAmbiguous) {
		t.Fatal("duplicate call records summed")
	}
	for name, change := range map[string]func(map[string]any){
		"foreign key": func(r map[string]any) { r["api_key"] = digestKey(bobKey) }, "foreign user": func(r map[string]any) { r["user"] = "bob-upstream" }, "wrong team": func(r map[string]any) { r["team_id"] = "beta" }, "wrong model": func(r map[string]any) { r["model_group"] = "forbidden" }, "forged call column": func(r map[string]any) { r["litellm_call_id"] = uuid.NewString() }, "wrong execution": func(r map[string]any) {
			r["metadata"].(map[string]any)["spend_logs_metadata"].(map[string]string)["delegrove_execution"] = uuid.NewString()
		}, "wrong key user metadata": func(r map[string]any) { r["metadata"].(map[string]any)["user_api_key_user_id"] = "other" }, "no call metadata": func(r map[string]any) { delete(r["metadata"].(map[string]any), "litellm_call_id") }, "missing tokens": func(r map[string]any) { delete(r, "total_tokens") }, "negative spend": func(r map[string]any) { r["spend"] = json.Number("-0.1") }, "quoted spend": func(r map[string]any) { r["spend"] = "0.1" }, "negative token": func(r map[string]any) { r["prompt_tokens"] = -1 }, "wrong time": func(r map[string]any) { r["startTime"] = x.StartedAt.Add(-time.Hour).Format(time.RFC3339Nano) },
	} {
		t.Run(name, func(t *testing.T) {
			r := syntheticUsageRow(x)
			change(r)
			if v, e := parseLiteLLMUsage(usageEnvelope([]map[string]any{r}), x); !errors.Is(e, errUsageAmbiguous) || v.Known {
				t.Fatal("unsafe usage accepted", e)
			}
		})
	}
}
func TestLiteLLMUsageReadsOwnKeyOnly(t *testing.T) {
	x := syntheticUsageExpectation()
	var lookups, identityCalls atomic.Int64
	mode := atomic.Int64{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+aliceKey || r.Method != "GET" {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/key/info":
			identityCalls.Add(1)
			user := x.GatewayUser
			if mode.Load() == 2 && lookups.Load() > 0 {
				user = "other"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"key": x.KeyDigest, "info": map[string]any{"user_id": user, "team_id": x.GatewayTeam, "status": "active", "blocked": false}})
		case "/spend/logs/v2":
			lookups.Add(1)
			if r.URL.Query().Get("api_key") != x.KeyDigest || r.URL.Query().Get("request_id") != x.CallID.String() || r.URL.Query().Get("page_size") != "2" || strings.Contains(r.URL.RawQuery, aliceKey) {
				w.WriteHeader(403)
				return
			}
			if mode.Load() == 1 {
				w.WriteHeader(429)
				return
			}
			if mode.Load() == 3 {
				w.WriteHeader(403)
				return
			}
			_, _ = w.Write(usageEnvelope([]map[string]any{syntheticUsageRow(x)}))
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	a := approved{binding: Binding{Provider: "litellm", Audience: server.URL, ModelAliases: map[string]string{"small": "gateway-small"}}, identity: Identity{Subject: x.GatewayUser, Team: x.GatewayTeam}}
	v, e := readLiteLLMUsage(t.Context(), server.Client(), a, aliceKey, x)
	if e != nil || !v.Known || v.ObservedAt.IsZero() || identityCalls.Load() != 2 || lookups.Load() != 1 {
		t.Fatal("scope/date/query or freshness wrong", e)
	}
	if _, e = readLiteLLMUsage(t.Context(), server.Client(), a, bobKey, x); !errors.Is(e, ErrDenied) || lookups.Load() != 1 {
		t.Fatal("foreign key reached upstream")
	}
	mode.Store(1)
	if _, e = readLiteLLMUsage(t.Context(), server.Client(), a, aliceKey, x); !errors.Is(e, errUsageRateLimited) {
		t.Fatal("throttle indistinguishable", e)
	}
	mode.Store(3)
	if _, e = readLiteLLMUsage(t.Context(), server.Client(), a, aliceKey, x); !errors.Is(e, ErrDenied) {
		t.Fatal("denial indistinguishable", e)
	}
	mode.Store(2)
	lookups.Store(0)
	if v, e = readLiteLLMUsage(t.Context(), server.Client(), a, aliceKey, x); e == nil || v.Known {
		t.Fatal("revoked upstream identity yielded usage")
	}
}
