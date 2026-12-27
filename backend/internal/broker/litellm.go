package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	env "github.com/nlstn/delegrove/backend/internal/environment"
)

// v1.115.1 /key/info uses the authenticated virtual key when no query
// parameter is supplied. No master key or raw key in URLs is needed. The
// response can contain the echoed key and unrelated private metadata, so
// never return the body, even on a parse or identity failure.
func verifyLiteLLMKey(ctx context.Context, h *http.Client, a approved, secret string) error {
	if a.binding.Provider != "litellm" {
		return ErrDenied
	}
	res, e := upstream(ctx, h, a, "/key/info", secret)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	data, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(data) > 65536 {
		return ErrIdentity
	}
	doc, e := env.DecodeStrict[map[string]json.RawMessage](bytes.NewReader(data))
	if e != nil {
		return ErrIdentity
	}
	var key string
	if json.Unmarshal(doc["key"], &key) != nil {
		return ErrIdentity
	}
	sum := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare([]byte(key), []byte(secret)) != 1 && subtle.ConstantTimeCompare([]byte(key), []byte(hex.EncodeToString(sum[:]))) != 1 {
		return ErrIdentity
	}
	var info struct {
		UserID  string     `json:"user_id"`
		TeamID  string     `json:"team_id"`
		Status  string     `json:"status"`
		Blocked *bool      `json:"blocked"`
		Expires *time.Time `json:"expires"`
	}
	if json.Unmarshal(doc["info"], &info) != nil || info.UserID != a.identity.Subject || info.TeamID != a.identity.Team || info.Status != "active" || (info.Blocked != nil && *info.Blocked) || (info.Expires != nil && !time.Now().UTC().Before(*info.Expires)) {
		return ErrIdentity
	}
	return nil
}

// Discover only configured aliases the owner's current virtual key actually
// sees. Return no gateway metadata, pricing or upstream deployment secrets.
func liteLLMModels(ctx context.Context, h *http.Client, a approved, secret string) (map[string]string, error) {
	if a.binding.Provider != "litellm" {
		return nil, ErrDenied
	}
	res, e := upstream(ctx, h, a, "/v1/models", secret)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	data, e := io.ReadAll(io.LimitReader(res.Body, 262145))
	if e != nil || len(data) > 262144 {
		return nil, ErrUnavailable
	}
	// Known OpenAI-shaped result; other metadata is intentionally ignored.
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	doc, e := env.DecodeStrict[map[string]json.RawMessage](bytes.NewReader(data))
	if e != nil || json.Unmarshal(doc["data"], &list.Data) != nil || list.Data == nil || len(list.Data) > 4096 {
		return nil, ErrUnavailable
	}
	allowed := map[string]bool{}
	for _, model := range list.Data {
		if !validText(model.ID, 200) {
			return nil, ErrUnavailable
		}
		allowed[model.ID] = true
	}
	out := map[string]string{}
	for alias, target := range a.binding.ModelAliases {
		if allowed[target] {
			out[alias] = target
		}
	}
	return out, nil
}
func verifyLiteLLMConnection(ctx context.Context, h *http.Client, a approved, secret string) error {
	if e := verifyLiteLLMKey(ctx, h, a, secret); e != nil {
		return e
	}
	models, e := liteLLMModels(ctx, h, a, secret)
	if e != nil {
		return e
	}
	if len(models) == 0 {
		return ErrIdentity
	}
	return nil
}
