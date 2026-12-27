package broker

import (
	"bytes"
	"encoding/json"
	"strings"

	env "github.com/nlstn/delegrove/backend/internal/environment"
)

const chatBodyLimit = 1024 * 1024

// The initial inference adapter supports the pinned OpenCode CLI's text and
// function-call Chat Completions protocol. It does not accept a generic
// passthrough body (LiteLLM supports routing/auth overrides).
type chatRequest struct {
	Model               string          `json:"model"`
	Messages            []chatMessage   `json:"messages"`
	Stream              bool            `json:"stream"`
	StreamOptions       *streamOptions  `json:"stream_options,omitempty"`
	Tools               []chatTool      `json:"tools,omitempty"`
	ToolChoice          json.RawMessage `json:"tool_choice,omitempty"`
	ParallelToolCalls   *bool           `json:"parallel_tool_calls,omitempty"`
	MaxCompletionTokens *int            `json:"max_completion_tokens,omitempty"`
	MaxTokens           *int            `json:"max_tokens,omitempty"`
	Temperature         *float64        `json:"temperature,omitempty"`
	TopP                *float64        `json:"top_p,omitempty"`
}
type streamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}
type chatMessage struct {
	Role       string         `json:"role"`
	Content    *string        `json:"content"`
	ToolCalls  []chatToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
	Name       string         `json:"name,omitempty"`
}
type chatToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}
type chatTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Parameters  json.RawMessage `json:"parameters"`
		Strict      *bool           `json:"strict,omitempty"`
	} `json:"function"`
}

func validToolName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
func validToolChoice(v json.RawMessage) bool {
	if len(v) == 0 {
		return true
	}
	var kind string
	if json.Unmarshal(v, &kind) == nil {
		return kind == "auto" || kind == "none" || kind == "required"
	}
	type choice struct {
		Type     string `json:"type"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	c, e := env.DecodeStrict[choice](bytes.NewReader(v))
	return e == nil && c.Type == "function" && validToolName(c.Function.Name)
}
func schemaSafe(v any, depth int) bool {
	if depth > 64 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			// Avoid external schema resolution; local JSON pointer references only.
			if k == "$ref" || k == "$dynamicRef" || k == "$recursiveRef" {
				if s, ok := y.(string); !ok || !strings.HasPrefix(s, "#") {
					return false
				}
			}
			if !schemaSafe(y, depth+1) {
				return false
			}
		}
	case []any:
		for _, y := range x {
			if !schemaSafe(y, depth+1) {
				return false
			}
		}
	}
	return true
}
func decodeChat(body []byte) (chatRequest, error) {
	if len(body) > chatBodyLimit {
		return chatRequest{}, ErrInvalid
	}
	p, e := env.DecodeStrict[chatRequest](bytes.NewReader(body))
	if e != nil || !namePattern.MatchString(p.Model) || !p.Stream || len(p.Messages) == 0 || len(p.Messages) > 1024 || len(p.Tools) > 128 || !validToolChoice(p.ToolChoice) {
		return chatRequest{}, ErrInvalid
	}
	if p.MaxCompletionTokens != nil && p.MaxTokens != nil {
		return chatRequest{}, ErrInvalid
	}
	for _, limit := range []*int{p.MaxCompletionTokens, p.MaxTokens} {
		if limit != nil && (*limit <= 0 || *limit > 131072) {
			return chatRequest{}, ErrInvalid
		}
	}
	if p.Temperature != nil && (*p.Temperature < 0 || *p.Temperature > 2) || p.TopP != nil && (*p.TopP < 0 || *p.TopP > 1) {
		return chatRequest{}, ErrInvalid
	}
	for _, m := range p.Messages {
		switch m.Role {
		case "system", "developer", "user":
			if m.Content == nil || len(m.ToolCalls) != 0 || m.ToolCallID != "" {
				return chatRequest{}, ErrInvalid
			}
		case "assistant":
			if m.ToolCallID != "" || m.Content == nil && len(m.ToolCalls) == 0 || len(m.ToolCalls) > 128 {
				return chatRequest{}, ErrInvalid
			}
			for _, call := range m.ToolCalls {
				if !validText(call.ID, 200) || call.Type != "function" || !validToolName(call.Function.Name) || len(call.Function.Arguments) > chatBodyLimit {
					return chatRequest{}, ErrInvalid
				}
			}
		case "tool":
			if m.Content == nil || !validText(m.ToolCallID, 200) || len(m.ToolCalls) != 0 {
				return chatRequest{}, ErrInvalid
			}
		default:
			return chatRequest{}, ErrInvalid
		}
		if m.Name != "" && !validToolName(m.Name) {
			return chatRequest{}, ErrInvalid
		}
	}
	for _, tool := range p.Tools {
		if tool.Type != "function" || !validToolName(tool.Function.Name) || len(tool.Function.Description) > 65536 {
			return chatRequest{}, ErrInvalid
		}
		var schema map[string]any
		if json.Unmarshal(tool.Function.Parameters, &schema) != nil || schema == nil || !schemaSafe(schema, 0) {
			return chatRequest{}, ErrInvalid
		}
	}
	return p, nil
}

// The upstream model and user are always derived from trusted broker state.
// No caller-controlled routing, credential, metadata or arbitrary options
// are included in the outgoing JSON.
func upstreamChat(p chatRequest, model, subject string) ([]byte, error) {
	if !validText(model, 200) || !validText(subject, 256) {
		return nil, ErrDenied
	}
	p.Model = model
	data, e := json.Marshal(struct {
		chatRequest
		User string `json:"user"`
	}{p, subject})
	if e != nil {
		return nil, ErrInvalid
	}
	return data, nil
}
