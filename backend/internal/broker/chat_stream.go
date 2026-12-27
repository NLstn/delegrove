package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sort"
	"strings"

	env "github.com/nlstn/delegrove/backend/internal/environment"
)

type chatChunk struct {
	ID      string        `json:"id"`
	Object  string        `json:"object"`
	Created int64         `json:"created"`
	Model   string        `json:"model"`
	Choices []chunkChoice `json:"choices"`
	Usage   *chunkUsage   `json:"usage,omitempty"`
}
type chunkChoice struct {
	Index        int        `json:"index"`
	Delta        chunkDelta `json:"delta"`
	FinishReason *string    `json:"finish_reason"`
}
type chunkDelta struct {
	Role      string      `json:"role,omitempty"`
	Content   *string     `json:"content,omitempty"`
	ToolCalls []chunkTool `json:"tool_calls,omitempty"`
}
type chunkTool struct {
	Index    int            `json:"index"`
	ID       string         `json:"id,omitempty"`
	Type     string         `json:"type,omitempty"`
	Function *chunkFunction `json:"function,omitempty"`
}
type chunkFunction struct {
	Name      string  `json:"name,omitempty"`
	Arguments *string `json:"arguments,omitempty"`
}
type chunkUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

// Guard each logical text/argument stream, withholding a suffix that matches
// a credential prefix until it can be safely emitted. This catches a full
// credential split across JSON/SSE chunks instead of blindly forwarding
// upstream strings. Unknown metadata/headers are never forwarded.
type textGuard struct {
	secrets []string
	tails   map[int]string // -1 is content; tool indexes >=0
}

func (g *textGuard) contains(s string) bool {
	for _, secret := range g.secrets {
		if secret != "" && strings.Contains(s, secret) {
			return true
		}
	}
	return false
}
func (g *textGuard) append(field int, s string) (string, error) {
	combined := g.tails[field] + s
	if g.contains(combined) {
		return "", ErrUnavailable
	}
	keep := 0
	for _, secret := range g.secrets {
		for n := min(len(secret)-1, len(combined)); n > keep; n-- {
			if strings.HasSuffix(combined, secret[:n]) {
				keep = n
				break
			}
		}
	}
	if keep == 0 {
		delete(g.tails, field)
		return combined, nil
	}
	g.tails[field] = combined[len(combined)-keep:]
	return combined[:len(combined)-keep], nil
}
func (g *textGuard) transform(c *chunkChoice, finished bool) error {
	if c.Index != 0 || c.Delta.Role != "" && c.Delta.Role != "assistant" || len(c.Delta.ToolCalls) > 128 {
		return ErrUnavailable
	}
	if c.Delta.Content != nil {
		out, e := g.append(-1, *c.Delta.Content)
		if e != nil {
			return e
		}
		c.Delta.Content = &out
	}
	seen := map[int]bool{}
	for i := range c.Delta.ToolCalls {
		tool := &c.Delta.ToolCalls[i]
		if tool.Index < 0 || tool.Index >= 128 || seen[tool.Index] || tool.Type != "" && tool.Type != "function" || tool.ID != "" && (!validText(tool.ID, 200) || g.contains(tool.ID)) {
			return ErrUnavailable
		}
		seen[tool.Index] = true
		if fn := tool.Function; fn != nil {
			if fn.Name != "" && (!validToolName(fn.Name) || g.contains(fn.Name)) {
				return ErrUnavailable
			}
			if fn.Arguments != nil {
				out, e := g.append(tool.Index, *fn.Arguments)
				if e != nil {
					return e
				}
				fn.Arguments = &out
			}
		}
	}
	if finished {
		// Flush prefixes only on a valid finish: none is a complete credential.
		if s := g.tails[-1]; s != "" {
			if c.Delta.Content != nil {
				s = *c.Delta.Content + s
			}
			c.Delta.Content = &s
			delete(g.tails, -1)
		}
		indexes := make([]int, 0, len(g.tails))
		for k := range g.tails {
			indexes = append(indexes, k)
		}
		sort.Ints(indexes)
		for _, idx := range indexes {
			s := g.tails[idx]
			found := false
			for i := range c.Delta.ToolCalls {
				t := &c.Delta.ToolCalls[i]
				if t.Index != idx {
					continue
				}
				if t.Function == nil {
					t.Function = &chunkFunction{}
				}
				if t.Function.Arguments != nil {
					s = *t.Function.Arguments + s
				}
				t.Function.Arguments = &s
				found = true
				break
			}
			if !found {
				c.Delta.ToolCalls = append(c.Delta.ToolCalls, chunkTool{Index: idx, Function: &chunkFunction{Arguments: &s}})
			}
			delete(g.tails, idx)
		}
	}
	return nil
}

// streamChat accepts only OpenAI-style SSE chat chunks and normalizes identity
// fields to local values. Never stream raw gateway errors or arbitrary bytes.
func streamChat(ctx context.Context, reader io.Reader, emit func([]byte) error, id, alias string, created int64, secrets ...string) error {
	scanner := bufio.NewScanner(io.LimitReader(reader, 16*1024*1024+1))
	scanner.Buffer(make([]byte, 4096), 256*1024)
	guard := textGuard{secrets: secrets, tails: map[int]string{}}
	finished := false
	events := 0
	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := scanner.Bytes()
		if len(line) == 0 || line[0] == ':' {
			continue
		}
		if !bytes.HasPrefix(line, []byte("data:")) {
			return ErrUnavailable
		}
		raw := bytes.TrimSpace(line[len("data:"):])
		if bytes.Equal(raw, []byte("[DONE]")) {
			if !finished || len(guard.tails) != 0 {
				return ErrUnavailable
			}
			return emit([]byte("data: [DONE]\n\n"))
		}
		events++
		if events > 20000 || guard.contains(string(raw)) {
			return ErrUnavailable
		}
		// Reject ambiguous field names/duplicates before decoding selected fields.
		doc, e := env.DecodeStrict[map[string]json.RawMessage](bytes.NewReader(raw))
		if e != nil {
			return ErrUnavailable
		}
		if _, ok := doc["error"]; ok {
			return ErrUnavailable
		}
		var chunk chatChunk
		if json.Unmarshal(raw, &chunk) != nil || chunk.Object != "chat.completion.chunk" || chunk.Choices == nil || len(chunk.Choices) > 1 {
			return ErrUnavailable
		}
		if chunk.Usage != nil && (chunk.Usage.PromptTokens < 0 || chunk.Usage.CompletionTokens < 0 || chunk.Usage.TotalTokens < 0) {
			return ErrUnavailable
		}
		chunk.ID = id
		chunk.Model = alias
		chunk.Created = created
		if len(chunk.Choices) == 1 {
			if finished {
				return ErrUnavailable
			}
			c := &chunk.Choices[0]
			if c.FinishReason != nil {
				switch *c.FinishReason {
				case "stop", "tool_calls", "length", "content_filter":
					finished = true
				default:
					return ErrUnavailable
				}
			}
			if e = guard.transform(c, finished); e != nil {
				return e
			}
		} else if chunk.Usage == nil {
			return ErrUnavailable
		}
		payload, e := json.Marshal(chunk)
		if e != nil || guard.contains(string(payload)) {
			return ErrUnavailable
		}
		if e = emit(append(append([]byte("data: "), payload...), []byte("\n\n")...)); e != nil {
			return e
		}
	}
	if e := scanner.Err(); e != nil {
		return ErrUnavailable
	}
	// An abruptly closed stream is not a successful completion.
	return ErrUnavailable
}
