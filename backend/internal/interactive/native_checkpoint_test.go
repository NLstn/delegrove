package interactive

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Synthetic representative of the pinned 2.2 successful read export;
// the runner contract independently exercises the real CLI format.
func checkpointFixture() (NativeCheckpointExpectation, map[string]any, [][]byte) {
	x := NativeCheckpointExpectation{Scope: NativeScope{Scope: Scope{uuid.New(), uuid.New(), uuid.New(), uuid.New(), 3}, Generation: uuid.New()}, CheckpointID: uuid.New(), RuntimeID: "ses_fixture", Anchor: "msg_idle1", ModelAlias: "small", WorkspaceDirectory: "/workspace/source", Prompts: []CheckpointPrompt{{"msg_dg_prompt1", "Please read the marker."}}}
	tokens := func() map[string]any {
		return map[string]any{"input": 0, "output": 0, "reasoning": 0, "cache": map[string]any{"read": 0, "write": 0}}
	}
	model := func() map[string]any {
		return map[string]any{"id": "small", "providerID": "delegrove", "variant": "default"}
	}
	info := map[string]any{"id": x.RuntimeID, "projectID": strings.Repeat("a", 40), "model": model(), "cost": 0, "tokens": tokens(), "outcome": "succeeded", "time": map[string]any{"created": 1, "updated": 19, "idle": 20}, "title": "Synthetic checkpoint", "location": map[string]any{"directory": x.WorkspaceDirectory}}
	user := map[string]any{"id": x.Prompts[0].ID, "time": map[string]any{"created": 2}, "text": x.Prompts[0].Text, "type": "user"}
	tool := map[string]any{"type": "tool", "id": "call_fixture", "name": "read", "executed": false, "state": map[string]any{"status": "completed", "input": map[string]any{"path": x.WorkspaceDirectory + "/marker.txt"}, "content": []any{map[string]any{"type": "text", "text": "Read file marker\n1: synthetic file"}}, "metadata": map[string]any{"truncated": false}}, "time": map[string]any{"created": 4, "ran": 5, "completed": 6}}
	assistantTool := map[string]any{"id": "msg_assist1", "time": map[string]any{"created": 3, "streamed": 4, "completed": 7}, "type": "assistant", "agent": "build", "model": model(), "content": []any{tool}, "finish": "tool-calls", "rawFinish": "tool_calls", "cost": 0, "tokens": tokens()}
	assistantText := map[string]any{"id": "msg_assist2", "time": map[string]any{"created": 8, "streamed": 12, "completed": 19}, "type": "assistant", "agent": "build", "model": model(), "content": []any{map[string]any{"type": "text", "text": "Synthetic read verified"}}, "finish": "stop", "rawFinish": "stop", "cost": 0, "tokens": tokens()}
	idle := map[string]any{"id": x.Anchor, "time": map[string]any{"created": 20}, "type": "idle", "outcome": "succeeded"}
	return x, map[string]any{"info": info, "messages": []any{user, assistantTool, assistantText, idle}}, [][]byte{[]byte("synthetic-canary-1234567")}
}
func cpMap(v any) map[string]any                   { return v.(map[string]any) }
func cpMsg(v map[string]any, n int) map[string]any { return cpMap(v["messages"].([]any)[n]) }
func cpTool(v map[string]any) map[string]any       { return cpMap(cpMsg(v, 1)["content"].([]any)[0]) }
func cpState(v map[string]any) map[string]any      { return cpMap(cpTool(v)["state"]) }
func cpJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

func TestNativeCheckpointQualifiesExactQuietProfile(t *testing.T) {
	x, v, c := checkpointFixture()
	raw := cpJSON(t, v)
	qualified, e := QualifyNativeCheckpoint(raw, x, c)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(qualified)
	if !json.Valid(qualified) || !bytes.Contains(qualified, []byte(x.Prompts[0].Text)) {
		t.Fatal("qualified export lost context")
	}
	again, e := QualifyNativeCheckpoint(qualified, x, c)
	if e != nil || !bytes.Equal(again, qualified) {
		t.Fatal("canonical export not stable", e)
	}
	defer clear(again)
	v["messages"] = []any{cpMsg(v, 0), cpMsg(v, 2), cpMsg(v, 3)}
	if _, e = QualifyNativeCheckpoint(cpJSON(t, v), x, c); e != nil {
		t.Fatal("text-only checkpoint", e)
	}
}

func TestNativeCheckpointQualifiesBoundedLocalWriteOnly(t *testing.T) {
	x, v, c := checkpointFixture()
	tool := cpTool(v)
	tool["name"] = "write"
	input := cpMap(cpState(v)["input"])
	input["content"] = "synthetic new file contents\n"
	if _, e := QualifyNativeCheckpoint(cpJSON(t, v), x, c); e != nil {
		t.Fatal("qualified write shape", e)
	}
	input["content"] = string(c[0])
	if _, e := QualifyNativeCheckpoint(cpJSON(t, v), x, c); !errors.Is(e, ErrCheckpointSecret) {
		t.Fatal("write input credential not rejected", e)
	}
	input["content"] = ""
	if _, e := QualifyNativeCheckpoint(cpJSON(t, v), x, c); e != nil {
		t.Fatal("empty write is valid data", e)
	}
	input["extra"] = "unexpected"
	if _, e := QualifyNativeCheckpoint(cpJSON(t, v), x, c); !errors.Is(e, ErrCheckpointUnsupported) {
		t.Fatal("unqualified write input accepted", e)
	}
}

func TestNativeCheckpointRejectsUnboundIncompleteAndUnsafeContent(t *testing.T) {
	cases := map[string]func(*NativeCheckpointExpectation, map[string]any){
		"foreign native session":  func(x *NativeCheckpointExpectation, v map[string]any) { x.RuntimeID = "ses_other" },
		"foreign anchor":          func(x *NativeCheckpointExpectation, v map[string]any) { x.Anchor = "msg_other" },
		"changed admitted prompt": func(x *NativeCheckpointExpectation, v map[string]any) { cpMsg(v, 0)["text"] = "different" },
		"injected prompt ID":      func(x *NativeCheckpointExpectation, v map[string]any) { cpMsg(v, 0)["id"] = "msg_dg_other" },
		"missing prompt": func(x *NativeCheckpointExpectation, v map[string]any) {
			x.Prompts = append(x.Prompts, CheckpointPrompt{"msg_dg_second", "missing"})
		},
		"unknown field":        func(x *NativeCheckpointExpectation, v map[string]any) { cpMap(v["info"])["credentials"] = "untrusted" },
		"unknown tool":         func(x *NativeCheckpointExpectation, v map[string]any) { cpTool(v)["name"] = "bash" },
		"provider tool":        func(x *NativeCheckpointExpectation, v map[string]any) { cpTool(v)["executed"] = true },
		"nonboolean tool flag": func(x *NativeCheckpointExpectation, v map[string]any) { cpTool(v)["executed"] = map[string]any{} },
		"pending tool":         func(x *NativeCheckpointExpectation, v map[string]any) { cpState(v)["status"] = "running" },
		"truncated result": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpState(v)["metadata"])["truncated"] = true
		},
		"outside workspace": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpState(v)["input"])["path"] = "/workspace/source-other/secret"
		},
		"path traversal": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpState(v)["input"])["path"] = "/workspace/source/../secret"
		},
		"git path": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpState(v)["input"])["path"] = "/workspace/source/.git/config"
		},
		"foreign workspace": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpMap(v["info"])["location"])["directory"] = "/workspace/other"
		},
		"foreign model": func(x *NativeCheckpointExpectation, v map[string]any) { cpMap(cpMsg(v, 1)["model"])["id"] = "large" },
		"foreign provider": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpMsg(v, 1)["model"])["providerID"] = "other"
		},
		"unfinished session":        func(x *NativeCheckpointExpectation, v map[string]any) { cpMap(v["info"])["outcome"] = "running" },
		"missing idle":              func(x *NativeCheckpointExpectation, v map[string]any) { v["messages"] = v["messages"].([]any)[:3] },
		"interrupted idle":          func(x *NativeCheckpointExpectation, v map[string]any) { cpMsg(v, 3)["outcome"] = "interrupted" },
		"duplicate ID":              func(x *NativeCheckpointExpectation, v map[string]any) { cpMsg(v, 2)["id"] = cpMsg(v, 1)["id"] },
		"bad timing":                func(x *NativeCheckpointExpectation, v map[string]any) { cpMap(cpTool(v)["time"])["completed"] = 999 },
		"tool completed before ran": func(x *NativeCheckpointExpectation, v map[string]any) { cpMap(cpTool(v)["time"])["completed"] = 4 },
		"non-finite cost": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(v["info"])["cost"] = json.Number("1e999")
		},
		"unknown assistant part": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpMsg(v, 2)["content"].([]any)[0])["type"] = "reasoning"
		},
		"raw control": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMap(cpMsg(v, 2)["content"].([]any)[0])["text"] = "hidden\x1b"
		},
		"unexpected field case": func(x *NativeCheckpointExpectation, v map[string]any) {
			cpMsg(v, 2)["Content"] = cpMsg(v, 2)["content"]
			delete(cpMsg(v, 2), "content")
		},
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			x, v, c := checkpointFixture()
			m(&x, v)
			if _, e := QualifyNativeCheckpoint(cpJSON(t, v), x, c); !errors.Is(e, ErrCheckpointUnsupported) {
				t.Fatal("unexpected qualification", e)
			}
		})
	}
	x, v, c := checkpointFixture()
	raw := cpJSON(t, v)
	for _, bad := range [][]byte{append([]byte("{\"info\":{},"), raw[1:]...), append(append([]byte(nil), raw...), []byte("{}")...), []byte("{\"info\":\"\\ud800\",\"messages\":[]}"), bytes.Repeat([]byte("x"), NativeCheckpointLimit+1)} {
		if _, e := QualifyNativeCheckpoint(bad, x, c); !errors.Is(e, ErrCheckpointUnsupported) {
			t.Fatal("malformed JSON qualified", e)
		}
	}
	if _, e := QualifyNativeCheckpoint(raw, x, nil); !errors.Is(e, ErrCheckpointUnsupported) {
		t.Fatal("no trusted canaries accepted")
	}
}

func TestNativeCheckpointRejectsRawEscapedEncodedAndSplitCredentialCanaries(t *testing.T) {
	for _, kind := range []string{"raw", "base64", "split", "escaped", "shape"} {
		t.Run(kind, func(t *testing.T) {
			x, v, c := checkpointFixture()
			secret := string(c[0])
			text := cpMap(cpMsg(v, 2)["content"].([]any)[0])
			switch kind {
			case "raw", "escaped":
				text["text"] = secret
			case "base64":
				text["text"] = base64.RawURLEncoding.EncodeToString(c[0])
			case "split":
				cpMsg(v, 2)["content"] = []any{map[string]any{"type": "text", "text": secret[:9]}, map[string]any{"type": "text", "text": secret[9:]}}
			case "shape":
				text["text"] = "Bearer synthetic_token_123456789"
			}
			raw := cpJSON(t, v)
			if kind == "escaped" {
				raw = bytes.ReplaceAll(raw, []byte(secret), []byte("\\u0073"+secret[1:]))
			}
			if _, e := QualifyNativeCheckpoint(raw, x, c); !errors.Is(e, ErrCheckpointSecret) {
				t.Fatal("credential-bearing export not rejected", e)
			}
		})
	}
}
func TestCheckpointStrictJSONNestedLimits(t *testing.T) {
	for _, raw := range [][]byte{[]byte("{\"x\":{\"y\":1,\"y\":2}}"), []byte(strings.Repeat("[", 14) + "0" + strings.Repeat("]", 14)), []byte("{\"x\":\"" + strings.Repeat("a", TextLimit+1) + "\"}"), []byte{0xff}, []byte("{\"x\":\"\\ud800\"}")} {
		if _, e := checkpointJSON(raw); !errors.Is(e, ErrCheckpointUnsupported) {
			t.Fatal("malformed or unsupported bounded JSON accepted", e)
		}
	}
}

func FuzzNativeCheckpointQualification(f *testing.F) {
	x, v, c := checkpointFixture()
	seed, _ := json.Marshal(v)
	f.Add(seed)
	f.Add([]byte("{\"info\":{},\"messages\":[]}"))
	f.Add([]byte{0xff})
	f.Add([]byte("{\"a\":1,\"a\":2}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		qualified, e := QualifyNativeCheckpoint(raw, x, c)
		if e != nil {
			return
		}
		defer clear(qualified)
		if len(qualified) > NativeCheckpointLimit || !json.Valid(qualified) {
			t.Fatal("unbounded or malformed successful qualification")
		}
		again, e := QualifyNativeCheckpoint(qualified, x, c)
		if e != nil || !bytes.Equal(again, qualified) {
			t.Fatal("qualified bytes not stable", e)
		}
		defer clear(again)
	})
}
