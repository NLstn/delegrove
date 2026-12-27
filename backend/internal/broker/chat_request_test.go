package broker

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPinnedChatRequestBoundary(t *testing.T) {
	raw := []byte(`{"model":"small","messages":[{"role":"system","content":"Synthetic prompt"},{"role":"user","content":"Read marker"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_fixture","type":"function","function":{"name":"read","arguments":"{\"path\":\"marker.txt\"}"}}]},{"role":"tool","content":"Synthetic result","tool_call_id":"call_fixture"}],"stream":true,"stream_options":{"include_usage":true},"max_completion_tokens":2000,"tools":[{"type":"function","function":{"name":"read","description":"Read fixture","parameters":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}}]}`)
	p, e := decodeChat(raw)
	if e != nil {
		t.Fatal(e)
	}
	outgoing, e := upstreamChat(p, "gateway-small", "approved-upstream-user")
	if e != nil {
		t.Fatal(e)
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(outgoing, &fields); e != nil || string(fields["model"]) != `"gateway-small"` || string(fields["user"]) != `"approved-upstream-user"` {
		t.Fatal("server routing not derived")
	}
	for _, injected := range []string{`"api_key":"canary"`, `"api_base":"https://evil.example.test"`, `"user":"other-user"`, `"metadata":{"team_id":"other-team"}`, `"fallbacks":["forbidden"]`, `"mock_response":"fake"`, `"extra_headers":{"Authorization":"canary"}`, `"Model":"forbidden"`} {
		malformed := strings.TrimSuffix(string(raw), "}") + "," + injected + "}"
		if _, e = decodeChat([]byte(malformed)); e == nil {
			t.Fatal("unexpected override accepted", injected)
		}
	}
	unsafeSchema := strings.Replace(string(raw), `"type":"object","properties"`, `"$ref":"https://evil.example.test/schema","type":"object","properties"`, 1)
	if _, e = decodeChat([]byte(unsafeSchema)); e == nil {
		t.Fatal("external schema reference accepted")
	}
	if _, e = decodeChat([]byte(`{"model":"small","stream":true,"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://evil.example.test"}}]}]}`)); e == nil {
		t.Fatal("unsupported remote media accepted")
	}
}
