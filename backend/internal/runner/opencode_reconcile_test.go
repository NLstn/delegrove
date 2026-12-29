package runner

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestPrivateOpenCodeCompletedSnapshotReconcile(t *testing.T) {
	// Reverse chronological: the newest active turn has no idle marker yet.
	// Two complete turns precede it with a tool-only assistant message.
	snapshot := []openCodeRecentMessage{
		{id: "msg_partial", kind: "incomplete"},
		{id: "msg_user3", kind: "user"},
		{id: "msg_idle2", kind: "idle", outcome: "succeeded"},
		{id: "msg_final2", kind: "assistant", finalText: []string{"second"}},
		{id: "msg_user2", kind: "user"},
		{id: "msg_idle1", kind: "idle", outcome: "succeeded"},
		{id: "msg_final1", kind: "assistant", finalText: []string{"first part ", "second part"}},
		{id: "msg_tool_only", kind: "assistant"},
		{id: "msg_initial", kind: "user"},
	}
	plan, e := planCompletedOpenCodeMessages("msg_initial", snapshot)
	want := openCodeReconcilePlan{anchor: "msg_idle2", messages: []openCodeCompletedMessage{
		{source: "assistant-message:msg_final1", parts: []string{"first part ", "second part"}},
		{source: "assistant-message:msg_final2", parts: []string{"second"}},
	}}
	if e != nil || !reflect.DeepEqual(plan, want) {
		t.Fatalf("completed prefix: %#v %v", plan, e)
	}
	// Simulate lost ACK. Same previous anchor yields exactly the same
	// immutable message IDs and content for journal deduplication.
	retry, e := planCompletedOpenCodeMessages("msg_initial", snapshot)
	if e != nil || !reflect.DeepEqual(retry, want) {
		t.Fatalf("retry plan: %#v %v", retry, e)
	}
	after, e := planCompletedOpenCodeMessages(plan.anchor, snapshot)
	if e != nil || after.anchor != plan.anchor || len(after.messages) != 0 {
		t.Fatal("already acknowledged prefix replayed")
	}
	// Append a terminal idle and completed answer on the newer turn.
	snapshot[0] = openCodeRecentMessage{id: "msg_partial", kind: "assistant", finalText: []string{"third"}}
	snapshot = append([]openCodeRecentMessage{{id: "msg_idle3", kind: "idle", outcome: "interrupted"}}, snapshot...)
	next, e := planCompletedOpenCodeMessages(plan.anchor, snapshot)
	if e != nil || next.anchor != "msg_idle3" || len(next.messages) != 1 || next.messages[0].source != "assistant-message:msg_partial" {
		t.Fatalf("new terminal prefix: %#v %v", next, e)
	}
	// Caller cannot mutate the underlying snapshot via returned parts.
	plan.messages[0].parts[0] = "changed"
	if snapshot[7].finalText[0] != "first part " {
		t.Fatal("snapshot aliased to plan")
	}
}

func TestPrivateOpenCodeCompletedSnapshotGap(t *testing.T) {
	anchor := openCodeRecentMessage{id: "msg_anchor", kind: "user"}
	idle := openCodeRecentMessage{id: "msg_idle", kind: "idle", outcome: "succeeded"}
	for _, tc := range []struct {
		name     string
		snapshot []openCodeRecentMessage
	}{
		{"missing-overlap", []openCodeRecentMessage{idle, {id: "msg_other", kind: "user"}}},
		{"altered-anchor-kind", []openCodeRecentMessage{idle, {id: "msg_anchor", kind: "assistant", finalText: []string{"wrong"}}}},
		{"unknown-inside-complete", []openCodeRecentMessage{idle, {id: "msg_unknown", kind: "unknown"}, anchor}},
		{"incomplete-inside-complete", []openCodeRecentMessage{idle, {id: "msg_partial", kind: "incomplete"}, anchor}},
		{"duplicate-ID", []openCodeRecentMessage{idle, anchor, anchor}},
		{"invalid-ID", []openCodeRecentMessage{idle, {id: "msg_../../bad", kind: "assistant"}, anchor}},
		{"oversize-text", []openCodeRecentMessage{idle, {id: "msg_large", kind: "assistant", finalText: []string{strings.Repeat("x", openCodeTextLimit+1)}}, anchor}},
		{"unsupported-outcome", []openCodeRecentMessage{{id: "msg_idle", kind: "idle", outcome: "unknown"}, anchor}},
		{"oversize-window", make([]openCodeRecentMessage, 33)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, e := planCompletedOpenCodeMessages(anchor.id, tc.snapshot)
			if !errors.Is(e, errOpenCodeHistoryGap) || plan.anchor != "" || len(plan.messages) != 0 {
				t.Fatal("gap not explicit")
			}
		})
	}
	// Lack of a terminal marker while a turn is active does not move the
	// stable anchor or expose text, even if individual blocks are complete.
	plan, e := planCompletedOpenCodeMessages(anchor.id, []openCodeRecentMessage{{id: "msg_active", kind: "assistant", finalText: []string{"not yet terminal"}}, anchor})
	if e != nil || plan.anchor != anchor.id || len(plan.messages) != 0 {
		t.Fatal("active prefix exposed")
	}
}
