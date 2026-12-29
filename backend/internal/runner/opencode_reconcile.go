package runner

import (
	"errors"
	"unicode/utf8"
)

var errOpenCodeHistoryGap = errors.New("private OpenCode completed history cannot be reconciled")

// A completed message identity is stable across source event disconnects and
// snapshots. A text.ended event alone has neither whole-message boundaries
// nor a proven durable replay cursor; never persist its individual block.
type openCodeCompletedMessage struct {
	source string
	parts  []string
}

// A plan is deliberately side-effect free. The trusted outbound bridge must
// send each complete message through the independently authenticated,
// encrypted and deduplicated journal, then durably acknowledge the anchor.
// If any send fails, retry from the OLD anchor; no gaps are hidden by moving
// an in-memory cursor. These are private runtime-local identities, not SSE
// IDs, browser permission IDs or proof of workload outcome.
type openCodeReconcilePlan struct {
	anchor   string
	messages []openCodeCompletedMessage
}

// planCompletedOpenCodeMessages takes a known previous stable message ID
// (initially the trusted admitted prompt ID, thereafter the last acknowledged
// terminal idle message) and the bounded reverse-chronological snapshot.
// The pinned runtime returns opaque next/previous cursors even when fewer
// than the requested 32 rows exist. Never infer historical completeness
// from the page length or those cursor values. Require actual overlap.
func planCompletedOpenCodeMessages(anchor string, snapshot []openCodeRecentMessage) (openCodeReconcilePlan, error) {
	if !validOpenCodeID(anchor, "msg_") || len(snapshot) > 32 {
		return openCodeReconcilePlan{}, errOpenCodeHistoryGap
	}
	seen := make(map[string]bool, len(snapshot))
	at := -1
	for i, msg := range snapshot {
		if !validOpenCodeID(msg.id, "msg_") || seen[msg.id] {
			return openCodeReconcilePlan{}, errOpenCodeHistoryGap
		}
		seen[msg.id] = true
		if msg.id == anchor {
			at = i
		}
	}
	if at < 0 {
		return openCodeReconcilePlan{}, errOpenCodeHistoryGap
	}
	known := snapshot[at]
	if len(known.finalText) != 0 || !((known.kind == "user" && known.outcome == "") ||
		(known.kind == "idle" && (known.outcome == "succeeded" || known.outcome == "failed" || known.outcome == "interrupted"))) {
		return openCodeReconcilePlan{}, errOpenCodeHistoryGap
	}
	// The newest active turn can be newer than the most recent idle entry.
	// Keep it out of the committed prefix; never retain its partial text.
	terminal := -1
	for i := 0; i < at; i++ {
		if snapshot[i].kind == "idle" {
			terminal = i
			break
		}
	}
	plan := openCodeReconcilePlan{anchor: anchor}
	if terminal < 0 {
		return plan, nil
	}
	for i := at - 1; i >= terminal; i-- {
		msg := snapshot[i]
		switch msg.kind {
		case "user":
			// The app already owns its submitted prompt. Do not copy
			// raw user text from the source snapshot.
			if len(msg.finalText) != 0 || msg.outcome != "" {
				return openCodeReconcilePlan{}, errOpenCodeHistoryGap
			}
		case "assistant":
			if msg.outcome != "" || len(msg.finalText) > 128 {
				return openCodeReconcilePlan{}, errOpenCodeHistoryGap
			}
			size := 0
			for _, p := range msg.finalText {
				if !utf8.ValidString(p) || len(p) > openCodeTextLimit-size {
					return openCodeReconcilePlan{}, errOpenCodeHistoryGap
				}
				size += len(p)
			}
			if size != 0 {
				plan.messages = append(plan.messages, openCodeCompletedMessage{source: "assistant-message:" + msg.id, parts: append([]string(nil), msg.finalText...)})
			}
		case "idle":
			if len(msg.finalText) != 0 || (msg.outcome != "succeeded" && msg.outcome != "failed" && msg.outcome != "interrupted") {
				return openCodeReconcilePlan{}, errOpenCodeHistoryGap
			}
		default:
			// A referenced unknown/incomplete message inside the supposedly
			// complete prefix cannot be skipped. A newer active partial
			// message remains outside that prefix, to be reconciled later.
			return openCodeReconcilePlan{}, errOpenCodeHistoryGap
		}
	}
	plan.anchor = snapshot[terminal].id
	return plan, nil
}
