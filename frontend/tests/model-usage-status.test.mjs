import test from "node:test";
import assert from "node:assert/strict";
import { attemptOutcome } from "../src/model-usage-status.ts";

test("gateway throttling, budget and denial give distinct actionable outcomes", () => {
  const cases = [
    ["throttled", "Gateway rate limited", /retry window/],
    ["budget_exceeded", "Gateway budget exhausted", /team budget/],
    ["denied", "Model or connection denied", /approved model/],
    ["cancelled", "Cancelled", /did not switch providers/],
    ["invalid_response", "Invalid gateway response", /request logs/],
    ["unavailable", "Gateway unavailable", /availability/],
  ];
  for (const [state, label, guidance] of cases) {
    const actual = attemptOutcome(state);
    assert.equal(actual.label, label);
    assert.match(actual.guidance, guidance);
  }
  assert.deepEqual(attemptOutcome("completed"), { label: "Completed" });
});

test("unknown outcomes never echo upstream or arbitrary state text", () => {
  assert.deepEqual(attemptOutcome("synthetic private gateway error"), { label: "Unknown outcome" });
});
