// Display only known broker outcome codes. Gateway bodies are never
// surfaced to the browser, and a historical retry receipt is not a new job.
export function attemptOutcome(state: string): { label: string; guidance?: string } {
  switch (state) {
    case "completed": return { label: "Completed" };
    case "throttled": return {
      label: "Gateway rate limited",
      guidance: "Wait for the gateway retry window before starting another run.",
    };
    case "budget_exceeded": return {
      label: "Gateway budget exhausted",
      guidance: "Check the upstream key or team budget with your gateway administrator.",
    };
    case "denied": return {
      label: "Model or connection denied",
      guidance: "Check the approved model, team access and connected key.",
    };
    case "cancelled": return {
      label: "Cancelled",
      guidance: "The broker stopped the request; it did not switch providers.",
    };
    case "invalid_response": return {
      label: "Invalid gateway response",
      guidance: "Ask the gateway administrator to inspect its request logs.",
    };
    case "unavailable": return {
      label: "Gateway unavailable",
      guidance: "Check the gateway connection and availability before retrying.",
    };
    default: return { label: "Unknown outcome" };
  }
}
