import { useEffect, useState } from "react";
import { modelUsage, type ModelUsageSummary, type ModelUsageView } from "./api";
import { attemptOutcome } from "./model-usage-status";

const usd = (value: string | null) => value == null ? "Unknown" : `USD ${value}`;
const tokens = (value: number | string | null) => {
  if (value == null) return "Unknown";
  // Aggregate counters are strings to retain exact values beyond the JS safe
  // integer range. Never coerce exact gateway spend to a floating-point sum.
  try { return BigInt(value).toLocaleString(); } catch { return String(value); }
};
const time = (value: string | null) => value == null ? "Unknown" : new Date(value).toLocaleString();
const statusLabel = (value: string) => ({
  not_checked: "Not checked",
  checking: "Checking",
  observed: "Observed",
  missing: "Not yet available",
  ambiguous: "Attribution ambiguous",
  unattributed: "Attribution unavailable",
  connection_unavailable: "Connection changed or disconnected",
  denied: "Usage access denied",
  rate_limited: "Gateway rate limited",
  unavailable: "Gateway unavailable",
}[value] ?? "Unknown");

function ModelSummary({ title, value }: { title: string; value: ModelUsageSummary }) {
  return <section className="panel">
    <div className="panel-head"><h2>{title}</h2><span className="hint">Gateway-reported usage</span></div>
    {value.truncated && <div className="notice">Showing the latest 20,000 matching model attempts. Totals are bounded, not the complete period.</div>}
    <div className="stats usage-stats">
      <div className="stat"><span>{value.unknown > 0 ? "Observed spend (partial)" : "Observed spend"}</span><strong>{usd(value.spendUsd)}</strong></div>
      <div className="stat"><span>Observed tokens</span><strong>{tokens(value.totalTokens)}</strong></div>
      <div className="stat"><span>Verified attempts</span><strong>{value.known}/{value.attempts}</strong></div>
      <div className="stat"><span>Unknown attempts</span><strong>{value.unknown}</strong></div>
    </div>
    <div className="meta usage-meta">
      <span>Prompt / completion tokens</span><strong>{tokens(value.promptTokens)} / {tokens(value.completionTokens)}</strong>
      <span>Receipts with gateway call ID</span><strong>{value.gatewayReceipts}</strong>
      <span>Latest observation</span><strong>{time(value.latestObservedAt)}</strong>
      <span>Previously observed, last check not current</span><strong>{value.staleKnown}</strong>
    </div>
  </section>;
}

export function ModelUsageDashboard({ team, refresh }: { team: string; refresh: number }) {
  const [session, setSession] = useState("");
  const [choices, setChoices] = useState<string[]>([]);
  const [snapshot, setSnapshot] = useState<{ session: string; view: ModelUsageView }>();
  const [failure, setFailure] = useState<{ session: string; message: string }>();
  const [busy, setBusy] = useState(true);
  const view = snapshot?.session === session ? snapshot.view : undefined;
  const error = failure?.session === session ? failure.message : "";
  useEffect(() => {
    let active = true;
    setBusy(true);setFailure(undefined);
    modelUsage(team,session || undefined).then(v => {
      if (!active) return;
      setSnapshot({session,view:v});
      if (!session) setChoices([...new Set(v.recent.map(r=>r.sessionId))]);
    }).catch(e => {
      if(active){setSnapshot(undefined);setFailure({session,message:e.message});}
    }).finally(()=>{if(active)setBusy(false);});
    return ()=>{active=false;};
  },[team,session,refresh]);
  return <section aria-label="Model usage" className="model-usage-section">
    <div className="panel-head">
      <h2>Model usage and spend</h2>
      <span className="hint">Existing LiteLLM virtual keys · {busy ? "Refreshing…" : "Last 30 days"}</span>
    </div>
    <div className="notice">These are verified amounts reported by the model gateway, not a Delegrove bill. Missing usage is unknown, not zero. A partial total includes only observed attempts.</div>
    {error && <div className="error" role="alert">{error}</div>}
    <label className="model-usage-filter">Filter your usage by recent session
      <select value={session} onChange={e=>setSession(e.target.value)} aria-label="Filter model usage by session">
        <option value="">All sessions</option>{choices.map(id=><option key={id} value={id}>{id.slice(0,8)}</option>)}
      </select>
    </label>
    {view && <>
      <ModelSummary title={session ? "Your selected session" : "Your model usage in this team"} value={view.personal}/>
      {view.team && <ModelSummary title="Team model totals (administrator)" value={view.team}/>}
      <section className="panel">
        <div className="panel-head"><h2>Your recent model attempts</h2><span className="hint">Latest 50</span></div>
        <div className="table-scroll"><table className="directory-table usage-table">
          <thead><tr><th>Session / attempt</th><th>Model / request outcome</th><th>Reported USD</th><th>Tokens</th><th>Usage status</th><th>Freshness</th></tr></thead>
          <tbody>{view.recent.map(r=>{
            const outcome = attemptOutcome(r.attemptState);
            return <tr key={r.attemptId}>
            <td><span title={r.sessionId}>{r.sessionId.slice(0,8)}</span><br/><small title={r.attemptId}>{r.attemptId.slice(0,8)} · {time(r.finishedAt)}</small></td>
            <td>{r.modelAlias}<br/><small>{outcome.label}</small>{outcome.guidance && <small className="usage-attempt-guidance">{outcome.guidance}</small>}</td>
            <td>{usd(r.spendUsd)}</td>
            <td>{tokens(r.totalTokens)}<br/><small>{tokens(r.promptTokens)} in / {tokens(r.completionTokens)} out</small></td>
            <td>{statusLabel(r.checkStatus)}</td>
            <td>Observed: {time(r.observedAt)}<br/><small>Last check: {time(r.lastCheckedAt)}{r.nextCheckAt && <><br/>Next check: {time(r.nextCheckAt)}</>}</small></td>
          </tr>;
          })}</tbody>
        </table></div>
        {!view.recent.length && <div className="empty">No finalized model attempts in this period.</div>}
      </section>
    </>}
  </section>;
}
