import { useEffect, useState } from "react";
import { usage, type UsageSummary, type UsageView } from "./api";
import { ModelUsageDashboard } from "./model-usage";

const n = (value: number | null, unit: string, digits = 2) =>
  value == null
    ? "Unknown"
    : value.toLocaleString(undefined, { maximumFractionDigits: digits }) +
      " " +
      unit;
const covered = (count: number, total: number) =>
  count === total ? "" : ` (${count}/${total} observed)`;

function Summary({ title, value }: { title: string; value: UsageSummary }) {
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>{title}</h2>
        <span className="hint">Finalized executions</span>
      </div>
      <div className="stats usage-stats">
        <div className="stat">
          <span>Executions</span>
          <strong>{value.executions}</strong>
        </div>
        <div className="stat">
          <span>
            Allocated{covered(value.allocationKnown, value.executions)}
          </span>
          <strong>
            {n(
              value.allocatedSeconds == null
                ? null
                : value.allocatedSeconds / 60,
              "min",
            )}
          </strong>
        </div>
        <div className="stat">
          <span>Weighted{covered(value.weightedKnown, value.executions)}</span>
          <strong>{n(value.weightedMinutes, "min")}</strong>
        </div>
        <div className="stat">
          <span>
            Total queue wait{covered(value.queueKnown, value.executions)}
          </span>
          <strong>
            {n(
              value.queueWaitSeconds == null
                ? null
                : value.queueWaitSeconds / 60,
              "min",
            )}
          </strong>
        </div>
      </div>
      <div className="meta usage-meta">
        <span>Measured CPU</span>
        <strong>
          {n(value.measuredCPUSeconds, "s")}
          {covered(value.cpuObserved, value.executions)}
        </strong>
        <span>Highest measured memory peak</span>
        <strong>
          {n(
            value.peakMemoryBytes == null
              ? null
              : value.peakMemoryBytes / (1024 * 1024),
            "MiB",
          )}
          {covered(value.memoryObserved, value.executions)}
        </strong>
        <span>Failed starts</span>
        <strong>{value.failedStarts}</strong>
        <span>Infrastructure failures</span>
        <strong>{value.infrastructureFailures}</strong>
      </div>
    </section>
  );
}
export function UsageDashboard({ team }: { team: string }) {
  const [snapshot, setSnapshot] = useState<{ team: string; view: UsageView }>(),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const view = snapshot?.team === team ? snapshot.view : undefined;
  useEffect(() => {
    let active = true;
    setBusy(true);
    setError("");
    usage(team)
      .then((v) => {
        if (active) setSnapshot({team, view:v});
      })
      .catch((e) => {
        if (active) {
          setSnapshot(undefined);
          setError(e.message);
        }
      })
      .finally(() => {
        if (active) setBusy(false);
      });
    return () => {
      active = false;
    };
  }, [team, refresh]);
  return (
    <main className="usage-page">
      <header>
        <div>
          <div className="eyebrow">COMPUTE ACCOUNTING</div>
          <h1>Execution usage</h1>
          <p>Durable compute receipts, separate from model spend.</p>
        </div>
        <button
          type="button"
          className="outline"
          disabled={busy}
          onClick={() => setRefresh((x) => x + 1)}
        >
          {busy ? "Refreshing…" : "Refresh"}
        </button>
      </header>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {view && (
        <>
          <div className="notice">
            Metered receipts from the last 30 days through {new Date(view.through).toLocaleString()}.
            Usage measures reserved capacity until confirmed cleanup, excludes
            queue time, and is not a monetary charge. Active executions appear
            only when finalized. Missing measurements remain unknown.
          </div>
          <Summary title="Your usage in this team" value={view.personal} />
          {view.team && (
            <Summary title="Team totals (administrator)" value={view.team} />
          )}
          <section className="panel">
            <div className="panel-head">
              <h2>Your recent execution receipts</h2>
              <span className="hint">Latest 50</span>
            </div>
            <div className="table-scroll">
              <table className="directory-table usage-table">
                <thead>
                  <tr>
                    <th>Completed</th>
                    <th>Size</th>
                    <th>Allocated</th>
                    <th>Weighted</th>
                    <th>Queue wait</th>
                    <th>Measured CPU / peak RAM</th>
                    <th>Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {view.recent.map((r) => (
                    <tr key={r.executionId}>
                      <td>
                        {new Date(r.releasedAt).toLocaleString()}
                        <br />
                        <small title={r.executionId}>
                          {r.executionId.slice(0, 8)}
                        </small>
                      </td>
                      <td>
                        {r.sizeName || "Unknown"}
                        {r.weightMilli > 0
                          ? " / " + r.weightMilli / 1000 + "×"
                          : ""}
                        {r.legacySize && <small> (legacy)</small>}
                        <br />
                        <small title={r.sizeRevision}>
                          {r.sizeRevision?.slice(0, 19)}
                        </small>
                      </td>
                      <td>
                        {n(
                          r.allocatedSeconds == null
                            ? null
                            : r.allocatedSeconds / 60,
                          "min",
                        )}
                      </td>
                      <td>{n(r.weightedMinutes, "min")}</td>
                      <td>{n(r.queueWaitSeconds, "s")}</td>
                      <td>
                        {n(r.measuredCPUSeconds, "s")} /{" "}
                        {n(
                          r.peakMemoryBytes == null
                            ? null
                            : r.peakMemoryBytes / (1024 * 1024),
                          "MiB",
                        )}
                      </td>
                      <td>
                        <span className={"badge " + r.outcome}>
                          {r.outcome}
                        </span>
                        <br />
                        <small>{r.endReason.replaceAll("_", " ")}</small>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!view.recent.length && (
              <div className="empty">
                No finalized executions in this period.
              </div>
            )}
          </section>
        </>
      )}
      <ModelUsageDashboard key={team} team={team} refresh={refresh} />
    </main>
  );
}
