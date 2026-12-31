import { useEffect, useState } from "react";
import { displayOperationMeasure as measure, fetchOperations, type OperationsSnapshot } from "./operations-client";

function Stat({ label, value, note }: {label: string; value: string | number; note?: string}) {
  return <div className="stat"><span>{label}</span><strong>{value}</strong>{note && <small className="hint">{note}</small>}</div>;
}
const observed = (count: number) => count === 1 ? "1 measured attempt" : `${count} measured attempts`;

export function OperationsDashboard() {
  const [snapshot, setSnapshot] = useState<OperationsSnapshot>();
  const [busy, setBusy] = useState(true);
  const [failed, setFailed] = useState(false);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setSnapshot(undefined);
    setBusy(true);
    setFailed(false);
    void fetchOperations(controller.signal).then(result => {
      if (!controller.signal.aborted) setSnapshot(result);
    }).catch(() => {
      if (!controller.signal.aborted) setFailed(true);
    }).finally(() => {
      if (!controller.signal.aborted) setBusy(false);
    });
    return () => controller.abort();
  }, [refresh]);
  const v = snapshot;
  return <section className="panel" aria-label="Platform operations">
    <div className="panel-head"><h2>Platform operations</h2>
      <button className="outline" type="button" disabled={busy} onClick={() => {
        setSnapshot(undefined); setFailed(false); setBusy(true); setRefresh(n => n + 1);
      }}>Refresh snapshot</button>
    </div>
    <p className="hint">Installation-wide operational evidence only. No prompts, task details, identities or provider credentials.</p>
    {busy && <p role="status">Loading operations snapshot…</p>}
    {failed && <p role="status">Operations reporting is unavailable. The managed database may not have the optional reporting grant, or your access may have changed.</p>}
    {v && <>
      <p className="hint">Observed {new Date(v.observedAt).toLocaleString()} · Database snapshot, not a live cluster inventory.</p>
      <div className="stats usage-stats">
        <Stat label="Queued attempts" value={v.queued} note={`Oldest: ${measure(v.oldestQueuedSeconds, "s")} (${v.queueAgeKnown}/${v.queued} observed)`}/>
        <Stat label="Active reservations" value={v.activeReservations} note={`Capacity known: ${v.reservationCapacityKnown}/${v.activeReservations}`}/>
        <Stat label="Reserved CPU" value={measure(v.reservedCpuMilli, "mCPU")}/>
        <Stat label="Reserved memory" value={measure(v.reservedMemoryMiB, "MiB")}/>
        <Stat label="Expired active leases" value={v.expiredReservations} note={`Oldest: ${measure(v.oldestExpiredSeconds, "s")}`}/>
        <Stat label="Possible orphan records" value={v.orphanCandidates} note={`Oldest: ${measure(v.oldestOrphanCandidateSeconds, "s")}`}/>
      </div>
      <p className="hint">Expired leases still hold capacity. Possible orphans require positive reconciliation; do not delete resources based on these counts.</p>
      <h3>Last 24 hours · Terminal attempts and latency</h3>
      <div className="stats usage-stats">
        <Stat label="Terminal receipts" value={v.terminalReceipts}/>
        <Stat label="Workers lost" value={v.workerLost}/>
        <Stat label="Failed starts" value={v.failedStarts}/>
        <Stat label="Infrastructure failures" value={v.infrastructureFailures}/>
        <Stat label="Queue to reservation (p95)" value={measure(v.queueClaimP95Seconds, "s")} note={observed(v.queueClaimKnown)}/>
        <Stat label="Preclaim installation verification (p95)" value={measure(v.preclaimCheckP95Seconds, "s")} note={observed(v.preclaimCheckKnown)}/>
        <Stat label="Reservation to work start (p95)" value={measure(v.startDelayP95Seconds, "s")} note={observed(v.startDelayKnown)}/>
        <Stat label="Workspace stop observed to release (p95)" value={measure(v.workspaceStopReleaseP95Seconds, "s")} note={observed(v.workspaceStopReleaseKnown)}/>
        <Stat label="Storage reclaimed to release (p95)" value={measure(v.storageReleaseP95Seconds, "s")} note={observed(v.storageReleaseKnown)}/>
      </div>
      <p className="hint">Stop-to-release includes collection, credential retirement and storage reclamation. Missing observations are unknown, not zero.</p>
      <h3>Last 24 hours · Recorded gateway attempts</h3>
      <div className="stats usage-stats">
        <Stat label="Finished attempts" value={v.gatewayFinished}/>
        <Stat label="Unavailable or invalid responses" value={v.gatewayErrors}/>
        <Stat label="Denied" value={v.gatewayDenied}/>
        <Stat label="Throttled" value={v.gatewayThrottled}/>
        <Stat label="Budget exceeded" value={v.gatewayBudgetExceeded}/>
        <Stat label="Cancelled" value={v.gatewayCancelled}/>
      </div>
      <p className="hint">These are durable authorized-attempt outcomes, not a count of all network requests or provider errors.</p>
    </>}
  </section>;
}
