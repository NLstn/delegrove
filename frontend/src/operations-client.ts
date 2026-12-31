const counts = [
  "queued", "queueAgeKnown", "activeReservations", "reservationCapacityKnown",
  "expiredReservations", "orphanCandidates", "terminalReceipts", "workerLost",
  "failedStarts", "infrastructureFailures", "queueClaimKnown", "startDelayKnown",
  "workspaceStopReleaseKnown", "storageReleaseKnown", "gatewayFinished",
  "gatewayErrors", "gatewayDenied", "gatewayThrottled", "gatewayBudgetExceeded",
  "gatewayCancelled", "preclaimCheckKnown",
] as const;
const measurements = [
  "oldestQueuedSeconds", "reservedCpuMilli", "reservedMemoryMiB",
  "oldestExpiredSeconds", "oldestOrphanCandidateSeconds", "queueClaimP95Seconds",
  "startDelayP95Seconds", "preclaimCheckP95Seconds", "workspaceStopReleaseP95Seconds", "storageReleaseP95Seconds",
] as const;
export type OperationsSnapshot = Record<(typeof counts)[number], number> &
  Record<(typeof measurements)[number], number | null> & {
    observedAt: string; windowFrom: string;
  };

const invalid = () => new Error("Operations snapshot unavailable.");
export function parseOperations(value: unknown): OperationsSnapshot {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw invalid();
  const x = value as Record<string, unknown>;
  const observed = typeof x.observedAt === "string" ? Date.parse(x.observedAt) : NaN;
  const from = typeof x.windowFrom === "string" ? Date.parse(x.windowFrom) : NaN;
  if (!Number.isFinite(observed) || !Number.isFinite(from) || observed - from !== 86400000) throw invalid();
  const n = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0;
  for (const key of counts) if (!n(x[key]) || !Number.isSafeInteger(x[key])) throw invalid();
  for (const key of measurements) if (x[key] !== null && !n(x[key])) throw invalid();
  const v = Object.fromEntries([...counts, ...measurements, "observedAt", "windowFrom"].map(k => [k, x[k]])) as OperationsSnapshot;
  if (v.queueAgeKnown > v.queued || v.reservationCapacityKnown > v.activeReservations ||
      v.expiredReservations > v.activeReservations ||
      v.gatewayErrors + v.gatewayDenied + v.gatewayThrottled + v.gatewayBudgetExceeded + v.gatewayCancelled > v.gatewayFinished ||
      [v.workerLost, v.failedStarts, v.infrastructureFailures, v.queueClaimKnown,
       v.startDelayKnown, v.preclaimCheckKnown, v.workspaceStopReleaseKnown, v.storageReleaseKnown].some(k => k > v.terminalReceipts)) throw invalid();
  const samples: Array<[number, number | null]> = [
    [v.queueAgeKnown, v.oldestQueuedSeconds], [v.queueClaimKnown, v.queueClaimP95Seconds],
    [v.startDelayKnown, v.startDelayP95Seconds], [v.preclaimCheckKnown, v.preclaimCheckP95Seconds], [v.workspaceStopReleaseKnown, v.workspaceStopReleaseP95Seconds],
    [v.storageReleaseKnown, v.storageReleaseP95Seconds],
  ];
  if (samples.some(([c, m]) => (c === 0) !== (m === null))) throw invalid();
  const capacityKnown = v.reservationCapacityKnown === v.activeReservations;
  if ((v.reservedCpuMilli !== null) !== capacityKnown || (v.reservedMemoryMiB !== null) !== capacityKnown ||
      (capacityKnown && (!Number.isSafeInteger(v.reservedCpuMilli) || !Number.isSafeInteger(v.reservedMemoryMiB))) ||
      (v.activeReservations === 0 && (v.reservedCpuMilli !== 0 || v.reservedMemoryMiB !== 0))) throw invalid();
  return v;
}

export async function fetchOperations(signal: AbortSignal): Promise<OperationsSnapshot> {
  const response = await fetch("/access/operations", { signal, cache: "no-store", credentials: "same-origin", redirect: "error", headers: { Accept: "application/json" } });
  if (!response.ok) throw invalid();
  return parseOperations(await response.json());
}
export function displayOperationMeasure(value: number | null, unit: string): string {
  return value === null ? "Unknown" : value.toLocaleString(undefined, { maximumFractionDigits: 2 }) + " " + unit;
}
