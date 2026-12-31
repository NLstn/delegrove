import test from "node:test";
import assert from "node:assert/strict";
import { parseOperations, displayOperationMeasure, fetchOperations } from "../src/operations-client.ts";
const sample = () => ({
  observedAt:"2026-12-30T07:00:00Z",windowFrom:"2026-12-29T07:00:00Z",
  queued:1,queueAgeKnown:1,oldestQueuedSeconds:20,
  activeReservations:2,reservationCapacityKnown:1,reservedCpuMilli:null,reservedMemoryMiB:null,
  expiredReservations:1,oldestExpiredSeconds:5,orphanCandidates:0,oldestOrphanCandidateSeconds:null,
  terminalReceipts:2,workerLost:1,failedStarts:0,infrastructureFailures:1,
  queueClaimKnown:1,queueClaimP95Seconds:12,startDelayKnown:1,startDelayP95Seconds:3,preclaimCheckKnown:1,preclaimCheckP95Seconds:0.25,
  workspaceStopReleaseKnown:0,workspaceStopReleaseP95Seconds:null,storageReleaseKnown:0,storageReleaseP95Seconds:null,
  gatewayFinished:4,gatewayErrors:1,gatewayDenied:1,gatewayThrottled:0,gatewayBudgetExceeded:0,gatewayCancelled:1
});
test("operations uses only fixed aggregate fields and preserves unknown data",()=>{
  const result=parseOperations({...sample(),prompt:"private-content"});
  assert.equal(result.reservedCpuMilli,null);
  assert.equal(result.queueClaimP95Seconds,12);
  assert.equal("prompt" in result,false);
  assert.equal(displayOperationMeasure(null,"s"),"Unknown");
  assert.equal(displayOperationMeasure(0,"s"),"0 s");
});
test("operations rejects impossible counts, timestamps and partial capacity",()=>{
  for(const mutation of [
    {queueAgeKnown:2},{queued:-1},{oldestQueuedSeconds:null},{reservationCapacityKnown:2},
    {reservedCpuMilli:1000},{startDelayKnown:0},{gatewayErrors:9},{workerLost:3},
    {windowFrom:"2026-12-30T07:00:00Z"},{queueClaimP95Seconds:Infinity}
  ]) assert.throws(()=>parseOperations({...sample(),...mutation}));
});
test("operations requests a fixed no-store route and never shows server error body",async()=>{
  const original=globalThis.fetch;
  try {
    let calls=0;
    globalThis.fetch=async(path,init)=>{calls++;assert.equal(path,"/access/operations");assert.equal(init.cache,"no-store");assert.equal(init.credentials,"same-origin");assert.equal(init.redirect,"error");assert.ok(init.signal);return new Response(JSON.stringify(sample()),{status:200})};
    assert.equal((await fetchOperations(new AbortController().signal)).queued,1);assert.equal(calls,1);
    globalThis.fetch=async()=>new Response('{"error":{"message":"private-content"}}',{status:403});
    await assert.rejects(fetchOperations(new AbortController().signal),{message:"Operations snapshot unavailable."});
  } finally {globalThis.fetch=original}
});
