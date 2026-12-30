import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { fetchPublicationReview, verifyReviewedPatch, approvePublication, fetchPublicationStatus } from "../src/publication-client.ts";
const execution="a0000000-0000-4000-8000-000000000001";
const team="a0000000-0000-4000-8000-000000000002";
const requestId="a0000000-0000-4000-8000-000000000003";
const digest="a".repeat(64),patch=new Blob(["synthetic exact patch\n"]);
const review={executionId:execution,repository:"fixture/project",baseBranch:"main",headBranch:"delegrove/"+execution,baseCommit:"b".repeat(40),resultTree:"c".repeat(40),patchSha256:createHash("sha256").update("synthetic exact patch\n").digest("hex"),reviewDigest:digest,artifactExpiresAt:new Date(Date.now()+3600000).toISOString(),draft:true,title:"Delegrove: reviewed changes",bodyDescription:"Only fixed metadata."};
const signal=new AbortController().signal;
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json"}});
test("exact reviewed patch and explicit draft approval are bound to owner request",async()=>{
  const calls=[];
  const fetcher=async(path,init)=>{
    calls.push([path,init]);
    if(path.endsWith("/approve"))return json({requestId,executionId:execution,reviewDigest:digest,expiresAt:new Date(Date.now()+60000).toISOString(),state:"approval_recorded"});
    return json(review);
  };
  const proposal=await fetchPublicationReview(execution,team,signal,fetcher);
  assert.deepEqual(proposal,review);
  await verifyReviewedPatch(patch,proposal);
  await assert.rejects(verifyReviewedPatch(new Blob(["changed"]),proposal),/patch has changed/);
  const approved=await approvePublication(proposal,team,requestId,signal,fetcher);
  assert.equal(approved.state,"approval_recorded");
  assert.deepEqual(JSON.parse(calls[1][1].body),{requestId,reviewDigest:digest,confirmation:"create-draft-pr"});
  assert.equal(calls[1][1].method,"POST");
  for(const [path,opts] of calls){
    assert.ok(path.startsWith("/artifacts/"+execution+"/publication"));
    assert.equal(opts.headers["X-Delegrove-Team"],team);
    assert.equal(opts.redirect,"error");assert.equal(opts.cache,"no-store");assert.equal(opts.credentials,"same-origin");
  }
  let attempted=0;
  await assert.rejects(approvePublication(proposal,team,requestId,signal,async()=>{attempted++;return json({},503)}),/Check status/);
  assert.equal(attempted,1);
});
test("malformed review and unobserved, unrelated or foreign draft links fail closed",async()=>{
  for(const change of [{repository:"fixture/.."}, {headBranch:"main"}, {draft:false},{executionId:team},{patchSha256:"invalid"},{artifactExpiresAt:new Date(0).toISOString()}])
    await assert.rejects(fetchPublicationReview(execution,team,signal,async()=>json({...review,...change})),/Invalid publication review/);
  const receipt={state:"draft_created",observedAt:new Date().toISOString(),pullNumber:7,pullUrl:"https://github.com/fixture/project/pull/7",commitSha:"b".repeat(40)};
  assert.deepEqual(await fetchPublicationStatus(execution,team,signal,async()=>json(receipt)),receipt);
  for(const change of [{pullUrl:"https://github.com.evil.example/fixture/project/pull/7"},{pullUrl:"https://github.com/fixture/project/pull/7?token=bad"},{pullUrl:"https://github.com/fixture/project/pull/8"},{state:"approval_recorded"},{pullUrl:"javascript:alert(1)"}])
    await assert.rejects(fetchPublicationStatus(execution,team,signal,async()=>json({...receipt,...change})),/Invalid/);
  const expiry=new Date(Date.now()+60000).toISOString();
  assert.equal((await fetchPublicationStatus(execution,team,signal,async()=>json({state:"reconciliation_required",approvalExpiresAt:expiry}))).state,"reconciliation_required");
  await assert.rejects(fetchPublicationStatus(execution,team,signal,async()=>json({},404)),/access changed/);
});
test("only owner-projected unclaimed status offers another review",async()=>{
  const expiry=new Date(Date.now()+60000).toISOString();
  assert.equal((await fetchPublicationStatus(execution,team,signal,async()=>json({state:"awaiting_approval",canApprove:true}))).canApprove,true);
  assert.equal((await fetchPublicationStatus(execution,team,signal,async()=>json({state:"approval_revoked",approvalExpiresAt:expiry,canApprove:true}))).canApprove,true);
  assert.equal((await fetchPublicationStatus(execution,team,signal,async()=>json({state:"approval_revoked",approvalExpiresAt:expiry}))).canApprove,undefined);
  await assert.rejects(fetchPublicationStatus(execution,team,signal,async()=>json({state:"claimed",approvalExpiresAt:expiry,canApprove:true})),/Invalid/);
  await assert.rejects(fetchPublicationStatus(execution,team,signal,async()=>json({state:"awaiting_approval"})),/Invalid/);
});
test("explicit read-only inspection never claims a new receipt or follows a provider URL",async()=>{
  const {inspectPublication}=await import("../src/publication-client.ts");
  const observed={state:"draft_observed",observedAt:new Date().toISOString(),commitSha:"c".repeat(40),pullNumber:7,pullUrl:"https://github.com/fixture/project/pull/7"};
  let calls=0;
  const got=await inspectPublication(execution,team,signal,async(path,init)=>{
    assert.equal(path,"/artifacts/"+execution+"/publication/inspect");assert.equal(init.method,"GET");assert.equal(init.body,undefined);calls++;return json(observed);
  });
  assert.equal(got.state,"draft_observed");assert.equal(calls,1);
  await assert.rejects(inspectPublication(execution,team,signal,async()=>json({...observed,pullUrl:"https://github.com.evil.example/a/b/pull/7"})),/Invalid/);
  await assert.rejects(inspectPublication(execution,team,signal,async()=>json({...observed,state:"not_confirmed"})),/Invalid/);
  const expiry=new Date(Date.now()+60000).toISOString();
  assert.equal((await fetchPublicationStatus(execution,team,signal,async()=>json({state:"reconciliation_required",approvalExpiresAt:expiry,canInspect:true}))).canInspect,true);
  await assert.rejects(fetchPublicationStatus(execution,team,signal,async()=>json({state:"claimed",approvalExpiresAt:expiry,canInspect:true})),/Invalid/);
});
