import test from "node:test";
import assert from "node:assert/strict";
import { fetchRetainedResult, fetchRetainedPatch } from "../src/result-client.ts";

const session="a0000000-0000-4000-8000-000000000001";
const execution="a0000000-0000-4000-8000-000000000002";
const team="a0000000-0000-4000-8000-000000000003";
const signal=new AbortController().signal;
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{"Content-Type":"application/json"}});

test("result and patch fetches carry current team, are no-store, and never follow a redirect",async()=>{
  const calls=[];
  const result={sessionId:session,executionId:execution,changes:[],testOutput:"",baseCommit:"a".repeat(40),expiresAt:"2026-12-29T00:00:00Z",exitCode:0};
  const fake=async(path,init)=>{
    calls.push([path,init]);
    if(path.startsWith("/odata/"))return json({value:[{ID:execution,SessionID:session,Status:"succeeded"}]});
    if(path.endsWith("/patch"))return new Response("patch",{headers:{"Content-Type":"application/octet-stream"}});
    return json(result);
  };
  assert.deepEqual(await fetchRetainedResult(session,team,signal,fake),result);
  assert.equal(await (await fetchRetainedPatch(execution,team,signal,fake)).text(),"patch");
  assert.equal(calls.length,3);
  assert.equal(calls[1][0],"/artifacts/"+execution);
  assert.equal(calls[2][0],"/artifacts/"+execution+"/patch");
  for(const [,init] of calls){
    assert.equal(init.headers["X-Delegrove-Team"],team);
    assert.equal(init.cache,"no-store");
    assert.equal(init.credentials,"same-origin");
    assert.equal(init.redirect,"error");
    assert.equal(init.signal,signal);
  }
});

test("foreign session execution is not fetched and denied patch is not downloaded",async()=>{
  let calls=0;
  const foreign=async()=>{
    calls++;
    return json({value:[{ID:execution,SessionID:team,Status:"succeeded"}]});
  };
  await assert.rejects(fetchRetainedResult(session,team,signal,foreign),/No retained result/);
  assert.equal(calls,1);
  await assert.rejects(fetchRetainedPatch(execution,team,signal,async()=>json({},404)),/no longer accessible/);
  await assert.rejects(fetchRetainedPatch("../elsewhere",team,signal,async()=>{throw new Error("unexpected fetch")}),/Result not available/);
  await assert.rejects(fetchRetainedPatch(execution,team,signal,async()=>json({})),/Invalid patch response/);
});

test("publication capability comes only from the authenticated response header",async()=>{
  const payload={sessionId:session,executionId:execution,changes:[],testOutput:"",baseCommit:"a".repeat(40),expiresAt:"2026-12-29T00:00:00Z",exitCode:0,publicationEnabled:true};
  const fetcher=(header)=>async(path)=>{
    if(path.startsWith("/odata/"))return json({value:[{ID:execution,SessionID:session,Status:"succeeded"}]});
    return new Response(JSON.stringify(payload),{headers:{"Content-Type":"application/json",...(header?{"X-Delegrove-Publication":header}:{})}});
  };
  assert.equal((await fetchRetainedResult(session,team,signal,fetcher())).publicationEnabled,undefined);
  assert.equal((await fetchRetainedResult(session,team,signal,fetcher("draft"))).publicationEnabled,true);
});
