import test from "node:test";
import assert from "node:assert/strict";
import {desktopPairingClient,comparisonCodeValid} from "../src/desktop-pairing.ts";
import {desktopPairingLink,rememberSessionLink,takeSessionLink} from "../src/session-link.ts";
const challenge="80000000-0000-4000-8000-000000000001";
const team="80000000-0000-4000-8000-000000000002";
const review={sessionId:"80000000-0000-4000-8000-000000000003",executionId:"80000000-0000-4000-8000-000000000004",title:"Synthetic <script>alert(1)</script>",expiresMillis:Date.now()+10000,reviewDigest:"ab".repeat(32)};
const signal=new AbortController().signal;
const validResponse=(value=review)=>new Response(JSON.stringify(value),{status:200,headers:{"Content-Type":"application/json"}});
test("browser posts only opaque challenge, then explicit code plus exact digest",async()=>{
 const calls=[];
 const c=desktopPairingClient(challenge,team,async(path,options)=>{calls.push([path,options]);return calls.length===1?validResponse():new Response(null,{status:204});});
 const got=await c.preview(signal);
 assert.deepEqual(got,review);
 assert.equal(calls.length,1);
 assert.deepEqual(JSON.parse(calls[0][1].body),{challengeId:challenge});
 await c.approve(got,"12345678",signal);
 assert.deepEqual(calls.map(x=>x[0]),["/desktop/pairing/preview","/desktop/pairing/approve"]);
 assert.deepEqual(JSON.parse(calls[1][1].body),{challengeId:challenge,comparisonCode:"12345678",reviewDigest:review.reviewDigest});
 for(const [,o] of calls) {assert.equal(o.credentials,"same-origin");assert.equal(o.redirect,"error");assert.equal(o.cache,"no-store");assert.equal(o.headers["X-Delegrove-Team"],team);assert.equal(o.signal,signal);}
});
test("no preview, approval or arbitrary error text for malformed and denied requests",async()=>{
 const bad=[{...review,sessionId:review.sessionId+"\n"},{...review,extra:"unexpected"},{...review,reviewDigest:"zz".repeat(32)},{...review,title:"a".repeat(801)},{...review,executionId:"00000000-0000-0000-0000-000000000000"}];
 for(const v of bad) await assert.rejects(desktopPairingClient(challenge,team,async()=>validResponse(v)).preview(signal),/unavailable/);
 for(const status of [401,403,404,429,500]) await assert.rejects(desktopPairingClient(challenge,team,async()=>new Response("foreign detail",{status})).preview(signal),/unavailable/);
 let requests=0;
 const c=desktopPairingClient(challenge,team,async()=>{requests++;return new Response(null,{status:204});});
 for(const code of ["","1234567","123456789","12345678\n","abcdefgh"]) {assert.equal(comparisonCodeValid(code),false);await assert.rejects(c.approve(review,code,signal),/unavailable/);}
 await assert.rejects(c.approve({...review,expiresMillis:Date.now()-1},"12345678",signal),/unavailable/);
 assert.equal(requests,0);
 assert.throws(()=>desktopPairingClient(challenge+"?code=12345678",team),/unavailable/);
});
test("same-tab opaque comparison challenge is one-time and expires in five minutes",()=>{
 const hash="#desktop-pair="+challenge;
 const map=new Map(),storage={getItem:k=>map.get(k)??null,setItem:(k,v)=>map.set(k,v),removeItem:k=>map.delete(k)};
 assert.equal(desktopPairingLink(hash),challenge);
 for(const bad of [hash+"?code=12345678",hash+"\n",hash+"/","#desktop-pair=00000000-0000-0000-0000-000000000000"])assert.equal(desktopPairingLink(bad),null);
 rememberSessionLink(storage,hash,1000);
 assert.equal(takeSessionLink(storage,1001),hash);
 assert.equal(takeSessionLink(storage,1002),undefined);
 rememberSessionLink(storage,hash,1000);
 assert.equal(takeSessionLink(storage,301000),undefined);
 rememberSessionLink(storage,hash,1000);
 rememberSessionLink(storage,"",1001);
 assert.equal(takeSessionLink(storage,1002),undefined);
});
