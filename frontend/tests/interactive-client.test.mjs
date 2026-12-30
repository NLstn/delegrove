import test from "node:test";
import assert from "node:assert/strict";
import { interactiveClient, validMessage, InteractiveError, resumeFailureMessage } from "../src/interactive-client.ts";
const id = n => `a0000000-0000-4000-8000-${String(n).padStart(12,"0")}`;
const [session, team, execution, command, permission, ready] = [1,2,3,4,5,6].map(id);
const signal = new AbortController().signal;
const json = (v, status=200) => new Response(JSON.stringify(v), {status,headers:{"Content-Type":"application/json"}});
const message = {id:command, sequence:1, state:"queued", expiresMillis:2000000000000};
const pending = {id:permission, action:"read", resources:["src/main.go"], state:"pending", decisionId:null, expiresMillis:2000000000000};
const finish = {readyId:ready,requestId:null,state:"ready",expiresMillis:2000000000000};
const reply = {sequence:1,kind:"assistant.completed",text:"<script>alert(1)</script>",redacted:false};
const page = {replayFloor:0,lastSequence:1,gap:false,items:[reply]};

test("same-origin scoped requests use exact typed paths and payloads",async()=>{
 const calls=[];
 const fake = async(path, init)=>{
  calls.push([path, init]);
  if(path.endsWith("/availability")) return json({available:true, executionId:execution});
  if(path.endsWith("/replay?after=0")) return json(page);
  if(path.endsWith("/permissions")) return json({items:[pending]});
  if(path.endsWith(`/permissions/${permission}`)) return json(pending);
  if(path.endsWith("/decision") || path.endsWith("/messages") || path.endsWith(`/messages/${command}`)) return json(message);
  if(path.endsWith("/finish")) return json(init.method==="GET"?{status:finish}:{...finish,requestId:command,state:"requested"});
  throw Error("unexpected API call");
 };
 const c=interactiveClient(session, team, fake);
 assert.equal(await c.availability(signal),execution);
 assert.deepEqual(await c.replay(execution,0,signal),page);
 assert.deepEqual(await c.permissions(execution,signal),[pending]);
 assert.deepEqual(await c.permission(execution,permission,signal),pending);
 assert.equal((await c.decide(execution,permission,command,"once",signal)).id,command);
 assert.equal((await c.message(execution,command,"original follow-up",signal)).id,command);
 assert.equal((await c.messageStatus(execution,command,signal)).id,command);
 assert.deepEqual(await c.finishStatus(execution,signal),finish);
 assert.equal((await c.finish(execution,ready,command,signal)).requestId,command);
 const prefix=`/interactive/sessions/${session}/executions/${execution}`;
 for(const [path,opts] of calls) {
  assert.ok(path===`/interactive/sessions/${session}/availability`||path.startsWith(prefix+"/"));
  assert.equal(opts.headers["X-Delegrove-Team"],team);
  assert.equal(opts.credentials,"same-origin"); assert.equal(opts.cache,"no-store"); assert.equal(opts.redirect,"error"); assert.equal(opts.signal,signal);
 }
 assert.deepEqual(calls.filter(([,o])=>o.method==="POST").map(([,o])=>JSON.parse(o.body)),[{id:command,decision:"once"},{id:command,text:"original follow-up"},{id:command,readyId:ready}]);
});
test("gaps explicit, foreign/malformed responses and unbounded text rejected",async()=>{
 const response=v=>interactiveClient(session,team,async()=>json(v));
 assert.equal(await response({available:false}).availability(signal),undefined);
 assert.ok((await response({replayFloor:3,lastSequence:5,gap:true,items:[]}).replay(execution,0,signal)).gap);
 await assert.rejects(response({...page,items:[{...reply,sequence:2}]}).replay(execution,0,signal),InteractiveError);
 await assert.rejects(response({...page,items:[{...reply,text:"x".repeat(65537)}]}).replay(execution,0,signal),InteractiveError);
 await assert.rejects(response({items:[pending,pending]}).permissions(execution,signal),InteractiveError);
 await assert.rejects(response({...message,id:id(88)}).messageStatus(execution,command,signal),InteractiveError);
 await assert.rejects(response({...finish,requestId:id(88),state:"requested"}).finish(execution,ready,command,signal),InteractiveError);
 await assert.rejects(response({available:true,executionId:"../foreign"}).availability(signal),InteractiveError);
 await assert.rejects(response({}).replay("../foreign",0,signal),InteractiveError);
 let calls=0;
 const denied=interactiveClient(session,team,async()=>{calls++;return json({private:"do not expose"},403);});
 await assert.rejects(denied.message(execution,command,"follow-up",signal),e=>e.status===403&&!e.message.includes("do not expose"));
 assert.equal(calls,1);
 assert.equal(validMessage("   "),false); assert.equal(validMessage("ä".repeat(32769)),false);
});

test("SSE resumes from a scoped Delegrove ID, parses split UTF-8 frames, and deduplicates",async()=>{
 const calls=[];
 const second={...page,lastSequence:2,items:[{...reply,sequence:2,text:"Second response ✓\nid: 999"}]};
 const sse=(frames)=>{
  const raw=new TextEncoder().encode(frames);
  return new Response(new ReadableStream({start(c){for(let i=0;i<raw.length;i+=7)c.enqueue(raw.slice(i,i+7));c.close();}}),{headers:{"Content-Type":"text/event-stream; charset=utf-8"}});
 };
 const c=interactiveClient(session,team,async(path,opts)=>{calls.push([path,opts]);return sse(`id: 2\nevent: replay\ndata: ${JSON.stringify(second)}\n\nevent: heartbeat\ndata: {}\n\nevent: end\ndata: {}\n\n`);});
 const received=[];assert.equal(await c.stream(execution,1,signal,p=>received.push(p)),"end");
 assert.deepEqual(received,[second]); const [path,opts]=calls[0];
 assert.equal(path,`/interactive/sessions/${session}/executions/${execution}/stream`);
 assert.equal(opts.headers["Last-Event-ID"],"1"); assert.equal(opts.headers["X-Delegrove-Team"],team);
 assert.equal(opts.cache,"no-store");assert.equal(opts.credentials,"same-origin");assert.equal(opts.redirect,"error");
 const response=frames=>interactiveClient(session,team,async()=>sse(frames));
 const gap={replayFloor:3,lastSequence:4,gap:true,items:[]};let seen;
 assert.equal(await response(`event: gap\ndata: ${JSON.stringify(gap)}\n\n`).stream(execution,0,signal,p=>seen=p),"gap");assert.deepEqual(seen,gap);
 for(const frames of [
  `id: 1\nevent: replay\ndata: ${JSON.stringify(page)}\n\nevent: end\ndata: {}\n\n`,
  `id: 3\nevent: replay\ndata: ${JSON.stringify(second)}\n\n`,
  `event: heartbeat\ndata: {}\n\n`,
  `event: heartbeat\ndata: {"private":"secret"}\n\n`,
  `event: replay\ndata: ${"x".repeat(524600)}\n\n`,
 ]) await assert.rejects(response(frames).stream(execution,1,signal,()=>{}),InteractiveError);
 const denied=interactiveClient(session,team,async()=>json({private:"do not expose"},403));
 await assert.rejects(denied.stream(execution,1,signal,()=>{}),e=>e.status===403&&!e.message.includes("do not expose"));
});


test("lifecycle hints and typed suspend/resume acknowledgements are bounded and exact",async()=>{
 const calls=[];const successor=id(42);
 const c=interactiveClient(session,team,async(path,opts)=>{calls.push([path,opts]);if(path.endsWith("/availability"))return json({available:true,executionId:execution,canResume:true});if(path.endsWith("/suspend"))return json({id:command,state:"requested"});if(path.endsWith("/resume"))return json({id:command,state:"queued",executionId:successor});throw Error("unexpected");});
 assert.deepEqual(await c.availabilityDetails(signal),{executionId:execution,canSuspend:false,canResume:true});
 await c.suspend(execution,ready,command,signal);assert.equal(await c.resume(execution,command,signal),successor);
 assert.deepEqual(calls.slice(1).map(([p,o])=>[p.split("/").at(-1),JSON.parse(o.body)]),[["suspend",{id:command,readyId:ready}],["resume",{id:command}]]);
 const malformed=v=>interactiveClient(session,team,async()=>json(v));
 await assert.rejects(malformed({available:true,executionId:execution,canResume:true,canSuspend:true}).availabilityDetails(signal),InteractiveError);
 await assert.rejects(malformed({id:command,state:"suspended"}).suspend(execution,ready,command,signal),InteractiveError);
 await assert.rejects(malformed({id:command,state:"queued",executionId:execution}).resume(execution,command,signal),InteractiveError);
});


test("resume explains only bounded authenticated policy codes",async()=>{
 for(const [code,status,text] of [["resume-queue-full",429,"queue is full"],["resume-rate-limit",429,"rate limit"],["resume-policy-disabled",403,"Current policy"],["resume-size-changed",409,"frozen runner size"]]){
  const c=interactiveClient(session,team,async()=>json({code},status));await assert.rejects(c.resume(execution,command,signal),e=>e.status===status&&e.resumeBlock===code&&resumeFailureMessage(e).includes(text));
 }
 for(const body of [{code:"private key"},{code:"resume-queue-full",secret:"private"},{code:"resume-policy-disabled"}]){
  const c=interactiveClient(session,team,async()=>json(body,429));await assert.rejects(c.resume(execution,command,signal),e=>e.status===429&&e.resumeBlock===undefined&&!resumeFailureMessage(e).includes("private"));
 }
 const c=interactiveClient(session,team,async()=>json({code:"resume-queue-full"},429));await assert.rejects(c.suspend(execution,ready,command,signal),e=>e.resumeBlock===undefined);
});
