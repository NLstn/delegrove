import test from "node:test";
import assert from "node:assert/strict";
import {newConversation,pairingRequest,receiveConversation,closeConversation,utf8Size} from "./conversation.ts";

const session="80000000-0000-4000-8000-000000000001";
const execution="80000000-0000-4000-8000-000000000002";
const challenge="80000000-0000-4000-8000-000000000003";
const f=(o)=>JSON.stringify({version:1,...o});
const chall=f({type:"challenge",challengeId:challenge,code:"12345678",expiresIn:300});
const approval=f({type:"approved",sessionId:session,executionId:execution,expiresIn:900});
const clean=()=>receiveConversation(receiveConversation(newConversation(session),chall),approval);
const page=(after,seq,text,overrides={})=>f({type:"replay",sessionId:session,executionId:execution,after,page:{replayFloor:0,lastSequence:seq,gap:false,items:[{sequence:seq,kind:"assistant.completed",text,redacted:false}]},...overrides});

test("one explicit challenge, exact approval, and ordered owner pages",()=>{
  const initial=newConversation(session);
  assert.equal(pairingRequest(initial),f({type:"pair",sessionId:session,after:0}));
  let s=receiveConversation(initial,chall);
  assert.equal(s.code,"12345678");
  s=receiveConversation(s,approval);
  assert.equal(s.status,"approved");
  assert.equal(s.code,undefined);
  assert.equal(s.expiresIn,900);
  s=receiveConversation(s,page(0,1,"synthetic response"));
  s=receiveConversation(s,f({type:"heartbeat"}));
  s=receiveConversation(s,page(1,2,"next reply"));
  assert.equal(s.after,2);
  assert.deepEqual(s.replies.map(r=>r.sequence),[1,2]);
  assert.deepEqual(closeConversation(s).replies,[]);
  assert.equal(closeConversation(s).after,0);
});
test("deny foreign target, out-of-order/duplicate frames, unprojected content",()=>{
  const initial=newConversation(session);
  assert.equal(receiveConversation(initial,approval).status,"closed");
  for(const expiresIn of [0,901,1.1,null]) assert.equal(receiveConversation(receiveConversation(initial,chall),f({type:"approved",sessionId:session,executionId:execution,expiresIn})).status,"closed");
  assert.equal(receiveConversation(clean(),page(0,1,"reply",{executionId:challenge})).status,"closed");
  assert.equal(receiveConversation(clean(),page(0,2,"skipped")).status,"closed");
  const s=receiveConversation(clean(),page(0,1,"reply"));
  assert.deepEqual(receiveConversation(s,page(0,1,"duplicate")).replies,[]);
  const wrongKind=f({type:"replay",sessionId:session,executionId:execution,after:0,page:{replayFloor:0,lastSequence:1,gap:false,items:[{sequence:1,kind:"tool.raw",text:"raw",redacted:false}]}});
  assert.equal(receiveConversation(clean(),wrongKind).status,"closed");
  assert.equal(receiveConversation(s,f({type:"reauthorize"})).status,"closed");
  assert.equal(receiveConversation(clean(),f({type:"heartbeat",token:"forbidden"})).status,"closed");
});
test("explicit retention gap, bounded memory, exact Unicode size",()=>{
  let s=clean();
  for(let i=1;i<=70;i++)s=receiveConversation(s,page(i-1,i,"x".repeat(8192)));
  assert.equal(s.after,70);
  assert.equal(s.trimmed,true);
  assert.equal(s.replies.length,64);
  assert.equal(s.replies[0].sequence,7);
  const gap=f({type:"replay",sessionId:session,executionId:execution,after:70,page:{replayFloor:71,lastSequence:75,gap:true,items:[]}});
  s=receiveConversation(s,gap);
  assert.equal(s.status,"gap");
  assert.deepEqual(s.replies,[]);
  assert.equal(utf8Size("aä🎸"),7);
  assert.equal(utf8Size("\ud800"),Infinity);
  assert.equal(receiveConversation(clean(),page(0,1,"🎸".repeat(16385))).status,"closed");
  assert.equal(receiveConversation(clean(), "x".repeat(512*1024+1)).status,"closed");
});
