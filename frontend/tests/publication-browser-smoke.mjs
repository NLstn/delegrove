// Disposable loopback Chromium component fixture; no real service or user data.
import { build } from "esbuild";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { StringDecoder } from "node:string_decoder";
const dir=await mkdtemp(join(tmpdir(),"delegrove-publication-browser-"));
const execution="a0000000-0000-4000-8000-000000000001",team="a0000000-0000-4000-8000-000000000002";
const patch="diff --git a/test.txt b/test.txt\n-old\n+synthetic reviewed edit\n";
const patchSHA=createHash("sha256").update(patch).digest("hex");
const review={executionId:execution,repository:"fixture/project",baseBranch:"main",headBranch:"delegrove/"+execution,baseCommit:"b".repeat(40),resultTree:"c".repeat(40),patchSha256:patchSHA,reviewDigest:"a".repeat(64),artifactExpiresAt:new Date(Date.now()+3600000).toISOString(),draft:true,title:"Delegrove: reviewed changes",bodyDescription:"Only fixed metadata."};
const source=`
import React from "react";import {createRoot} from "react-dom/client";
import {SessionPublication} from "./src/session-publication";
const execution=${JSON.stringify(execution)},team=${JSON.stringify(team)},review=${JSON.stringify(review)},patch=${JSON.stringify(patch)};
let approvalCount=0,mode="pending";
const expected=(path)=>"/artifacts/"+execution+path;
globalThis.fetch=async(path,init)=>{
 if(init.headers["X-Delegrove-Team"]!==team||init.credentials!=="same-origin"||init.redirect!=="error")throw Error("wrong scope");
 const response=(x)=>new Response(JSON.stringify(x),{headers:{"Content-Type":"application/json"}});
 if(path===expected("/publication/status"))return response(mode==="created"?{state:"draft_created",pullNumber:7,pullUrl:"https://github.com/fixture/project/pull/7",commitSha:"b".repeat(40),observedAt:new Date().toISOString()}:{state:"awaiting_approval",canApprove:true});
 if(path===expected("/publication"))return response(review);
 if(path===expected("/patch"))return new Response(patch,{headers:{"Content-Type":"application/octet-stream"}});
 if(path===expected("/publication/approve")){
  const x=JSON.parse(init.body);if(x.reviewDigest!==review.reviewDigest||x.confirmation!=="create-draft-pr")throw Error("bad approval");
  approvalCount++;mode="created";return response({requestId:x.requestId,executionId:execution,reviewDigest:review.reviewDigest,expiresAt:new Date(Date.now()+60000).toISOString(),state:"approval_recorded"});
 }throw Error("unexpected request");
};
const root=createRoot(document.getElementById("root"));
root.render(<SessionPublication result={{executionId:execution,baseCommit:review.baseCommit,resultTree:review.resultTree}} team={team}/>);
const button=(text)=>Array.from(document.querySelectorAll("button")).find(x=>x.textContent.trim()===text);
const wait=async(f)=>{for(let i=0;i<400;i++){if(f())return;await new Promise(r=>setTimeout(r,25));}throw Error("expected state missing")};
(async()=>{
 try{
 await wait(()=>button("Review draft PR"));button("Review draft PR").click();
 await wait(()=>document.querySelector('[aria-label="Exact reviewed patch"]')?.textContent.includes("synthetic reviewed edit"));
 const approval=button("Approve and create draft PR");if(!approval.disabled||approvalCount!==0)throw Error("approval before confirmation");
 document.querySelector('input[type="checkbox"]').click();
 await wait(()=>!button("Approve and create draft PR").disabled);
 button("Approve and create draft PR").click();
 await wait(()=>document.body.textContent.includes("Approval recorded")&&!button("Check draft status").disabled);
 button("Check draft status").click();
 await wait(()=>document.querySelector('a[href="https://github.com/fixture/project/pull/7"]'));
 if(approvalCount!==1||!document.body.textContent.includes("live state may have changed"))throw Error("incorrect receipt state");
 document.body.dataset.result="pass";
 }catch(e){document.body.dataset.result="fail";document.body.dataset.error=String(e.message)}
})();
`;
let server,child,childClosed;
try{
 const output=await build({stdin:{contents:source,resolveDir:process.cwd(),loader:"tsx"},bundle:true,format:"iife",write:false,jsx:"automatic"});
 const js=output.outputFiles[0].text;
 server=createServer((req,res)=>{if(req.url==="/fixture.js"){res.setHeader("Content-Type","application/javascript");res.end(js)}else{res.setHeader("Content-Type","text/html");res.end('<!doctype html><div id="root"></div><script src="/fixture.js"></script>')}});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 child=spawn(process.env.CHROMIUM_BIN||"/usr/bin/chromium",["--headless","--no-sandbox","--disable-gpu","--disable-dev-shm-usage","--disable-background-networking","--disable-extensions","--no-proxy-server","--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--remote-debugging-pipe","--user-data-dir="+dir,"about:blank"],{stdio:["ignore","ignore","ignore","pipe","pipe"]});
 childClosed=new Promise(resolve=>child.once("close",resolve));
 // Real-time CDP polling rather than virtual time: WebCrypto digest work
 // runs asynchronously outside the virtual timer, so accelerated timers
 // can otherwise race a valid browser result.
 const pending=new Map(),decoder=new StringDecoder("utf8");let sequence=0,buffer="",closed=false;
 const stopped=()=>{closed=true;for(const p of pending.values()){clearTimeout(p.timer);p.reject(Error("Chromium stopped"))}pending.clear()};
 child.on("error",stopped);child.on("exit",stopped);
 child.stdio[4].on("data",chunk=>{
   buffer+=decoder.write(chunk);
   if(buffer.length>2*1024*1024){stopped();return}
   for(;;){const i=buffer.indexOf("\0");if(i<0)break;const message=JSON.parse(buffer.slice(0,i));buffer=buffer.slice(i+1);const p=pending.get(message.id);if(!p)continue;pending.delete(message.id);clearTimeout(p.timer);if(message.error)p.reject(Error("Chromium protocol rejected operation"));else p.resolve(message.result)}
 });
 function cdp(method,params={},sessionId){
   if(closed)return Promise.reject(Error("Chromium stopped"));
   const id=++sequence;
   return new Promise((resolve,reject)=>{const timer=setTimeout(()=>{pending.delete(id);reject(Error("Chromium protocol timeout"))},10000);pending.set(id,{resolve,reject,timer});child.stdio[3].write(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})})+"\0")});
 }
 const target=await cdp("Target.createTarget",{url:"about:blank"});
 const {sessionId}=await cdp("Target.attachToTarget",{targetId:target.targetId,flatten:true});
 await cdp("Page.enable",{},sessionId);
 const nav=await cdp("Page.navigate",{url:origin},sessionId);
 if(nav.errorText)throw Error("Chromium fixture navigation failed");
 const deadline=Date.now()+15000;let result="";
 while(Date.now()<deadline){
   const value=await cdp("Runtime.evaluate",{expression:"JSON.stringify({result:document.body?.dataset.result,error:document.body?.dataset.error})",returnByValue:true},sessionId);
   if(value.result?.value){const state=JSON.parse(value.result.value);if(state.result==="fail")throw Error("Chromium publication smoke failed: "+state.error);if(state.result==="pass"){result="pass";break}}
   await new Promise(resolve=>setTimeout(resolve,100));
 }
 if(result!=="pass")throw Error("Chromium publication smoke timed out");
 console.log("Chromium: exact patch preview, explicit approval, single request, observed draft receipt passed.");
}finally{
 // The browser may still flush its profile after SIGTERM; wait for its
 // process and pipes to close before removing the disposable directory.
 const waitClosed=async()=>{
  let timer;
  try{return await Promise.race([childClosed.then(()=>true),new Promise(resolve=>{timer=setTimeout(()=>resolve(false),5000)})]);}
  finally{clearTimeout(timer);}
 };
 try{
  if(child){child.kill();if(!await waitClosed()){child.kill("SIGKILL");if(!await waitClosed())throw Error("Chromium did not stop");}}
 }finally{
  if(server)await new Promise(resolve=>server.close(resolve));
  await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});
 }
}
