// Disposable loopback Chromium component fixture; no real service or user data.
import { build } from "esbuild";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { StringDecoder } from "node:string_decoder";
const dir=await mkdtemp(join(tmpdir(),"delegrove-operations-browser-"));
const source=`
import React from "react";import {createRoot} from "react-dom/client";
import {OperationsDashboard} from "./src/operations";
let calls=0, denied=false;
const snapshot={observedAt:"2026-12-30T07:00:00Z",windowFrom:"2026-12-29T07:00:00Z",
queued:3,queueAgeKnown:2,oldestQueuedSeconds:20,activeReservations:2,reservationCapacityKnown:1,reservedCpuMilli:null,reservedMemoryMiB:null,
expiredReservations:1,oldestExpiredSeconds:5,orphanCandidates:0,oldestOrphanCandidateSeconds:null,
terminalReceipts:2,workerLost:1,failedStarts:0,infrastructureFailures:1,queueClaimKnown:1,queueClaimP95Seconds:12,startDelayKnown:1,startDelayP95Seconds:3,preclaimCheckKnown:1,preclaimCheckP95Seconds:0.25,
workspaceStopReleaseKnown:0,workspaceStopReleaseP95Seconds:null,storageReleaseKnown:0,storageReleaseP95Seconds:null,
gatewayFinished:4,gatewayErrors:1,gatewayDenied:1,gatewayThrottled:0,gatewayBudgetExceeded:0,gatewayCancelled:1};
globalThis.fetch=async(path,init)=>{
 if(path!=="/access/operations"||init.cache!=="no-store"||init.credentials!=="same-origin"||init.redirect!=="error")throw Error("unexpected request");
 calls++;
 if(denied)return new Response('{"error":{"message":"private-canary"}}',{status:403});
 return new Response(JSON.stringify({...snapshot,queued:calls===1?3:6}),{headers:{"Content-Type":"application/json"}});
};
const root=createRoot(document.getElementById("root"));root.render(<OperationsDashboard/>);
const button=()=>Array.from(document.querySelectorAll("button")).find(x=>x.textContent.trim()==="Refresh snapshot");
const stat=(label)=>Array.from(document.querySelectorAll(".stat")).find(x=>x.querySelector("span")?.textContent===label)?.querySelector("strong")?.textContent;
const wait=async(f)=>{for(let i=0;i<400;i++){if(f())return;await new Promise(r=>setTimeout(r,25));}throw Error("expected state missing")};
(async()=>{try{
 await wait(()=>stat("Queued attempts")==="3");
 if(stat("Reserved CPU")!=="Unknown"||stat("Preclaim installation verification (p95)")!=="0.25 s"||stat("Workspace stop observed to release (p95)")!=="Unknown"||calls!==1)throw Error("unknown observations were fabricated");
 button().click();await wait(()=>stat("Queued attempts")==="6");
 denied=true;button().click();await wait(()=>document.body.textContent.includes("Operations reporting is unavailable"));
 if(stat("Queued attempts")!==undefined||document.body.textContent.includes("private-canary")||calls!==3)throw Error("denied result remained visible");
 document.body.dataset.result="pass";
}catch(e){document.body.dataset.result="fail";document.body.dataset.error=String(e.message)}})();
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
   if(value.result?.value){const state=JSON.parse(value.result.value);if(state.result==="fail")throw Error("Chromium operations smoke failed: "+state.error);if(state.result==="pass"){result="pass";break}}
   await new Promise(resolve=>setTimeout(resolve,100));
 }
 if(result!=="pass")throw Error("Chromium operations smoke timed out");
 console.log("Chromium: operation snapshot, unknown measures, refresh and denied-response clearing passed.");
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
