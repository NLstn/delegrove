// Disposable loopback Chromium component fixture; no real service or user data.
import { build } from "esbuild";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
const wait=async(f)=>{for(let i=0;i<100;i++){if(f())return;await new Promise(r=>setTimeout(r,25));}throw Error("expected state missing")};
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
let server,child;
try{
 const output=await build({stdin:{contents:source,resolveDir:process.cwd(),loader:"tsx"},bundle:true,format:"iife",write:false,jsx:"automatic"});
 const js=output.outputFiles[0].text;
 server=createServer((req,res)=>{if(req.url==="/fixture.js"){res.setHeader("Content-Type","application/javascript");res.end(js)}else{res.setHeader("Content-Type","text/html");res.end('<!doctype html><div id="root"></div><script src="/fixture.js"></script>')}});
 await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
 const origin="http://127.0.0.1:"+server.address().port;
 child=spawn(process.env.CHROMIUM_BIN||"/usr/bin/chromium",["--headless","--no-sandbox","--disable-gpu","--disable-dev-shm-usage","--disable-background-networking","--disable-extensions","--no-proxy-server","--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1","--virtual-time-budget=12000","--dump-dom","--user-data-dir="+dir,origin],{stdio:["ignore","pipe","pipe"]});
 let html="",stderr="";child.stderr.on("data",c=>{stderr+=c;if(stderr.length>4000)stderr=stderr.slice(-4000)});child.stdout.on("data",chunk=>{html+=chunk;if(html.length>1024*1024)child.kill()});
 const code=await new Promise((resolve,reject)=>{child.on("error",reject);child.on("exit",resolve);});
 if(code!==0||!html.includes('data-result="pass"'))throw Error("Chromium publication smoke failed: "+(html.match(/data-error="([^"]*)"/)?.[1]??("state missing; code="+code+"; html="+html.slice(0,200)+"; stderr="+stderr.slice(-600))));
 console.log("Chromium: exact patch preview, explicit approval, single request, observed draft receipt passed.");
}finally{child?.kill();if(server)await new Promise(resolve=>server.close(resolve));await rm(dir,{recursive:true,force:true});}
