// Disposable test-only Chromium CDP driver. No network endpoints other than
// the exact synthetic loopback TLS gateway. Cookie and expected fixture data
// arrive on stdin, never argv, stdout, browser logs, or persistent profiles.
import {spawn} from "node:child_process";
import {mkdtemp, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join, isAbsolute} from "node:path";
import {once} from "node:events";
import {StringDecoder} from "node:string_decoder";
const origin = "https://delegrove.example.test";
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
let phase = "input", raw="", navigationError="";
for await (const chunk of process.stdin) {raw+=chunk;if(raw.length>16000) throw Error("fixture input limit");}
const cfg=JSON.parse(raw);raw="";
if(!isAbsolute(cfg.chrome)||!Number.isInteger(cfg.port)||cfg.port<1024||cfg.port>65535||!(/^[A-Za-z0-9+/]{43}=$/).test(cfg.pin)||!uuid.test(cfg.team)||!uuid.test(cfg.session)||typeof cfg.cookie!=="string"||cfg.cookie.length<1||cfg.cookie.length>4096||!Array.isArray(cfg.expected)||cfg.expected.length<1||cfg.expected.length>4||!cfg.expected.every(x=>typeof x==="string"&&x.length>0&&x.length<200)||!['retained','live-revocation','linked-retained','foreign-link'].includes(cfg.mode))throw Error("invalid synthetic browser fixture");
const dir=await mkdtemp(join(tmpdir(),"delegrove-browser-fixture-"));
const browser=spawn(cfg.chrome,["--no-sandbox","--disable-gpu","--disable-dev-shm-usage","--disable-background-networking","--disable-extensions","--no-proxy-server","--proxy-server=direct://","--proxy-bypass-list=delegrove.example.test;127.0.0.1;localhost","--remote-debugging-pipe",`--user-data-dir=${dir}`,`--host-resolver-rules=MAP delegrove.example.test 127.0.0.1:${cfg.port}, MAP * ~NOTFOUND`,`--ignore-certificate-errors-spki-list=${cfg.pin}`,"about:blank"],{stdio:["ignore","ignore","ignore","pipe","pipe"],env:{PATH:process.env.PATH??"/usr/bin:/bin",HOME:dir,TMPDIR:dir,LANG:"C.UTF-8",NO_PROXY:"delegrove.example.test,localhost,127.0.0.1"}});
let sequence=0, pending=new Map(),buffer="",closed=false;
// Only bounded status codes for known synthetic routes; never log URLs,
// headers, bodies, request IDs, or rendered private text.
const network={availability:[],replay:[],controls:[],sessions:[],linked:[],failed:0,aborted:0};
const tracked=new Map();
function routeKind(raw){
 try{const u=new URL(raw);if(u.origin!==origin)return;
 if(/^\/interactive\/sessions\/[0-9a-f-]{36}\/availability$/.test(u.pathname))return "availability";
 if(/^\/interactive\/sessions\/[0-9a-f-]{36}\/executions\/[0-9a-f-]{36}\/replay$/.test(u.pathname))return "replay";
 if(/^\/interactive\/sessions\/[0-9a-f-]{36}\/executions\/[0-9a-f-]{36}\/(permissions|finish|stream)$/.test(u.pathname))return "controls";
 if(u.pathname==="/odata/Sessions")return "sessions";
 if(/^\/odata\/Sessions\([0-9a-f-]{36}\)$/.test(u.pathname))return "linked";
 }catch{}
}
function observe(message){
 const p=message.params;
 if(message.method==="Network.requestWillBeSent"&&tracked.size<64){const kind=routeKind(p.request?.url);if(kind)tracked.set(p.requestId,kind);}
 if(message.method==="Network.responseReceived"){const kind=tracked.get(p.requestId);if(kind&&network[kind].length<8&&Number.isInteger(p.response?.status))network[kind].push(p.response.status);}
 if(message.method==="Network.loadingFinished"||message.method==="Network.loadingFailed"){if(tracked.delete(p.requestId)&&message.method==="Network.loadingFailed"){if(p.canceled)network.aborted++;else network.failed++;}}
}
const protocolDecoder=new StringDecoder("utf8");
const failPending=()=>{closed=true;for(const p of pending.values()){clearTimeout(p.timer);p.reject(Error("browser stopped"));}pending.clear();};
browser.on("error",failPending);browser.on("exit",failPending);
browser.stdio[4].on("data",chunk=>{buffer+=protocolDecoder.write(chunk);if(buffer.length>2*1024*1024){failPending();return;}for(;;){let i=buffer.indexOf("\0");if(i<0)break;const message=JSON.parse(buffer.slice(0,i));buffer=buffer.slice(i+1);if(message.method){observe(message);continue;}const p=pending.get(message.id);if(!p)continue;pending.delete(message.id);clearTimeout(p.timer);if(message.error)p.reject(Error("browser protocol rejected operation"));else p.resolve(message.result);}});
function cdp(method,params={},sessionId){if(closed)return Promise.reject(Error("browser stopped"));const id=++sequence;return new Promise((resolve,reject)=>{const timer=setTimeout(()=>{pending.delete(id);reject(Error("browser protocol timeout"));},12000);pending.set(id,{resolve,reject,timer});browser.stdio[3].write(JSON.stringify({id,method,params,...(sessionId?{sessionId}:{})})+"\0");});}
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
let sessionId, pageObjectId;
// CDP arguments are serialized as data, never interpolated into executed
// JavaScript. Only fixed, locally defined functions run inside the page.
async function call(fn,...args){const r=await cdp("Runtime.callFunctionOn",{objectId:pageObjectId,functionDeclaration:fn.toString(),arguments:args.map(value=>({value})),returnByValue:true,awaitPromise:true},sessionId);if(r.exceptionDetails)throw Error("browser expression failed");return r.result?.value;}
async function wait(fn,label,timeout=30000,...args){phase=label;const deadline=Date.now()+timeout;while(Date.now()<deadline){try{if(await call(fn,...args))return;}catch{}await sleep(100);}throw Error("browser element or state not reached");}
function accountTeamReady(expectedOrigin,team){return location.origin===expectedOrigin && Array.from(document.querySelector('.account-controls select')?.options??[]).some(option=>option.value===team);}
function selectTeam(team){const s=document.querySelector('.account-controls select');if(s.value!==team){Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(s,team);s.dispatchEvent(new Event('change',{bubbles:true}));}return true;}
function sessionButton(id,click){const b=Array.from(document.querySelectorAll('button[data-session-id]')).find(el=>el.dataset.sessionId===id);if(click&&b)b.click();return !!b;}
// Session list selection is a React update; the previously selected
// session panel can still be present immediately after a click. Require both
// selected list item and actual bound conversation panel before interacting.
function sessionSelected(id){return document.querySelector('[data-detail-session-id]')?.dataset.detailSessionId===id && (location.hash==='#session='+id||document.querySelector('button.selected[data-session-id]')?.dataset.sessionId===id);}
function conversationButton(name,click,id){if(document.querySelector('[data-detail-session-id]')?.dataset.detailSessionId!==id)return false;const panel=Array.from(document.querySelectorAll('section[aria-label="Interactive session"]')).find(el=>el.dataset.interactiveSessionId===id);const b=Array.from(panel?.querySelectorAll('button')??[]).find(el=>el.textContent.trim()===name&&!el.disabled);if(click&&b)b.click();return !!b;}
// Use a real pointer press/release on the currently hit-tested button,
// not HTMLElement.click() on a node that can be replaced during React work.
function conversationPoint(name,id){
 if(document.querySelector('[data-detail-session-id]')?.dataset.detailSessionId!==id)return;
 const panel=Array.from(document.querySelectorAll('section[aria-label="Interactive session"]')).find(el=>el.dataset.interactiveSessionId===id);
 const b=Array.from(panel?.querySelectorAll('button')??[]).find(el=>el.textContent.trim()===name&&!el.disabled);
 if(!b)return;
 b.scrollIntoView({block:"center",inline:"center",behavior:"instant"});
 const r=b.getBoundingClientRect(),x=r.left+r.width/2,y=r.top+r.height/2;
 if(r.width<=0||r.height<=0||document.elementFromPoint(x,y)?.closest("button")!==b)return;
 return {x,y};
}
async function pointerConversation(name,id){
 const p=await call(conversationPoint,name,id);
 if(!p||!Number.isFinite(p.x)||!Number.isFinite(p.y))throw Error("synthetic button not hit-testable");
 await cdp("Input.dispatchMouseEvent",{type:"mousePressed",x:p.x,y:p.y,button:"left",buttons:1,clickCount:1},sessionId);
 await cdp("Input.dispatchMouseEvent",{type:"mouseReleased",x:p.x,y:p.y,button:"left",buttons:0,clickCount:1},sessionId);
}
function transcriptReady(expected,id){if(document.querySelector('[data-detail-session-id]')?.dataset.detailSessionId!==id)return false;const panel=Array.from(document.querySelectorAll('section[aria-label="Interactive session"]')).find(el=>el.dataset.interactiveSessionId===id);return expected.every(text=>Array.from(panel?.querySelectorAll('article pre')??[]).some(el=>el.textContent===text));}
function revokedOutputCleared(id){if(document.querySelector('[data-detail-session-id]')?.dataset.detailSessionId!==id)return false;const panel=Array.from(document.querySelectorAll('section[aria-label="Interactive session"]')).find(el=>el.dataset.interactiveSessionId===id);return panel?.textContent.includes('Private output was cleared')&&!panel.querySelector('article pre');}
function transcriptClosed(id){if(document.querySelector('[data-detail-session-id]')?.dataset.detailSessionId!==id)return false;const panel=Array.from(document.querySelectorAll('section[aria-label="Interactive session"]')).find(el=>el.dataset.interactiveSessionId===id);return Array.from(panel?.querySelectorAll('button')??[]).some(b=>b.textContent.trim()==='Open conversation'&&!b.disabled)&&!panel?.querySelector('article pre');}
function browserState(expectedOrigin,expected,id){
 const panel=Array.from(document.querySelectorAll('section[aria-label="Interactive session"]')).find(el=>el.dataset.interactiveSessionId===id);
 const articles=Array.from(panel?.querySelectorAll('article pre')??[]);
 const buttons=Array.from(panel?.querySelectorAll('button')??[]);
 const hasButton=label=>buttons.some(b=>b.textContent.trim()===label);
 return {sameOrigin:location.origin===expectedOrigin,account:!!document.querySelector('.account-controls'),team:!!document.querySelector('.account-controls select'),signin:document.body?.textContent.includes('Sign in'),failed:document.body?.textContent.includes('Could not'),options:document.querySelector('.account-controls select')?.options.length??0,visible:document.visibilityState==="visible",selected:document.querySelector('[data-detail-session-id]')?.dataset.detailSessionId===id,panel:!!panel,otherPanel:Array.from(document.querySelectorAll('section[aria-label="Interactive session"]')).some(el=>el.dataset.interactiveSessionId!==id),open:hasButton("Open conversation"),close:hasButton("Close conversation"),checking:hasButton("Checking…"),alert:!!panel?.querySelector('[role="alert"]'),responses:Math.min(articles.length,512),matches:expected.filter(text=>articles.some(el=>el.textContent===text)).length,historyNotice:panel?.textContent.includes("Earlier responses are no longer retained")??false};
}
try {
 phase="browser-start";
 const target=await cdp("Target.createTarget",{url:"about:blank"});
 ({sessionId}=await cdp("Target.attachToTarget",{targetId:target.targetId,flatten:true}));
 await cdp("Page.enable",{},sessionId);await cdp("Network.enable",{},sessionId);await cdp("Page.bringToFront",{},sessionId);
 const set=await cdp("Network.setCookie",{name:"__Host-delegrove-session",value:cfg.cookie,url:origin+"/",path:"/",secure:true,httpOnly:true,sameSite:"Lax"},sessionId);cfg.cookie="";
 if(!set.success)throw Error("synthetic cookie rejected");
 const linked=cfg.mode==="linked-retained"||cfg.mode==="foreign-link";
 const navigation=await cdp("Page.navigate",{url:origin+"/"+(linked?"#session="+cfg.session:"")},sessionId);navigationError=navigation.errorText??"";if(navigationError){phase="navigation";throw Error("navigation failed");}
 // Obtain a global object after navigation. Page.navigate resolves before
 // loading completes, so reacquire it while waiting for the target origin.
 phase="OIDC account and team";
 const pageDeadline=Date.now()+30000;
 while(Date.now()<pageDeadline){try{const r=await cdp("Runtime.evaluate",{expression:"globalThis",returnByValue:false},sessionId);pageObjectId=r.result?.objectId;if(pageObjectId&&await call(accountTeamReady,origin,cfg.team))break;}catch{}pageObjectId=undefined;await sleep(100);}
 if(!pageObjectId)throw Error("browser element or state not reached");
 await call(selectTeam,cfg.team);
 if(cfg.mode==="foreign-link"){
  await wait(()=>!!document.querySelector(".detail")?.textContent.includes("Linked session is unavailable"),"foreign linked session denied",30000);
  if(await call(sessionSelected,cfg.session)||await call((expected)=>expected.some(s=>document.body.textContent.includes(s)),cfg.expected)||network.linked[0]!==404||network.availability.length||network.replay.length)throw Error("foreign linked session exposed private data or controls");
 }else{
 if(!linked){
  await wait(sessionButton,"scoped session list",30000,cfg.session,false);
  if(!await call(sessionButton,cfg.session,true))throw Error("synthetic session disappeared");
 }
 await wait(sessionSelected,"exact scoped session selection",30000,cfg.session);
 if(linked){
  await wait(()=>document.querySelectorAll('button[data-session-id]').length===100,"full first session page",30000);
  if(await call(sessionButton,cfg.session,false)||network.linked[0]!==200)throw Error("linked session must be loaded outside the first page by exact authorized read");
 }
 await wait(conversationButton,"owner conversation availability",30000,"Open conversation",false,cfg.session);
 await pointerConversation("Open conversation",cfg.session);
 await wait(conversationButton,"owner conversation opened",10000,"Close conversation",false,cfg.session);
 await wait(transcriptReady,"authorized transcript",40000,cfg.expected,cfg.session);
 if(cfg.mode==="live-revocation"){
  await wait(revokedOutputCleared,"revoked live output cleared",40000,cfg.session);
 }else{
  if(await call(conversationButton,"Send follow-up",false,cfg.session)||await call(conversationButton,"Finish session",false,cfg.session))throw Error("terminal conversation exposes live mutation");
 }
 await wait(conversationButton,"close control",30000,"Close conversation",false,cfg.session);
 await pointerConversation("Close conversation",cfg.session);
 await wait(transcriptClosed,"closed transcript cleared",30000,cfg.session);
 }
 console.log("PASS synthetic owner browser conversation");
}catch{let state="";try{if(pageObjectId)state=JSON.stringify(await call(browserState,origin,cfg.expected,cfg.session));}catch{}console.error(`FAIL synthetic browser fixture: ${phase} ${navigationError} ${state} network=${JSON.stringify(network)}`);process.exitCode=1;}
finally{try{await cdp("Browser.close");}catch{}if(!closed)browser.kill("SIGTERM");try{await Promise.race([once(browser,"exit"),sleep(1500)]);}catch{}if(!closed)browser.kill("SIGKILL");await rm(dir,{recursive:true,force:true,maxRetries:3,retryDelay:100});}
