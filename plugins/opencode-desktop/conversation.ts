/**
 * Dormant native conversation reducer for the read-only v1 wire.
 * The launcher does not request network capability or connect this reducer
 * yet. An installed plugin must clear it on close/hide/revocation.
 */
const MAX_FRAME = 512 * 1024;
const MAX_ITEM = 64 * 1024;
const MAX_ITEMS = 64;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ZERO = "00000000-0000-0000-0000-000000000000";
const validId = (v: unknown): v is string =>
  typeof v === "string" && v.length === 36 && UUID.test(v) && v !== ZERO;
const cursor = (v: unknown): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

type ObjectRecord = Record<string, unknown>;
function exact(v: unknown, keys: string[]): v is ObjectRecord {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const own = Object.keys(v);
  return own.length === keys.length && keys.every(k => Object.prototype.hasOwnProperty.call(v, k));
}
// Do not depend on a browser TextEncoder in the native Rune plugin host.
// Reject unpaired UTF-16 surrogates instead of silently substituting bytes.
export function utf8Size(s: string): number {
  let n = 0;
  for (let i=0;i<s.length;i++) {
    const c=s.charCodeAt(i);
    if(c<=0x7f)n++;
    else if(c<=0x7ff)n+=2;
    else if(c>=0xd800&&c<=0xdbff){
      const low=s.charCodeAt(++i);
      if(!(low>=0xdc00&&low<=0xdfff))return Infinity;
      n+=4;
    }else if(c>=0xdc00&&c<=0xdfff)return Infinity;
    else n+=3;
  }
  return n;
}
export interface Reply {
  sequence: number;
  text: string;
  redacted: boolean;
}
type Status = "waiting" | "challenge" | "approved" | "gap" | "closed";
export interface Conversation {
  sessionId: string;
  status: Status;
  executionId?: string;
  challengeId?: string;
  code?: string;
  expiresIn?: number;
  after: number;
  replies: Reply[];
  trimmed: boolean;
}
export function newConversation(sessionId: string): Conversation {
  if(!validId(sessionId))throw new Error("invalid session");
  return {sessionId,status:"waiting",after:0,replies:[],trimmed:false};
}
export function pairingRequest(state: Conversation): string {
  if(state.status!=="waiting" || !validId(state.sessionId))throw new Error("invalid pairing state");
  return JSON.stringify({version:1,type:"pair",sessionId:state.sessionId,after:0});
}
// A disconnect or rejected frame must remove all previous response text and
// pairing code; retaining a cursor but not its display would silently skip
// history on a fresh connection, so a new approval always starts at zero.
export function closeConversation(state: Conversation): Conversation {
  return {...newConversation(state.sessionId),status:"closed"};
}
export function receiveConversation(state: Conversation, raw: string): Conversation {
  if(state.status==="closed"||state.status==="gap")return closeConversation(state);
  if(typeof raw!=="string"||raw.length>MAX_FRAME||utf8Size(raw)>MAX_FRAME)return closeConversation(state);
  let frame:unknown;
  try {frame=JSON.parse(raw);}catch{return closeConversation(state);}
  if(exact(frame,["version","type","challengeId","code","expiresIn"])&&
    frame.version===1&&frame.type==="challenge"&&state.status==="waiting"&&
    validId(frame.challengeId)&&typeof frame.code==="string"&&frame.code.length===8&&/^[0-9]{8}$/.test(frame.code)&&
    cursor(frame.expiresIn)&&frame.expiresIn>=1&&frame.expiresIn<=300) {
    return {...state,status:"challenge",challengeId:frame.challengeId,code:frame.code,expiresIn:frame.expiresIn};
  }
  if(exact(frame,["version","type","sessionId","executionId","expiresIn"])&&frame.version===1&&frame.type==="approved"&&
    state.status==="challenge"&&frame.sessionId===state.sessionId&&validId(frame.executionId)&&
    cursor(frame.expiresIn)&&frame.expiresIn>=1&&frame.expiresIn<=900){
    return {...newConversation(state.sessionId),status:"approved",executionId:frame.executionId,expiresIn:frame.expiresIn};
  }
  if(exact(frame,["version","type"])&&frame.version===1) {
    if(frame.type==="heartbeat"&&state.status==="approved")return state;
    if(frame.type==="end"||frame.type==="unavailable"||frame.type==="reauthorize")return closeConversation(state);
  }
  if(!exact(frame,["version","type","sessionId","executionId","after","page"])||
    frame.version!==1||frame.type!=="replay"||state.status!=="approved"||
    frame.sessionId!==state.sessionId||frame.executionId!==state.executionId||
    frame.after!==state.after||!exact(frame.page,["replayFloor","lastSequence","gap","items"]))return closeConversation(state);
  const p=frame.page;
  if(!cursor(p.replayFloor)||!cursor(p.lastSequence)||p.lastSequence<Math.max(p.replayFloor,state.after)||
    typeof p.gap!=="boolean"||!Array.isArray(p.items)||p.items.length>32)return closeConversation(state);
  if(p.gap) return p.items.length===0?{...closeConversation(state),status:"gap"}:closeConversation(state);
  if(p.replayFloor>state.after||p.items.length===0)return closeConversation(state);
  let next=state.after;
  const replies:Reply[]=state.replies.slice();
  for(const item of p.items){
    if(!exact(item,["sequence","kind","text","redacted"])||!cursor(item.sequence)||
      item.sequence!==next+1||item.sequence>p.lastSequence||item.kind!=="assistant.completed"||
      typeof item.text!=="string"||item.text.length===0||utf8Size(item.text)>MAX_ITEM||
      typeof item.redacted!=="boolean")return closeConversation(state);
    next=item.sequence;
    replies.push({sequence:next,text:item.text,redacted:item.redacted});
  }
  let bytes=replies.reduce((sum,item)=>sum+utf8Size(item.text),0),trimmed=state.trimmed;
  while(replies.length>MAX_ITEMS||bytes>MAX_FRAME){
    const removed=replies.shift()!;
    bytes-=utf8Size(removed.text);
    trimmed=true;
  }
  return {...state,replies,after:next,trimmed};
}
