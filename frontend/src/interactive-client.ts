const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const id = (v: unknown): v is string => typeof v === "string" && idPattern.test(v) && v !== "00000000-0000-0000-0000-000000000000";
const integer = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const size = (v: string) => new TextEncoder().encode(v).length;
export const validMessage = (v: string) => v.trim().length > 0 && size(v) <= 64 * 1024;
type ResumeBlockCode = "resume-queue-full"|"resume-rate-limit"|"resume-policy-disabled"|"resume-size-changed";
const resumeBlockStatus: Record<ResumeBlockCode,number>={"resume-queue-full":429,"resume-rate-limit":429,"resume-policy-disabled":403,"resume-size-changed":409};
export class InteractiveError extends Error {
  readonly status: number;
  readonly resumeBlock?: ResumeBlockCode;
  constructor(status: number,resumeBlock?: ResumeBlockCode) {
    super([401, 403, 404].includes(status) ? "Interaction is unavailable or no longer accessible." : "Interaction could not be verified. Please recheck access.");
    this.status = status;this.resumeBlock=resumeBlock;
  }
}
// The API maps only an authenticated owner's fixed local policy code.
// Never render a provider-supplied error body or arbitrary error text.
export function resumeFailureMessage(e: InteractiveError): string {
 switch(e.resumeBlock){
  case "resume-queue-full": return "The permitted queue is full. Wait or cancel a queued task before retrying.";
  case "resume-rate-limit": return "The submission rate limit was reached. Try again shortly.";
  case "resume-policy-disabled": return "Current policy does not permit this runner or new submissions.";
  case "resume-size-changed": return "The frozen runner size has changed. Resume will not silently change your environment.";
 }
 return e.status===429?"Queue or rate limit reached. Recheck before retrying.":"Resume is unavailable. Recheck repository access, profile/model policy and checkpoint retention.";
}
async function readResumeBlock(response:Response):Promise<ResumeBlockCode|undefined>{
 if(![403,409,429].includes(response.status)||response.headers.get("Content-Type")!=="application/json"||!response.body)return;
 const reader=response.body.getReader(),decoder=new TextDecoder("utf-8",{fatal:true});let raw="",total=0;
 try {
  for(;;){const chunk=await reader.read();if(chunk.done)break;total+=chunk.value.length;if(total>1024)return;raw+=decoder.decode(chunk.value,{stream:true});}
  raw+=decoder.decode();const v=JSON.parse(raw);
  if(!v||typeof v!=="object"||Array.isArray(v)||Object.keys(v).length!==1||typeof v.code!=="string"||!Object.hasOwn(resumeBlockStatus,v.code))return;
  const code=v.code as ResumeBlockCode;return resumeBlockStatus[code]===response.status?code:undefined;
 }catch{return;}finally{await reader.cancel().catch(()=>{});}
}
const invalid = (): never => { throw new InteractiveError(0); };
const required = (v: string) => id(v) ? v : invalid();
const object = (v: any) => v && typeof v === "object" && !Array.isArray(v);
const commandState = (v: unknown) => typeof v === "string" && ["queued", "claimed", "acknowledged", "expired", "indeterminate"].includes(v);
export type ReplayItem = { sequence: number; kind: "assistant.completed"; text: string; redacted: boolean };
export type Replay = { replayFloor: number; lastSequence: number; gap: boolean; items: ReplayItem[] };
export type Permission = { id: string; action: "read"; resources: string[] | null; expiresMillis: number; state: string; decisionId: string | null };
export type MessageStatus = { id: string; sequence: number; state: string; expiresMillis: number };
export type Availability = {executionId?: string; canSuspend: boolean; canResume: boolean};
export type Finish = { readyId: string; requestId: string | null; state: "ready" | "requested" | "accepted"; expiresMillis: number };
function permission(p: any, expected?: string): p is Permission {
  if (!object(p) || !id(p.id) || (expected && p.id !== expected) || p.action !== "read" || !integer(p.expiresMillis) || p.expiresMillis <= 0) return false;
  if (p.state === "pending") return p.decisionId === null && Array.isArray(p.resources) && p.resources.length > 0 && p.resources.length <= 16 && p.resources.every((x: unknown) => typeof x === "string" && x.length > 0 && size(x) <= 512);
  return (p.resources === null || (Array.isArray(p.resources) && p.resources.length === 0)) && ((p.decisionId === null && p.state === "expired") || (id(p.decisionId) && commandState(p.state)));
}
function finish(v: any): v is Finish {
  return object(v) && id(v.readyId) && integer(v.expiresMillis) && v.expiresMillis > 0 && ((v.state === "ready" && v.requestId === null) || (["requested", "accepted"].includes(v.state) && id(v.requestId)));
}
function replayPage(v: any, after: number): Replay {
  if (!object(v) || !integer(v.replayFloor) || !integer(v.lastSequence) || v.lastSequence < Math.max(v.replayFloor, after) || typeof v.gap !== "boolean" || !Array.isArray(v.items) || v.items.length > 32) return invalid();
  if (v.gap) return v.items.length === 0 ? v : invalid();
  if (after < v.replayFloor || (!v.items.length && after !== v.lastSequence)) return invalid();
  if (!v.items.every((i: any, index: number) => object(i) && i.sequence === after + index + 1 && i.sequence <= v.lastSequence && i.kind === "assistant.completed" && typeof i.text === "string" && size(i.text) <= 65536 && i.text.length > 0 && typeof i.redacted === "boolean")) return invalid();
  return v;
}

// The fixed same-origin fetch transport permits the effective team header,
// unlike native EventSource. Only the server's bounded typed SSE grammar is
// accepted; malformed frames and an unexpected EOF are not a successful end.
async function consumeReplayStream(response: Response, after: number, onPage: (page: Replay) => void): Promise<"end" | "gap"> {
  if (!response.ok) throw new InteractiveError(response.status);
  if (response.headers.get("Content-Type") !== "text/event-stream; charset=utf-8" || !response.body) return invalid();
  const reader = response.body.getReader(), decoder = new TextDecoder("utf-8", {fatal: true});
  const limit = 512 * 1024 + 256;
  const buffer = new Uint8Array(limit);
  let length = 0, frames = 0;
  function frame(block: string): "end" | "gap" | undefined {
    if (++frames > 9 || size(block) > limit) return invalid();
    const lines = block.split("\n");
    let id: number | undefined;
    if (lines[0]?.startsWith("id: ")) {
      const raw = lines.shift()!.slice(4), value = Number(raw);
      if (!integer(value) || String(value) !== raw || value <= after) return invalid();
      id = value;
    }
    if (lines.length !== 2 || !lines[0].startsWith("event: ") || !lines[1].startsWith("data: ")) return invalid();
    const event = lines[0].slice(7), v = JSON.parse(lines[1].slice(6));
    if (event === "heartbeat" || event === "end") {
      if (id !== undefined || !object(v) || Object.keys(v).length !== 0) return invalid();
      return event === "end" ? "end" : undefined;
    }
    const page = replayPage(v, after);
    if (event === "gap") {
      if (id !== undefined || !page.gap) return invalid();
      onPage(page); return "gap";
    }
    if (event !== "replay" || page.gap || !page.items.length || id === undefined || page.items.at(-1)?.sequence !== id) return invalid();
    after = id; onPage(page);
  }
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) return invalid();
      // Delimiters are ASCII bytes and cannot occur inside a UTF-8 code
      // point. Bound memory before decoding; scan each byte only once.
      for (let i=0;i<chunk.value.length;i++) {
        if (length === limit) return invalid();
        const byte = chunk.value[i]; buffer[length++] = byte;
        if (byte !== 10 || length < 2 || buffer[length-2] !== 10) continue;
        const block = decoder.decode(buffer.subarray(0,length-2));
        buffer.fill(0,0,length); length = 0;
        const outcome = frame(block);
        if (outcome) return i+1 === chunk.value.length ? outcome : invalid();
      }
    }
  } catch { return invalid(); } finally { buffer.fill(0); await reader.cancel().catch(() => {}); }
}

// All URLs are fixed same-origin routes, with scope in the current team header.
// Never follow a redirect or expose untrusted error response text.
export function interactiveClient(session: string, team: string, fetcher: typeof fetch = fetch) {
  const root = `/interactive/sessions/${required(session)}`;
  const base = (execution: string) => `${root}/executions/${required(execution)}`;
  const request = async (path: string, signal: AbortSignal, payload?: object,resumeError=false): Promise<any> => {
    const headers: Record<string, string> = { Accept: "application/json", "X-Delegrove-Team": required(team) };
    if (payload) headers["Content-Type"] = "application/json";
    const response = await fetcher(path, { method: payload ? "POST" : "GET", credentials: "same-origin", redirect: "error", cache: "no-store", headers, signal, ...(payload ? {body: JSON.stringify(payload)} : {}) });
    if (!response.ok) throw new InteractiveError(response.status,resumeError?await readResumeBlock(response):undefined);
    if (!response.headers.get("Content-Type")?.startsWith("application/json") || !response.body) invalid();
    const reader = response.body!.getReader();
    let total = 0;
    const decoder = new TextDecoder("utf-8", {fatal: true});
    let raw = "";
    try {
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        total += chunk.value.length;
        if (total > 512 * 1024) invalid();
        raw += decoder.decode(chunk.value, {stream: true});
      }
      raw += decoder.decode();
      return JSON.parse(raw);
    } catch { return invalid(); } finally { await reader.cancel().catch(() => {}); }
  };
  const status = (v: any, expected: string): MessageStatus => object(v) && v.id === expected && integer(v.sequence) && v.sequence > 0 && commandState(v.state) && integer(v.expiresMillis) && v.expiresMillis > 0 ? v : invalid();
  const availabilityDetails = async (signal: AbortSignal): Promise<Availability> => {
    const v = await request(root + "/availability", signal);
    if (!object(v) || (v.canSuspend !== undefined && typeof v.canSuspend !== "boolean") || (v.canResume !== undefined && typeof v.canResume !== "boolean") || (v.canSuspend && v.canResume)) return invalid();
    if (v.available === false && v.executionId === undefined && !v.canSuspend && !v.canResume) return {canSuspend:false,canResume:false};
    if (v.available === true && id(v.executionId)) return {executionId:v.executionId,canSuspend:v.canSuspend===true,canResume:v.canResume===true};
    return invalid();
  };
  return {
    availabilityDetails,
    async availability(signal: AbortSignal): Promise<string | undefined> { return (await availabilityDetails(signal)).executionId; },
    async replay(execution: string, after: number, signal: AbortSignal): Promise<Replay> {
      if (!integer(after)) invalid();
      const v = await request(`${base(execution)}/replay?after=${after}`, signal);
      return replayPage(v, after);
    },
    async stream(execution: string, after: number, signal: AbortSignal, onPage: (page: Replay) => void): Promise<"end" | "gap"> {
      if (!integer(after)) return invalid();
      const response = await fetcher(base(execution) + "/stream", {
        method:"GET", credentials:"same-origin", redirect:"error", cache:"no-store", signal,
        headers:{Accept:"text/event-stream", "X-Delegrove-Team":required(team), "Last-Event-ID":String(after)},
      });
      return consumeReplayStream(response, after, onPage);
    },
    async permissions(execution: string, signal: AbortSignal): Promise<Permission[]> {
      const v = await request(base(execution) + "/permissions", signal);
      if (!object(v) || !Array.isArray(v.items) || v.items.length > 64 || !v.items.every((p: any) => permission(p) && p.state === "pending") || new Set(v.items.map((p: Permission) => p.id)).size !== v.items.length) return invalid();
      return v.items;
    },
    async permission(execution: string, permissionId: string, signal: AbortSignal): Promise<Permission> {
      const v = await request(`${base(execution)}/permissions/${required(permissionId)}`, signal);
      return permission(v, permissionId) ? v : invalid();
    },
    async decide(execution: string, permissionId: string, command: string, decision: "once" | "reject", signal: AbortSignal): Promise<MessageStatus> {
      if (!["once", "reject"].includes(decision)) invalid();
      const v = await request(`${base(execution)}/permissions/${required(permissionId)}/decision`, signal, {id: required(command), decision});
      return status(v, command);
    },
    async message(execution: string, command: string, text: string, signal: AbortSignal): Promise<MessageStatus> {
      if (!validMessage(text)) invalid();
      return status(await request(base(execution) + "/messages", signal, {id: required(command), text}), command);
    },
    async messageStatus(execution: string, command: string, signal: AbortSignal): Promise<MessageStatus> {
      return status(await request(`${base(execution)}/messages/${required(command)}`, signal), command);
    },
    async finishStatus(execution: string, signal: AbortSignal): Promise<Finish | null> {
      const v = await request(base(execution) + "/finish", signal);
      return object(v) && (v.status === null || finish(v.status)) ? v.status : invalid();
    },
    async suspend(execution: string, readyId: string, command: string, signal: AbortSignal): Promise<void> {
      const v = await request(base(execution)+"/suspend",signal,{id:required(command),readyId:required(readyId)});
      if (!object(v) || v.id!==command || v.state!=="requested") invalid();
    },
    async resume(execution: string, command: string, signal: AbortSignal): Promise<string> {
      const v = await request(base(execution)+"/resume",signal,{id:required(command)},true);
      return object(v) && v.id===command && v.state==="queued" && id(v.executionId) && v.executionId!==execution ? v.executionId : invalid();
    },
    async finish(execution: string, readyId: string, command: string, signal: AbortSignal): Promise<Finish> {
      const v = await request(base(execution) + "/finish", signal, {id: required(command), readyId: required(readyId)});
      return finish(v) && v.readyId === readyId && v.requestId === command ? v : invalid();
    },
  };
}
