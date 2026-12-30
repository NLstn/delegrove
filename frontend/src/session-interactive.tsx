import React, { useEffect, useRef, useState } from "react";
import { interactiveClient, InteractiveError, validMessage, resumeFailureMessage, type Replay, type ReplayItem, type Permission, type Finish } from "./interactive-client";

type Pending = { kind: "message"; id: string } | { kind: "permission"; id: string; permissionId: string } | { kind: "finish"; id: string; readyId: string };
type Lifecycle = { kind: "suspend"; id: string; readyId: string; from: string } | { kind: "resume"; id: string; from: string };
const pollMillis = 12000;

// Remounted by the parent on changing team/session. No persistent client-side
// copies, no auto-retrying mutations, and no upstream access polling until opened.
export function SessionInteractive({session, team, status}: {session: string; team: string; status: string}) {
  const [execution, setExecution] = useState<string>();
  const [canSuspend,setCanSuspend] = useState(false);
  const [canResume,setCanResume] = useState(false);
  const [lifecyclePending,setLifecyclePending] = useState<Lifecycle>();
  const [lifecycleAck,setLifecycleAck] = useState(false);
  const [opened, setOpened] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [items, setItems] = useState<ReplayItem[]>([]);
  const [more, setMore] = useState(false);
  const [historyNotice, setHistoryNotice] = useState("");
  const [transportNotice, setTransportNotice] = useState("");
  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [finish, setFinish] = useState<Finish | null>(null);
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState<Pending>();
  const [receipt, setReceipt] = useState("");
  const cursor = useRef(0);
  const history = useRef<ReplayItem[]>([]);
  const request = useRef<AbortController | null>(null);
  const streamRequest = useRef<AbortController | null>(null);
  const pollOnly = useRef(false);
  const client = interactiveClient(session, team);
  const live = status === "running";
  const currentStatus = useRef(status);
  currentStatus.current = status;
  const boundExecution = useRef<string | undefined>(undefined);
  const autoRefresh = useRef(true);

  function clearPrivate() {
    cursor.current = 0;
    history.current = [];
    setItems([]); setMore(false); setHistoryNotice(""); setPermissions([]); setFinish(null);
  }
  function closeStream() { streamRequest.current?.abort(); streamRequest.current = null; }
  function stop() {
    closeStream();
    request.current?.abort(); request.current = null;
    setBusy(false); clearPrivate();
  }
  // Discovery reads only local scope. Optional route absence is not an error on one-shot installs.
  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    async function discover() {
      try {
        const availability = await client.availabilityDetails(controller.signal);
        const id=availability.executionId;
        if (controller.signal.aborted) return;
        if (boundExecution.current !== id) {
          stop(); setOpened(false); setPending(undefined); setDraft(""); setReceipt(""); setError("");
          boundExecution.current = id; setLifecyclePending(undefined);setLifecycleAck(false);
        }
        setExecution(id);setCanSuspend(availability.canSuspend);setCanResume(availability.canResume);
        // A running session may be visible before the worker records its
        // workspace. Retry discovery only (no upstream checks) in that case.
        if (!id && live) timer = window.setTimeout(discover, pollMillis);
      } catch {
        if (!controller.signal.aborted) { stop(); setOpened(false); setExecution(undefined);setCanSuspend(false);setCanResume(false); boundExecution.current = undefined; setPending(undefined); setDraft(""); setReceipt(""); }
      }
    }
    void discover();
    return () => { controller.abort(); if (timer !== undefined) window.clearTimeout(timer); };
  }, [session, team, status]);
  useEffect(() => {
    if (lifecyclePending && status!==lifecyclePending.from) {setLifecyclePending(undefined);setLifecycleAck(false);}
  },[status,lifecyclePending]);
  useEffect(() => () => { request.current?.abort(); streamRequest.current?.abort(); }, []);
  function start() {
    if (request.current || !execution) return undefined;
    const controller = new AbortController(); request.current = controller;
    setBusy(true); setError(""); return controller;
  }
  function end(controller: AbortController) {
    if (request.current === controller) { request.current = null; setBusy(false); }
  }
  function fail(controller: AbortController, e: unknown, command?: Pending) {
    if (controller.signal.aborted || request.current !== controller) return;
    closeStream(); clearPrivate(); autoRefresh.current = false;
    const denied = e instanceof InteractiveError && [401, 403, 404].includes(e.status);
    setError(command ? "Command outcome not verified. Recheck its status before taking another action." : denied ? "Interaction is unavailable or access has changed. Recheck before viewing again." : "Could not recheck interaction. Private output was cleared.");
  }
  function applyPage(page: Replay) {
    if (page.gap) {
      clearPrivate(); cursor.current = page.replayFloor;
      setHistoryNotice("Earlier responses are no longer retained. Load again to read the remaining history.");
      setMore(true); autoRefresh.current = false;
      return false;
    }
    let next = history.current.concat(page.items);
    if (next.length > 512 || next.reduce((n, item) => n + new TextEncoder().encode(item.text).length, 0) > 2 * 1024 * 1024) {
      next = page.items;
      setHistoryNotice("Display limit reached. Earlier responses were removed from this view; the newest page is shown.");
    }
    history.current = next; cursor.current = page.items.at(-1)?.sequence ?? cursor.current;
    setItems(next); setMore(cursor.current < page.lastSequence);
    return true;
  }
  async function startStream() {
    if (!execution || !opened || !live || pollOnly.current || !autoRefresh.current || streamRequest.current || document.visibilityState !== "visible") return;
    const controller = new AbortController(); streamRequest.current = controller;
    try {
      while (!controller.signal.aborted && currentStatus.current === "running" && autoRefresh.current && document.visibilityState === "visible") {
        // Every bounded stream reauthorizes before delivery. Only a normal,
        // explicit end permits automatic reconnect with the last journal ID.
        const outcome = await client.stream(execution, cursor.current, AbortSignal.any([controller.signal,AbortSignal.timeout(75000)]), page => {
          if (controller.signal.aborted || streamRequest.current !== controller) return;
          applyPage(page);
        });
        if (outcome === "gap" || controller.signal.aborted) return;
        await new Promise(resolve => window.setTimeout(resolve, 750));
      }
    } catch (e) {
      if (controller.signal.aborted || streamRequest.current !== controller) return;
      if (e instanceof InteractiveError && e.status === 429) {
        // A busy pilot stream slot is not an authorization denial. Keep the
        // previously authorized page, then recheck through bounded polling.
        pollOnly.current = true;
        setTransportNotice("Live stream capacity is busy. Using periodic refresh.");
      } else {
        request.current?.abort(); request.current = null; setBusy(false);
        clearPrivate(); autoRefresh.current = false;
        setError("Live interaction could not be reauthorized. Private output was cleared. Recheck access to reconnect.");
      }
    } finally { if (streamRequest.current === controller) streamRequest.current = null; }
  }
  async function refresh() {
    if (!execution) return;
    const controller = start(); if (!controller) return;
    // The manual, independently authorized replay path can catch up while
    // disconnected. Abort the old stream before reading the same cursor.
    closeStream();
    let startLive = false;
    try {
      const target = await client.availability(controller.signal);
      if (controller.signal.aborted) return;
      if (target !== execution) {
        stop(); setOpened(false); setPending(undefined); setDraft(""); setReceipt("");
        setExecution(target); boundExecution.current = target;
        return;
      }
      const page = await client.replay(execution, cursor.current, controller.signal);
      if (controller.signal.aborted) return;
      if (page.gap) { applyPage(page); return; }
      // Do not display new replay content until the additional live checks succeed.
      let p: Permission[] = [], f: Finish | null = null;
      if (currentStatus.current === "running") {
        p = await client.permissions(execution, controller.signal);
        f = await client.finishStatus(execution, controller.signal);
      }
      if (controller.signal.aborted) return;
      applyPage(page);
      setPermissions(currentStatus.current === "running" ? p : []);
      setFinish(currentStatus.current === "running" ? f : null);
      startLive = currentStatus.current === "running";
    } catch (e) { fail(controller, e); } finally { end(controller); }
    if (startLive && !controller.signal.aborted) void startStream();
  }
  async function refreshControls() {
    if (!execution || !streamRequest.current || !live) return;
    const controller = start(); if (!controller) return;
    try {
      const target = await client.availability(controller.signal);
      if (controller.signal.aborted) return;
      if (target !== execution) {
        stop(); setOpened(false); setPending(undefined); setDraft(""); setReceipt("");
        setExecution(target); boundExecution.current = target; return;
      }
      const p = await client.permissions(execution,controller.signal);
      const f = await client.finishStatus(execution,controller.signal);
      if (controller.signal.aborted || currentStatus.current !== "running") return;
      setPermissions(p); setFinish(f);
    } catch (e) { fail(controller,e); } finally { end(controller); }
  }
  // The live stream carries completed assistant output. Permission and
  // readiness projections remain separate typed reads. If the pilot stream
  // cap is full, this same timer uses the independently authorized JSON path.
  const refreshRef = useRef(refresh); refreshRef.current = refresh;
  const controlsRef = useRef(refreshControls); controlsRef.current = refreshControls;
  useEffect(() => {
    if (!opened || !execution) return;
    if (!live) { stop(); }
    if (document.visibilityState === "visible" && autoRefresh.current) void refreshRef.current();
    const visibility = () => {
      if (document.visibilityState !== "visible") stop();
      else if (autoRefresh.current) void refreshRef.current();
    };
    document.addEventListener("visibilitychange", visibility);
    const timer = live ? window.setInterval(() => {
      if (document.visibilityState !== "visible" || !autoRefresh.current) return;
      if (streamRequest.current) void controlsRef.current(); else void refreshRef.current();
    }, pollMillis) : undefined;
    return () => { document.removeEventListener("visibilitychange", visibility); if (timer !== undefined) window.clearInterval(timer); closeStream(); };
  }, [opened, execution, live]);
  async function mutate(command: Pending, payload?: string) {
    if (!execution || !live || pending || lifecyclePending) return;
    const controller = start(); if (!controller) return;
    setPending(command); setReceipt(""); setPermissions([]); setFinish(null);
    try {
      let state: string;
      if (command.kind === "message") {
        state = (await client.message(execution, command.id, payload!, controller.signal)).state;
        if (!controller.signal.aborted) setDraft("");
      } else if (command.kind === "permission") {
        state = (await client.decide(execution, command.permissionId, command.id, payload === "once" ? "once" : "reject", controller.signal)).state;
      } else {
        state = (await client.finish(execution, command.readyId, command.id, controller.signal)).state;
      }
      if (!controller.signal.aborted) { setReceipt(`${command.kind}: ${state}`); if (["acknowledged", "expired", "accepted"].includes(state)) setPending(undefined); }
    } catch (e) { fail(controller, e, command); } finally { end(controller); }
  }
  async function changeLifecycle(command: Lifecycle) {
    if (!execution || pending || currentStatus.current!==command.from || lifecycleAck) return;
    const controller=start();if(!controller)return;
    setLifecyclePending(command);setReceipt("");setPermissions([]);setFinish(null);closeStream();autoRefresh.current=false;
    try {
      // A manual retry uses the same ID only, and first checks that the
      // original target is still advertised. No automatic mutation retry.
      const a=await client.availabilityDetails(controller.signal);
      if(a.executionId!==execution || (command.kind==="suspend"?!a.canSuspend:!a.canResume)) throw new InteractiveError(409);
      if(command.kind==="suspend") await client.suspend(execution,command.readyId,command.id,controller.signal);
      else await client.resume(execution,command.id,controller.signal);
      if(!controller.signal.aborted){setLifecycleAck(true);setReceipt(command.kind==="suspend"?"Suspension requested. Capacity is released only after the workspace stops and is reclaimed.":"Resume queued. Waiting for runner capacity.");}
    } catch(e) {
      if(!controller.signal.aborted){
        clearPrivate();
        const definitive=e instanceof InteractiveError && [400,401,403,404,409,429].includes(e.status);
        if(definitive)setLifecyclePending(undefined);
        setError(definitive?(command.kind==="resume"?resumeFailureMessage(e):"Lifecycle action unavailable. Recheck the session status."):"Outcome not verified. Check the session status or retry the same request.");
      }
    } finally {end(controller);}
  }
  async function reconcile() {
    if (!pending || !execution) return;
    const controller = start(); if (!controller) return;
    try {
      let state: string;
      if (pending.kind === "message") {
        state = (await client.messageStatus(execution, pending.id, controller.signal)).state;
      } else if (pending.kind === "permission") {
        const p = await client.permission(execution, pending.permissionId, controller.signal);
        if (p.decisionId !== pending.id) throw new InteractiveError(0);
        state = p.state;
      } else {
        const f = await client.finishStatus(execution, controller.signal);
        if (!f || f.requestId !== pending.id || f.readyId !== pending.readyId) throw new InteractiveError(0);
        state = f.state;
      }
      if (controller.signal.aborted) return;
      setReceipt(`${pending.kind}: ${state}`);
      if (["acknowledged", "expired", "accepted"].includes(state)) {
        if (pending.kind === "message") setDraft("");
        setPending(undefined);
      }
    } catch (e) { fail(controller, e, pending); } finally { end(controller); }
  }
  if (!execution) return null;
  return <section className="retained-result" aria-label="Interactive session" data-interactive-session-id={session}>
    <h4>Interactive session</h4>
    {status==="suspended" && canResume && !lifecyclePending && !pending && <p><button type="button" disabled={busy} onClick={()=>void changeLifecycle({kind:"resume",id:crypto.randomUUID(),from:status})}>Resume session</button> Starts a new runner from the retained checkpoint after access and quota checks.</p>}
    {lifecyclePending && <p role="status">{lifecycleAck?"Waiting for session status to update.":`Pending ${lifecyclePending.kind} request.`}{!lifecycleAck && <button type="button" className="outline" disabled={busy} onClick={()=>void changeLifecycle(lifecyclePending)}>Retry same request</button>}</p>}
    {!opened && receipt && <p role="status">{receipt}</p>}
    {!opened && error && <p role="alert">{error}</p>}
    {!opened ? <button type="button" className="outline" onClick={() => { autoRefresh.current = true; pollOnly.current=false; setTransportNotice(""); setOpened(true); }}>Open conversation</button> : <>
      <p>Access is checked for each request. Responses are retained only for a limited time.</p>
      <button type="button" className="outline" disabled={busy} onClick={() => { autoRefresh.current = true; pollOnly.current=false; setTransportNotice(""); void refresh(); }}>{busy ? "Checking…" : more ? "Load more responses" : "Recheck and refresh"}</button>{" "}
      <button type="button" className="outline" onClick={() => { stop(); setOpened(false); setDraft(""); setError(""); }}>Close conversation</button>
      {historyNotice && <p role="status">{historyNotice}</p>}
      {transportNotice && <p role="status">{transportNotice}</p>}
      <div aria-label="Retained responses">{items.map(i => <article key={i.sequence}><small>Assistant response {i.sequence}{i.redacted ? " (redacted)" : ""}</small><pre className="terminal result-output">{i.text}</pre></article>)}</div>
      {live && !pending && !lifecyclePending && <>
        <form onSubmit={e => { e.preventDefault(); if (validMessage(draft)) void mutate({kind: "message", id: crypto.randomUUID()}, draft); }}>
          <label>Follow-up message<textarea value={draft} maxLength={65536} onChange={e => setDraft(e.target.value)} /></label>
          <button type="submit" disabled={busy || !validMessage(draft)}>Send follow-up</button>
        </form>
        {permissions.map(p => <div key={p.id}><p>OpenCode requests permission to read:</p><ul>{p.resources?.map(r => <li key={r}><code>{r}</code></li>)}</ul><button type="button" disabled={busy} onClick={() => mutate({kind:"permission", id:crypto.randomUUID(), permissionId:p.id},"once")}>Allow once</button>{" "}<button type="button" className="outline" disabled={busy} onClick={() => mutate({kind:"permission", id:crypto.randomUUID(), permissionId:p.id},"reject")}>Reject</button></div>)}
        {finish?.state === "ready" && <p><button type="button" disabled={busy} onClick={() => mutate({kind:"finish", id:crypto.randomUUID(), readyId:finish.readyId})}>Finish session</button> The runner will close and prepare the result.</p>}
        {canSuspend && finish?.state==="ready" && <p><button type="button" className="outline" disabled={busy} onClick={()=>void changeLifecycle({kind:"suspend",id:crypto.randomUUID(),readyId:finish.readyId,from:status})}>Suspend session</button> Save the workspace and pause compute; resume later while the checkpoint is retained.</p>}
        {finish && finish.state !== "ready" && <p>Finish: {finish.state}</p>}
      </>}
      {pending && <p>{!live ? "Session is no longer running. " : ""}Pending {pending.kind} command. Do not send it again before confirming its outcome. <button type="button" className="outline" disabled={busy} onClick={reconcile}>Check command status</button></p>}
      {receipt && <p role="status">{receipt}</p>}
      {error && <p role="alert">{error}</p>}
    </>}
  </section>;
}
