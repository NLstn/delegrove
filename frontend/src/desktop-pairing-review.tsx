import {useEffect,useRef,useState} from "react";
import {desktopPairingClient,comparisonCodeValid,type DesktopPairingReview} from "./desktop-pairing";

export function DesktopPairingReviewPanel({challenge,team,teamName,account,onDismiss}:{
  challenge:string|null; team:string; teamName:string; account:string; onDismiss:()=>void;
}) {
  const [review,setReview]=useState<DesktopPairingReview>();
  const [code,setCode]=useState("");
  const [status,setStatus]=useState<"idle"|"loading"|"ready"|"approving"|"approved"|"unavailable">("idle");
  const inFlight=useRef<AbortController|null>(null);
  useEffect(()=>{
    return ()=>{ inFlight.current?.abort(); inFlight.current=null; };
  },[]);
  useEffect(()=>{
    if (!review) return;
    const remaining=Math.max(0,review.expiresMillis-Date.now());
    const timer=window.setTimeout(()=>{
      inFlight.current?.abort(); inFlight.current=null;
      setCode("");setReview(undefined);setStatus("unavailable");
    },Math.min(remaining,300000));
    return ()=>window.clearTimeout(timer);
  },[review]);
  async function preview() {
    if (!challenge || inFlight.current || status!=="idle") return;
    const ctrl=new AbortController(); inFlight.current=ctrl;setStatus("loading");setCode("");setReview(undefined);
    try {
      const result=await desktopPairingClient(challenge,team).preview(ctrl.signal);
      if (ctrl.signal.aborted) return;
      if (result.expiresMillis<=Date.now()) throw new Error("expired");
      setReview(result);setStatus("ready");
    } catch {if (!ctrl.signal.aborted) setStatus("unavailable");}
    finally {if (inFlight.current===ctrl) inFlight.current=null;}
  }
  async function approve() {
    if (!challenge || !review || inFlight.current || status!=="ready" || !comparisonCodeValid(code)) return;
    const ctrl=new AbortController();inFlight.current=ctrl;setStatus("approving");
    const compared=code;setCode("");
    try {
      await desktopPairingClient(challenge,team).approve(review,compared,ctrl.signal);
      if (!ctrl.signal.aborted) {setReview(undefined);setStatus("approved");}
    } catch {if (!ctrl.signal.aborted) {setReview(undefined);setStatus("unavailable");}}
    finally {if (inFlight.current===ctrl) inFlight.current=null;}
  }
  function dismiss() {
    inFlight.current?.abort();inFlight.current=null;setCode("");setReview(undefined);onDismiss();
  }
  return <main className="sign-in">
    <section className="panel sign-in-panel" aria-labelledby="desktop-pair-title">
      <h1 id="desktop-pair-title">Approve OpenCode Desktop connection</h1>
      <p>Only approve a connection you started in OpenCode Desktop. This gives it a read-only view for up to 15 minutes of completed assistant replies. It does not grant commands, permissions, repository access or provider credentials.</p>
      <p>Signed in as <strong>{account}</strong> · Team: <strong>{teamName}</strong></p>
      {!challenge && <p role="alert">This pairing link is invalid. Start a new connection in Desktop.</p>}
      {challenge && status==="idle" && <button className="primary" onClick={()=>void preview()}>Review requested session</button>}
      {status==="loading" && <p role="status">Checking current session access…</p>}
      {review && (status==="ready"||status==="approving") && <>
        <dl><dt>Session</dt><dd>{review.title}</dd><dt>Session ID</dt><dd>{review.sessionId}</dd><dt>Execution ID</dt><dd>{review.executionId}</dd></dl>
        <label>Comparison code shown in Desktop
          <input value={code} type="text" inputMode="numeric" autoComplete="off" maxLength={8}
            onChange={event=>setCode(event.currentTarget.value)} disabled={status==="approving"}/>
        </label>
        <button className="primary" disabled={status!=="ready"||!comparisonCodeValid(code)||review.expiresMillis<=Date.now()} onClick={()=>void approve()}>Approve read-only connection</button>
      </>}
      {status==="approved" && <p role="status">Connection approved. Return to OpenCode Desktop to view the conversation.</p>}
      {status==="unavailable" && <p role="alert">This connection could not be verified. Select the correct team or start a fresh connection in Desktop.</p>}
      <button className="outline" onClick={dismiss}>{status==="approved"?"Done":"Cancel"}</button>
    </section>
  </main>;
}
