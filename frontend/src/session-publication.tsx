import React,{useEffect,useRef,useState} from "react";
import { fetchRetainedPatch,type RetainedResult } from "./result-client";
import { approvePublication,fetchPublicationReview,fetchPublicationStatus,inspectPublication,verifyReviewedPatch,type PublicationReview,type PublicationStatus,type PublicationInspection } from "./publication-client";

type Proposal={review:PublicationReview;patch:Blob;preview?:string;requestId:string};
const pending=(state?:PublicationStatus["state"])=>state==="approval_recorded"||state==="claimed"||state==="publishing";
const terminalLabels:Record<PublicationStatus["state"],string>={
  awaiting_approval:"No draft publication has been approved.",
  approval_recorded:"Approval recorded. Waiting for the private publisher.",
  claimed:"The publisher reserved the approved result.",
  publishing:"The publisher is verifying and creating the exact draft.",
  approval_expired:"The approval expired before a complete draft receipt. Download the patch if needed.",
  approval_revoked:"The original login or approval is no longer valid. No further writes are authorized.",
  reconciliation_required:"A provider response is uncertain. Do not retry the write manually; check status or use your retained patch.",
  draft_created:"Draft pull request recorded.",
};
export function SessionPublication({result,team}:{result:RetainedResult;team:string}){
  const [proposal,setProposal]=useState<Proposal>();
  const [status,setStatus]=useState<PublicationStatus>();
  const [inspection,setInspection]=useState<PublicationInspection>();
  const [checked,setChecked]=useState(false);
  const [downloaded,setDownloaded]=useState(false);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [lost,setLost]=useState(false);
  const [poll,setPoll]=useState(false);
  const request=useRef<AbortController|undefined>(undefined);
  useEffect(()=>()=>request.current?.abort(),[]);
  function start(){
    request.current?.abort();
    const c=new AbortController();request.current=c;setBusy(true);setError("");return c;
  }
  async function checkStatus(){
    const c=start();setInspection(undefined);
    try{
      const current=await fetchPublicationStatus(result.executionId,team,c.signal);
      if(c.signal.aborted)return;
      setStatus(current);setPoll(pending(current.state));
      if(!current.canApprove){setProposal(undefined);setChecked(false);setLost(false);}
      else if(lost){setLost(false);setChecked(false);}
    }catch(e){if(!c.signal.aborted){setError((e as Error).message);setPoll(false);}}
    finally{if(!c.signal.aborted)setBusy(false);}
  }
  useEffect(()=>{
    if(!poll||busy||!pending(status?.state))return;
    const timer=window.setTimeout(()=>void checkStatus(),15000);
    return ()=>window.clearTimeout(timer);
  },[poll,busy,status]);
  async function inspect(){
    if(!status?.canInspect)return;
    const c=start();setInspection(undefined);setPoll(false);
    try{
      const observed=await inspectPublication(result.executionId,team,c.signal);
      if(!c.signal.aborted)setInspection(observed);
    }catch(e){if(!c.signal.aborted)setError((e as Error).message);}
    finally{if(!c.signal.aborted)setBusy(false);}
  }
  async function review(){
    const c=start();setInspection(undefined);setProposal(undefined);setChecked(false);setDownloaded(false);setLost(false);setPoll(false);
    try{
      const state=await fetchPublicationStatus(result.executionId,team,c.signal);
      if(c.signal.aborted)return;
      setStatus(state);
      if(!state.canApprove){
        setPoll(pending(state.state));return;
      }
      const review=await fetchPublicationReview(result.executionId,team,c.signal);
      if(review.baseCommit!==result.baseCommit||review.resultTree!==result.resultTree)
        throw new Error("The retained result changed. Recheck access before reviewing.");
      const patch=await fetchRetainedPatch(result.executionId,team,c.signal);
      await verifyReviewedPatch(patch,review);
      // Very large patches are downloaded in full instead of presenting a
      // truncated preview as though it were the reviewed content.
      const preview=patch.size<=1024*1024?await patch.text():undefined;
      if(c.signal.aborted)return;
      setProposal({review,patch,preview,requestId:crypto.randomUUID()});
    }catch(e){if(!c.signal.aborted)setError((e as Error).message)}
    finally{if(!c.signal.aborted)setBusy(false)}
  }
  function download(){
    if(!proposal)return;
    const link=document.createElement("a");const url=URL.createObjectURL(proposal.patch);
    link.href=url;link.download=`delegrove-${result.executionId}-review.patch`;
    document.body.append(link);link.click();link.remove();window.setTimeout(()=>URL.revokeObjectURL(url),1000);
    setDownloaded(true);
  }
  async function approve(){
    if(!proposal||!checked||busy||lost||(proposal.preview===undefined&&!downloaded))return;
    const c=start();setPoll(false);
    try{
      const approved=await approvePublication(proposal.review,team,proposal.requestId,c.signal);
      if(c.signal.aborted)return;
      setProposal(undefined);setChecked(false);
      setStatus({state:"approval_recorded",approvalExpiresAt:approved.expiresAt});setPoll(true);
    }catch(e){
      if(!c.signal.aborted){
        // A dropped approval reply is ambiguous. Preserve the same request
        // ID and require an independent status check before any retry.
        setLost(true);setChecked(false);setError((e as Error).message+" Check draft status before retrying.");
      }
    }finally{if(!c.signal.aborted)setBusy(false)}
  }
  return <section className="retained-result" aria-label="Draft pull request">
    <h5>Draft pull request</h5>
    <p>Review the exact retained changes before approving a draft PR. This never merges or updates the target branch.</p>
    {!proposal&&(!status||status.canApprove)&&
      <button type="button" className="outline" disabled={busy} onClick={review}>{status?.canApprove && status.state!=="awaiting_approval"?"Review and approve again":"Review draft PR"}</button>}
    {" "}<button type="button" className="outline" disabled={busy} onClick={checkStatus}>Check draft status</button>
    {status&&<p role="status">{terminalLabels[status.state]} {status.approvalExpiresAt&&pending(status.state)&&
      <>Approval expires {new Date(status.approvalExpiresAt).toLocaleString()}.</>}</p>}
    {status?.state==="draft_created"&&status.pullUrl&&
      <p><a href={status.pullUrl} target="_blank" rel="noopener noreferrer">Open draft PR #{status.pullNumber}</a>
        {status.observedAt&&<> (observed {new Date(status.observedAt).toLocaleString()}; live state may have changed).</>}</p>}
    {status?.canInspect&&<button type="button" className="outline" disabled={busy} onClick={inspect}>Inspect upstream state (read-only)</button>}
    {inspection&&<div role="status">
      <p>{inspection.state==="draft_observed"?"The exact draft was observed upstream, but the original write receipt is incomplete.":
        inspection.state==="branch_observed"?"The exact branch exists; no exact draft was confirmed.":
        inspection.state==="different_remote_state"?"The remote state differs from the frozen publication plan.":
        "No exact upstream write could be confirmed. This is not proof that no write happened."}</p>
      {inspection.state==="draft_observed"&&inspection.pullUrl&&<a href={inspection.pullUrl} target="_blank" rel="noopener noreferrer">Open observed draft PR #{inspection.pullNumber}</a>}
      <p>Observed {new Date(inspection.observedAt).toLocaleString()}. This read does not renew approval, write, or create a missing draft.</p>
    </div>}
    {proposal&&<>
      <p><strong>{proposal.review.repository}</strong>: <code>{proposal.review.headBranch}</code> → <code>{proposal.review.baseBranch}</code></p>
      <p>Base <code>{proposal.review.baseCommit}</code>. Draft title: {proposal.review.title}.</p>
      <p>{proposal.review.bodyDescription}</p>
      <p>Verified patch SHA-256: <code style={{overflowWrap:"anywhere"}}>{proposal.review.patchSha256}</code></p>
      {proposal.preview!==undefined?<pre className="terminal result-output" aria-label="Exact reviewed patch">{proposal.preview}</pre>:
        <p>This patch is too large to display in full. Download the verified patch and review it locally before confirming.</p>}
      <button type="button" className="outline" disabled={busy} onClick={download}>Download verified patch</button>
      <label style={{display:"block",margin:"0.75rem 0"}}><input type="checkbox" checked={checked} disabled={busy||lost||(proposal.preview===undefined&&!downloaded)} onChange={e=>setChecked(e.target.checked)}/> I reviewed the exact patch and approve creating this draft PR.</label>
      <button type="button" disabled={busy||!checked||lost||(proposal.preview===undefined&&!downloaded)} onClick={approve}>Approve and create draft PR</button>
      {" "}<button type="button" className="outline" disabled={busy} onClick={()=>{setProposal(undefined);setChecked(false);}}>Cancel review</button>
    </>}
    {busy&&<p role="status">Checking current access…</p>}
    {error&&<p role="alert">{error}</p>}
  </section>;
}
