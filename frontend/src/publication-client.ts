export type PublicationReview = {
  executionId: string; repository: string; baseBranch: string; headBranch: string;
  baseCommit: string; resultTree: string; patchSha256: string; reviewDigest: string;
  artifactExpiresAt: string; draft: true; title: string; bodyDescription: string;
};
export type PublicationApproval = {
  requestId: string; executionId: string; reviewDigest: string;
  expiresAt: string; state: "approval_recorded";
};
export type PublicationStatus = {
  state: "awaiting_approval" | "approval_recorded" | "claimed" | "publishing" |
    "approval_expired" | "approval_revoked" | "reconciliation_required" | "draft_created";
  canApprove?: true; canInspect?: true; approvalExpiresAt?: string; observedAt?: string; pullNumber?: number;
  pullUrl?: string; commitSha?: string;
};
export type PublicationInspection = {
  state: "draft_observed" | "branch_observed" | "not_confirmed" | "different_remote_state";
  observedAt: string; commitSha?: string; pullNumber?: number; pullUrl?: string;
};
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const sha40 = /^[0-9a-f]{40}$/;
const sha64 = /^[0-9a-f]{64}$/;
const repo = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100}$/;
function validRepo(value: string) {
  return repo.test(value) && !value.endsWith("/.") && !value.endsWith("/..");
}
function validBranch(value: string) {
  return /^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/.test(value) &&
    !value.includes("..") && !value.endsWith(".") &&
    value.split("/").every(p => p && !p.startsWith(".") && !p.endsWith(".lock"));
}
function id(value: string) {
  if (!uuid.test(value) || value === "00000000-0000-0000-0000-000000000000")
    throw new Error("Publication target unavailable.");
  return value;
}
function date(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}
function obj(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
async function request(
  execution: string, team: string, suffix: string, signal: AbortSignal,
  fetcher: typeof fetch, body?: object,
): Promise<unknown> {
  const headers: Record<string,string> = { Accept: "application/json", "X-Delegrove-Team": id(team) };
  if (body) headers["Content-Type"] = "application/json";
  const response = await fetcher(`/artifacts/${id(execution)}/publication${suffix}`, {
    method: body ? "POST" : "GET", headers, credentials: "same-origin", redirect: "error",
    cache: "no-store", signal, ...(body ? {body: JSON.stringify(body)} : {}),
  });
  if (!response.ok) {
    if ([401,403,404].includes(response.status)) throw new Error("Publication is unavailable or access changed.");
    if (response.status === 409) throw new Error("A publication was already reserved. Check its status.");
    throw new Error("Publication service unavailable. Check status before trying again.");
  }
  if (response.headers.get("Content-Type") !== "application/json")
    throw new Error("Invalid publication response.");
  const text = await response.text();
  if (text.length > 4096) throw new Error("Invalid publication response.");
  try { return JSON.parse(text); } catch { throw new Error("Invalid publication response."); }
}
function reviewResponse(x: unknown, execution: string): PublicationReview {
  if (!obj(x) || x.executionId !== execution || typeof x.repository !== "string" || !validRepo(x.repository) ||
      typeof x.baseBranch !== "string" || !validBranch(x.baseBranch) || x.headBranch !== `delegrove/${execution}` ||
      x.headBranch === x.baseBranch || typeof x.baseCommit !== "string" || !sha40.test(x.baseCommit) ||
      typeof x.resultTree !== "string" || !sha40.test(x.resultTree) || typeof x.patchSha256 !== "string" || !sha64.test(x.patchSha256) ||
      typeof x.reviewDigest !== "string" || !sha64.test(x.reviewDigest) || !date(x.artifactExpiresAt) ||
      Date.parse(x.artifactExpiresAt) <= Date.now() || x.draft !== true ||
      x.title !== "Delegrove: reviewed changes" || typeof x.bodyDescription !== "string" || x.bodyDescription.length > 512)
    throw new Error("Invalid publication review.");
  return x as PublicationReview;
}
export async function fetchPublicationReview(execution: string, team: string, signal: AbortSignal, fetcher: typeof fetch=fetch) {
  return reviewResponse(await request(execution,team,"",signal,fetcher),execution);
}
export async function verifyReviewedPatch(patch: Blob, review: PublicationReview): Promise<void> {
  if (!globalThis.crypto?.subtle || patch.size > 64*1024*1024) throw new Error("Cannot verify the exact reviewed patch.");
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256",await patch.arrayBuffer()));
  const digest = [...hash].map(n=>n.toString(16).padStart(2,"0")).join("");
  if (digest !== review.patchSha256) throw new Error("The patch has changed. Recheck access and review again.");
}
export async function approvePublication(
  review: PublicationReview, team: string, requestId: string, signal: AbortSignal, fetcher: typeof fetch=fetch,
): Promise<PublicationApproval> {
  reviewResponse(review,review.executionId);
  const x = await request(review.executionId,team,"/approve",signal,fetcher,{
    requestId:id(requestId),reviewDigest:review.reviewDigest,confirmation:"create-draft-pr",
  });
  if (!obj(x) || x.requestId !== requestId || x.executionId !== review.executionId ||
      x.reviewDigest !== review.reviewDigest || x.state !== "approval_recorded" || !date(x.expiresAt) ||
      Date.parse(x.expiresAt) <= Date.now()) throw new Error("Invalid publication approval. Check status before trying again.");
  return x as PublicationApproval;
}
const pending = ["approval_recorded","claimed","publishing","approval_expired","approval_revoked","reconciliation_required"];
function statusResponse(x: unknown): PublicationStatus {
  if (!obj(x) || typeof x.state !== "string" || (x.canApprove !== undefined && x.canApprove !== true) ||
      (x.canInspect !== undefined && (x.canInspect !== true || x.canApprove===true ||
        !["reconciliation_required","approval_expired","approval_revoked"].includes(x.state)))) throw new Error("Invalid publication status.");
  if (x.state === "draft_created") {
    const n=x.pullNumber;
    if (typeof n !== "number" || !Number.isSafeInteger(n) || n<=0 || typeof x.pullUrl !== "string" ||
      !date(x.observedAt) || typeof x.commitSha !== "string" || !sha40.test(x.commitSha) ||
      (x.approvalExpiresAt!==undefined || x.canApprove!==undefined)) throw new Error("Invalid draft receipt.");
    const match=/^https:\/\/github\.com\/([A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100})\/pull\/(\d+)$/.exec(x.pullUrl);
    if (!match || !validRepo(match[1]) || match[2]!==String(n)) throw new Error("Invalid draft receipt.");
  } else {
    if (x.pullUrl!==undefined || x.pullNumber!==undefined || x.commitSha!==undefined || x.observedAt!==undefined ||
      (x.state==="awaiting_approval" ? x.approvalExpiresAt!==undefined || x.canApprove!==true :
        (!pending.includes(x.state)||!date(x.approvalExpiresAt) ||
         (x.canApprove===true && x.state!=="approval_expired" && x.state!=="approval_revoked"))))
      throw new Error("Invalid publication status.");
  }
  return x as PublicationStatus;
}
export async function fetchPublicationStatus(execution: string, team: string, signal: AbortSignal, fetcher: typeof fetch=fetch) {
  return statusResponse(await request(execution,team,"/status",signal,fetcher));
}


function validPullURL(url:unknown,number:unknown) {
  if(typeof number!=="number"||!Number.isSafeInteger(number)||number<=0||typeof url!=="string")return false;
  const match=/^https:\/\/github\.com\/([A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9_.-]{1,100})\/pull\/(\d+)$/.exec(url);
  return !!match&&validRepo(match[1])&&match[2]===String(number);
}
export async function inspectPublication(execution:string,team:string,signal:AbortSignal,fetcher:typeof fetch=fetch):Promise<PublicationInspection>{
  const x=await request(execution,team,"/inspect",signal,fetcher);
  if(!obj(x)||!date(x.observedAt))throw new Error("Invalid publication inspection.");
  switch(x.state){
    case "draft_observed":
      if(typeof x.commitSha!=="string"||!sha40.test(x.commitSha)||!validPullURL(x.pullUrl,x.pullNumber))throw new Error("Invalid draft observation.");
      break;
    case "branch_observed":
      if(typeof x.commitSha!=="string"||!sha40.test(x.commitSha)||x.pullUrl!==undefined||x.pullNumber!==undefined)throw new Error("Invalid branch observation.");
      break;
    case "not_confirmed":case "different_remote_state":
      if(x.commitSha!==undefined||x.pullUrl!==undefined||x.pullNumber!==undefined)throw new Error("Invalid publication inspection.");
      break;
    default:throw new Error("Invalid publication inspection.");
  }
  return x as PublicationInspection;
}
