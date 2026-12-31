const validId = (v: unknown): v is string => typeof v === "string" && v.length===36 &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v) && v!=="00000000-0000-0000-0000-000000000000";
const validCode = (v: string) => v.length === 8 && /^[0-9]{8}$/.test(v);
export const comparisonCodeValid = validCode;
export interface DesktopPairingReview {
  sessionId: string;
  executionId: string;
  title: string;
  expiresMillis: number;
  reviewDigest: string;
}
const denied = (): never => {throw new Error("Desktop pairing unavailable. Recheck the selected account and team, or start a fresh Desktop connection.");};
export function desktopPairingClient(challenge: string, team: string, fetcher: typeof fetch = fetch) {
  if (!validId(challenge) || !validId(team)) denied();
  async function post(path: string, signal: AbortSignal, payload: Record<string,string>) {
    return await fetcher(path, {
      method:"POST", credentials:"same-origin", redirect:"error", cache:"no-store",
      headers:{"Accept":"application/json","Content-Type":"application/json","X-Delegrove-Team":team},
      body:JSON.stringify({challengeId:challenge,...payload}), signal,
    });
  }
  return {
    async preview(signal: AbortSignal): Promise<DesktopPairingReview> {
      const response=await post("/desktop/pairing/preview",signal,{});
      if (response.status!==200 || !response.headers.get("Content-Type")?.startsWith("application/json") || !response.body) return denied();
      const reader=response.body.getReader(),decoder=new TextDecoder("utf-8",{fatal:true});
      let total=0,raw="";
      try {
        for (;;) {
          const chunk=await reader.read();
          if (chunk.done) break;
          total+=chunk.value.length;
          if (total>2048) return denied();
          raw+=decoder.decode(chunk.value,{stream:true});
        }
        raw+=decoder.decode();
        const v=JSON.parse(raw);
        if (!v || typeof v!=="object" || Array.isArray(v) || Object.keys(v).length!==5 ||
            !validId(v.sessionId) || !validId(v.executionId) || typeof v.title!=="string" ||
            !v.title || new TextEncoder().encode(v.title).length>800 ||
            !Number.isSafeInteger(v.expiresMillis) || v.expiresMillis<=0 ||
            typeof v.reviewDigest!=="string" || v.reviewDigest.length!==64 || !/^[0-9a-f]{64}$/.test(v.reviewDigest)) return denied();
        return v;
      } catch { return denied(); } finally { await reader.cancel().catch(()=>{}); }
    },
    async approve(review: DesktopPairingReview, code: string, signal: AbortSignal) {
      if (!validCode(code) || review.expiresMillis<=Date.now() || !/^[0-9a-f]{64}$/.test(review.reviewDigest) || review.reviewDigest.length!==64) denied();
      const response=await post("/desktop/pairing/approve",signal,{comparisonCode:code,reviewDigest:review.reviewDigest});
      if (response.status!==204) denied();
    },
  };
}
