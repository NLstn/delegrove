export type RetainedResult = {
  executionId: string;
  sessionId: string;
  createdAt: string;
  expiresAt: string;
  baseCommit: string;
  baseTree: string;
  resultTree: string;
  exitCode: number;
  changes: { path: string; kind: "added" | "modified" | "deleted" }[];
  testOutput: string;
  testOutputRedacted: boolean;
  publicationEnabled?: boolean;
};

const uuid =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function requireID(value: string) {
  if (!uuid.test(value)) throw new Error("Result not available.");
  return value;
}

function requestOptions(team: string, signal: AbortSignal, accept: string) {
  return {
    method: "GET",
    credentials: "same-origin" as const,
    redirect: "error" as const,
    cache: "no-store" as const,
    headers: { Accept: accept, "X-Delegrove-Team": requireID(team) },
    signal,
  };
}

async function safeJSON(response: Response): Promise<unknown> {
  try { return await response.json(); } catch { throw new Error("Invalid result response."); }
}

function check(response: Response) {
  if (response.ok) return;
  if ([401, 403, 404].includes(response.status))
    throw new Error("Result is unavailable, expired, or no longer accessible.");
  throw new Error("Result service unavailable. Try again later.");
}

// On-demand rather than polling a GitHub access recheck every status refresh.
export async function fetchRetainedResult(
  session: string,
  team: string,
  signal: AbortSignal,
  fetcher: typeof fetch = fetch,
): Promise<RetainedResult> {
  const id = requireID(session);
  const query = new URLSearchParams({
    $filter: "Status eq 'succeeded'",
    $orderby: "CreatedAt desc,ID desc",
    $top: "1",
  });
  const executed = await fetcher(
    `/odata/Sessions(${id})/Executions?` + query,
    requestOptions(team, signal, "application/json"),
  );
  check(executed);
  const list = (await safeJSON(executed)) as {
    value?: { ID: string; SessionID: string; Status: string }[];
  };
  const value = list?.value;
  if (
    !Array.isArray(value) ||
    value.length !== 1 ||
    value[0]?.SessionID !== session ||
    value[0]?.Status !== "succeeded"
  )
    throw new Error("No retained result is available.");
  const execution = requireID(value[0].ID);
  const response = await fetcher(
    `/artifacts/${execution}`,
    requestOptions(team, signal, "application/json"),
  );
  check(response);
  const result = (await safeJSON(response)) as RetainedResult;
  if (
    !result || result.executionId !== execution ||
    result.sessionId !== session ||
    !Array.isArray(result.changes) ||
    !result.changes.every((c) => c && typeof c.path === "string" && ["added","modified","deleted"].includes(c.kind)) ||
    typeof result.baseCommit !== "string" ||
    typeof result.expiresAt !== "string" ||
    !Number.isFinite(Date.parse(result.expiresAt)) ||
    typeof result.exitCode !== "number" ||
    typeof result.testOutput !== "string"
  )
    throw new Error("Invalid result response.");
  // Capability is advertised by the server, not by arbitrary JSON fields.
  const { publicationEnabled: _ignored, ...safeResult } = result;
  return response.headers.get("X-Delegrove-Publication") === "draft"
    ? { ...safeResult, publicationEnabled: true }
    : safeResult;
}

// The patch is independently reauthorized even when metadata was already
// viewed. Avoid navigations or shared URLs that would omit the team header.
export async function fetchRetainedPatch(
  execution: string,
  team: string,
  signal: AbortSignal,
  fetcher: typeof fetch = fetch,
): Promise<Blob> {
  const response = await fetcher(
    `/artifacts/${requireID(execution)}/patch`,
    requestOptions(team, signal, "application/octet-stream"),
  );
  check(response);
  if (response.headers.get("Content-Type") !== "application/octet-stream")
    throw new Error("Invalid patch response.");
  const maxPatch = 64 * 1024 * 1024;
  const length = response.headers.get("Content-Length");
  if (length && (!/^\d+$/.test(length) || Number(length) > maxPatch))
    throw new Error("Invalid patch response.");
  const blob = await response.blob();
  if (blob.size > maxPatch) throw new Error("Invalid patch response.");
  return blob;
}
