import React, { useEffect, useRef, useState } from "react";
import { SessionPublication } from "./session-publication";
import {
  fetchRetainedPatch,
  fetchRetainedResult,
  type RetainedResult,
} from "./result-client";

export function SessionResult({
  session,
  team,
}: {
  session: string;
  team: string;
}) {
  const [result, setResult] = useState<RetainedResult>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const request = useRef<AbortController | undefined>(undefined);
  useEffect(() => () => request.current?.abort(), []);
  function start() {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setError("");
    return controller;
  }
  async function load() {
    const controller = start();
    setResult(undefined);
    try {
      const loaded = await fetchRetainedResult(session, team, controller.signal);
      if (!controller.signal.aborted) setResult(loaded);
    } catch (e) {
      if (!controller.signal.aborted) setError((e as Error).message);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  async function download() {
    if (!result) return;
    const controller = start();
    try {
      const patch = await fetchRetainedPatch(
        result.executionId,
        team,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      const link = document.createElement("a");
      const url = URL.createObjectURL(patch);
      link.href = url;
      link.download = `delegrove-${result.executionId}.patch`;
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      if (!controller.signal.aborted) {
        setResult(undefined);
        setError((e as Error).message);
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return (
    <section className="retained-result" aria-label="Retained result">
      <h4>Retained result</h4>
      {!result ? (
        <>
          <p>Access is rechecked when you open or download the result.</p>
          <button type="button" className="outline" disabled={busy} onClick={load}>
            {busy ? "Checking access…" : "View retained result"}
          </button>
        </>
      ) : (
        <>
          <p>
            Base commit <code>{result.baseCommit.slice(0, 12)}</code>
            {" · "}Exit code {result.exitCode}
            {" · "}Expires {new Date(result.expiresAt).toLocaleString()}
          </p>
          <p>{result.changes.length} changed files</p>
          {result.changes.length > 0 && (
            <ul className="result-files">
              {result.changes.slice(0, 100).map((change) => (
                <li key={change.path}>
                  <strong>{change.kind}</strong> <code>{change.path}</code>
                </li>
              ))}
            </ul>
          )}
          {result.changes.length > 100 && (
            <p>Showing the first 100 paths. Download the patch for all changes.</p>
          )}
          <button
            type="button"
            className="outline"
            disabled={busy}
            onClick={download}
          >
            {busy ? "Checking access…" : "Download Git patch"}
          </button>{" "}
          <button type="button" className="outline" disabled={busy} onClick={load}>
            Recheck access
          </button>
          <p>Review and apply the patch locally; downloading does not push upstream changes.</p>
          {result.publicationEnabled && result.changes.length>0 &&
            <SessionPublication key={team+":"+result.executionId+":"+result.resultTree} result={result} team={team} />}
          <h5>Captured execution output</h5>
          {result.testOutputRedacted && <p>Sensitive output was redacted.</p>}
          <pre className="terminal result-output">{result.testOutput || "No output."}</pre>
        </>
      )}
      {error && <p role="status">{error}</p>}
    </section>
  );
}
