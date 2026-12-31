import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  api,
  environments,
  type EnvironmentPreview,
  Profile,
  Session,
  SessionEvent,
  EligibleSize,
} from "./api";
import { PreviewDetails } from "./profile-editor";
import { SignInGate } from "./sign-in";
import { SessionResult } from "./session-result";
import { SessionInteractive } from "./session-interactive";
import { sessionLink } from "./session-link";
import "./style.css";

const label = (s: string) => s.replaceAll("_", " ");
const active = (s: string) =>
  ["queued", "running", "cancel_requested"].includes(s);
const time = (s: string) =>
  new Date(s).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
function App({ team }: { team?: string }) {
  const [sessions, setSessions] = useState<Session[]>([]),
    [profiles, setProfiles] = useState<Profile[]>([]),
    [events, setEvents] = useState<SessionEvent[]>([]);
  const [selected, setSelected] = useState(""),
    [mode, setMode] = useState(""),
    [error, setError] = useState(""),
    [connectionError, setConnectionError] = useState(""),
    [busy, setBusy] = useState(false),
    [filter, setFilter] = useState("all");
  const [title, setTitle] = useState(""),
    [repo, setRepo] = useState("https://github.com/NLstn/go-odata"),
    [repoCommit, setRepoCommit] = useState(""),
    [prompt, setPrompt] = useState(""),
    [profile, setProfile] = useState("");
  const [sizes, setSizes] = useState<EligibleSize[]>([]),
    [runnerSize, setRunnerSize] = useState(""),
    [sizeError, setSizeError] = useState("");
  const [environmentPreview, setEnvironmentPreview] =
    useState<EnvironmentPreview>();
  const [previewBusy, setPreviewBusy] = useState(false);
  const previewSequence = useRef(0);
  const selectedProfileVersion = profiles.find(
    (p) => p.ID === profile,
  )?.Version;
  useEffect(() => {
    previewSequence.current++;
    setEnvironmentPreview(undefined);
  }, [team, profile, selectedProfileVersion, repo, repoCommit]);
  async function previewEnvironment() {
    if (!team || !profile) return;
    const seq = ++previewSequence.current;
    setPreviewBusy(true);
    try {
      const c = await environments.catalog(team);
      const preferences =
        c.profiles.find((p) => p.id === profile)?.preferences ?? {};
      const v = await environments.preview(
        team,
        preferences,
        repo,
        repoCommit || undefined,
      );
      if (seq === previewSequence.current) setEnvironmentPreview(v);
    } catch (e) {
      if (seq === previewSequence.current)
        setEnvironmentPreview({ conflict: (e as Error).message });
    } finally {
      setPreviewBusy(false);
    }
  }
  useEffect(() => {
    if (!team) return;
    let alive = true;
    async function load() {
      try {
        const result = await api.eligibleSizes(team!);
        if (alive) {
          setSizes(result.sizes);
          setRunnerSize((old) =>
            result.sizes.some((s) => s.allowed && s.name === old)
              ? old
              : (result.sizes
                  .filter((s) => s.allowed)
                  .sort(
                    (a, b) =>
                      a.cpuMilli - b.cpuMilli || a.memoryMiB - b.memoryMiB,
                  )[0]?.name ?? ""),
          );
          setSizeError("");
        }
      } catch (e) {
        if (alive) {
          setSizes([]);
          setRunnerSize("");
          setSizeError(String(e));
        }
      }
    }
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [team]);
  const [editTitle, setEditTitle] = useState<string | null>(null);
  const [total, setTotal] = useState(0),
    [offset, setOffset] = useState(0);
  const [linked, setLinked] = useState(() => sessionLink(location.hash));
  const [linkedSession, setLinkedSession] = useState<Session>();
  const [linkFailed, setLinkFailed] = useState(false);
  const current = linked !== undefined
    ? linkedSession?.ID === linked ? linkedSession : undefined
    : sessions.find((s) => s.ID === selected);
  const currentId = current?.ID ?? "";
  useEffect(() => {
    function changed() { setLinked(sessionLink(location.hash)); }
    window.addEventListener("hashchange", changed);
    return () => window.removeEventListener("hashchange", changed);
  }, []);
  function clearLink() {
    if (sessionLink(location.hash) !== undefined) {
      const url = new URL(location.href);
      url.hash = "";
      history.replaceState(history.state, "", url);
    }
    setLinked(undefined);
  }
  useEffect(() => {
    setLinkedSession(undefined);
    setLinkFailed(false);
    if (!linked) return;
    let alive = true;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function read() {
      try {
        const session = await api.session(linked!, team, controller.signal);
        if (!alive) return;
        if (session.ID !== linked) throw new Error("Unexpected session");
        setLinkedSession(session);
        setLinkFailed(false);
      } catch {
        if (!alive) return;
        setLinkedSession(undefined);
        setLinkFailed(true);
      }
      if (alive) timer = setTimeout(read, 1500);
    }
    void read();
    return () => { alive = false; controller.abort(); clearTimeout(timer); };
  }, [linked, team]);
  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [s, p, h] = await Promise.all([
          api.sessions(team, filter, offset),
          api.profiles(team),
          team ? Promise.resolve({ runnerMode: "shared" }) : api.health(),
        ]);
        if (!alive) return;
        setSessions(s.value);
        setTotal(s["@odata.count"] ?? s.value.length);
        setProfiles(p.value);
        setMode(h.runnerMode);
        setProfile((v) =>
          p.value.some((x) => x.ID === v) ? v : p.value[0]?.ID || "",
        );
        setSelected((v) =>
          s.value.some((x) => x.ID === v) ? v : s.value[0]?.ID || "",
        );
        setConnectionError("");
      } catch (e) {
        if (alive) {
          setSessions([]);
          setProfiles([]);
          setEvents([]);
          setSelected("");
          setTotal(0);
          setMode("");
          setConnectionError(String(e));
        }
      }
    };
    void load();
    const timer = setInterval(load, 1500);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [team, filter, offset]);
  useEffect(() => {
    setEditTitle(null);
  }, [currentId]);
  useEffect(() => {
    setEvents([]);
    if (!currentId) return;
    let alive = true;
    const load = async () => {
      try {
        const e = await api.events(currentId, team);
        if (alive) setEvents(e.value.slice().reverse());
      } catch (e) {
        if (alive) {
          setEvents([]);
          setError(String(e));
        }
      }
    };
    void load();
    const timer = setInterval(load, 1200);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [currentId, team]);
  async function start(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const s = await api.createSession(
        {
          Title: title,
          Repository: repo,
          Prompt: prompt,
          ProfileID: profile,
          ...(team
            ? {
                RunnerSize: runnerSize,
                ...(repoCommit ? { RepositoryCommit: repoCommit } : {}),
              }
            : {}),
        },
        team,
      );
      setSessions((old) => [s, ...old.filter((x) => x.ID !== s.ID)]);
      setTotal((old) => old + 1);
      clearLink();
      setSelected(s.ID);
      setTitle("");
      setPrompt("");
      setOffset(0);
      setFilter("all");
      // Submission succeeded. Refresh the actual first page/count; a
      // refresh failure must not be reported as a failed submission.
      try {
        const page = await api.sessions(team, "all", 0);
        setSessions(page.value);
        setTotal(page["@odata.count"] ?? page.value.length);
      } catch {
        // The normal polling loop retries the read.
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function cancel() {
    if (!current) return;
    if (current.Status==="suspended" && !window.confirm("Cancel this suspended session? It can no longer be resumed. Retained history remains subject to access and retention policy.")) return;
    setBusy(true);
    try {
      await api.cancel(current.ID, team);
      setSessions((await api.sessions(team, filter, offset)).value);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function rename(e: React.FormEvent) {
    e.preventDefault();
    if (!current || editTitle === null) return;
    setBusy(true);
    setError("");
    try {
      await api.rename(current.ID, editTitle, team);
      setSessions((await api.sessions(team, filter, offset)).value);
      setEditTitle(null);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  const shown = sessions.filter(
    (s) =>
      filter === "all" ||
      (filter === "active" ? active(s.Status) : s.Status === filter),
  );
  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand">
          <div className="mark">↗</div>
          <div>
            Delegrove
            <small>{team ? "Team workspace" : "Development workspace"}</small>
          </div>
        </div>
        <div className="nav-label">WORKSPACE</div>
        <button className="nav current">
          ▤ <span>Sessions</span>
        </button>
        <div className="rail-bottom">
          <span className={"dot " + (mode ? "online" : "")}></span>
          <div>
            {mode ? mode + " runner" : "Connecting…"}
            <small>{team ? "Shared preview" : "Local development"}</small>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <div>
            <div className="eyebrow">EXECUTION CONTROL</div>
            <h1>Agent sessions</h1>
            <p>Delegate repository tasks and monitor isolated execution.</p>
          </div>
          {!team && (
            <a
              className="outline"
              href="/odata/$metadata"
              target="_blank"
              rel="noreferrer"
            >
              OData metadata ↗
            </a>
          )}
        </header>
        {mode === "shared" && (
          <div className="notice">
            Shared preview: an optional worker runs simulations only. Real agent
            execution is not enabled yet.
          </div>
        )}
        {mode === "demo" && (
          <div className="notice">
            Demo mode — sessions are simulated. No source code or model provider
            is contacted.
          </div>
        )}
        {(error || connectionError) && (
          <div className="error" role="alert">
            {error || connectionError}
          </div>
        )}
        <p className="session-total">
          Showing {sessions.length ? offset + 1 : 0}–{offset + sessions.length}{" "}
          of {total} matching sessions · counts below reflect this page
        </p>
        <div className="stats">
          {[
            {
              text: "Queued",
              count: sessions.filter((s) => s.Status === "queued").length,
            },
            {
              text: "Running",
              count: sessions.filter((s) => s.Status === "running").length,
            },
            {
              text: "Succeeded",
              count: sessions.filter((s) => s.Status === "succeeded").length,
            },
            {
              text: "Failed",
              count: sessions.filter((s) => s.Status === "failed").length,
            },
          ].map((s) => (
            <div className="stat" key={s.text}>
              <span>{s.text}</span>
              <strong>{s.count}</strong>
            </div>
          ))}
        </div>
        <div className="work">
          <section className="panel list">
            <div className="panel-head">
              <h2>Sessions</h2>
              <select
                aria-label="Filter sessions"
                value={filter}
                onChange={(e) => {
                  clearLink();
                  setFilter(e.target.value);
                  setOffset(0);
                  setSessions([]);
                  setSelected("");
                }}
              >
                <option value="all">All statuses</option>
                <option value="active">Active</option>
                <option value="succeeded">Succeeded</option>
                <option value="suspended">Suspended</option>
                <option value="failed">Failed</option>
                <option value="cancelled">Cancelled</option>
              </select>
            </div>
            {shown.length === 0 ? (
              <div className="empty">
                No sessions here yet. Start a repository task to get going.
              </div>
            ) : (
              shown.map((s) => (
                <button
                  key={s.ID}
                  data-session-id={s.ID}
                  className={"session " + (currentId === s.ID ? "selected" : "")}
                  onClick={() => { clearLink(); setSelected(s.ID); }}
                >
                  <div className="session-top">
                    <strong>{s.Title}</strong>
                    <span className={"badge " + s.Status}>
                      {label(s.Status)}
                    </span>
                  </div>
                  <span className="repo">
                    {s.Repository.replace("https://github.com/", "")}
                  </span>
                  <small>
                    {s.Model} · {new Date(s.CreatedAt).toLocaleString()}
                  </small>
                </button>
              ))
            )}
            <div className="row-actions">
              <button
                className="outline"
                disabled={!offset}
                onClick={() => {
                  clearLink();
                  setOffset(Math.max(0, offset - 100));
                  setSessions([]);
                  setSelected("");
                }}
              >
                Previous
              </button>
              <button
                className="outline"
                disabled={offset + sessions.length >= total}
                onClick={() => {
                  clearLink();
                  setOffset(offset + 100);
                  setSessions([]);
                  setSelected("");
                }}
              >
                Next
              </button>
            </div>
          </section>
          <section className="panel detail" data-detail-session-id={currentId || undefined}>
            <div className="panel-head">
              <h2>Execution details</h2>
              {linked !== undefined && (
                <button className="outline" onClick={clearLink}>Back to session list</button>
              )}
              {current && (active(current.Status)||current.Status==="suspended") && (
                <button
                  disabled={busy || current.Status === "cancel_requested"}
                  className="outline danger"
                  onClick={cancel}
                >
                  {current.Status==="suspended"?"Cancel suspended session":"Cancel"}
                </button>
              )}
            </div>
            {current ? (
              <>
                <div>
                  {editTitle === null ? (
                    <>
                      <h3>{current.Title}</h3>
                      <a className="outline" href={`/#session=${current.ID}`}>Session link</a>{" "}
                      <button
                        className="outline"
                        disabled={busy}
                        onClick={() => setEditTitle(current.Title)}
                      >
                        Rename
                      </button>
                    </>
                  ) : (
                    <form onSubmit={rename}>
                      <label>
                        Session title
                        <input
                          required
                          maxLength={200}
                          value={editTitle}
                          onChange={(e) => setEditTitle(e.target.value)}
                        />
                      </label>
                      <button
                        className="outline"
                        disabled={busy || !editTitle.trim()}
                      >
                        Save
                      </button>{" "}
                      <button
                        type="button"
                        className="outline"
                        disabled={busy}
                        onClick={() => setEditTitle(null)}
                      >
                        Discard
                      </button>
                    </form>
                  )}
                </div>
                <span className={"badge " + current.Status}>
                  {label(current.Status)}
                </span>
                <p className="prompt">{current.Prompt}</p>
                <div className="meta">
                  <span>Repository</span>
                  <strong>
                    {current.Repository.replace("https://github.com/", "")}
                  </strong>
                  <span>Profile version</span>
                  <strong>{current.ProfileVersion}</strong>
                  {current.EnvironmentDigest && (
                    <>
                      <span>Environment</span>
                      <strong title={current.EnvironmentDigest}>
                        {current.EnvironmentDigest.slice(0, 19)}…
                      </strong>
                    </>
                  )}
                  {current.RepositoryCommit && (
                    <>
                      <span>Repository commit</span>
                      <strong title={current.RepositoryCommit}>
                        {current.RepositoryCommit.slice(0, 12)}
                      </strong>
                    </>
                  )}
                  <span>Runner</span>
                  <strong>
                    {current.RunnerMode}
                    {current.ExecutionAdapter === "kubernetes-probe"
                      ? " / Kubernetes synthetic probe"
                      : ""}
                    {current.RunnerSize ? ` / ${current.RunnerSize}` : ""}
                  </strong>
                  {current.Status === "queued" && current.QueueReason && (
                    <>
                      <span>Queue reason</span>
                      <strong>{current.QueueReason}</strong>
                    </>
                  )}
                </div>
                {team && current.ExecutionAdapter === "kubernetes-workspace" && (
                  <SessionInteractive key={team + ":" + current.ID} session={current.ID} team={team} status={current.Status} />
                )}
                {team && current.ExecutionAdapter === "kubernetes-workspace" && current.Status === "succeeded" && (
                  <SessionResult key={team + ":" + current.ID} session={current.ID} team={team} />
                )}
                <h4>Execution log</h4>
                <div className="terminal" role="log" aria-live="polite">
                  {!events.some((e) => e.SessionID === current.ID)
                    ? "Waiting for events…"
                    : events.filter((e) => e.SessionID === current.ID).map((e) => (
                        <div key={e.ID}>
                          <span>{time(e.CreatedAt)}</span> {e.Message}
                        </div>
                      ))}
                </div>
              </>
            ) : (
              <div className="empty">
                {linked === null || (linked && linkFailed)
                  ? "Linked session is unavailable in this account and team. Select the appropriate team or return to the session list."
                  : linked ? "Opening linked session…" : "Select a session to see its execution log."}
              </div>
            )}
          </section>
        </div>
        <section className="panel create">
          <div className="panel-head">
            <h2>New session</h2>
            <span className="hint">OData entity</span>
          </div>
          <form onSubmit={start}>
            <div className="form-grid">
              <label>
                Title
                <input
                  required
                  maxLength={200}
                  placeholder="Fix failing integration test"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                />
              </label>
              <label>
                Repository
                <input
                  required
                  type="url"
                  value={repo}
                  onChange={(e) => {
                    setRepo(e.target.value);
                    setRepoCommit("");
                  }}
                />
              </label>
              <label>
                OpenCode profile
                <select
                  required
                  value={profile}
                  onChange={(e) => setProfile(e.target.value)}
                >
                  <option value="">Select profile</option>
                  {profiles.map((p) => (
                    <option key={p.ID} value={p.ID}>
                      {p.Name}
                      {p.OwnerID ? " (personal)" : ""} ·{" "}
                      {team && (!p.OwnerID || p.Model === "policy-default")
                        ? "team policy default"
                        : p.Model}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            {team && (
              <label>
                Repository commit (optional)
                <input
                  value={repoCommit}
                  onChange={(e) =>
                    setRepoCommit(e.target.value.trim().toLowerCase())
                  }
                  pattern="[0-9a-f]{40}|[0-9a-f]{64}"
                  maxLength={64}
                  placeholder="Full Git commit ID"
                />
                <small>
                  Use an exact commit to select approved repository preferences.
                  A demo can omit it.
                </small>
              </label>
            )}
            {team && (
              <label>
                Runner size
                <select
                  aria-label="Runner size"
                  required
                  value={runnerSize}
                  onChange={(e) => setRunnerSize(e.target.value)}
                >
                  <option value="">Select permitted size</option>
                  {sizes.map((s) => (
                    <option key={s.name} value={s.name} disabled={!s.allowed}>
                      {s.name} · {s.cpuMilli / 1000} CPU · {s.memoryMiB / 1024}{" "}
                      GiB{" "}
                      {s.allowed
                        ? ""
                        : `(unavailable: ${s.blockedBy.join(", ")})`}
                    </option>
                  ))}
                </select>
                {sizeError && <small role="alert">{sizeError}</small>}
                {!sizeError && !sizes.some((s) => s.allowed) && (
                  <small>
                    No runner size is currently permitted by policy.
                  </small>
                )}
              </label>
            )}
            <label>
              Task
              <textarea
                aria-label="Task"
                required
                maxLength={16000}
                rows={3}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                placeholder="Investigate the issue, implement a fix, and run tests…"
              />
            </label>
            {team && (
              <>
                <button
                  type="button"
                  className="outline"
                  disabled={previewBusy || busy || !profile}
                  onClick={previewEnvironment}
                >
                  {previewBusy ? "Resolving…" : "Preview environment"}
                </button>{" "}
              </>
            )}
            <button
              className="primary"
              disabled={busy || !profile || !mode || (!!team && !runnerSize)}
            >
              {busy
                ? "Submitting…"
                : team
                  ? "Queue session →"
                  : "Start session →"}
            </button>
          </form>
          {environmentPreview && (
            <PreviewDetails preview={environmentPreview} />
          )}
        </section>
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <SignInGate>
    {(team, account) => (
      <App key={`${account ?? "local"}:${team ?? "local"}`} team={team} />
    )}
  </SignInGate>,
);
