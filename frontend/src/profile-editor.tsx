import { useEffect, useRef, useState } from "react";
import {
  environments,
  type EnvironmentApproval,
  type EnvironmentAsset,
  type EnvironmentCatalog,
  type EnvironmentHistory,
  type EnvironmentPreferences,
  type EnvironmentPreview,
  type PersonalProfile,
} from "./api";

import { workspacePreviewLimitations } from "./workspace-preview";

const groups = [
  ["instructions", "instruction", "Instructions"],
  ["skills", "skill", "Skills"],
  ["plugins", "plugin", "Plugins"],
  ["mcp", "mcp", "MCP connections"],
] as const;
const same = (a: EnvironmentAsset, b: EnvironmentAsset) =>
  a.kind === b.kind && a.name === b.name && a.digest === b.digest;

export function PreviewDetails({ preview }: { preview: EnvironmentPreview }) {
  if (preview.conflict)
    return (
      <div className="error" role="alert">
        Policy conflict: {preview.conflict}
      </div>
    );
  const r = preview.resolution;
  if (!r) return null;
  const m = r.manifest;
  const limitations = workspacePreviewLimitations(m);
  const field = (key: string, label: string, value: unknown) => (
    <div className="environment-field" key={key}>
      <span>{label}</span>
      <strong>{String(value)}</strong>
      <small>{preview.fieldSources?.[key] ?? "resolved"}</small>
    </div>
  );
  return (
    <section className="panel environment-preview">
      <h3>Resolved environment</h3>
      {field("model", "Model", m.modelAlias)}
      {field("defaultAgent", "Agent", m.settings.defaultAgent)}
      {field("snapshots", "Snapshots", m.settings.snapshots ? "On" : "Off")}
      {field("maxOutputLines", "Output lines", m.settings.maxOutputLines)}
      {field("maxOutputBytes", "Output bytes", m.settings.maxOutputBytes)}
      {groups.map(([key, , label]) =>
        field(key, label, m[key].map((a) => a.ref.name).join(", ") || "None"),
      )}
      <p role="status">
        <strong>Private workspace compatibility:</strong>{" "}
        {limitations.length
          ? `Not runnable as selected: ${limitations.join(", ")}. The isolated runner refuses unsupported selections rather than silently dropping them.`
          : "No unsupported asset types detected by this preview."}{" "}
        {(m.instructions.length > 0 || m.skills.length > 0) &&
          " Selected instructions and skills require exact approved content in the private control catalog. Availability, text size, digest and current approval are checked before activation."}{" "}
        Only a single approved native Jira connection can be used; its
        binding and credentials are checked separately at activation.
        This is a compiler preview, not authorization to run; shared real
        workspace assignment remains disabled.
      </p>
      <p>
        Required connections:{" "}
        {m.mcp
          .map((a) => a.credentialName)
          .filter(Boolean)
          .join(", ") || "None"}
      </p>
      <p>
        Manifest:{" "}
        <code title={r.manifestDigest}>{r.manifestDigest.slice(0, 19)}…</code>
      </p>
      <p>
        Sources: {r.sources.map((s) => s.scope + " v" + s.version).join(" · ")}
      </p>
      <small>
        Preview only. Settings are resolved again against current policy at
        publication and session submission; no credential values or remote
        execution.
      </small>
    </section>
  );
}

// Import is selective and local. Raw input, authentication files, remote
// provider definitions and executable configuration never leave the browser.
export function readLocalPreferences(
  value: unknown,
  models: string[],
): { preferences: EnvironmentPreferences; notice: string[] } {
  const out: EnvironmentPreferences = {};
  const notice: string[] = [];
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new Error("Expected an OpenCode JSON object.");
  const v = value as Record<string, unknown>;
  const supported = new Set([
    "model",
    "default_agent",
    "snapshots",
    "tool_output",
    "$schema",
  ]);
  if (Object.keys(v).some((k) => !supported.has(k)))
    notice.push(
      "Other settings were ignored, including authentication, provider, plugin, MCP, path and executable configuration. Select approved remote assets separately.",
    );
  if (typeof v.model === "string") {
    const candidate = v.model.startsWith("delegrove/")
      ? v.model.slice("delegrove/".length)
      : v.model;
    if (models.includes(candidate)) out.model = candidate;
    else
      notice.push(
        "The local model isn't an approved alias. Choose a remote model below.",
      );
  }
  if (v.default_agent === "build" || v.default_agent === "plan")
    out.defaultAgent = v.default_agent;
  else if (v.default_agent !== undefined)
    notice.push("Unsupported local agent ignored.");
  if (typeof v.snapshots === "boolean") out.snapshots = v.snapshots;
  const tool = v.tool_output;
  if (tool && typeof tool === "object" && !Array.isArray(tool)) {
    const o = tool as Record<string, unknown>;
    if (
      typeof o.max_lines === "number" &&
      Number.isInteger(o.max_lines) &&
      o.max_lines >= 100 &&
      o.max_lines <= 100000
    )
      out.maxOutputLines = o.max_lines;
    if (
      typeof o.max_bytes === "number" &&
      Number.isInteger(o.max_bytes) &&
      o.max_bytes >= 1024 &&
      o.max_bytes <= 16 * 1024 * 1024
    )
      out.maxOutputBytes = o.max_bytes;
    if (Object.keys(o).some((k) => !["max_lines", "max_bytes"].includes(k)))
      notice.push("Other tool output settings ignored.");
  }
  return { preferences: out, notice };
}

export function ProfileEditor({ team }: { team: string }) {
  const [catalog, setCatalog] = useState<EnvironmentCatalog>(),
    [selected, setSelected] = useState<PersonalProfile>();
  const [name, setName] = useState(""),
    [prefs, setPrefs] = useState<EnvironmentPreferences>({});
  const [preview, setPreview] = useState<EnvironmentPreview>(),
    [history, setHistory] = useState<EnvironmentHistory>();
  const [rollback, setRollback] = useState(""),
    [error, setError] = useState(""),
    [notice, setNotice] = useState<string[]>([]),
    [busy, setBusy] = useState(false);
  const [repository, setRepository] = useState(""),
    [commit, setCommit] = useState("");
  const historyRequest = useRef(0);
  const previewRequest = useRef(0);
  useEffect(() => {
    let alive = true;
    environments
      .catalog(team)
      .then((c) => {
        if (alive) setCatalog(c);
      })
      .catch((e) => {
        if (alive) setError(e.message);
      });
    return () => {
      alive = false;
    };
  }, [team]);
  useEffect(() => {
    previewRequest.current++;
    setPreview(undefined);
  }, [prefs, repository, commit]);
  async function choose(profile?: PersonalProfile, clone = false) {
    const seq = ++historyRequest.current;
    setError("");
    setNotice([]);
    setPreview(undefined);
    setRollback("");
    setHistory(undefined);
    setSelected(clone ? undefined : profile);
    setName(profile ? (clone ? "Copy of " + profile.name : profile.name) : "");
    setPrefs(profile ? structuredClone(profile.preferences) : {});
    if (profile && !clone)
      try {
        const h = await environments.history(team, profile.id);
        if (seq === historyRequest.current) setHistory(h);
      } catch (e) {
        if (seq === historyRequest.current) setError((e as Error).message);
      }
  }
  function update<K extends keyof EnvironmentPreferences>(
    key: K,
    value: EnvironmentPreferences[K],
  ) {
    setPrefs((old) => ({ ...old, [key]: value }));
  }
  async function validate() {
    const seq = ++previewRequest.current;
    setBusy(true);
    setError("");
    try {
      const result = await environments.preview(
        team,
        prefs,
        repository || undefined,
        commit || undefined,
      );
      if (seq === previewRequest.current) setPreview(result);
    } catch (e) {
      if (seq === previewRequest.current) setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function published(profile: PersonalProfile) {
    await choose(profile);
    setNotice([
      "Published immutable revision " +
        profile.version +
        ". Existing sessions keep their frozen environment.",
    ]);
    try {
      setCatalog(await environments.catalog(team));
    } catch {
      setError(
        "Revision published. Reload the page to refresh the profile list.",
      );
    }
  }
  async function publish(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const p = await environments.publish(
        team,
        selected?.id ?? "",
        name,
        prefs,
        selected?.version ?? 0,
      );
      await published(p);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function restore() {
    if (!selected || !rollback) return;
    setBusy(true);
    setError("");
    try {
      await published(
        await environments.rollback(
          team,
          selected.id,
          selected.version,
          Number(rollback),
        ),
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function importSettings(file?: File) {
    if (!file || !catalog) return;
    const seq = historyRequest.current;
    setError("");
    setNotice([]);
    if (/auth|credential|secret|token/i.test(file.name)) {
      setError("Authentication and credential files are not imported.");
      return;
    }
    if (file.size > 256 * 1024) {
      setError("Select a JSON file smaller than 256 KiB.");
      return;
    }
    try {
      const { preferences, notice } = readLocalPreferences(
        JSON.parse(await file.text()),
        catalog.models,
      );
      if (seq !== historyRequest.current) return;
      setPrefs((old) => ({ ...old, ...preferences }));
      setNotice([
        "Selective import preview applied to the draft only. Nothing was uploaded or published.",
        ...notice,
      ]);
    } catch {
      if (seq === historyRequest.current)
        setError(
          "Select a valid JSON OpenCode settings file. JSONC and authentication files are not imported.",
        );
    }
  }
  async function importSkills(files: FileList | null) {
    if (!files || !catalog) return;
    const seq = historyRequest.current;
    setError("");
    setNotice([]);
    const matches: EnvironmentAsset[] = [];
    let unmatched = 0;
    try {
      for (const file of Array.from(files).slice(0, 32)) {
        if (
          file.size > 256 * 1024 ||
          !file.name.toLowerCase().endsWith(".md") ||
          /auth|credential|secret|token/i.test(file.name)
        ) {
          unmatched++;
          continue;
        }
        const hash = await crypto.subtle.digest(
          "SHA-256",
          await file.arrayBuffer(),
        );
        const digest =
          "sha256:" +
          Array.from(new Uint8Array(hash), (b) =>
            b.toString(16).padStart(2, "0"),
          ).join("");
        const match = catalog.assets.find(
          (a) => a.ref.kind === "skill" && a.ref.digest === digest,
        );
        if (match && !matches.some((x) => same(x, match.ref)))
          matches.push(match.ref);
        else if (!match) unmatched++;
      }
      if (seq !== historyRequest.current) return;
      if (matches.length)
        setPrefs((old) => ({
          ...old,
          skills: [
            ...(old.skills ?? []),
            ...matches.filter((m) => !old.skills?.some((x) => same(x, m))),
          ],
        }));
      setNotice([
        matches.length +
          " exact approved skill digest(s) matched. " +
          unmatched +
          " files did not match approved remote assets. No file contents were uploaded.",
      ]);
    } catch {
      if (seq === historyRequest.current)
        setError("Could not hash the selected skill files locally.");
    }
  }
  function assetSelection(
    key: "instructions" | "skills" | "plugins" | "mcp",
    kind: string,
    label: string,
  ) {
    const current = prefs[key];
    const allowed = catalog?.assets.filter((a) => a.ref.kind === kind) ?? [];
    const options: EnvironmentApproval[] = allowed.concat(
      (current ?? [])
        .filter((a) => !allowed.some((x) => same(x.ref, a)))
        .map((ref) => ({ ref })),
    );
    return (
      <fieldset key={key} className="quota-fieldset">
        <legend>{label}</legend>
        <label className="quota-checkbox">
          <input
            type="checkbox"
            checked={current == null}
            onChange={(e) => update(key, e.target.checked ? null : [])}
          />
          Inherit approved defaults
        </label>
        {current != null &&
          options.map((a) => (
            <label key={a.ref.name + a.ref.digest} className="quota-checkbox">
              <input
                type="checkbox"
                checked={current.some((x) => same(x, a.ref))}
                disabled={busy}
                onChange={(e) =>
                  update(
                    key,
                    e.target.checked
                      ? [...current.filter((x) => x.name !== a.ref.name), a.ref]
                      : current.filter((x) => !same(x, a.ref)),
                  )
                }
              />
              {a.ref.name}{" "}
              <small>
                {allowed.some((x) => same(x.ref, a.ref))
                  ? a.credentialName
                    ? "Connection: " + a.credentialName
                    : a.ref.digest.slice(0, 19) + "…"
                  : "No longer approved"}
              </small>
            </label>
          ))}
        {current != null && options.length === 0 && (
          <small>
            None currently approved. Empty selection clears inherited assets.
          </small>
        )}
      </fieldset>
    );
  }
  return (
    <main className="profile-editor">
      <header>
        <div>
          <div className="eyebrow">PERSONAL ENVIRONMENTS</div>
          <h1>OpenCode profiles</h1>
          <p>Reusable preferences, immutable revisions and team policy.</p>
        </div>
      </header>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {notice.length > 0 && (
        <div className="notice" role="status">
          {notice.map((n, i) => (
            <p key={i}>{n}</p>
          ))}
        </div>
      )}
      {catalog?.templateConflict && (
        <div className="error">
          Team defaults conflict: {catalog.templateConflict}. Choose explicit
          approved preferences or ask your platform administrator.
        </div>
      )}
      {catalog && (
        <div className="work environment-work">
          <section className="panel">
            <div className="panel-head">
              <h2>Personal profiles</h2>
              <button
                className="outline"
                type="button"
                disabled={busy}
                onClick={() => choose()}
              >
                New profile
              </button>
            </div>
            <button
              className="session"
              type="button"
              disabled={busy}
              onClick={() => {
                void choose();
                setName("From team defaults");
              }}
            >
              Team defaults{" "}
              <small>
                Start a profile inheriting the selected team's defaults
              </small>
            </button>
            {catalog.profiles.map((p) => (
              <button
                type="button"
                key={p.id}
                disabled={busy}
                className={
                  "session " + (selected?.id === p.id ? "selected" : "")
                }
                onClick={() => choose(p)}
              >
                <strong>{p.name}</strong>
                <small>Revision {p.version}</small>
              </button>
            ))}
            {selected && (
              <>
                <button
                  className="outline"
                  disabled={busy}
                  onClick={() => choose(selected, true)}
                  type="button"
                >
                  Clone profile
                </button>
                {history && (
                  <fieldset className="quota-fieldset">
                    <legend>Revision history</legend>
                    <label>
                      Restore historical settings (creates a new revision)
                      <select
                        value={rollback}
                        onChange={(e) => setRollback(e.target.value)}
                      >
                        <option value="">Select revision</option>
                        {history.revisions
                          .filter((r) => r.version < selected.version)
                          .map((r) => (
                            <option key={r.version} value={r.version}>
                              Revision {r.version}
                            </option>
                          ))}
                      </select>
                    </label>
                    <button
                      type="button"
                      className="outline"
                      disabled={!rollback || busy}
                      onClick={restore}
                    >
                      Publish rollback
                    </button>
                    {history.nextBefore && (
                      <button
                        type="button"
                        className="outline"
                        disabled={busy}
                        onClick={async () => {
                          const seq = historyRequest.current,
                            before = history.nextBefore;
                          setBusy(true);
                          try {
                            const next = await environments.history(
                              team,
                              selected.id,
                              before,
                            );
                            if (seq === historyRequest.current)
                              setHistory((old) =>
                                old && old.nextBefore === before
                                  ? {
                                      revisions: [
                                        ...old.revisions,
                                        ...next.revisions,
                                      ],
                                      nextBefore: next.nextBefore,
                                    }
                                  : old,
                              );
                          } catch (e) {
                            if (seq === historyRequest.current)
                              setError((e as Error).message);
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        Older revisions
                      </button>
                    )}
                  </fieldset>
                )}
              </>
            )}
          </section>
          <section className="panel">
            <h2>
              {selected ? "Edit " + selected.name : "New personal profile"}
            </h2>
            <form onSubmit={publish}>
              <label>
                Profile name
                <input
                  required
                  maxLength={120}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </label>
              <label>
                Model alias
                <select
                  value={prefs.model ?? ""}
                  onChange={(e) => update("model", e.target.value || null)}
                >
                  <option value="">Inherit team policy</option>
                  {catalog.models.map((m) => (
                    <option key={m}>{m}</option>
                  ))}
                  {prefs.model && !catalog.models.includes(prefs.model) && (
                    <option value={prefs.model}>
                      {prefs.model} (not approved)
                    </option>
                  )}
                </select>
              </label>
              <div className="form-grid">
                <label>
                  Default agent
                  <select
                    value={prefs.defaultAgent ?? ""}
                    onChange={(e) =>
                      update(
                        "defaultAgent",
                        (e.target.value ||
                          null) as EnvironmentPreferences["defaultAgent"],
                      )
                    }
                  >
                    <option value="">Inherit</option>
                    <option>build</option>
                    <option>plan</option>
                  </select>
                </label>
                <label>
                  Snapshots
                  <select
                    value={
                      prefs.snapshots == null ? "" : String(prefs.snapshots)
                    }
                    onChange={(e) =>
                      update(
                        "snapshots",
                        e.target.value === ""
                          ? null
                          : e.target.value === "true",
                      )
                    }
                  >
                    <option value="">Inherit</option>
                    <option value="true">On</option>
                    <option value="false">Off</option>
                  </select>
                </label>
                <label>
                  Output lines
                  <input
                    type="number"
                    min={100}
                    max={100000}
                    placeholder="Inherit"
                    value={prefs.maxOutputLines ?? ""}
                    onChange={(e) =>
                      update(
                        "maxOutputLines",
                        e.target.value === "" ? null : Number(e.target.value),
                      )
                    }
                  />
                </label>
                <label>
                  Output bytes
                  <input
                    type="number"
                    min={1024}
                    max={16 * 1024 * 1024}
                    placeholder="Inherit"
                    value={prefs.maxOutputBytes ?? ""}
                    onChange={(e) =>
                      update(
                        "maxOutputBytes",
                        e.target.value === "" ? null : Number(e.target.value),
                      )
                    }
                  />
                </label>
              </div>
              <div className="environment-assets">
                {groups.map(([key, kind, label]) =>
                  assetSelection(key, kind, label),
                )}
              </div>
              <fieldset className="quota-fieldset">
                <legend>Selective local import</legend>
                <label>
                  OpenCode settings JSON (local preview)
                  <input
                    type="file"
                    accept=".json,application/json"
                    onChange={(e) => {
                      void importSettings(e.target.files?.[0]);
                      e.target.value = "";
                    }}
                  />
                </label>
                <label>
                  Match skill files to approved remote digests
                  <input
                    type="file"
                    multiple
                    accept=".md,text/markdown"
                    onChange={(e) => {
                      void importSkills(e.target.files);
                      e.target.value = "";
                    }}
                  />
                </label>
                <small>
                  Only selected supported preferences and matching approved
                  asset references are saved. Authentication files, unapproved
                  content, commands and local paths are never uploaded. Only approved
                  references are saved in profiles. A separately provisioned
                  private catalog supplies instruction and text-only skill
                  content; executable plugins remain unavailable.
                </small>
              </fieldset>
              <fieldset className="quota-fieldset">
                <legend>Preview for a repository (optional)</legend>
                <label>
                  Repository URL
                  <input
                    value={repository}
                    placeholder="https://github.com/owner/repo"
                    onChange={(e) => setRepository(e.target.value)}
                  />
                </label>
                <label>
                  Exact commit
                  <input
                    value={commit}
                    onChange={(e) =>
                      setCommit(e.target.value.trim().toLowerCase())
                    }
                    placeholder="Full Git commit ID"
                    maxLength={64}
                  />
                </label>
              </fieldset>
              <button
                className="outline"
                type="button"
                disabled={busy}
                onClick={validate}
              >
                Validate and preview
              </button>{" "}
              <button
                className="primary"
                type="submit"
                disabled={busy || !name.trim()}
              >
                Publish revision
              </button>
            </form>
            {preview && <PreviewDetails preview={preview} />}
          </section>
        </div>
      )}
    </main>
  );
}
