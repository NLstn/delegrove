import { useEffect, useState } from "react";
import type { MemberSummary, UserSummary } from "./api";

const dimensions = [
  ["active", "Concurrent jobs"],
  ["queued", "Queued jobs"],
  ["ratePerMinute", "Submissions/min"],
  ["runtimeSeconds", "Runtime (seconds)"],
  ["cpuMilli", "CPU (millicores)"],
  ["memoryMiB", "Memory (MiB)"],
] as const;
type Dimension = (typeof dimensions)[number][0];
type Limits = Record<Dimension, number | null> & {
  allowedSizes: string[] | null;
};
type Size = {
  name: string;
  enabled: boolean;
  cpuMilli: number;
  memoryMiB: number;
  scratchMiB: number;
  processes: number;
  weightMilli?: number;
};
type Platform = {
  sizes: Size[];
  userCeiling: Limits;
  teamCeiling: Limits;
  memberDefault: Limits;
};
type Team = { ceiling: Limits; memberDefault: Limits };
type Exception = { limits: Limits; expiresAt: string | null };
type Bound = { value: number; sources: string[] };
type Effective = {
  binding: Record<Dimension, Bound>;
  sizes: (Size & { allowed: boolean; blockedBy: string[] })[];
  exceptionExpiresAt?: string;
};
type Target = "platform" | "team" | "user" | "member";
const emptyLimits = (): Limits => ({
  allowedSizes: null,
  active: null,
  queued: null,
  ratePerMinute: null,
  runtimeSeconds: null,
  cpuMilli: null,
  memoryMiB: null,
});
async function quotaRequest<T>(path: string, body?: unknown): Promise<T> {
  const r = await fetch("/access/quotas/" + path, {
    method: body === undefined ? "GET" : "PUT",
    headers: {
      Accept: "application/json",
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    cache: "no-store",
  });
  if (!r.ok) {
    const e = await r.json().catch(() => null);
    throw new Error(e?.error?.message ?? `Request failed (${r.status})`);
  }
  return r.status === 204 ? (undefined as T) : r.json();
}
export function EffectiveQuotaView({ team }: { team: string }) {
  const [open, setOpen] = useState(false),
    [quota, setQuota] = useState<Effective | null>(null),
    [error, setError] = useState("");
  useEffect(() => {
    if (!open) return;
    let active = true;
    async function load() {
      try {
        const data = await quotaRequest<Effective>(
          "effective?" + new URLSearchParams({ team }),
        );
        if (active) {
          setQuota(data);
          setError("");
        }
      } catch (e) {
        if (active) {
          setQuota(null);
          setError(String(e));
        }
      }
    }
    void load();
    const timer = window.setInterval(load, 12000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [team, open]);
  return (
    <details
      className="quota-view"
      onToggle={(e) => setOpen(e.currentTarget.open)}
    >
      <summary>Your effective compute policy</summary>
      <p>
        Limits are enforced on shared submissions and simulation workers. Real
        agent execution is not enabled yet.
      </p>
      {error && <p role="alert">{error}</p>}
      {quota && (
        <>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Limit</th>
                  <th>Effective value</th>
                  <th>Binding source</th>
                </tr>
              </thead>
              <tbody>
                {dimensions.map(([key, label]) => (
                  <tr key={key}>
                    <td>{label}</td>
                    <td>{quota.binding[key].value}</td>
                    <td>{quota.binding[key].sources.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Size</th>
                  <th>CPU / RAM</th>
                  <th>Scratch / host PIDs</th>
                  <th>Weight</th>
                  <th>Eligibility</th>
                </tr>
              </thead>
              <tbody>
                {quota.sizes.map((s) => (
                  <tr key={s.name}>
                    <td>{s.name}</td>
                    <td>
                      {s.cpuMilli}m / {s.memoryMiB} MiB
                    </td>
                    <td>
                      {s.scratchMiB} MiB / {s.processes}
                    </td>
                    <td>{(s.weightMilli || 1000) / 1000}×</td>
                    <td>{s.allowed ? "Allowed" : s.blockedBy.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {quota.exceptionExpiresAt && (
            <p>
              Member exception expires{" "}
              {new Date(quota.exceptionExpiresAt).toLocaleString()}.
            </p>
          )}
        </>
      )}
    </details>
  );
}
function LimitsFields({
  value,
  onChange,
  label,
  required = false,
}: {
  value: Limits;
  onChange: (v: Limits) => void;
  label: string;
  required?: boolean;
}) {
  return (
    <fieldset className="quota-fieldset">
      <legend>{label}</legend>
      <label className="quota-checkbox">
        <input
          type="checkbox"
          checked={value.allowedSizes !== null}
          disabled={required}
          onChange={(e) =>
            onChange({ ...value, allowedSizes: e.target.checked ? [] : null })
          }
        />
        Restrict allowed sizes
      </label>
      {value.allowedSizes !== null && (
        <label>
          Allowed size names (comma separated; empty means none)
          <input
            value={value.allowedSizes.join(",")}
            onChange={(e) =>
              onChange({ ...value, allowedSizes: e.target.value.split(",") })
            }
            onBlur={() =>
              onChange({
                ...value,
                allowedSizes:
                  value.allowedSizes?.map((x) => x.trim()).filter(Boolean) ??
                  [],
              })
            }
          />
        </label>
      )}
      <div className="admin-fields">
        {dimensions.map(([key, name]) => (
          <label key={key}>
            {name}
            <input
              type="number"
              min="0"
              max="1000000000"
              step="1"
              required={required}
              placeholder={required ? "" : "Inherit"}
              value={value[key] ?? ""}
              onChange={(e) =>
                onChange({
                  ...value,
                  [key]: e.target.value === "" ? null : Number(e.target.value),
                })
              }
            />
          </label>
        ))}
      </div>
    </fieldset>
  );
}
function normalized(value: Limits): Limits {
  return {
    ...value,
    allowedSizes:
      value.allowedSizes === null
        ? null
        : value.allowedSizes.map((s) => s.trim()).filter(Boolean),
  };
}
export function QuotaAdmin({
  platform,
  team,
  members,
  users,
}: {
  platform: boolean;
  team: string;
  members: MemberSummary[];
  users: UserSummary[];
}) {
  const [kind, setKind] = useState<Target>(platform ? "platform" : "team"),
    [userID, setUserID] = useState(""),
    [config, setConfig] = useState<Platform | Team | Limits | Exception | null>(
      null,
    ),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [saved, setSaved] = useState(false),
    [version, reload] = useState(0),
    [loadedPath, setLoadedPath] = useState("");
  const path =
    kind === "platform" && platform
      ? "platform"
      : kind === "team" && team
        ? "teams/" + encodeURIComponent(team)
        : kind === "user" && platform && userID
          ? "users/" + encodeURIComponent(userID)
          : kind === "member" && team && userID
            ? "teams/" +
              encodeURIComponent(team) +
              "/members/" +
              encodeURIComponent(userID)
            : "";
  useEffect(() => {
    let active = true;
    setConfig(null);
    setLoadedPath("");
    setError("");
    setSaved(false);
    if (path)
      quotaRequest<Platform | Team | Limits | Exception>(path)
        .then((v) => {
          if (active) {
            setConfig(v);
            setLoadedPath(path);
          }
        })
        .catch((e) => {
          if (active) setError(String(e));
        });
    return () => {
      active = false;
    };
  }, [path, version]);
  useEffect(() => {
    setUserID("");
  }, [kind, team]);
  useEffect(() => {
    if (
      userID &&
      !(kind === "user" ? users : members).some((u) => u.id === userID)
    )
      setUserID("");
  }, [kind, userID, users, members]);
  async function save() {
    if (!config || !path || loadedPath !== path) return;
    setBusy(true);
    setError("");
    setSaved(false);
    try {
      let body: unknown = config;
      if (kind === "platform") {
        const c = config as Platform;
        body = {
          ...c,
          userCeiling: normalized(c.userCeiling),
          teamCeiling: normalized(c.teamCeiling),
          memberDefault: normalized(c.memberDefault),
        };
      } else if (kind === "team") {
        const c = config as Team;
        body = {
          ceiling: normalized(c.ceiling),
          memberDefault: normalized(c.memberDefault),
        };
      } else if (kind === "user") body = normalized(config as Limits);
      else {
        const c = config as Exception;
        body = { limits: normalized(c.limits), expiresAt: c.expiresAt };
      }
      await quotaRequest(path, body);
      setSaved(true);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel admin-panel">
      <h2>Compute quota policies</h2>
      <p>
        Empty numbers inherit; zero disables the corresponding allowance. New
        shared submissions and claims use current policy. Running reservations
        are retained until cleanup.
      </p>
      <div className="admin-fields">
        <label>
          Policy scope
          <select
            value={kind}
            onChange={(e) => setKind(e.target.value as Target)}
          >
            {platform && (
              <option value="platform">
                Platform hard limits and runner sizes
              </option>
            )}
            <option value="team">Selected team ceilings and defaults</option>
            {platform && <option value="user">Cross-team user ceiling</option>}
            <option value="member">Selected team member exception</option>
          </select>
        </label>
        {(kind === "user" || kind === "member") && (
          <label>
            Account
            <select
              aria-label="Quota account"
              disabled={busy}
              value={userID}
              onChange={(e) => setUserID(e.target.value)}
            >
              <option value="">Select account</option>
              {(kind === "user" ? users : members).map((u) => (
                <option key={u.id} value={u.id}>
                  {u.email}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>
      {!path && (
        <p>Select a team or account from the current directory results.</p>
      )}
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {saved && <p role="status">Policy saved.</p>}
      {config && loadedPath === path && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          {kind === "platform" &&
            (() => {
              const c = config as Platform;
              return (
                <>
                  <h3>Runner sizes</h3>
                  {c.sizes.map((s, i) => (
                    <fieldset key={i} className="quota-fieldset">
                      <legend>Size {i + 1}</legend>
                      <div className="admin-fields">
                        <label>
                          Name
                          <input
                            required
                            value={s.name}
                            onChange={(e) =>
                              setConfig({
                                ...c,
                                sizes: c.sizes.map((v, j) =>
                                  j === i ? { ...v, name: e.target.value } : v,
                                ),
                              })
                            }
                          />
                        </label>
                        <label className="quota-checkbox">
                          <input
                            type="checkbox"
                            checked={s.enabled}
                            onChange={(e) =>
                              setConfig({
                                ...c,
                                sizes: c.sizes.map((v, j) =>
                                  j === i
                                    ? { ...v, enabled: e.target.checked }
                                    : v,
                                ),
                              })
                            }
                          />
                          Enabled
                        </label>
                        {(
                          [
                            "cpuMilli",
                            "memoryMiB",
                            "scratchMiB",
                            "processes",
                            "weightMilli",
                          ] as const
                        ).map((k) => (
                          <label key={k}>
                            {k === "processes"
                              ? "Host PID ceiling"
                              : k === "weightMilli"
                                ? "Compute weight (1000 = 1×)"
                                : k}
                            <input
                              type="number"
                              required
                              min="1"
                              max={k === "weightMilli" ? 100000 : undefined}
                              step="1"
                              value={k === "weightMilli" ? s[k] || 1000 : s[k]}
                              onChange={(e) =>
                                setConfig({
                                  ...c,
                                  sizes: c.sizes.map((v, j) =>
                                    j === i
                                      ? { ...v, [k]: Number(e.target.value) }
                                      : v,
                                  ),
                                })
                              }
                            />
                          </label>
                        ))}
                      </div>
                      <button
                        type="button"
                        className="outline"
                        disabled={c.sizes.length < 2}
                        onClick={() =>
                          setConfig({
                            ...c,
                            sizes: c.sizes.filter((_, j) => j !== i),
                          })
                        }
                      >
                        Remove size
                      </button>
                    </fieldset>
                  ))}
                  <button
                    type="button"
                    className="outline"
                    disabled={c.sizes.length >= 20}
                    onClick={() =>
                      setConfig({
                        ...c,
                        sizes: [
                          ...c.sizes,
                          {
                            name: "",
                            enabled: false,
                            cpuMilli: 1000,
                            memoryMiB: 2048,
                            scratchMiB: 5120,
                            processes: 128,
                            weightMilli: 1000,
                          },
                        ],
                      })
                    }
                  >
                    Add runner size
                  </button>
                  <LimitsFields
                    required
                    value={c.userCeiling}
                    label="Cross-team user ceiling"
                    onChange={(v) => setConfig({ ...c, userCeiling: v })}
                  />
                  <p>
                    For a maintenance drain, set the cross-team user ceiling's
                    Queued jobs to 0 and save. Existing accepted jobs can finish;
                    restore the previous limit to resume new submissions.
                    {c.userCeiling.queued === 0 &&
                      " New submissions will be paused when this policy is saved."}
                  </p>
                  <LimitsFields
                    required
                    value={c.teamCeiling}
                    label="Team hard ceiling"
                    onChange={(v) => setConfig({ ...c, teamCeiling: v })}
                  />
                  <LimitsFields
                    required
                    value={c.memberDefault}
                    label="Default per-team member"
                    onChange={(v) => setConfig({ ...c, memberDefault: v })}
                  />
                </>
              );
            })()}
          {kind === "team" &&
            (() => {
              const c = config as Team;
              return (
                <>
                  <LimitsFields
                    value={c.ceiling}
                    label="Shared team ceiling"
                    onChange={(v) => setConfig({ ...c, ceiling: v })}
                  />
                  <LimitsFields
                    value={c.memberDefault}
                    label="Member default in this team"
                    onChange={(v) => setConfig({ ...c, memberDefault: v })}
                  />
                </>
              );
            })()}
          {kind === "user" && (
            <LimitsFields
              value={config as Limits}
              label="User ceiling across all teams"
              onChange={setConfig}
            />
          )}
          {kind === "member" &&
            (() => {
              const c = config as Exception;
              return (
                <>
                  <label>
                    Exception expires (local date and time)
                    <input
                      type="datetime-local"
                      value={c.expiresAt ? localDate(c.expiresAt) : ""}
                      onChange={(e) =>
                        setConfig({
                          ...c,
                          expiresAt: e.target.value
                            ? new Date(e.target.value).toISOString()
                            : null,
                        })
                      }
                    />
                  </label>
                  <LimitsFields
                    value={c.limits}
                    label="Replace selected member defaults"
                    onChange={(v) => setConfig({ ...c, limits: v })}
                  />
                  <button
                    type="button"
                    className="outline"
                    onClick={() =>
                      setConfig({ limits: emptyLimits(), expiresAt: null })
                    }
                  >
                    Clear exception
                  </button>
                  <p>
                    Changes apply only to the current team until the expiration
                    time. Hard ceilings still bind.
                  </p>
                </>
              );
            })()}
          <div className="row-actions">
            <button className="primary" disabled={busy}>
              Save policy
            </button>
            <button
              type="button"
              className="outline"
              disabled={busy}
              onClick={() => reload((v) => v + 1)}
            >
              Discard changes
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
function localDate(value: string) {
  const d = new Date(value);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
    .toISOString()
    .slice(0, 16);
}
