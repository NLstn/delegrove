import { QuotaAdmin } from "./quotas";
import { OperationsDashboard } from "./operations";
import { useEffect, useRef, useState } from "react";
import {
  api,
  type BrowserSession,
  type Team,
  type UserSummary,
  type MemberSummary,
  type TeamRole,
  type Page,
} from "./api";

type Account = NonNullable<BrowserSession["user"]>;
const label = (v?: string) => (v ? v.replaceAll("_", " ") : "None");
const emptyPage = <T,>(): Page<T> => ({ items: [] });
export function TeamAdmin({
  account,
  onChanged,
}: {
  account: Account;
  onChanged: () => void;
}) {
  const platform = account.access.platformAdmin;
  const [teams, setTeams] = useState<Page<Team>>(emptyPage),
    [users, setUsers] = useState<Page<UserSummary>>(emptyPage),
    [members, setMembers] = useState<Page<MemberSummary>>(emptyPage);
  const [membersFor, setMembersFor] = useState("");
  const [team, setTeam] = useState(""),
    [teamQuery, setTeamQuery] = useState(""),
    [userQuery, setUserQuery] = useState(""),
    [memberQuery, setMemberQuery] = useState("");
  const [teamOffset, setTeamOffset] = useState(0),
    [userOffset, setUserOffset] = useState(0),
    [memberOffset, setMemberOffset] = useState(0),
    [version, reload] = useState(0);
  const [name, setName] = useState(""),
    [slug, setSlug] = useState(""),
    [target, setTarget] = useState(""),
    [role, setRole] = useState<TeamRole>("member");
  const [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  const targetInput = useRef<HTMLInputElement>(null);
  useEffect(() => {
    setTarget("");
    setMemberOffset(0);
    setMemberQuery("");
  }, [team]);
  useEffect(() => {
    let active = true;
    setTeams(emptyPage());
    api
      .adminTeams(teamQuery, teamOffset)
      .then((p) => {
        if (active) {
          setTeams(p);
          setTeam((id) =>
            p.items.some((x) => x.id === id) ? id : (p.items[0]?.id ?? ""),
          );
        }
      })
      .catch((e) => {
        if (active) {
          setTeam("");
          setError(String(e));
        }
      });
    return () => {
      active = false;
    };
  }, [teamQuery, teamOffset, version]);
  useEffect(() => {
    let active = true;
    setUsers(emptyPage());
    if (platform)
      api
        .adminUsers(userQuery, userOffset)
        .then((p) => {
          if (active) setUsers(p);
        })
        .catch((e) => {
          if (active) setError(String(e));
        });
    return () => {
      active = false;
    };
  }, [platform, userQuery, userOffset, version]);
  useEffect(() => {
    let active = true;
    setMembers(emptyPage());
    if (team)
      api
        .teamMembers(team, memberQuery, memberOffset)
        .then((p) => {
          if (active) {
            setMembers(p);
            setMembersFor(team);
          }
        })
        .catch((e) => {
          if (active) setError(String(e));
        });
    return () => {
      active = false;
    };
  }, [team, memberQuery, memberOffset, version]);
  async function mutate(fn: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await fn();
      reload((n) => n + 1);
      onChanged();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  function grant(id: string, next: TeamRole | "") {
    if (team && membersFor === team)
      void mutate(() => api.setMembership(team, id, next));
  }
  function selectTeam(value: string) {
    setMembers(emptyPage());
    setTeam(value);
    setMemberOffset(0);
    setMemberQuery("");
    setTarget("");
  }
  return (
    <main className="administration">
      <header>
        <div>
          <div className="eyebrow">ACCESS CONTROL</div>
          <h1>Team administration</h1>
          <p>
            Manage memberships and review where permissions come from. Task
            content remains private to its owner.
          </p>
        </div>
      </header>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      <section className="panel admin-panel">
        <h2>Teams you administer</h2>
        <label>
          Search teams
          <input
            value={teamQuery}
            onChange={(e) => {
              setTeamQuery(e.target.value);
              setTeamOffset(0);
            }}
          />
        </label>
        <label>
          Administer team
          <select value={team} onChange={(e) => selectTeam(e.target.value)}>
            <option value="">Select a team</option>
            {teams.items.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} · {t.slug}
              </option>
            ))}
          </select>
        </label>
        <Pager
          offset={teamOffset}
          next={teams.nextOffset}
          onChange={setTeamOffset}
        />
        {platform && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void mutate(async () => {
                await api.createTeam(slug, name);
                setName("");
                setSlug("");
                setTeamQuery("");
                setTeamOffset(0);
              });
            }}
          >
            <h3>Create a team</h3>
            <div className="admin-fields">
              <label>
                Name
                <input
                  required
                  maxLength={120}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </label>
              <label>
                Slug
                <input
                  required
                  maxLength={60}
                  pattern="[a-z0-9]+(?:-[a-z0-9]+)*"
                  value={slug}
                  onChange={(e) => setSlug(e.target.value)}
                />
              </label>
            </div>
            <button className="primary" disabled={busy}>
              Create team
            </button>
          </form>
        )}
      </section>
      {team && (
        <section className="panel admin-panel">
          <h2>Team members</h2>
          <label>
            Search team members
            <input
              value={memberQuery}
              onChange={(e) => {
                setMemberQuery(e.target.value);
                setMemberOffset(0);
              }}
            />
          </label>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Effective role</th>
                  <th>Manual</th>
                  <th>Identity provider</th>
                  <th>Manage manual grant</th>
                </tr>
              </thead>
              <tbody>
                {(membersFor === team ? members.items : []).map((m) => {
                  const canEdit =
                    platform ||
                    (!m.managedRole && m.manualRole !== "team_admin");
                  return (
                    <tr key={m.id}>
                      <td>
                        {m.email}
                        {m.suspended && <small>Suspended</small>}
                      </td>
                      <td>{label(m.effectiveRole)}</td>
                      <td>{label(m.manualRole)}</td>
                      <td>
                        {label(m.managedRole)}
                        {m.managedUntil && (
                          <small>
                            Expires {new Date(m.managedUntil).toLocaleString()}
                          </small>
                        )}
                      </td>
                      <td>
                        {canEdit ? (
                          <select
                            aria-label={`Manual role for ${m.email}`}
                            value={m.manualRole ?? ""}
                            disabled={busy}
                            onChange={(e) =>
                              grant(m.id, e.target.value as TeamRole | "")
                            }
                          >
                            <option value="">None</option>
                            <option value="member" disabled={m.suspended}>
                              Member
                            </option>
                            {platform && (
                              <option value="team_admin" disabled={m.suspended}>
                                Team admin
                              </option>
                            )}
                          </select>
                        ) : (
                          <small>Platform admin / identity provider</small>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {(membersFor !== team || !members.items.length) && (
            <p>No matching members.</p>
          )}
          <Pager
            offset={memberOffset}
            next={members.nextOffset}
            onChange={setMemberOffset}
          />
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void mutate(async () => {
                await api.setMembership(team, target.trim(), role);
                setTarget("");
              });
            }}
          >
            <h3>Add a manual member</h3>
            <p>
              Use the account ID shared by the person after sign-in. Platform
              admins can select a user from the directory below.
            </p>
            <div className="admin-fields">
              <label>
                Account ID
                <input
                  ref={targetInput}
                  required
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                />
              </label>
              <label>
                Role
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value as TeamRole)}
                >
                  <option value="member">Member</option>
                  {platform && <option value="team_admin">Team admin</option>}
                </select>
              </label>
            </div>
            <button className="primary" disabled={busy}>
              Grant membership
            </button>
          </form>
        </section>
      )}
      {platform && (
        <section className="panel admin-panel">
          <h2>Platform users</h2>
          <label>
            Search by email
            <input
              value={userQuery}
              onChange={(e) => {
                setUserQuery(e.target.value);
                setUserOffset(0);
              }}
            />
          </label>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Platform role</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.items.map((u) => (
                  <tr key={u.id}>
                    <td>
                      {u.email}
                      <small>{u.id}</small>
                    </td>
                    <td>{u.platformAdmin ? "Platform admin" : "Member"}</td>
                    <td>{u.suspended ? "Suspended" : "Active"}</td>
                    <td>
                      <div className="row-actions">
                        <button
                          className="outline"
                          disabled={busy || !team || u.suspended}
                          onClick={() => {
                            setTarget(u.id);
                            targetInput.current?.focus();
                            targetInput.current?.scrollIntoView({
                              block: "center",
                            });
                          }}
                        >
                          Select for team
                        </button>
                        <button
                          className="outline"
                          disabled={busy || u.suspended}
                          onClick={() => {
                            if (
                              window.confirm(
                                `${u.platformAdmin ? "Remove" : "Grant"} platform administrator for ${u.email}?`,
                              )
                            )
                              void mutate(() =>
                                api.setPlatformAdmin(u.id, !u.platformAdmin),
                              );
                          }}
                        >
                          {u.platformAdmin ? "Remove admin" : "Make admin"}
                        </button>
                        <button
                          className="outline danger"
                          disabled={busy}
                          onClick={() => {
                            if (
                              window.confirm(
                                `${u.suspended ? "Restore" : "Suspend"} ${u.email}?`,
                              )
                            )
                              void mutate(() =>
                                api.setSuspended(u.id, !u.suspended),
                              );
                          }}
                        >
                          {u.suspended ? "Restore" : "Suspend"}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!users.items.length && <p>No matching users.</p>}
          <Pager
            offset={userOffset}
            next={users.nextOffset}
            onChange={setUserOffset}
          />
        </section>
      )}
      {platform && <OperationsDashboard />}
      <QuotaAdmin
        platform={platform}
        team={team}
        members={membersFor === team ? members.items : []}
        users={users.items}
      />
    </main>
  );
}
function Pager({
  offset,
  next,
  onChange,
}: {
  offset: number;
  next?: number;
  onChange: (n: number) => void;
}) {
  return (
    <div className="row-actions">
      <button
        className="outline"
        disabled={offset === 0}
        onClick={() => onChange(Math.max(0, offset - 50))}
      >
        Previous
      </button>
      <button
        className="outline"
        disabled={next === undefined}
        onClick={() => next !== undefined && onChange(next)}
      >
        Next
      </button>
    </div>
  );
}
