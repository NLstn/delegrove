import { Connections } from "./connections";
import { UsageDashboard } from "./usage";
import { ProfileEditor } from "./profile-editor";
import { EffectiveQuotaView } from "./quotas";
import { useEffect, useState, type ReactNode } from "react";
import { api, type BrowserSession, type TeamRole } from "./api";
import { TeamAdmin } from "./team-admin";
import { rememberSessionLink, takeSessionLink, desktopPairingLink } from "./session-link";
import { DesktopPairingReviewPanel } from "./desktop-pairing-review";

const authMessages = new Map([
  [
    "expired",
    "This sign-in attempt expired or was interrupted. Start again from this tab.",
  ],
  [
    "provider",
    "Your identity provider could not complete sign-in. Try again or contact your administrator.",
  ],
  [
    "denied",
    "This account does not have access to Delegrove. Contact your administrator.",
  ],
  [
    "unavailable",
    "Delegrove could not complete the request. Please try again.",
  ],
]);

export function SignInGate({
  children,
}: {
  children: (team?: string, account?: string) => ReactNode;
}) {
  const [session, setSession] = useState<BrowserSession>();
  const [pairing, setPairing] = useState(() => desktopPairingLink(location.hash));
  const [loadFailed, setLoadFailed] = useState(false);
  const [pickedTeam, setPickedTeam] = useState("");
  const [view, setView] = useState<
    "sessions" | "admin" | "profiles" | "usage" | "connections"
  >("sessions");
  const [refresh, setRefresh] = useState(0);
  const [submitting, setSubmitting] = useState<"login" | "logout">();
  const [message] = useState(() => {
    const code = new URLSearchParams(location.search).get("auth");
    return authMessages.get(code ?? "");
  });

  useEffect(() => {
    const url = new URL(location.href);
    let changed = false;
    try {
      const pending = takeSessionLink(sessionStorage, Date.now());
      if (!url.hash && pending) { url.hash = pending; changed = true; }
    } catch { /* Sign-in still works without browser storage. */ }
    if (url.searchParams.has("auth")) {
      url.searchParams.delete("auth");
      changed = true;
    }
    if (changed) history.replaceState(history.state, "", url);
    setPairing(desktopPairingLink(url.hash));
    function pairingChanged() { setPairing(desktopPairingLink(location.hash)); }
    window.addEventListener("hashchange",pairingChanged);

    let active = true;
    let latest = 0;
    let interval: number | undefined;
    async function checkSession() {
      const request = ++latest;
      try {
        const status = await api.browserSession();
        if (active && request === latest) {
          setSession(status);
          setLoadFailed(false);
          if (status.mode === "oidc" && interval === undefined) {
            interval = window.setInterval(() => {
              if (!document.hidden) void checkSession();
            }, 12000);
          }
        }
      } catch {
        if (active && request === latest) setLoadFailed(true);
      }
    }
    void checkSession();
    window.addEventListener("focus", checkSession);
    function onPageShow(event: PageTransitionEvent) {
      if (event.persisted) {
        setSubmitting(undefined);
        void checkSession();
      }
    }
    window.addEventListener("pageshow", onPageShow);
    return () => {
      active = false;
      window.clearInterval(interval);
      window.removeEventListener("focus", checkSession);
      window.removeEventListener("hashchange", pairingChanged);
      window.removeEventListener("pageshow", onPageShow);
    };
  }, [refresh]);

  function dismissPairing() {
    const url=new URL(location.href);
    if(desktopPairingLink(url.hash)!==undefined) {url.hash="";history.replaceState(history.state,"",url);}
    try {rememberSessionLink(sessionStorage,"",Date.now());} catch {}
    setPairing(undefined);
  }
  if (session?.mode === "development" && !loadFailed) return pairing===undefined ? children() : <main><p>Desktop pairing requires an approved work account.</p><button onClick={dismissPairing}>Cancel</button></main>;

  const user = session?.user;
  if (user && !loadFailed) {
    const teams = user.access.teams;
    const selected = teams.find((t) => t.id === pickedTeam) ?? teams[0];
    const canAdmin =
      user.access.platformAdmin || teams.some((t) => t.role === "team_admin");
    const adminView = canAdmin && (view === "admin" || !selected);
    return (
      <>
        <div className="account-bar">
          <div className="account-info">
            <strong>{user.email}</strong>
            <small>Account ID: {user.id}</small>
            {user.access.platformAdmin && (
              <span className="badge">Platform administrator</span>
            )}
          </div>
          <div className="account-controls">
            {teams.length > 0 && (
              <label>
                Team
                <select
                  value={selected?.id ?? ""}
                  onChange={(e) => {
                    setPickedTeam(e.target.value);
                    setView("sessions");
                  }}
                >
                  {teams.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {selected && (
              <button
                className="outline"
                aria-pressed={!adminView && view === "sessions"}
                onClick={() => setView("sessions")}
              >
                Sessions
              </button>
            )}
            {selected && (
              <button
                className="outline"
                aria-pressed={view === "profiles"}
                onClick={() => setView("profiles")}
              >
                Profiles
              </button>
            )}
            {selected && (
              <button
                className="outline"
                aria-pressed={view === "usage"}
                onClick={() => setView("usage")}
              >
                Usage
              </button>
            )}
            {selected && (
              <button
                className="outline"
                aria-pressed={view === "connections"}
                onClick={() => setView("connections")}
              >
                Connections
              </button>
            )}
            {canAdmin && (
              <button
                className="outline"
                aria-pressed={adminView}
                onClick={() => setView("admin")}
              >
                Administration
              </button>
            )}
            {user.access.groupSync && (
              <form
                action="/auth/login"
                method="post"
                onSubmit={() => {
                  try { rememberSessionLink(sessionStorage, location.hash, Date.now()); } catch {}
                  setSubmitting("login");
                }}
              >
                <button className="outline" disabled={!!submitting}>
                  {user.access.refreshGroups
                    ? "Refresh expired grants"
                    : "Refresh team access"}
                </button>
              </form>
            )}
            <form
              action="/auth/logout"
              method="post"
              onSubmit={() => {
                try { rememberSessionLink(sessionStorage, "", Date.now()); } catch {}
                setSubmitting("logout");
              }}
            >
              <button className="outline" disabled={!!submitting}>
                {submitting === "logout" ? "Signing out…" : "Sign out"}
              </button>
            </form>
          </div>
        </div>
        {selected && (
          <div className="effective-role">
            <strong>
              {selected.name}: {roleLabel(selected.role)}
            </strong>
            <span>
              {selected.manualRole
                ? `Manual: ${roleLabel(selected.manualRole)} (${selected.manualRole === "team_admin" || selected.managedRole ? "platform administrator" : "team or platform administrator"} can change). `
                : ""}
              {selected.managedRole
                ? `Identity provider: ${roleLabel(selected.managedRole)}${selected.managedUntil ? ` until ${new Date(selected.managedUntil).toLocaleString()}` : ""} (managed by identity provider). `
                : ""}
              Tasks are private to your account.
            </span>
          </div>
        )}
        {selected && (
          <EffectiveQuotaView key={selected.id} team={selected.id} />
        )}
        {pairing !== undefined ? (
          selected ? <DesktopPairingReviewPanel key={user.id+":"+selected.id+":"+pairing} challenge={pairing} team={selected.id} teamName={selected.name} account={user.email} onDismiss={dismissPairing}/> : <main><p>Choose an account with an assigned team to pair Desktop.</p><button onClick={dismissPairing}>Cancel</button></main>
        ) : adminView ? (
          <TeamAdmin
            key={
              user.id +
              ":" +
              user.access.platformAdmin +
              ":" +
              teams.map((t) => `${t.id}:${t.role}`).join(",")
            }
            account={user}
            onChanged={() => setRefresh((n) => n + 1)}
          />
        ) : selected ? (
          view === "connections" ? (
            <Connections key={user.id + ":" + selected.id} team={selected.id} />
          ) : view === "usage" ? (
            <UsageDashboard
              key={
                user.id +
                ":" +
                selected.id +
                ":" +
                selected.role +
                ":" +
                user.access.platformAdmin
              }
              team={selected.id}
            />
          ) : view === "profiles" ? (
            <ProfileEditor
              key={user.id + ":" + selected.id}
              team={selected.id}
            />
          ) : (
            children(selected.id, user.id)
          )
        ) : (
          <main>
            <section className="panel">
              <h1>No teams assigned</h1>
              <p>
                Share your account ID above with your administrator to request
                access.
              </p>
            </section>
          </main>
        )}
      </>
    );
  }
  return (
    <main className="sign-in">
      <section className="panel sign-in-panel" aria-labelledby="sign-in-title">
        <div className="brand">
          <div className="mark" aria-hidden="true">
            ↗
          </div>
          <div>Delegrove</div>
        </div>
        <h1 id="sign-in-title">
          {user ? "You’re signed in" : "Sign in to Delegrove"}
        </h1>
        {message && (
          <div className="error" role="alert">
            {message}
          </div>
        )}
        {loadFailed ? (
          <>
            <p role="alert">Delegrove couldn’t check your sign-in status.</p>
            <button
              type="button"
              className="outline"
              onClick={() => location.reload()}
            >
              Retry
            </button>
          </>
        ) : !session ? (
          <p role="status">Checking sign-in status…</p>
        ) : (
          <>
            <p>Use the work account approved by your administrator.</p>
            <form
              action="/auth/login"
              method="post"
              onSubmit={() => {
                  try { rememberSessionLink(sessionStorage, location.hash, Date.now()); } catch {}
                  setSubmitting("login");
                }}
            >
              <button className="primary" disabled={!!submitting}>
                {submitting === "login"
                  ? "Connecting…"
                  : "Continue with your identity provider"}
              </button>
            </form>
          </>
        )}
      </section>
    </main>
  );
}

function roleLabel(role: TeamRole) {
  return role === "team_admin" ? "Team administrator" : "Member";
}
