import { useEffect, useState, type ReactNode } from 'react';
import { api, type BrowserSession, type TeamRole } from './api';

const authMessages = new Map([
  ['expired', 'This sign-in attempt expired or was interrupted. Start again from this tab.'],
  ['provider', 'Your identity provider could not complete sign-in. Try again or contact your administrator.'],
  ['denied', 'This account does not have access to Delegrove. Contact your administrator.'],
  ['unavailable', 'Delegrove could not complete the request. Please try again.'],
]);

export function SignInGate({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<BrowserSession>();
  const [loadFailed, setLoadFailed] = useState(false);
  const [submitting, setSubmitting] = useState<'login' | 'logout'>();
  const [message] = useState(() => {
    const code = new URLSearchParams(location.search).get('auth');
    return authMessages.get(code ?? '');
  });

  useEffect(() => {
    const url = new URL(location.href);
    if (url.searchParams.has('auth')) {
      url.searchParams.delete('auth');
      history.replaceState(history.state, '', url);
    }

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
          if (status.mode === 'oidc' && interval === undefined) {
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
    window.addEventListener('focus', checkSession);
    function onPageShow(event: PageTransitionEvent) {
      if (event.persisted) {
        setSubmitting(undefined);
        void checkSession();
      }
    }
    window.addEventListener('pageshow', onPageShow);
    return () => {
      active = false;
      window.clearInterval(interval);
      window.removeEventListener('focus', checkSession);
      window.removeEventListener('pageshow', onPageShow);
    };
  }, []);

  if (session?.mode === 'development') return children;

  const user = session?.user;
  return (
    <main className="sign-in">
      <section className="panel sign-in-panel" aria-labelledby="sign-in-title">
        <div className="brand"><div className="mark" aria-hidden="true">↗</div><div>Delegrove</div></div>
        <h1 id="sign-in-title">{user ? 'You’re signed in' : 'Sign in to Delegrove'}</h1>
        {message && <div className="error" role="alert">{message}</div>}
        {loadFailed ? (
          <>
            <p role="alert">Delegrove couldn’t check your sign-in status.</p>
            <button type="button" className="outline" onClick={() => location.reload()}>Retry</button>
          </>
        ) : !session ? (
          <p role="status">Checking sign-in status…</p>
        ) : user ? (
          <>
            <p className="account-email">{user.email}</p>
            {user.access.platformAdmin && <span className="badge">Platform administrator</span>}
            <section className="team-access" aria-labelledby="team-access-title">
              <h2 id="team-access-title">Your teams</h2>
              {user.access.teams.length === 0 ? <p>No teams assigned.</p> : (
                <ul>
                  {user.access.teams.map(team => (
                    <li key={team.id}>
                      <strong>{team.name}</strong>
                      <span>{roleLabel(team.role)}</span>
                      <small>
                        {team.manualRole && team.managedRole
                          ? `Manual · ${roleLabel(team.manualRole)} / Identity provider · ${roleLabel(team.managedRole)}`
                          : team.managedRole ? 'Identity provider grant' : 'Manual grant'}
                      </small>
                    </li>
                  ))}
                </ul>
              )}
              {user.access.groupSync && (
                <form action="/auth/login" method="post" onSubmit={() => setSubmitting('login')}>
                  {user.access.refreshGroups && <p>Your identity provider grants have expired.</p>}
                  <button className="outline" disabled={!!submitting}>
                    {submitting === 'login' ? 'Connecting…' : 'Refresh team access'}
                  </button>
                </form>
              )}
            </section>
            <p>Shared task sessions will be available when session ownership is enabled.</p>
            <form action="/auth/logout" method="post" onSubmit={() => setSubmitting('logout')}>
              <button className="outline" disabled={!!submitting}>{submitting === 'logout' ? 'Signing out…' : 'Sign out'}</button>
            </form>
          </>
        ) : (
          <>
            <p>Use the work account approved by your administrator.</p>
            <form action="/auth/login" method="post" onSubmit={() => setSubmitting('login')}>
              <button className="primary" disabled={!!submitting}>{submitting === 'login' ? 'Connecting…' : 'Continue with your identity provider'}</button>
            </form>
          </>
        )}
      </section>
    </main>
  );
}

function roleLabel(role: TeamRole) {
  return role === 'team_admin' ? 'Team administrator' : 'Member';
}
