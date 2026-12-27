import { useEffect, useState, type ReactNode } from 'react';
import { api, type BrowserSession } from './api';

const authMessages = new Map([
  ['expired', 'This sign-in attempt expired or was interrupted. Start again from this tab.'],
  ['provider', 'Your identity provider could not complete sign-in. Try again or contact your administrator.'],
  ['denied', 'This account does not have access to Delegrove. Contact your administrator.'],
  ['unavailable', 'Delegrove could not complete the request. Please try again.'],
]);

export function SignInGate({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<BrowserSession>();
  const [loadFailed, setLoadFailed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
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
    async function checkSession() {
      try {
        const status = await api.browserSession();
        if (active) {
          setSession(status);
          setLoadFailed(false);
        }
      } catch {
        if (active) setLoadFailed(true);
      }
    }
    void checkSession();
    window.addEventListener('focus', checkSession);
    function onPageShow(event: PageTransitionEvent) {
      if (event.persisted) {
        setSubmitting(false);
        void checkSession();
      }
    }
    window.addEventListener('pageshow', onPageShow);
    return () => {
      active = false;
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
            <p>Shared task sessions will be available when team access and session ownership are enabled.</p>
            <form action="/auth/logout" method="post" onSubmit={() => setSubmitting(true)}>
              <button className="outline" disabled={submitting}>{submitting ? 'Signing out…' : 'Sign out'}</button>
            </form>
          </>
        ) : (
          <>
            <p>Use the work account approved by your administrator.</p>
            <form action="/auth/login" method="post" onSubmit={() => setSubmitting(true)}>
              <button className="primary" disabled={submitting}>{submitting ? 'Connecting…' : 'Continue with your identity provider'}</button>
            </form>
          </>
        )}
      </section>
    </main>
  );
}
