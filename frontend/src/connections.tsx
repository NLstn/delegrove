import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  connections,
  type ConnectionList,
  type PersonalConnection,
} from "./api";

function ConnectionCard({
  item,
  team,
  onChanged,
}: {
  item: PersonalConnection;
  team: string;
  onChanged: () => void;
}) {
  const credential = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  async function run(action: "put" | "test" | "disconnect", secret?: string) {
    setBusy(true);
    setMessage("");
    setError("");
    try {
      if (action === "put" && secret) {
        await connections.put(team, item.name, item.revision, secret);
        setMessage("Credential verified and stored in the vault.");
      } else if (action === "test") {
        await connections.test(team, item.name, item.revision);
        setMessage("Upstream identity and audience verified.");
      } else if (action === "disconnect") {
        const updated = await connections.disconnect(
          team,
          item.name,
          item.revision,
        );
        setMessage(
          updated.cleanupPending
            ? "Access revoked. Vault deletion will be retried."
            : "Disconnected and vault generation deleted.",
        );
      }
      onChanged();
    } catch (e) {
      // Only the server's fixed safe messages are displayed. Never include a
      // request body or credential in UI feedback.
      setError(e instanceof Error ? e.message : "Connection request failed.");
    } finally {
      setBusy(false);
    }
  }
  function submit(e: FormEvent) {
    e.preventDefault();
    const value = credential.current?.value ?? "";
    if (!value) return;
    if (credential.current) credential.current.value = "";
    void run("put", value);
  }
  const connected = item.state === "connected";
  const hasGeneration = item.state !== "disconnected";
  const title = connected
    ? "Connected"
    : item.state === "reconnect_required"
      ? "Reconnect required"
      : "Disconnected";
  return (
    <section className="panel connection-card">
      <div className="panel-head">
        <h2>{item.label}</h2>
        <span className={connected ? "badge succeeded" : "badge"}>{title}</span>
      </div>
      {item.audience && (
        <p className="connection-audience">
          Approved endpoint: <code>{item.audience}</code>
        </p>
      )}
      {item.verifiedAt && (
        <p className="hint">
          Last verified {new Date(item.verifiedAt).toLocaleString()}
        </p>
      )}
      {item.cleanupPending && (
        <div className="notice">
          Access to a retired credential is revoked. Vault cleanup is pending.
        </div>
      )}
      {!item.allowed && (
        <p className="hint">
          This connection is no longer approved by your administrator.
          Disconnect to revoke the stored generation.
        </p>
      )}
      {item.allowed && (
        <form onSubmit={submit}>
          <label htmlFor={`secret-${item.name}`}>
            {hasGeneration ? "New credential (rotate)" : "Credential"}
          </label>
          <div className="connection-entry">
            <input
              id={`secret-${item.name}`}
              ref={credential}
              type="password"
              autoComplete="new-password"
              spellCheck={false}
              autoCapitalize="off"
              maxLength={4096}
              required
              disabled={busy}
              placeholder="Paste an approved API key or token"
            />
            <button className="primary" type="submit" disabled={busy}>
              {hasGeneration ? "Verify and rotate" : "Verify and connect"}
            </button>
          </div>
          <p className="hint">
            Your credential is write-only. It is not shown again or included in
            an environment profile.
          </p>
        </form>
      )}
      <div className="row-actions">
        {connected && (
          <button
            className="outline"
            type="button"
            disabled={busy}
            onClick={() => void run("test")}
          >
            Test connection
          </button>
        )}
        {hasGeneration && (
          <button
            className="outline danger"
            type="button"
            disabled={busy}
            onClick={() => {
              if (
                window.confirm(
                  "Disconnect this credential? Existing execution grants will stop working.",
                )
              )
                void run("disconnect");
            }}
          >
            Disconnect
          </button>
        )}
      </div>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {message && (
        <div role="status" className="notice">
          {message}
        </div>
      )}
    </section>
  );
}

export function Connections({ team }: { team: string }) {
  const [view, setView] = useState<ConnectionList>();
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    let active = true;
    setError("");
    connections
      .list(team)
      .then((v) => {
        if (active) setView(v);
      })
      .catch(() => {
        if (active) {
          setView(undefined);
          setError("Connection service unavailable. Refresh to try again.");
        }
      });
    return () => {
      active = false;
    };
  }, [team, refresh]);
  const reload = () => setRefresh((x) => x + 1);
  return (
    <main className="connections-page">
      <header>
        <div>
          <div className="eyebrow">PERSONAL CONNECTIONS</div>
          <h1>Connections</h1>
          <p>
            Manage your approved external-service credentials for this team.
          </p>
        </div>
        <button className="outline" type="button" onClick={reload}>
          Refresh
        </button>
      </header>
      <div className="notice">
        Your reusable credentials stay in the trusted vault and broker, not in
        agent workspaces. Only administrator-approved identities and
        destinations can be connected. Live OpenCode provider execution is not
        enabled yet.
      </div>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {view && !view.enabled && (
        <section className="panel">
          <h2>Connection broker is not configured</h2>
          <p>
            Ask your platform administrator to configure a vault and approved
            connection mappings.
          </p>
        </section>
      )}
      {view?.enabled && !view.connections.length && (
        <section className="panel">
          <h2>No approved connections</h2>
          <p>
            Your administrator must assign a connection for this account and
            team.
          </p>
        </section>
      )}
      {view?.connections.map((item) => (
        <ConnectionCard
          key={item.name}
          item={item}
          team={team}
          onChanged={reload}
        />
      ))}
    </main>
  );
}
