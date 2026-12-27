# Architecture and implementation roadmap

## Control plane

The public management API is OData via go-odata. Session creation and title updates use native entity CRUD; cancellation uses a bound action. Profiles, executions and events are read-only to API clients. The loopback demo remains local-only. Shared users authenticate via OIDC and select a verified team membership; immutable owner/team scoping applies to all task access. The shared API and optional PostgreSQL simulation worker are separate processes. The experimental Docker adapter is still local development only.

```mermaid
flowchart TD
 UI[React dashboard] --> OData[go-odata management API]
 OData --> DB[(PostgreSQL / SQLite)]
 Worker[Separate shared demo worker] --> DB
 Worker --> Demo[Resource-free simulated runner]
 Local[Loopback-only local worker] --> DB
 Local --> Docker[Experimental Docker runner]
 Docker --> OC[OpenCode CLI]
```

Session persists logical ownership and task metadata; Execution records a worker attempt; SessionEvent records output and state. Currently each session has one execution. The native POST to Sessions uses GORM callbacks within the go-odata transaction to snapshot the profile and enqueue the initial execution and event atomically. Navigation properties connect sessions to Profile, Executions and Events. The server owns all lifecycle fields. The profile model snapshots the profile model name and version into the session. Profiles are seeded, not edited through the current UI.

## State machine

queued -> running -> succeeded / failed
queued -> cancelled
running -> cancel_requested -> cancelled

The shared demo worker claims by conditional state transition inside a PostgreSQL transaction, with an internal `WorkerLease` row per execution (startup, executing, cleaning, terminal). Mutations require the matching worker identity, fencing generation and unexpired database-clock lease. A dedicated PostgreSQL session advisory lock blocks reconciliation while the claim is still guarded. Cancellation and membership removal stop the simulation. An expired abandoned simulation with a released guard is finalized once, never retried. The simulation owns no external workload or workspace; these guarantees are not sufficient for real containers or VMs. The internal external probe coordinator persists the original launch fence, namespace and Pod identity, one-shot create/activation intent, and terminal and cleanup receipts. A takeover cannot re-create or activate the prior attempt. A separately provisioned worker has verified the synthetic probe lifecycle in a real disposable cluster; real shared OpenCode remains disabled. External runners must prove execution-ID-specific cleanup before capacity release or retry. The old loopback-only Docker adapter is unchanged and may need manual cleanup on host crashes.

The initial [Kubernetes sandbox contract](kubernetes-sandbox.md) uses one standalone Pod per execution ID/fence rather than Job-controller retries, checks the admitted spec before scheduling, and keeps a finalizer until positive termination evidence. It is connected to the explicitly configured synthetic worker only, not a production agent runner.

## Target security design

- Authenticate using OIDC; derive organization/user identity from validated token claims, never request bodies.
- Enforce query-level scoping across entity sets, navigation, counts, aggregations and actions. Verify denied cross-tenant access with tests before enabling batch or new navigation.
- Store secrets outside the OData service. The [connection broker](connections.md) uses a KV-v2 vault adapter and execution-scoped grants. Keep long-lived keys off runners; add other vault adapters when required.
- The [LiteLLM inference broker and sidecar transport](inference.md) use existing owner/team virtual keys, exact approved model routing, workload mTLS and short-lived ticket checks instead of requiring gateway administration. The separately operated gateway retains authority for model spend/budget. For an enterprise deployment, prefer separate control-plane and runner clusters; for a small pilot use dedicated trusted and isolated runner nodes/namespaces.
- Jira OAuth/PAT: centralized MCP proxy authorizes each operation; the runner never receives the actual PAT. Prevent SSRF and proxy bypass with allowed destinations and egress rules.
- Install OpenCode plugins from approved, pinned sources. Profiles are versioned asset manifests (organization/team/user/repository); secret references are resolved separately from assets. User-provided content is untrusted.
- Use isolated workload identity and sandboxed workloads (VM/sandbox runtime for untrusted workloads), no Docker socket, no host mounts, no ambient production credentials.
- Logs/snapshots may include source code and secrets; protect access, retention, encryption, export and redaction.

## Roadmap

1. **Identity & profiles**: OIDC, organization/user entities, policy scoping, immutable profile revisions, approved skill/plugin storage and config generation. No raw secrets in profile JSON.
2. **Runner protocol**: separate host agent, lease/heartbeat and cancellation, cleanup/reconciliation, image pinning, resource quotas, workspace volume; replace one-shot CLI with versioned OpenCode server client.
3. **Interactive sessions**: persist workspace and OpenCode state securely; introduce bound Resume and SendMessage actions when supported by the runtime, resume with fresh grants, event replay with sequence numbers and authenticated SSE.
4. **Credentials & MCP**: vault provider interface, TTL grants, LiteLLM integration, Jira OAuth/PAT proxy, service identity for automations.
5. **GitHub App**: verified webhooks, idempotency, authorize actor and installation, fetch trusted issue context, branch & draft PR publishing outside workload; no auto-merge.
6. **GitLab/Jira**: additional adapters, issue mappings, review comments and follow-up instructions.
7. **Production**: distributed queue/leases, transactional outbox, Kubernetes runners, audit, retention, quotas, observability and end-to-end security tests.

## Decisions

- Pin go-odata v1.2.0 and toolchain Go 1.26.12, using the documented action registration and custom base path API.
- Single tenant, local-only defaults, demo mode first. No fake production auth or claims of strong container isolation.
- Use OData CRUD, navigation and bound lifecycle actions; internal worker protocol need not be OData.
- UI polls rather than implementing a misleading event-stream stub.
- Project: Delegrove; Go module: `github.com/nlstn/delegrove/backend`.
