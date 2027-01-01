# Delegrove

A self-hostable OpenCode task delegation platform in development. Delegrove combines a go-odata v1.2.0 management API, personal environments, IT-managed compute policies and isolated execution. The current shared installation is a synthetic preview; production real-user workspace dispatch is not enabled.

## What runs today

- Go + GORM + go-odata v1.2.0; PostgreSQL or SQLite.
- Native OData session creation and updates, a bound Cancel action, and navigation to profiles, executions, and events. Other entity sets are read-only.
- Database-backed state transitions, UUIDv7 identities and session event history; a separately provisioned PostgreSQL demo worker with fenced leases for shared sessions.
- React/TypeScript/Vite dashboard: submit a task, inspect logs, filter sessions, and cancel.
- Default **demo runner**, which simulates work without cloning a repository, contacting a model, or creating PRs.
- OIDC sign-in, team membership, account suspension, and owner-scoped task API. Real shared agent execution is not yet enabled.
- Optional experimental Docker/OpenCode adapter for public GitHub repositories with a development-provider key. No GitHub writes or automated PRs.
- Optional vault-backed personal connection management, write-only credentials and fenced one-use broker grants; separate from OData. See [connection broker](docs/connections.md).
- A separately installed private Kubernetes workspace path has passed disposable two-team qualification, including actual pinned OpenCode, TLS OpenBao, synthetic GitHub/Jira/model endpoints, owner-only encrypted patch downloads, revocation and worker-loss recovery. See [the qualification evidence](docs/pilot-qualification.md). It is not a public workspace assignment path.

## Local development

Requirements: Go **1.26.12+**, Node.js 24, npm, and a C compiler for SQLite. Docker is optional for PostgreSQL and the experimental runner.

Terminal 1:

```sh
cd backend
ALLOW_LOCAL_DEV=1 go run ./cmd/server
```

Terminal 2:

```sh
cd frontend
npm ci
npm run dev
```

Open http://127.0.0.1:5173. The UI proxies requests to the backend at http://127.0.0.1:8080. The backend defaults to SQLite, a persisted database in its working directory, and the simulated runner. The unauthenticated development dashboard is for loopback use with disposable data.

If another local service already uses port 8080, choose a free port and
set it in both terminals. For example, in the backend terminal:

```sh
ALLOW_LOCAL_DEV=1 LISTEN_ADDR=127.0.0.1:8082 go run ./cmd/server
```

In the frontend terminal:

```sh
DELEGROVE_DEV_API_PORT=8082 npm run dev
```

The Vite development proxy stays on loopback and uses the selected port
for all API, health and authentication requests. This does not change the
production server configuration.

### PostgreSQL

```sh
docker compose up -d db
cd backend
ALLOW_LOCAL_DEV=1 DATABASE_URL='postgres://agent:local-dev-only@localhost:54329/agent?sslmode=disable' go run ./cmd/server
```

The example credentials are for local development only.

### OIDC identity preview

The identity preview supports sign-in, sign-out, team access and owner-scoped task API requests. The shared dashboard offers team selection, private sessions and administrator tools. Shared sessions can be queued and cancelled. An optional separately started PostgreSQL worker runs only deterministic simulations.

1. Register a confidential web client with your OIDC provider. Enable authorization code flow with S256 PKCE and the `openid` and `email` scopes. Register the exact redirect URI `https://delegrove.example.com/auth/callback`. For new users the provider must include a verified email in the ID token.
2. Run `npm ci` and `npm run build` in `frontend`. Keep the built files in `frontend/dist` or set `FRONTEND_DIR` to their location.
3. Configure an HTTPS reverse proxy for the origin below. Forward requests to the backend listener at `127.0.0.1:8080`. Preserve the browser’s `Origin` header and omit callback query strings from access logs.

From `backend`, set the deployment values and supply `OIDC_CLIENT_SECRET` through your secret configuration.

```sh
export ALLOW_LOCAL_DEV=0
export OIDC_ISSUER_URL=https://identity.example.com
export OIDC_CLIENT_ID=delegrove
export PUBLIC_ORIGIN=https://delegrove.example.com
export OIDC_ALLOWED_EMAILS=alice@example.com,bob@example.com
export SQLITE_PATH=identity-preview.db
go run ./cmd/server
```

The allowlist applies at first sign-in. Delegrove keys the account by the issuer and subject, so a later verified email change keeps the same account. Removing an allowlisted email blocks future onboarding with that address. To revoke access for an existing account, use the subject from the configured issuer and the same database configuration.

```sh
go run ./cmd/server user suspend 'OIDC_SUBJECT'
go run ./cmd/server user restore 'OIDC_SUBJECT'
```

Suspension invalidates the account’s Delegrove sessions. Restoration requires a fresh sign-in. Sign-out ends the Delegrove browser session. The identity provider manages its own SSO session.

#### Configure team access

Have the first administrator sign in, then run `go run ./cmd/server user bootstrap-admin 'OIDC_SUBJECT'` with the same issuer and database settings. The command is available when there are zero active platform administrators, including after an operator suspends the last one.

Open **Administration** from the signed-in dashboard to search teams, inspect effective and source grants, and manage members. Platform administrators can search the account directory, create teams, change platform roles, and suspend or restore accounts; the last active platform administrator cannot be suspended or demoted through the UI. Team administrators see only teams they administer and their members; new member assignments require the recipient’s account ID (shown at sign-in). No administrator gets access to another user’s tasks.

The access API uses the signed-in browser session and requires the configured origin on writes. `GET /auth/session` returns the account ID and current team roles with their grant sources. Use the account ID for membership changes.

| Request | JSON body | Permission |
| --- | --- | --- |
| `GET /access/teams?q=&offset=0` | – | Teams the actor administers |
| `GET /access/teams/<team-id>/members?q=&offset=0` | – | Platform administrator or administrator of that team |
| `GET /access/users?q=&offset=0` | – | Platform administrator |
| `PUT /access/users/<user-id>/suspension` | `{"suspended":true}` or `{"suspended":false}` | Platform administrator |
| `POST /access/teams` | `{"slug":"engineering","name":"Engineering"}` | Platform administrator |
| `PUT /access/teams/<team-id>/members/<user-id>` | `{"role":"member"}`, `{"role":"team_admin"}` or `{"role":""}` to remove the manual grant | Platform administrator, or a team administrator managing manual member grants in their own team |
| `PUT /access/users/<user-id>/platform-admin` | `{"enabled":true}` or `{"enabled":false}` | Platform administrator |

Once teams exist, supply only the approved IdP groups you want to map. Configure the provider to include stable group identifiers in the ID token's `groups` array.

```sh
export OIDC_TEAM_GROUP_MAPPINGS='[{"group":"engineering-group-id","team":"engineering","role":"member"}]'
```

Restart with the mapping. Users can select **Refresh team access** to start a new sign-in and pick up current group grants. Managed grants expire with the ID token that supplied them. A fresh token without a group removes that grant, and older sign-in attempts cannot restore it. Changing the mapping clears previous managed grants. Manual grants can coexist and remain effective independently. Use account suspension when access must end immediately without waiting for the identity provider.

Access changes record the actor, target, time and role change in the database. The private synthetic scheduler/broker qualification rechecks affected access while work is running, and the owner artifact API denies revoked access.

#### Shared task API

Every shared OData request must carry the authenticated browser session cookie and `X-Delegrove-Team: <team-id>` for one current membership (read `GET /auth/session` to obtain the IDs). Mutations also require `Origin` matching `PUBLIC_ORIGIN`. A team administrator or platform administrator cannot access another member's tasks. The API scopes sessions, executions, events, and their counts and supported aggregations to the signed-in user and selected team. Access outside that scope returns no data, and a keyed request returns 404.

Create a session with `POST /odata/Sessions`, including `TeamID` matching the selected team, `Title`, `Repository`, `Prompt`, and an available `ProfileID` from `GET /odata/Profiles`. The authenticated owner is assigned by the server, not the payload. Ownership and team cannot be changed through PATCH. Available profiles are scoped to the current user/team and approved shared defaults. The personal profile and environment compiler resolve and freeze the approved environment at submission. Local profiles and old sessions without ownership are never adopted or exposed to OIDC users. The loopback development mode only sees its own unowned records; its workers do not process shared sessions. Keep preview and development databases separate.

`$batch`, `$all`, `$crossjoin`, arbitrary path aliases, asynchronous responses and unsupported navigation paths are disabled. Direct session navigation to `Profile`, `Executions`, and `Events`, supported filters, `$expand`, `$count`, and scoped aggregations are available. The dashboard scopes task lists and status filters to the selected team. Native shared submission remains demo-only. The separately guarded private Kubernetes path has been qualified with disposable synthetic identities and sources; ordinary real-user workspace assignment is not enabled.

#### Compute quotas and admission

Use **Administration → Compute quota policies** for named runner sizes (millicores, memory and scratch MiB, host PID ceiling for sandbox runtimes), platform hard ceilings, team ceilings/member defaults, cross-team user ceilings and expiring member exceptions. The workspace's **Your effective compute policy** view shows the binding value and its source for every dimension and the eligibility reason for each size. Shared submission and worker admission enforce these policies. Choose a permitted runner size when submitting; the API snapshots its resource values and returns a retryable `429` with `Retry-After` when the queue or submission rate is full. Older clients omitting the size receive the smallest eligible size. A valid task waits when active capacity is busy; the session displays a queue reason.

Numeric `null` or absent values inherit; `0` is an explicit prohibition; negatives and out-of-range values are invalid. An absent/null size list inherits, `[]` allows no sizes. Disabled sizes cannot be selected. A member exception replaces only the specified member-default dimensions, expires at the provided timestamp and never widens the hard platform, shared team or cross-team user ceilings. Removing a membership clears its exception. Platform ceilings can be tightened without changing existing defaults; the smaller effective limit wins. The member, team and cross-team user limits remain separate scopes for scheduling. Runtime, submission rate and concurrent/queued jobs are separate dimensions. Accepted submissions (even later cancelled ones) count against a sliding 60-second rate window. Queue depth counts only queued shared tasks. Active slots, CPU and RAM are reserved in one transaction at member, team and cross-team user scope; a reservation remains charged through confirmed cleanup even if its lease expires. Runtime is bounded by the policy at claim. A changed size definition or revoked size blocks the queued task until it is cancelled/resubmitted or becomes eligible with its original snapshot.

Authenticated read-only effective view: `GET /access/quotas/effective?team=<team-id>`. Admin GET/PUT configuration endpoints are `/access/quotas/platform`, `/access/quotas/teams/<team-id>`, `/access/quotas/users/<user-id>`, and `/access/quotas/teams/<team-id>/members/<user-id>`. Every PUT replaces the corresponding configuration; use null/absent fields to inherit and a null expiration with empty limits to clear an exception. Only platform administrators edit global or cross-team user policy; team administrators edit only their own teams and member exceptions, within the platform ceiling. Policy changes are audited.

#### Shared simulation worker (PostgreSQL only)

The API never launches the shared worker. For the packaged synthetic preview, use the [managed migration and deployment guide](docs/deployment-preview.md) and its [restricted preview worker grants](scripts/preview-worker-grants.sql). Keep migration, API and worker database roles independent. Start the worker with its own authenticated PostgreSQL URL (`WORKER_DATABASE_URL`), supplied through secret configuration, and the matching managed schema. Never use a migration or administrative login as the worker. From `backend`, run `go run ./cmd/worker` after provisioning the matching preview role and schema.

Stop previous shared workers before upgrading the API schema and worker together; an older active lease without a capacity snapshot blocks new claims until it reaches terminal state or reconciles.

By default the process runs only the resource-free demo simulation. It does not read task prompts, credentials or browser session tokens, clone code, start subprocesses, or contact a model. Multiple demo workers can claim separate attempts. A persisted fencing generation, database-clock expiry and held advisory lock prevent duplicate active attempts and reject stale writes. On expiry, a live advisory lock prevents recovery; after it is released, an abandoned demo attempt is finalized as failed (or cancelled) exactly once, never automatically retried. Cancellation and access removal stop a running demo; repeated accepted cancellations are idempotent. The shared simulation scheduler rotates persisted turns across teams and then members. Jobs waiting at least two minutes get oldest-first preference; older feasible jobs awaiting busy capacity hold conflicting scopes from newer jobs until space drains. This simulation worker never assigns actual agent work. The separate private Kubernetes worker is qualified for a guarded, disposable synthetic workspace flow. The old loopback-only Docker adapter does not receive these shared-worker guarantees.

### Packaged control-plane preview

See [Kubernetes control-plane preview](docs/deployment-preview.md) for a digest-pinned image, versioned Helm chart, explicit PostgreSQL migrations, restricted runtime roles and OIDC. This installs only the synthetic shared preview; production workspace admission remains disabled. The [operator checklist](docs/pilot-operations.md) and [frozen qualification evidence](docs/pilot-qualification.md) explain what has and has not been verified.

### Kubernetes isolation preview

The [Kubernetes sandbox contract and verifier](docs/kubernetes-sandbox.md) render restricted, digest-pinned ephemeral Pods. The [private worker/control Helm package](deploy/helm/delegrove-private/README.md) qualifies an isolated source stage, actual pinned OpenCode execution and read-only collector using only synthetic inputs. It records exact workload identity, one-shot launch intent, terminal/cleanup receipts and owner-scoped encrypted output. No live organization credentials or real user source are used by the fixture. No Kubernetes cluster is required for the default local/shared demo.

### API examples

```sh
curl -fsS 'http://127.0.0.1:8080/odata/$metadata'
curl -fsS 'http://127.0.0.1:8080/odata/Profiles'
curl -fsS 'http://127.0.0.1:8080/odata/Sessions?$filter=Status%20eq%20%27running%27&$orderby=CreatedAt%20desc'
```

Take a profile ID from the Profiles collection and submit:

```sh
curl -fsS -X POST http://127.0.0.1:8080/odata/Sessions \
  -H 'Content-Type: application/json' \
  -d '{"Title":"Investigate test failure","Repository":"https://github.com/NLstn/go-odata","Prompt":"Investigate and propose a fix","ProfileID":"REPLACE_WITH_PROFILE_ID"}'
```

```sh
# Rename a session (execution inputs are immutable).
curl -fsS -X PATCH 'http://127.0.0.1:8080/odata/Sessions(REPLACE_WITH_SESSION_ID)' \
  -H 'Content-Type: application/json' \
  -d '{"Title":"Updated title"}'

# Cancel the session.
curl -fsS -X POST 'http://127.0.0.1:8080/odata/Sessions(REPLACE_WITH_SESSION_ID)/Delegrove.Cancel' \
  -H 'Content-Type: application/json' \
  -d '{}'
```

Session creation returns HTTP 201 and a session entity. The initial execution and queued event are created within the same database transaction. ID, status, model, profile version, runner mode and timestamps are server-managed. PATCH supports the title only; repository, prompt and profile cannot change after creation.

Navigation examples (replace the UUID):

- `GET /odata/Sessions(<uuid>)/Events?$orderby=CreatedAt desc`
- `GET /odata/Sessions(<uuid>)/Executions`
- `GET /odata/Sessions(<uuid>)?$expand=Profile,Executions,Events`

URL-encode spaces. The UI polls collections and logs; SSE is a future improvement. Direct writes to executions/events/profiles, session deletion, deep writes and batch requests are disabled. Resume and SendMessage are deferred until the persistent interactive runner is implemented.

### Experimental real runner

Only for a single trusted developer and a disposable test key. The image is intentionally separate from the control plane; it does not receive a Docker socket or mount the host filesystem. This is **not** a hardened sandbox. Network access is unrestricted and commands/plugins inside the container can access its environment. Do not use personal PATs or production keys. The adapter opens no PR and does not persist the cloned worktree after exit.

```sh
docker build -t delegrove-runner:dev runner
cd backend
# Use a fresh DB so the seeded profile has the selected model.
ALLOW_LOCAL_DEV=1 RUNNER_MODE=docker SQLITE_PATH=runner.db \
  AGENT_MODEL=openai/gpt-4.1-mini OPENAI_API_KEY="$OPENAI_API_KEY" \
  go run ./cmd/server
```

This experimental local adapter requires a configured runtime and disposable test key. The separately qualified private Kubernetes path uses a pinned one-shot CLI and synthetic provider endpoints. Persistent interactive sessions remain roadmap work.

## Testing

```sh
cd backend && go test ./...
cd ../frontend && npm ci && npm run build
```

## Next steps

See [architecture and roadmap](docs/architecture.md) and the [pilot qualification report](docs/pilot-qualification.md). Next priorities are authorized interactive sessions, checkpoint/resume, reviewed draft PR publication and operational performance. The unauthenticated local development API is loopback-only. A production rollout requires separate qualification and explicit operator approval.

## Contributing

See [contribution guidelines](CONTRIBUTING.md) and the [security policy](SECURITY.md).

### Compute usage preview

The **Usage** tab reports the last 30 days of finalized compute receipts for
the current user and, for authorized team/platform admins in the selected
team, team totals. Each named size has a weight in thousandths (1000 = 1×,
2000 = 2×). The exact size revision and weight freeze at submission. Ten
allocated minutes at weight 2× are twenty weighted minutes; queue time is not
allocated and a reservation remains charged until terminal cleanup and
capacity release. These are engineering usage units, not a monetary charge.

The receipt is created once in the same terminal transaction as the execution,
event and reservation release. Failed starts and infrastructure/worker-loss
causes are identified separately. Historical completed executions from before
metering are not estimated. CPU and memory peak are nullable unless a trusted
provider reports a corresponding final sample. Optional synthetic Kubernetes
host measurement uses a separate protected Pod-level cgroup usage journal;
see [sandbox verification](docs/kubernetes-sandbox.md).

For an upgrade, apply the matching reviewed [preview worker grants](scripts/preview-worker-grants.sql)
and [managed schema procedure](docs/deployment-preview.md). Do not grant UPDATE
or DELETE on finalized usage receipts.

### Personal connection broker

In OIDC mode, **Connections** supports administrator-approved upstream identity mapping, write-only connect/test/rotate/disconnect and a private KV-v2 vault. See [operator setup and grant lifecycle](docs/connections.md). The broker has no sandbox-facing mint or arbitrary proxy endpoint. The optional [LiteLLM inference listener and pinned OpenCode bridge](docs/inference.md) are tested with a real isolated gateway; the disposable private runner has been qualified against scoped synthetic sources, but real shared workspace assignment remains disabled.
