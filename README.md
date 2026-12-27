# Delegrove

An initial, deliberately small scaffold for a self-hostable OpenCode coding-agent control plane. The API uses **github.com/nlstn/go-odata v1.1.0**, not a hand-written OData imitation.

## What runs today

- Go + GORM + go-odata v1.1.0; PostgreSQL or SQLite.
- Read-only OData entity sets for profiles, sessions, executions, and session events; OData actions start/cancel tasks.
- A database-backed single-worker scheduler, explicit state transitions, UUIDv7 identities, and session event history.
- React/TypeScript/Vite dashboard: submit a task, inspect logs, filter sessions, and cancel.
- Default **demo runner**, which simulates work without cloning a repository, contacting a model, or creating PRs.
- Optional experimental Docker/OpenCode adapter for public GitHub repositories with a development-provider key. No GitHub writes or automated PRs.
- Model for credential references (not a credential vault implementation), not exposed through OData.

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

Open http://127.0.0.1:5173. The UI proxies requests to the backend at http://127.0.0.1:8080. The backend defaults to SQLite, a persisted database in its working directory, and the simulated runner. Both services intentionally bind only to loopback. **No authentication is implemented; never expose this scaffold to a network, proxy it publicly, or use sensitive repositories.**

### PostgreSQL

```sh
docker compose up -d db
cd backend
ALLOW_LOCAL_DEV=1 DATABASE_URL='postgres://agent:local-dev-only@localhost:54329/agent?sslmode=disable' go run ./cmd/server
```

The example credentials are for local development only.

### API examples

```sh
curl -fsS 'http://127.0.0.1:8080/odata/$metadata'
curl -fsS 'http://127.0.0.1:8080/odata/Profiles'
curl -fsS 'http://127.0.0.1:8080/odata/Sessions?$filter=Status%20eq%20%27running%27&$orderby=CreatedAt%20desc'
```

Take a profile ID from the Profiles collection and submit:

```sh
curl -fsS -X POST http://127.0.0.1:8080/odata/StartSession \
  -H 'Content-Type: application/json' \
  -d '{"Title":"Investigate test failure","Repository":"https://github.com/NLstn/go-odata","Prompt":"Investigate and propose a fix","ProfileID":"REPLACE_WITH_PROFILE_ID"}'
```

```sh
curl -fsS -X POST http://127.0.0.1:8080/odata/CancelSession \
  -H 'Content-Type: application/json' \
  -d '{"SessionID":"REPLACE_WITH_SESSION_ID"}'
```

Event history: `GET /odata/SessionEvents?$filter=SessionID eq <uuid>&$orderby=CreatedAt desc` (URL-encode spaces). The UI polls collections and logs; SSE is a future improvement. Direct entity writes and batch requests are disabled, protecting state-machine invariants.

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

The OpenCode image build and live model execution require your own runtime/credentials; see verification notes. Current adapter is a one-shot CLI integration, not the eventual interactive server API.

## Testing

```sh
cd backend && go test ./...
cd ../frontend && npm ci && npm run build
```

## Next steps

See [architecture and roadmap](docs/architecture.md). Priorities: multi-user OIDC authorization, real runner isolation, persistent interactive OpenCode sessions, versioned profile bundles, credential broker/LiteLLM virtual keys, GitHub App webhook ingestion and PR publishing. Do not deploy the current unauthenticated API in an enterprise environment.
