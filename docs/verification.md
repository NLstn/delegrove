# Verification

Executed successfully in the scaffold workspace:

- Go 1.26.12: `go mod tidy`, `go test ./...`, `go vet ./...`.
- Integration test: OData metadata, entity-set reads, filter requests, rejection of unauthorized fields, deep writes and batch requests, invalid input and missing profile, native session creation, transaction rollback on event failure, navigation expansion, PATCH title, bound queued cancellation, repeat cancellation conflict, demo execution to completion.
- Node 24 / npm: dependency installation (lockfile included), `npm run build` (TypeScript check and Vite production build).
- OpenCode CLI package version @opencode/cli@2.2.0 confirmed in npm. The experimental Docker image and live OpenCode/model execution have not been tested; Docker is unavailable in this workspace.
- PostgreSQL runtime and browser end-to-end testing were not performed. The integration test uses SQLite in memory.

These checks validate the starter's local simulated workflow, not production isolation, authentication, real agent execution, or third-party integrations.

### Shared session ownership

`go test ./internal/auth -run '^TestSharedTaskOwnership$'` exercises the native OData handlers through synthetic TLS OIDC sign-in and team grants on SQLite. It verifies private root collections and direct navigations, counts, filters, expansions and aggregation, profile selection, owner and team spoofing, title updates and cancellation, atomic creation, account membership removal, and unsupported paths. It also checks that local development cannot access a shared session. For PostgreSQL, supply `DELEGROVE_TEST_POSTGRES` as a URL for a **disposable test database** whose test account can create and drop a uniquely named schema. CI runs both database variants. Real shared agent execution is not yet enabled.

### Shared browser administration

`go test ./internal/auth -run '^TestAdminDirectoryAndSuspension$'` verifies scoped search, effective grants, denial of forged role/suspension operations, last-admin protection, audit records, and browser-cookie revocation with SQLite or the disposable PostgreSQL test database described above. The shared dashboard was exercised in Chromium against the real HTTP handlers and synthetic OIDC identities: team switching, queue/rename/cancel, private session isolation, team-admin-only visibility, member grant/removal, account suspension and restore with the old session invalidated. Shared queues can run the optional resource-free simulation worker; actual agent execution remains disabled.

### Shared worker leases

The PostgreSQL worker tests use a disposable schema in `DELEGROVE_TEST_POSTGRES` (the fixture account must also be able to create and remove a temporary role for the privilege boundary test). Run `go test ./internal/leaseworker -count=1`. They exercise competing claims, mismatched and expired fencing, cancellation, timeout, membership revocation, expired but still guarded execution, killed worker subprocesses in startup, execution after persisted output, and cleanup, then one terminal outcome and no retry. The role-boundary test runs with only the documented grants and verifies that the worker cannot read task prompts, browser sessions or credential references. For a manual command smoke, build `go build -o /tmp/delegrove-worker ./cmd/worker` and additionally set `DELEGROVE_WORKER_BINARY=/tmp/delegrove-worker` while running `TestWorkerRoleBoundary`. It runs the worker command separately and verifies the native OData session and event response. No external workload or provider is involved.

### Quota policy preview

`go test ./internal/access -run '^TestQuotaResolution$'` table-tests resolution, expiry, independent cross-team and member scopes, zero/empty/invalid limits, platform tightening and disabled sizes. `go test ./internal/auth -run '^TestQuotaAdministration$'` exercises authenticated configuration, scoped administrators, persisted defaults and exceptions, cross-team effective resolution and audit in SQLite and PostgreSQL. Actual admission and capacity enforcement are not part of this policy-only step.

The quota editor and effective-policy view were also exercised in Chromium against the real HTTP handlers and three synthetic sign-ins. A team admin changed the default and an expiring exception; a platform administrator tightened the hard user ceiling. The ordinary member saw the changed binding source and value across both teams.
