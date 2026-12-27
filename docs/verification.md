# Verification

Executed successfully in the scaffold workspace:

- Go 1.26.12: `go mod tidy`, `go test ./...`, `go vet ./...`.
- Integration test: OData metadata, entity-set reads, filter requests, rejection of unauthorized fields, deep writes and batch requests, invalid input and missing profile, native session creation, transaction rollback on event failure, navigation expansion, PATCH title, bound queued cancellation, repeat cancellation conflict, demo execution to completion.
- Node 24 / npm: dependency installation (lockfile included), `npm run build` (TypeScript check and Vite production build).
- OpenCode CLI package version @opencode/cli@2.2.0 confirmed in npm. The experimental Docker image and live OpenCode/model execution have not been tested; Docker is unavailable in this workspace.
- PostgreSQL runtime and browser end-to-end testing were not performed. The integration test uses SQLite in memory.

These checks validate the starter's local simulated workflow, not production isolation, authentication, real agent execution, or third-party integrations.

### Shared session ownership

`go test ./internal/auth -run '^TestSharedTaskOwnership$'` exercises the native OData handlers through synthetic TLS OIDC sign-in and team grants on SQLite. It verifies private root collections and direct navigations, counts, filters, expansions and aggregation, profile selection, owner and team spoofing, title updates and cancellation, atomic creation, account membership removal, and unsupported paths. It also checks that local development cannot access a shared session. For PostgreSQL, supply `DELEGROVE_TEST_POSTGRES` as a URL for a **disposable test database** whose test account can create and drop a uniquely named schema. CI runs both database variants. Shared execution is not yet enabled.

### Shared browser administration

`go test ./internal/auth -run '^TestAdminDirectoryAndSuspension$'` verifies scoped search, effective grants, denial of forged role/suspension operations, last-admin protection, audit records, and browser-cookie revocation with SQLite or the disposable PostgreSQL test database described above. The shared dashboard was exercised in Chromium against the real HTTP handlers and synthetic OIDC identities: team switching, queue/rename/cancel, private session isolation, team-admin-only visibility, member grant/removal, account suspension and restore with the old session invalidated. Shared queues do not execute in this preview.
