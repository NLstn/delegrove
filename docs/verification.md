# Verification

Executed successfully in the scaffold workspace:

- Go 1.26.12: `go mod tidy`, `go test ./...`, `go vet ./...`.
- Integration test: OData metadata, entity-set reads, filter requests, rejection of unauthorized fields, deep writes and batch requests, invalid input and missing profile, native session creation, transaction rollback on event failure, navigation expansion, PATCH title, bound queued cancellation, repeat cancellation conflict, demo execution to completion.
- Node 24 / npm: dependency installation (lockfile included), `npm run build` (TypeScript check and Vite production build).
- OpenCode CLI package version @opencode/cli@2.2.0 confirmed in npm. The experimental Docker image and live OpenCode/model execution have not been tested; Docker is unavailable in this workspace.
- PostgreSQL runtime and browser end-to-end testing were not performed. The integration test uses SQLite in memory.

These checks validate the starter's local simulated workflow, not production isolation, authentication, real agent execution, or third-party integrations.
