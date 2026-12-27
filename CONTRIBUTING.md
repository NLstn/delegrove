# Contributing to Delegrove

Open an issue for substantial changes to the API, runner protocol, credential handling, or architecture before implementing them.

1. Create a topic branch from the latest `main`.
2. Make focused commits and include tests for behavior changes.
3. Run the checks below locally.
4. Open a pull request against `main` and explain the change, testing, and security impact.
5. Address feedback and rebase on `main` as needed. Use **Rebase and merge**; do not create merge commits.

## Checks

```sh
cd backend
go test ./...
go vet ./...
cd ../frontend
npm ci
npm run build
```

Format Go code with `gofmt`. Keep credentials, tokens, private repository data, local databases, and generated build output out of commits.

The development scaffold is not production-ready. Follow the local-only defaults and report security issues privately as described in [SECURITY.md](SECURITY.md).
