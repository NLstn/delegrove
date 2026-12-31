#!/usr/bin/env bash
# Run only against the isolated PostgreSQL service created for the hosted job.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${DELEGROVE_RESTORE_PG_CONTAINER:-} =~ ^[0-9a-f]{64}$ ]]
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/pg_dump" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ ${PGDATABASE:-} =~ ^delegrove_restore_source_[0-9a-f]{32}$ && "$PGUSER" == delegrove_test ]]
[[ $# == 5 && "$1" == --format=custom && "$2" == --schema=restored && "$3" == --no-owner && "$4" == --no-acl && "$5" == --file=* ]]
# The test-generated output file is on the host. Do not allocate a TTY.
docker exec -e PGHOST=127.0.0.1 -e PGPORT=5432 -e PGUSER -e PGPASSWORD -e PGDATABASE "$DELEGROVE_RESTORE_PG_CONTAINER" pg_dump "$1" "$2" "$3" "$4" > "${5#--file=}"
SH
cat > "$tmp/pg_restore" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ ${PGDATABASE:-} =~ ^delegrove_restore_clone_[0-9a-f]{32}$ && "$PGUSER" == delegrove_test ]]
[[ $# == 4 && "$1" == "--dbname=$PGDATABASE" && "$2" == --no-owner && "$3" == --no-acl && -f "$4" ]]
docker exec -i -e PGHOST=127.0.0.1 -e PGPORT=5432 -e PGUSER -e PGPASSWORD -e PGDATABASE "$DELEGROVE_RESTORE_PG_CONTAINER" pg_restore "$1" "$2" "$3" < "$4"
SH
chmod 700 "$tmp/pg_dump" "$tmp/pg_restore"
export DELEGROVE_TEST_PG_DUMP="$tmp/pg_dump" DELEGROVE_TEST_PG_RESTORE="$tmp/pg_restore"
go build -o "$tmp/operator-quarantine" ./cmd/operator-quarantine
DELEGROVE_TEST_QUARANTINE_BINARY="$tmp/operator-quarantine" go test -race -v ./cmd/operator-quarantine -run '^TestDisposableBackupRestoreQuarantine$' -count=1
