# Personal connection broker

The OIDC-mode **Connections** screen lets an account connect, test, rotate and
disconnect an administrator-approved credential for its selected team. It is
optional; an installation without broker configuration shows that the broker
is disabled. No local-development or OData endpoint exposes a credential,
vault path, grant, or another account's connection.

## Operator provisioning

Use a dedicated **KV version 2** mount on an existing TLS-protected OpenBao or
Vault instance. The API server's trusted connection component reads secrets
only for the approved operation; workers and sandbox pods must not receive the
vault login or database access to connection tables. Use an operator-managed,
renewable, narrowly scoped token, **never a root token**. The service reads the
token from a mounted regular file with no group/other permission bits on every
vault request so it can be rotated outside Delegrove.

For a mount named `secret`, the policy is:

```hcl
path "secret/data/delegrove/connections/*" {
  capabilities = ["create", "update", "read"]
}
path "secret/metadata/delegrove/connections/*" {
  capabilities = ["delete"]
}
```

These capabilities support compare-and-set creation of a fresh random
generation, reading that exact first version, and deleting the generation's
metadata and all versions. Do not grant list, arbitrary mounts, token issuance
or administration. Refer to the [KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)
and [OpenBao KV docs](https://openbao.org/docs/secrets/kv/kv-v2/).

Configure the OIDC API server:

```sh
BROKER_POLICY_FILE=/etc/delegrove/connections.json
BROKER_VAULT_ADDR=https://vault.example.internal
BROKER_VAULT_MOUNT=secret
BROKER_VAULT_TOKEN_FILE=/run/secrets/delegrove-broker-token
# Optional: add the private issuer CA to the operating system trust pool.
BROKER_CA_FILE=/etc/delegrove/internal-ca.pem
```

The sample below is operator configuration, not a user-editable settings
document. The account and team UUIDs come from Delegrove's administration
screen. The expected upstream subject/team must be established by the
administrator through the upstream identity system, not self-asserted by the
user. The audience is the exact HTTPS origin where this credential may be
sent. No redirects, ambient HTTP proxy, user-supplied path, query or HTTP
method are permitted.

```json
{
  "bindings": [
    {
      "name": "issue-tracker-personal",
      "label": "Issue tracker",
      "mcpBinding": "issue-tracker-broker",
      "audience": "https://connections.example.internal",
      "identityPath": "/identity",
      "operations": { "read-check": "/read-check" },
      "mappings": [
        {
          "ownerId": "11111111-1111-4111-8111-111111111111",
          "teamId": "22222222-2222-4222-8222-222222222222",
          "subject": "upstream-user-123",
          "upstreamTeam": "upstream-team-456"
        }
      ]
    }
  ]
}
```

The initial adapter uses a trusted HTTPS identity-check endpoint:
`GET /identity` authenticates the bearer and returns exactly
`{"subject":"upstream-user-123","team":"upstream-team-456","audience":"https://connections.example.internal"}`.
The broker will reject the credential if any value differs. This is a
**contract for an approved upstream verifier**, not a claim that Jira, GitHub
or LiteLLM already implements that endpoint. Provider-native identity and
response adapters will be added explicitly; the first read-only check adapter
returns only success, discarding the upstream body and headers. Do not point
the verifier at a generic echo service or accept unverified claims.

The MVP uses one trusted API installation and loads the operator policy at
startup; coordinate restarts/configuration across replicas before using new
mappings. A changed identity/destination/operation binding invalidates the
stored connection until verified again. Changing vault mount/origin does not
migrate or delete old secrets; purge them through the original trusted vault
configuration before retiring that installation. Do not expose the broker or
its token file to the worker or workload. Terminate browser-facing HTTPS and
do not record sensitive request bodies, authorization headers or vault
traffic in proxies, traces, session replay, or access logs.

## Connection lifecycle

- The browser sends the credential over authenticated HTTPS in a bounded,
  write-only request. The input is cleared on submission; the browser receives
  safe metadata (label, audience, status, revision and verification time).
- The broker checks account/team membership and fixed upstream identity before
  a generation can become active. A durable intent precedes each vault write.
  A concurrent change fails using the expected revision. Rotation creates a
  new random CAS=0 generation, atomically switches the database reference,
  then permanently deletes the retired generation in the original vault.
- Disconnect first revokes the database reference, even during a vault outage.
  Cleanup is retried and visible as pending in the UI. A crash/ambiguous
  write leaves a non-runnable intent; the background sweeper retires expired
  intents (two-minute grace) and retries deletion. Database backups contain
  only opaque identifiers and metadata; vault backups and upstream key
  revocation remain the operator/user's responsibility. Disconnecting from
  Delegrove does not revoke a key in its issuing service.

## Trusted execution grants

The broker's internal `Mint` and `Use` operations are not registered as
browser, OData, or sandbox endpoints. A future authenticated controller/proxy
calls them with a **verified** execution reference. Current shared execution
is still synthetic: it does not use any user connection.

A grant is random, stored only by SHA-256 digest, one-use and valid for at most
30 seconds and never beyond the current worker lease or runtime deadline.
It binds the account, team, connection revision, vault generation, exact
audience, named read-only operation, access-policy revision, execution,
session, worker holder/fence and activated Pod UID/installation binding.
The authorized environment snapshot must contain the matching approved MCP
binding and logical credential name. A renewed lease does not extend an
existing grant. Rotation, changed policy/identity, cancellation, terminal
observation, lease loss/fencing, membership removal and offboarding invalidate
the grant. Any access-policy revision change invalidates prior grants
conservatively.

Use atomically consumes a grant before reading the vault; another attempt
cannot replay it, even after an upstream failure. The broker checks live
authority again after the vault read, after authenticated identity validation,
and after the bounded read-only request. The authorization check immediately
before dispatch is the operation's linearization point; revocation cannot
undo a request already received upstream. Neither the grant holder nor the
sandbox receives the reusable credential or upstream identity/body/header.
A provider-specific streaming proxy will need explicit endpoint schemas,
live cancellation and bounded streaming (tracked separately for LiteLLM).

## Verification

Run the regular Go tests for scope, rotation, stale revisions, replay,
concurrent use, cancellation, offboarding, worker loss, vault outage and
canary separation. For a real isolated TLS KV-v2 test on Linux/amd64:

```sh
bash scripts/test-vault-broker.sh
```

This downloads a release pinned by SHA-256 and starts an ephemeral in-memory
OpenBao instance on loopback with a test-only token and policy; it exercises
real CAS, read and generation deletion, restricted service-token access and
the signed-in connection HTTP endpoints. It never uses an existing vault,
real credentials, production infrastructure or live agent execution.
