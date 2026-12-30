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

## Native Jira Data Center read adapter (trusted controller only)

A separately selected provider, `jira-dc`, implements the native Jira Data
Center user/PAT API rather than the generic verifier contract. Atlassian
documents [PAT bearer authentication](https://confluence.atlassian.com/enterprise/using-personal-access-tokens-1026032365.html),
[Get current user](https://developer.atlassian.com/server/jira/platform/rest/v11003/api-group-myself/)
and [Get issue](https://developer.atlassian.com/server/jira/platform/rest/v11003/api-group-issue/).
A PAT can have the user's normal write privileges; Delegrove's adapter never
issues a write and keeps the PAT in its trusted broker. Jira Cloud OAuth and
Cloud API tokens use different identity/endpoint contracts and are **not**
implemented by this provider.

An operator-approved configuration can use an optional context path such
as `/jira` (omit when Jira is served at the origin root):

```json
{
  "bindings": [
    {
      "provider": "jira-dc",
      "name": "jira-personal",
      "label": "Jira Data Center",
      "mcpBinding": "jira-broker",
      "audience": "https://jira.example.internal",
      "jiraContextPath": "/jira",
      "mappings": [
        {
          "ownerId": "11111111-1111-4111-8111-111111111111",
          "teamId": "22222222-2222-4222-8222-222222222222",
          "subject": "approved-jira-user-key",
          "jiraProjects": {"OPS": "10001"}
        }
      ]
    }
  ]
}
```

The mapping is local policy for this exact Delegrove owner/team. Native Jira
Data Center does not report a Delegrove team identity: omit `upstreamTeam`
for this provider. The operator binds the immutable upstream Jira user key
and the exact approved project keys and numeric project IDs, not user-supplied
values or display names. At connection verification, `GET /rest/api/2/myself`
must return the exact active upstream user. Changing a project mapping,
identity or destination invalidates the existing connection/grant policy
digest. No generic identity path, arbitrary operation path or model aliases
are permitted on this provider.

The initial typed tool reads one issue (`jira.get_issue`; internal grant
operation `jira-get-issue`). Only the strict
argument object `{"key":"OPS-123"}` is accepted, with a canonical uppercase
project key and positive issue number, no URLs, JQL, query fragments, field
selection, additional arguments or writes. The initial limits are project keys
up to 16 characters, issue numbers up to 12 digits and 32 approved projects
per mapping. The grant's durable argument digest binds the canonical key in
addition to the execution, worker fence, activated pod, environment approval,
owner/team, credential generation, audience and policy revision. A grant
issued for one issue cannot be used for another, and a legacy argument-free
probe grant cannot invoke this tool. No grant is minted for a disallowed
project, and no rejected argument is sent to the vault or Jira.

After consuming a valid one-use grant, the broker rechecks live authority
around the vault read, native identity and each request. It sends a fixed GET
for the exact issue key with a fixed set of fields; the response's exact key,
project key and numeric project ID must match the approved request, including
when Jira silently resolves old or moved keys. Only bounded inert text (key,
project, summary, status, type and optional plain description) is returned as
untrusted data, never provider metadata, links, comments, attachments, raw
headers or the bearer token. Duplicate/case-variant JSON keys, excessive or
invalid response fields, redirects, expired/inactive identity, rate limits and
revoked policy fail closed. Known bearer material and common encodings are
rejected if they appear in returned text. This is not a universal secret
detector; issue content itself is untrusted and must not convey tool authority.

The trusted execution-scoped catalog advertises only the active authorized
Jira binding from the frozen MCP manifest. Its JSON schema limits the canonical
key to the calling scope's approved project prefixes; a disconnected credential
is not advertised. The catalog does not read the vault or expose connection
routing, credentials, numeric project IDs or upstream identity. The initial
implementation permits one active Jira binding per execution, denying ambiguity.
A trusted invocation selects this catalog entry, validates the exact tool name
and argument object, and mints/consumes the bound grant internally. The
synthetic authenticated bridge described below exposes that catalog to its
specific runner; there is no public mint endpoint.

The tests use disposable PostgreSQL/SQLite rows, real TLS loopback requests
emulating the documented Jira Data Center response forms, two independent
user/project mappings, strict argument/replay checks and simulated mid-request
revocation, moved keys, secret echo and malformed/oversized responses. No actual
Jira server or user PAT is accessed. Production MCP transport and real user
runner integration are still disabled. The internal mint/use operations are
not registered as public browser or sandbox endpoints.

## Workload MCP bridge (private disposable integration)

The disposable OpenCode fixture can explicitly opt into the legacy MCP
Streamable HTTP subset. The private workspace path instead derives access
from exactly one selected, currently approved native Jira MCP binding in
the frozen session. The trusted controller pins this selection with the
agent input before scheduling; the broker checks it again against the
active agent Pod and current connection before issuing a scoped ticket.
Ordinary sessions without this selection receive **inference-only** tickets.
Production shared execution remains disabled. The scoped
provisioner sets the exact currently approved Jira connection, credential
generation, revision and policy digest on the existing private workload
ticket. Old or inference-only tickets have no MCP capability. The separate
workload certificate, installation, pod and execution fence are independently
checked on every request. Ticket renewal preserves the execution scope but
rechecks the current approved connection; old-generation Jira tickets stop
working. Neither the PAT nor the broker bearer/certificate/private key reaches
OpenCode. The protected native sidecar receives the renewable workload
ticket and exposes a fixed loopback endpoint authenticated by the separate
per-attempt local capability. No new external egress route is needed.

The narrow endpoint uses the
[MCP legacy Streamable HTTP protocol](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
It accepts only bounded single JSON-RPC requests for initialization,
initialized notification, ping, tools/list and tools/call. It returns JSON
directly and declines GET/SSE with 405. There are no protocol session IDs,
general resource/prompt or grant endpoints, arbitrary tools, redirects,
batch requests, browser origins or OAuth discovery. The pinned OpenCode
configuration explicitly selects the legacy protocol (not 2026-07-28),
disables OAuth and Code Mode for this tool, and points only to the loopback
bridge. See the [OpenCode MCP configuration](https://opencode.ai/docs/mcp-servers/).
Every tool invocation revalidates the ticket, certificate, reservation,
current local authorization and exact argument-bound grant immediately
before/after provider operations and before returning any result. An
execution can reserve at most 64 tool calls across renewed tickets, one
in flight at a time; failed or interrupted attempts consume the reservation,
and a crashed handler's 15-second lease expires. These are private bounded
execution records, not provider spend estimates or raw issue data. Each reserved provider operation
atomically records a private fixed tool name, execution/session, owner/team,
fence, start/expiry and safe final outcome (success, denial, unavailable,
rate-limited, conflict or interrupted). No issue key, argument, raw error,
upstream URL, result or credential is stored. Each invocation is bounded by
the same 64-call reservation budget. A success is committed under the current
workload authorization before the result is returned; the receipt attests
broker acceptance, not proof the client received or read the response. A
crashed `started`
receipt beyond expiry is unknown until a successor retires it as interrupted;
late old handlers cannot overwrite a successor. Requests rejected before
reservation never dispatch an upstream operation or create unbounded audit
rows. Records are private to the trusted broker/audit boundary, not exposed
through OData or worker credentials. Production retention is tracked in #28.

The pinned CLI exposed an important practical distinction during actual
fixture testing: a newly started isolated OpenCode process may begin a
model request before its MCP catalog has connected, even when the server
itself responds correctly. For this fixture we start one private password-
protected loopback OpenCode server and poll that same process's
`opencode mcp list` until the configured server reports connected; the
approved Jira task then runs against that same server instead of starting
another standalone instance. It is torn down with the fixture. The local
OpenCode server password is per-attempt and distinct from any upstream
credential. The private workspace runner applies the same readiness gate
and allows only `mcp:delegrove_jira`; all other integrations remain denied.
Unsupported MCP bindings, multiple MCP selections, instructions, skills and
plugins fail closed rather than silently dropping the selected assets.
A production runner must not start a task relying on an unavailable tool.

The pinned OpenCode v2.2.0 loopback test exercises the real model-directed
read and Jira MCP round trips with a deterministic synthetic gateway and
native-protocol TLS Jira fixture. The hosted gVisor test exercises the same
fixed flow with separate controller and workload mTLS, native sidecar,
restricted network policies, per-attempt Secret projection, renewal, and
cleanup. No actual user Jira installation, PAT, model provider, repository,
or production shared execution is involved.

## Native GitHub App source connection

The source-only `github-app` provider accepts a GitHub App **user access
token** (not an installation-only token, classic PAT or provider administrator
credential). GitHub user token permissions are the intersection of the user's
and the App installation's permissions; see
[GitHub App user access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app)
and [installation repositories](https://docs.github.com/en/rest/apps/installations).
The provider has no generic MCP operation, user-defined URL, or write route.
The dormant draft-publication service has a distinct
`github-publication-app` credential type; it is not a source or tool grant,
and no installed service yet creates a draft PR. An operator mapping must
pair each publication repository with the exact source user, repository,
owner and branch, under the same Delegrove owner/team. The App and installation
must be distinct from all configured source Apps/installations. Enrollment
checks current user push access, App contents and pull request write plus
metadata read, with no additional permissions except none. It performs only
GET requests. The write credential is unavailable to the source resolver and
generic execution grants. The dedicated trusted publisher must separately
prove the approved artifact, immutable plan and current rights before any
mutation; connecting the App alone does not approve any publication.

An operator-approved mapping is bound to the exact Delegrove owner/team,
immutable numeric GitHub user and App IDs and a bounded list of repository/
installation/owner IDs, names and approved branches. The current native
adapter uses only the official HTTPS GitHub API. For example:

```json
{
  "bindings": [
    {
      "provider": "github-app",
      "name": "github-source",
      "label": "GitHub source",
      "audience": "https://api.github.com",
      "mappings": [
        {
          "ownerId": "11111111-1111-4111-8111-111111111111",
          "teamId": "22222222-2222-4222-8222-222222222222",
          "subject": "12345",
          "githubRepositories": [{
            "userId": 12345,
            "appId": 67890,
            "installationId": 45678,
            "ownerId": 98765,
            "repositoryId": 54321,
            "owner": "example-org",
            "repository": "example-repo",
            "branch": "main"
          }]
        }
      ]
    }
  ]
}
```

Omit an upstream team claim, generic identity/MCP paths and model aliases.
The subject is the same canonical numeric user ID. One connection permits
at most four specifically approved repositories for that user and App,
and an owner/team cannot have ambiguous routes to the same repository
(including the optional `.git` URL suffix). Operator configuration is
immutable until policy reload, not writable by users through the API.
Enrollment and connection test use the native GitHub user, accessible
installation, repository and approved branch API checks; content and metadata
permissions must be read-only and no App permission may be write-capable.
No token or raw upstream response is returned. The user's write-only token
goes into the existing vault generation lifecycle. The bounded connection
verification fits within the server's 30-second response deadline; a very
large/paginated installation may require a smaller approved list or a
future asynchronous verification flow.

The present connection path requires an already obtained GitHub App user
token. The user-facing OAuth consent/exchange, refresh and reauthorization
UX still needs implementation before broad internal rollout. Never request
users paste reusable tokens into logs, task prompts, or runner configuration.
The native provider uses the official GitHub host only; GitHub Enterprise
Server requires a separately approved origin and trust contract.

The trusted source resolver rechecks the exact scope, active vault generation,
connection revision and operator policy digest before and after each vault
read. Repository token rotation/disconnection prevents using an older
generation. Staging and artifact retrieval independently reauthorize actual
user/installation/repository and branch/pinned commit. No credential is
stored in an artifact/source receipt, sent to a sandbox, or given to a
generic broker grant. Tests use disposable synthetic TLS fixtures and an
in-memory fixture vault; a real user's GitHub App or token is not accessed.
