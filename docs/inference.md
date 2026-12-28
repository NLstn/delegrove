# LiteLLM inference broker and OpenCode transport

The optional LiteLLM adapter uses an **existing user-owned virtual key** on a
separately operated gateway. Delegrove does not issue gateway keys or need
a gateway master key. The key stays in the already configured vault/broker,
not in OpenCode or a worker. See [connection setup](connections.md).

## Configure an approved connection

The operator defines the user's verified LiteLLM subject and team, plus the
exact origin and allowed logical-to-gateway model aliases. These fields are
not user-editable settings. Example:

```json
{
  "bindings": [
    {
      "name": "litellm-personal",
      "label": "Personal LiteLLM key",
      "provider": "litellm",
      "audience": "https://litellm.example.internal",
      "modelAliases": {
        "small": "company-coding-small",
        "large": "company-coding-large"
      },
      "mappings": [
        {
          "ownerId": "11111111-1111-4111-8111-111111111111",
          "teamId": "22222222-2222-4222-8222-222222222222",
          "subject": "litellm-user-id",
          "upstreamTeam": "litellm-team-id"
        }
      ]
    }
  ]
}
```

The owner enters the **virtual key** in Connections. The adapter authenticates
to `GET /key/info` without a query string using that same virtual key, checks
the returned exact user/team, active status, block/expiry and own key
identity, and intersects `GET /v1/models` with explicit configured aliases.
Unverified keys, mismatched identities, denied models, or revoked mappings
fail closed. The selected environment's immutable model alias is the only
model offered to that execution even if the key can access more models.
See LiteLLM's [virtual keys](https://docs.litellm.ai/docs/proxy/virtual_keys),
[tenancy](https://docs.litellm.ai/docs/proxy/multi_tenant_architecture) and
[API authentication](https://docs.litellm.ai/docs/proxy/api_key_auth).

## Trusted listener and runner bridge

Delegrove exposes an **optional dedicated mTLS inference listener**, separate
from the public browser and OData mux. It is disabled without configuration,
and requires the vault broker in OIDC mode:

```sh
INFERENCE_LISTEN_ADDR=0.0.0.0:8444
INFERENCE_SERVER_CERT_FILE=/run/secrets/inference-server-cert.pem
INFERENCE_SERVER_KEY_FILE=/run/secrets/inference-server-key.pem
INFERENCE_WORKLOAD_CA_FILE=/etc/delegrove/workload-ca.pem
```

Use a dedicated workload issuer, not the general web/public PKI trust pool.
The issuer must verify the live runner installation, execution and activated
Pod identity before producing a client certificate with this exact URI SAN:

```text
spiffe://delegrove/installation/<64-lowercase-hex-binding-digest>/pod/<pod-uuid>/execution/<execution-uuid>
```

The trusted controller calls the internal `IssueInferenceTicket` operation
for a currently activated, fenced execution and its approved personal
connection. The random, hash-only persisted ticket lasts at most ten minutes
and never past the lease runtime deadline. It is **not** a gateway key.
There is no public mint route. Each inference request requires both the
ticket and the matching verified client certificate, and rechecks its exact
lease/fence/Pod, access policy, connection generation, model snapshot and
expiry. Rotation, cancellation, terminal state, membership removal, worker
loss or certificate expiry invalidate access. During streams the broker
polls live authority every second and cancels the upstream request on loss.
It cannot undo a request already dispatched to the gateway.

The `cmd/inference-bridge` component is designed for a separate, restricted
runner sidecar. It listens only on 127.0.0.1, forwards only
`GET /v1/models` and `POST /v1/chat/completions` to the fixed trusted
HTTPS listener, authenticates a separate random local bearer, loads the current broker
ticket from a protected sidecar-only file for each request, strips all
caller-supplied headers except content type and accept, and never follows upstream redirects. Its
operator-provisioned client private key must not be mounted in the agent
container:

```sh
INFERENCE_BRIDGE_ADDR=127.0.0.1:8081
INFERENCE_BROKER_ORIGIN=https://inference.control.example.internal:8444
INFERENCE_BROKER_CA_FILE=/run/secrets/broker-ca.pem
INFERENCE_WORKLOAD_CERT_FILE=/run/secrets/workload-cert.pem
INFERENCE_WORKLOAD_KEY_FILE=/run/secrets/workload-key.pem
INFERENCE_LOCAL_TOKEN_FILE=/run/secrets/local-capability
INFERENCE_TICKET_FILE=/run/secrets/broker-ticket
```

The generated OpenCode v2.2 configuration sets a single custom
OpenAI-compatible `delegrove` provider at the loopback bridge; it refers to
the fixed local capability in `DELEGROVE_INFERENCE_TOKEN` without embedding
the value in its configuration, chooses the approved model alias, and denies
other providers. The initial text/tool-call profile uses a conservative
32k context / 2k output configuration. The gateway still owns model budgets
and limits; model-specific limits can be extended in policy. Run OpenCode
with isolated home/data/config, no ambient provider credentials, and no
direct provider network route. The configuration is not by itself a network
security boundary.

The current Kubernetes worker still launches **synthetic probes only**.
A separate controller-only provisioning handler authenticates the
controller installation and lease holder using its own mTLS CA. It derives
the workload identity from the persisted live fence/Pod, signs a P-256 CSR
with a trusted workload CA, and issues or renews a ticket transactionally.
The controller handler is not wired to production; issuance, delivery of
only the local capability to the agent and the ticket/certificate to the
bridge, the real runner image/workspace, and egress enforcement must be
validated together before enabling real shared OpenCode sessions. The
separate `kubernetes-opencode` partition is reserved for a fixed synthetic
fixture; production server/worker configuration refuses it. The hosted
sandbox smoke test provisions a gated Pod with a bounded native sidecar,
installs Pod-bound credentials only after exact activation, exercises the
pinned CLI using a synthetic marker and a local deterministic gateway, and
requires terminal evidence from both containers before deleting the
Pod-owned credentials. The normal probe identity cannot read the Secrets,
and the agent receives no sidecar volume or Kubernetes API token. This
fixture does not materialize user repositories or execute arbitrary tasks;
real LiteLLM behavior is independently validated by its dedicated fixture.

## Data boundary

Only bounded, typed text/function-call chat requests are supported initially.
Reject arbitrary routing, provider credentials, unapproved model names,
caller attribution, remote-media URL inputs and unknown top-level fields.
The upstream request's model, user and spend metadata are derived from
trusted state; virtual-key authentication controls gateway authorization.
The broker streams only typed chat chunks and normalized local IDs/model
names; provider response headers and errors are not forwarded, and literal
credential fragments across streamed logical text/tool fields fail closed.
This is not a defense against a compromised trusted gateway.

Model spend is **not** computed in Delegrove. The private attempt receipt
records safe status, owner/team/execution, logical model and a validated
gateway call ID, not prompt, response, token or raw upstream metadata.
A real v1.115.1 fixture demonstrates the gateway can use a provider response
ID as `request_id`; join by the actual `metadata.litellm_call_id` where
needed, not by assuming those IDs are identical. Its
`spend_logs_metadata.delegrove_execution`, user and team are verified in
the gateway spend log. Reconciliation, usage freshness and retry accounting
are tracked separately in #24. Rate limits and known gateway budget errors
are returned as safe, distinct statuses; no automatic retry/fallback occurs
in the broker.

## Test fixture

On Linux/amd64, with an explicit **disposable local PostgreSQL** DSN:

```sh
DELEGROVE_TEST_POSTGRES=postgres://delegrove_test:ephemeral@127.0.0.1:5432/delegrove_test \
  bash scripts/test-litellm-broker.sh
```

The fixture creates a unique database, installs LiteLLM **1.115.1** and a
SHA-512-pinned OpenCode **2.2.0** CLI, starts a loopback TLS gateway with a
mock synthetic model provider, and provisions fixture-only user/team keys.
The fixture administrator token is never passed to Delegrove. Both users'
actual streamed model requests, forbidden models, throttle and budget denial,
cancellation, scoped mTLS bridge, pinned CLI read-tool round trip, and
gateway-side usage attribution are checked. All resources are disposable.
No production gateway, provider credentials, source repository or user data
is accessed.

## Deployment topology

A small trusted pilot may use one Kubernetes cluster with a **separate
trusted node pool/namespace** for the control plane, broker, and optional
vault, and dedicated isolated gVisor runner nodes. Never grant the runner
workload access to PostgreSQL or the vault. For enterprise production, prefer
a separate runner cluster, with the control plane, credential broker and
vault/database on trusted infrastructure. The runner cluster is an
untrusted execution boundary; network policy should allow only explicitly
approved broker/artifact endpoints, not routes to the control-plane database
or Vault. Managed PostgreSQL and an existing company vault are compatible
with both topologies. Containerized services do not require one VM each.

## Usage reconciliation compatibility (initial read-only lookup)

Issue #24 can use the existing virtual key itself on the pinned LiteLLM
1.115.1 `/spend/logs/v2` endpoint. The compatibility fixture checks two
separately owned keys and a denied foreign-key query with the real TLS
gateway. The lookup is not yet a production API, background job, or persisted
usage report. See the [LiteLLM spend tracking API](https://docs.litellm.ai/docs/proxy/cost_tracking).

The reader explicitly supplies the exact recorded call ID, **hashed** key
identifier (never a raw key in the URL), a bounded UTC time window and a
small page limit. It rechecks current upstream key ownership before and after
reading. Validate the returned key hash, user/team fields and key-owner
metadata, execution/session/team metadata, logical model routing, time window,
and exact call ID. The gateway's provider `request_id` may differ; it is not
used as the join key. No raw metadata, prompts, responses, keys, or upstream
payload leave the reader. A missing row is **unknown**, not zero cost;
multiple or conflicting rows are ambiguous and cannot be summed. Only an
independently verified row can report zero, exact gateway-provided decimal
spend and token counters. Rate limits and authorization failures remain
distinct, and the reader does not automatically retry.

Production reconciliation must extend the private dispatch receipt to bind
its current connection generation, exact key hash, user/team and approved
model mapping at dispatch. The reconciler must authorize present membership
and same active connection revision before vault access, immediately before
the upstream query and again before committing a safe idempotent usage record.
Never retain revoked or rotated reusable keys to recover old usage. If that
key is no longer available and no separately authorized scoped read source
exists, show historical usage as unknown, not zero. Gateway administration,
optional virtual-key issuance and Enterprise JWT are not required for this
verified existing-key read path; those alternative modes remain untested.
