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

The ordinary shared demo/probe worker still launches **synthetic probes
only**. The private disposable `workspace-worker` is separate: it uses the
verified installation, restricted storage identity and its own PostgreSQL
role, then authenticates to a dedicated controller-only mTLS listener.
The controller derives the workload identity from the persisted live
fence/Pod, signs a P-256 CSR with the trusted workload CA, and issues a
ticket transactionally. The workspace agent receives only the per-attempt
local capability; the native bridge receives the ticket/certificate/private
key. The hosted workspace fixture exercises actual staged synthetic source,
the pinned CLI, private inference, and exact revoke/cleanup. The isolated
subprocess smoke passed in #93, including actual owner-only patch delivery
and exact grant/storage cleanup. Public real shared workspace assignment
and production deployment remain disabled.
The earlier `kubernetes-opencode` fixture remains a separate fixed
synthetic probe partition. Real LiteLLM behavior is independently validated
by the dedicated fixture described below.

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
the gateway spend log. Reconciliation, usage freshness and retry accounting are described below.
Rate limits and known gateway budget errors are returned as safe, distinct
statuses; no automatic inference retry/fallback occurs in the broker.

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

## Usage reconciliation (opt-in)

The pinned LiteLLM 1.115.1 gateway supports reading usage through each
existing virtual key's own `/spend/logs/v2` endpoint without giving Delegrove
a gateway administrator token. The live compatibility fixture checks two
independently owned keys and a denied foreign-key query with the real TLS
gateway. See the [LiteLLM spend tracking API](https://docs.litellm.ai/docs/proxy/cost_tracking).

Each dispatch records a private receipt binding the connection generation
and revision, key digest, upstream ownership, gateway and approved model
mapping. The reader explicitly supplies the exact recorded call ID, **hashed**
key identifier (never a raw key in the URL), bounded UTC time window and
small page limit. It verifies upstream key ownership before and after the
query and validates the returned attribution, logical model routing, time
window and exact call ID. The gateway's provider request ID may differ; it
is not the join key. No raw metadata, prompts, responses, keys or upstream
payload leave the reader.

The reconciler checks current membership and the exact active connection
before vault access, each upstream request and the final database write.
It persists only validated counters and exact decimal spend, replacing the
single observation for each attempt rather than adding duplicate totals.
A missing or conflicting receipt is **unknown**, not zero cost. Rotating or
revoking a key prevents further reads with it; existing verified observations
are retained as historical measurements, not estimated prices.

Enable the optional shared-server background job with
`BROKER_RECONCILE_USAGE=1` (off by default). It checks up to eight due receipts
per minute, at most two per key per pass and five attempts per receipt, with
durable leases, per-key rate-limit cooldown and a 30-day horizon.
The Usage dashboard and `GET /access/model-usage?team=<id>[&session=<id>]`
report personal verified model totals and recent entries, including unknown
and stale observations. Team administrators may see aggregate totals for
their authorized team, not other users' individual receipts; the session
filter is personal only. Summaries cover up to the latest 20,000 matching
attempts in the 30-day window, explicitly flagging truncation, and show up
to 50 recent entries. Spend and aggregate token totals are exact strings.

No real shared agent execution is enabled by this feature alone.

## Authentication compatibility and operator actions

The compatibility boundary is explicit; a gateway's support for a feature
does not automatically make it a supported Delegrove authentication mode.

| Mode | Delegrove status and validation | Required gateway authority |
| --- | --- | --- |
| Existing user-owned virtual key, LiteLLM 1.115.1 | Supported adapter; real TLS fixture verifies two independent users, identity/model discovery, streamed calls, scoped spend-log lookup, budget/throttle, and cancellation | User key permitted to read its own key identity/model list, invoke the approved model, and optionally read its own spend logs |
| Existing user-owned virtual key, other LiteLLM releases | Not yet qualified; run the same disposable compatibility fixture and verify the exact identity, model, attribution and usage contracts | Same least-privilege rights; no master key |
| Delegated/scoped key issuance | Not implemented or qualified; do not configure a gateway master key as a personal connection | Future design requires separately reviewed, narrow issuance and revocation authority; no implicit privilege escalation |
| LiteLLM Enterprise JWT | Not implemented or qualified; no JWT fallback | Future design must specify trusted issuer, audience, team/user claims, token exchange, expiration and revocation without gateway admin rights |

An operator configures and verifies the exact user/team mapping. The
adapter refuses blocked or expired keys and unknown/mismatched model
aliases; current membership, policy, key generation and lease fence are
rechecked for each request and while streaming. Connection rotation or
revocation invalidates the old generation, and mapping drift fails
closed. Spend lookup also rechecks the exact generation and mapping
before and after its bounded upstream reads. Gateway administration stays
external to Delegrove.

On the Usage dashboard, the **request outcome** is distinct from the
**usage observation**. A request may be completed while the gateway's
spend record is still missing, or rejected by the gateway without a
charge. Missing observations remain unknown. The following outcomes
are actionable without exposing a gateway response body:

- **Gateway rate limited:** wait for the gateway retry window. The
  inference endpoint forwards bounded numeric `Retry-After` guidance (up
  to 300 seconds); it does not automatically retry a model call or
  switch providers.
- **Gateway budget exhausted:** check the upstream key/team budget with
  the gateway administrator. Repeating the request does not override it.
- **Model or connection denied:** inspect the selected approved model,
  current team membership and personal connection. Do not retry under a
  different user's key.
- **Gateway unavailable / invalid response:** verify the gateway health
  and supported protocol; use gateway logs to investigate.
- **Cancelled:** the broker stops the in-flight call when the authority
  is lost; it cannot undo an operation already dispatched upstream.

The separate usage reconciler's durable five-attempt, per-key cooldown
is for reading spend observations only, not for retrying model calls.
