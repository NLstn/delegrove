# OpenCode 2.2.0 interactive transport contract

This is a runtime compatibility investigation for [#29](https://github.com/NLstn/delegrove/issues/29), not a public interactive endpoint or permission to enable shared dispatch. The existing one-shot workspace adapter remains unchanged. The production security and pilot gates remain in force.

## Observed pinned API

The checksum-verified Linux CLI reports `opencode v2.2.0`. It serves JSON OpenAPI 3.1 at `/openapi.json`; legacy paths such as `/event`, `/session` and `/global/health` return the web application HTML, not the older JSON/SSE endpoints. Do not copy examples for older OpenCode clients unchanged.

The actual loopback server and a disposable synthetic OpenAI-compatible provider establish the following contract:

| Operation | Pinned endpoint and behavior |
| --- | --- |
| Create | `POST /api/session` returns `data.id` and accepts the fixed approved model reference. |
| Admit input | `POST /api/session/{sessionID}/prompt` returns a durable inbox item with `data.id`, `sessionID`, payload and delivery. A supplied `msg_...` ID repeated with a different body returned the original admission rather than a conflict, although the response timestamp could change. |
| Listen | `GET /api/event` is SSE. Each observed event has an ID in its JSON payload, not necessarily an SSE `id:` field. The initial event is `server.connected`. |
| Tool permission | `permission.asked` identifies the session, request, tool action, resources and tool-call source. `GET /api/session/{sessionID}/permission` lists pending requests. `POST /api/session/{sessionID}/permission/{requestID}/reply` accepts `once`, `always` or `reject`, returning 204 for a successful reply; wrong-session and consumed requests returned 404. |
| Interrupt | `POST /api/session/{sessionID}/interrupt` returns `interrupted: true` for an active turn. A pending read was aborted, its permission vanished, and a later reply was denied. An idle interrupt returned false. |
| Read state | `GET /api/session/{sessionID}/message` provides session messages. `GET /api/experimental/session/{sessionID}/log?after=N&follow=false` is described as a log in the actual schema. In the local run after two turns, however, it returned only a `log.synced` cursor even for `after=0`; it is not a proven replay source. |

The incoming live stream includes both durable events (with aggregate ID, sequence and version) and non-durable events, e.g. text deltas, usage notifications and permission requests. The observed permission requests include a wildcard save suggestion; the platform must not convert that into persisted wildcard permission. Raw tool input and locations contain filesystem paths. These observations are from synthetic tasks, not authorization evidence for different Delegrove users.

## Consequences for Delegrove

- Keep the 2.2 server bound to the workload's loopback interface and protected with an independent, ephemeral local credential. The browser never connects directly to this server. Runtime-local Basic authentication is not tenant or task authorization.
- Use only the specific prompt, read-state, stream, interrupt and single-decision operations required by the versioned client. No generic relay of OpenCode API paths, user-selected models, tools, attachments or configuration.
- The outbound workload-bound bridge must check the current session, execution lease, workload identity, current user/team membership and policy at each event and decision. The owner-facing API independently checks those before reading or replaying, including while a stream is open.
- Maintain Delegrove's own monotonically increasing, persisted event cursor. Dedupe immutable source IDs within a single execution/fence. Neither the source sequence nor `Last-Event-ID` on the runtime event stream is sufficient for end-to-end replay. Reconcile from scoped message/state snapshots on runtime reconnect; explicitly indicate any irrecoverable gap rather than silently inventing or replaying deltas.
- Never store or relay the entire raw runtime event payload. Normalize bounded, versioned user-visible fields; suppress credentials, filesystem details, internal reasoning and raw tool parameters. Use the same owner/team and revocation boundary as encrypted workspace output for persisted private content.
- Bind every submitted text message to owner, session and execution fence, with an application-level idempotency key and payload digest. A conflicting retry must fail rather than reuse the source admission. Permission decisions are narrowly scoped, one-shot or reject, expiring and idempotent; stale approval cannot resume a replacement execution or widen broker/network/provider policy.
- Keep the noninteractive one-shot adapter as a fallback. Only enable interactive dispatch after its own actual isolated runtime, replay, revocation, cancellation and authorization qualification succeeds.

The first compatibility test uses a real pinned CLI with a local synthetic read, disconnect and reconnect while the read awaits approval, explicit one-shot approval and cancellation during a second pending read. It does not test the Delegrove SSE endpoint or establish a production-ready interactive path.

## Versioned private client (not yet connected to a worker)

The runner's private 2.2 client only accepts a numeric IPv4 loopback endpoint,
a per-process local credential and the resolved Delegrove model alias. It does
not follow redirects, use ambient proxies or expose arbitrary HTTP routes.
Session creation fixes the runtime's local title and checks its returned model
and session identity. In the actual fixture, omitting a title added two
streaming inference requests; supplying the fixed title avoided those calls.
Delegrove can keep the user-facing title in its own session record.

The client binds follow-ups, permission listing, one-shot decisions and
interrupts to the created runtime session; it rejects conflicting prompt
responses, invalid IDs and persistent permission decisions. Its bounded event
reader drops unrelated sessions, unknown events, reasoning, credentials, raw
tool parameters and volatile text deltas. Only final assistant text is accepted
as private runtime-local data, alongside narrowly selected lifecycle and
permission IDs. Malformed or oversized frames terminate the subscription;
reconnecting is a state-reconciliation operation, not a successful replay.

A bounded recent-message query (`GET /api/session/{id}/message?limit=32`)
was verified against the actual pinned server. The response has reverse
chronological user, assistant and idle entries plus opaque cursors. The client
projects stable IDs, completed assistant text blocks and known idle outcomes
only; tool output, tool input and user prompt text are not returned. This
snapshot does not establish a complete log or recover a missing delta cursor.

These runtime-local text and permission data fields **must** pass a separate,
policy-aware credential-redaction and encrypted owner-scoped persistence
boundary before exposure. Durable application idempotency, workload-authority
checks, reconnect reconciliation, access revocation and the Delegrove
SSE/UI are still to be implemented and qualified. The client is not yet a
session adapter; there are no new production endpoints or assignment paths.


## Completed-message reconciliation (private plan only)

The pinned snapshot returns both opaque `cursor.previous` and `cursor.next`
strings even with fewer than the requested 32 rows (verified with limits 1
and 32). Neither cursor nor page length proves completeness. A
`session.text.ended` frame is an individual text block, not a reliable
whole-message identity. Do not retain or expose it directly.

The private reconcile plan requires actual overlap with a known stable message
ID: initially the trusted admitted prompt once it has been observed, then the
last durably acknowledged idle marker. It walks the bounded reverse-ordered
snapshot in chronological order through the newest recognized terminal idle
entry, excluding all newer active turns. It retains only complete assistant
text parts for each stable message ID (`assistant-message:<id>`), no source
user text, raw tool content, incomplete blocks or reasoning. The client
preserves opaque markers for unrecognized/incomplete snapshot entries so
the plan cannot silently advance over them inside a settled prefix. Missing
overlap or a malformed/inconsistent settled prefix yields an explicit
continuity gap. An initial prompt not yet delivered must not advance an
anchor; delivery can be reconciled in a bounded wait.

The plan has no side effects; the private bridge sends all
completed messages under independently authenticated journal scope and
durably acknowledges the next anchor only when their append has succeeded.
If an ACK is lost, the same old anchor yields the same stable IDs and exact
whole-message parts for encrypted journal deduplication. No volatile delta or
source ID becomes a public SSE ID. Permission decisions and durable command admission use separate typed,
policy-checked transport and storage. Native creation/anchor recovery
is durably bound to the exact runtime generation. Lifecycle outcomes
and owner finish still need an independent trusted witness. This is not a trusted worker outcome or terminal
receipt.

The actual pinned CLI fixture now verifies stable completed-message identity
across a repeated snapshot, no duplicate after the acknowledged anchor, and
no invented completed message when a pending read is interrupted. Synthetic
unit fixtures cover multi-turn ordering, active-prefix exclusion, unknown and
incomplete markers, invalid/duplicate IDs, missing overlap and size bounds.

### Read-only command receipt

The pinned OpenCode server exposes an exact
`GET /api/session/{sessionID}/message/{messageID}` endpoint. The actual
user response has its ID, type `user`, and exact `text`; a foreign session
and missing message returned 404. The inbox GET can also return 404 after
delivery. Therefore an absent inbox/message is **not** proof that a prompt
was not admitted and never permits another POST.

The private client accepts only the stable `msg_dg_<32 hex>` command ID,
reads the exact selected session/message route, verifies its ID, type, and
bounded text, and gives that receipt only to the independently authorized
command observer for exact keyed comparison. A 404 remains unobserved, not
retryable. A restarted bridge reads only the previously durably claimed
identity from the control journal; no new plaintext delivery occurs. The
pinned synthetic fixture joins actual command admission, one-time durable
claim and positive read-only source reconciliation to real private journal
persistence, then retries the completed-message snapshot against the
encrypted journal and proves one retained event. The fixture's trusted
scope callbacks are synthetic, not actual workload or OIDC authorization.

### Narrow read permission projection

The actual pinned pending read request describes one relative resource,
`marker.txt`. A separate private projection accepts only the qualified
`read` action, exact runtime permission ID and a bounded list of distinct
safe relative file names. It rejects absolute paths, parent traversal,
glob/wildcard syntax, URL and shell-like characters, control/format
characters, overlong values, unknown actions, and resources that trusted
credential sanitization would change. It never silently hides part of a
resource while asking for approval. The projected runtime ID remains
private; safe names are display data, **not** a proof of path confinement
or authority. Runtime tool execution remains isolated and broker/provider
policy independently enforced. The actual pinned pending read and negative
synthetic projections are tested. Other actions require their own meaningful,
qualified projection; no generic raw tool-argument relay or persistent
wildcard decision is introduced.

The revision 5 synthetic fixture persists the qualified native request with
a server-assigned UUID, admits exactly one owner decision, and claims it
through the same durable command sequence as messages. Before replying, the
private client re-reads the exact pending request and compares the resource
list, checks the trusted current guard and deadline, and accepts only an
exact 204 reply as positive evidence. It rejects a changed resource,
foreign session, revoked guard, and an interrupted/absent native request.
The actual pinned hold/reconnect/approval path records the exact reply and
continues the model turn. A cancelled request with an unresolved claim
remains ambiguous rather than prompting another reply. Only synthetic
callbacks are used here; production authentication and dispatch are disabled.


### Reusable reserved-mode local launcher

The pinned native contract now runs through the reserved-mode workspace
launcher, with exact frozen preferences and verified staged source,
fresh separate scratch/HOME, pinned CLI version, fixed numeric loopback
inference and source server, and distinct control-supplied Basic and
local inference capabilities. Native read requests use the qualified
ask/once/reject path. The launcher refuses an ordinary/unknown mode,
unqualified native integration, invalid or equal capabilities, stale
scratch, source symlinks, and external origins. It does not submit a
prompt during startup, retain raw process output, expose a generic
server port, or imply success at idle. A positive authenticated empty
session snapshot establishes readiness; shutdown observes the exact
process exit. The actual contract fixture exercises reconnect, both
one-use decisions, cancellation and closed transport through this
launcher; it is not a deployed interactive runtime. Legacy one-shot
configuration and execution remain unchanged.

### Dedicated installed qualification

The separate opt-in interactive workspace CI job uses the private
interactive-v1 Helm installation, dedicated issuer/runtime keys and
digest-pinned runner images. The fixture queues synthetic source with two
distinct team/owner identities, uses the actual isolated Kubernetes
agent and native OpenCode read-once decision, checks the resulting patch,
admits a follow-up, and explicitly finishes. It verifies private journal
completion and command acknowledgement, current owner and foreign-owner
denials, per-owner usage and result authorization through the installed
OIDC API, active stream revocation, actual stopped workloads and CSI
reclamation. Interactive owner commands in this fixture use a trusted
test-only authorization callback; they are not yet exposed to browsers.
The original one-shot qualification remains a separate job. These
fixtures require a successful hosted execution before claiming installed
interactive qualification; local builds and admission checks alone are
not that evidence. No production dispatch or real credentials are enabled.

### Owner authorization boundary (private building block)

Owner actions and retained replay have distinct authorization paths from
the workload's bearer. A trusted current owner proof must be checked
inside each transaction. The live path reconstructs the scoped active
runtime and positively observed credential projection, and checks the
original immutable grant without impersonating the workload. Follow-ups
require that the reserved initial submission was positively acknowledged;
they cannot insert an earlier or replacement initial prompt. Both paths
authorize the exact original repository/commit/tree through the current
approved source connection. Retained replay checks the original grant,
workspace and activated phase, current access epoch and frozen
environment, and rejects mixed-execution journal history. It can operate
after the runtime and its credentials are gone; it does not mint or recover
a runtime credential. Every bounded page is authorized ahead of the
transaction and again before delivering content. Source or owner
revocation withholds the page rather than delivering stale authorization.

The trusted owner callback used in tests is **not** a browser/management
authenticator. A separate management mTLS ingress, per-request current
OIDC login attestation with logout invalidation, and public API/UI adapter
must be qualified before exposing these operations. The management API
must not obtain journal tables, workload capabilities, runtime-signing
keys or upstream provider secrets. The private control must not receive
browser cookies, their token digests, or general login table access.

Private owner operations now enumerate only bounded unexpired, undecided
read projections for the live execution, expose no native identifier,
support exactly once/reject, and return scoped command and finish status.
The local pinned process fixture uses these guarded operations for the
actual read approval, follow-up, replay and explicit finish; its identity
proof and readiness polling are synthetic. No public UI or management
listener is enabled by this fixture.


The managed login boundary uses a separate random UUID for each newly
authenticated browser login. It is not a bearer token, not public UI data
and not derived from the session cookie. The optional private management
control grant reads only the four-column management-login view; it must
not read the cookie digest table or write the projection. Every management
owner check must validate the current account, session version, membership
and login expiry under the same access-policy lock as journal admission.
OIDC logout and callback replacement take that lock. Legacy cookies retain
ordinary API access but require a new sign-in for private management.

A separate fixed-purpose mTLS protocol now signs each operation with the
current independent login identifier, effective owner/team, exact
session/execution/fence, installation, path, body digest, certificate
digest, random nonce and short expiry. The control checks the actual
direct management issuer and the signed body before any provider I/O.
Inside each journal transaction the login view, account, membership,
installation pin and database clock are checked again. The local pinned
native test exercised the actual private mTLS client and handler, owner
read approval, follow-up, explicit finish, retained replay and logout
during replay delivery. The browser-facing adapter separately verifies
an actual synthetic OIDC cookie and effective team and resolves the
immutable workspace target without giving the browser a fence or raw
credential. It rechecks the login and target before returning content.
These components do not by themselves install or activate an endpoint.

For the explicitly reviewed disposable manual-process configuration,
`workspace-control` can add a fourth `OwnerManagement` listener only in
interactive-v1 mode. It requires its own client CA, server certificate,
private address and distinct non-runner port, plus the optional projection
grant. The API can opt in with `OWNER_MANAGEMENT_CONFIRM_DISPOSABLE=1`,
`OWNER_MANAGEMENT_ORIGIN`, `OWNER_MANAGEMENT_BINDING`,
`OWNER_MANAGEMENT_CLIENT_CERT_FILE`, `OWNER_MANAGEMENT_CLIENT_KEY_FILE`
and `OWNER_MANAGEMENT_SERVER_CA_FILE` in externally managed OIDC mode.
The client certificate file contains the direct management leaf and issuer
chain; the private key is protected and server roots cannot reuse the
client authority. Shared task admission still accepts demo only.
The compiled API fixture tested default route absence, opt-in OIDC cookies
and exact signed management scopes over mTLS with a synthetic private
response, foreign/anonymous access and logout. The private Helm chart now has an explicit interactive-only optional fourth
Service, pinned private IP and exact API namespace/release/component ingress.
The controller bundle must include only the reviewed new server files and
management client CA; the package init fails closed on a mismatch. The API
chart mount and full installed OIDC-to-native qualification are separate.

The synthetic preview chart's optional `ownerManagement` values mount the
API-only client certificate chain, protected private key and distinct
server CA through a memory-backed init projection. Its fixed private
management Service IP and binding are operator values, not browser input.
Only the API Pod receives this projection; migration and demo worker do
not. API egress matches the exact private-control namespace, release and
component on TCP 9445. Default mode still exposes no management route or
credentials and shared admission remains synthetic demo. Actual CNI and
installed interactive end-to-end qualification are separate hosted gates.

The separate disposable installed interactive CI fixture now exercises
owner commands through the actual chart-installed OIDC API and private
management mTLS Service, not a synthetic journal owner callback. Its two
independent synthetic browser accounts approve a read, send one follow-up,
request Finish, and retrieve exact retained replay/status. It checks
foreign-account denials, provider source revocation and restoration, an
unrelated scope mutation followed by real active membership revocation,
and actual browser logout during retained delivery. It also checks the
installed worker can reach the original controller port but not the new
management port. Positive owner control access witnesses the API CNI
route. The one-shot installed qualification remains unchanged. This test
requires actual hosted Kubernetes execution; local chart rendering and
the separately qualified native/compiled API fixtures are not a claim
that the installed management end-to-end job has passed.

The scoped owner SSE route now exposes only completed, retained assistant
responses. It uses the Delegrove journal sequence as the SSE ID; after an
explicit normal end the browser reconnects from that ID using the same
team header and current OIDC access. Every batch and heartbeat makes an
independently authorized management call and rechecks the owner login and
workspace scope. An open stream fails closed on revoked entitlement,
logout, or ambiguous delivery; the UI discards visible private output.
The installed synthetic qualification includes a real HTTP stream and
reconnect through the chart-installed API, and retains the one-shot adapter
unchanged. Actual hosted results must be verified before claiming the gate
passed. Further capacity testing and explicit operator approval are needed
before real user admission.

The optional local dashboard smoke uses actual pinned Chromium, a disposable
profile, the compiled frontend, scoped OData API, a synthetic OIDC cookie
and the typed private mTLS control fixture. It checks that completed SSE
responses appear, then disappear when authorization fails and on closing
the conversation. The hosted interactive test also opens the actual
installed dashboard independently as each of two synthetic owners and
checks retained transcript rendering and close behavior, using a pinned
browser outside the runner Pods. No real login, user repository, model
credential or production dispatch is involved.

The pinned native contract now also qualifies raw/sanitized session export
and raw import into an independent fresh runtime after a completed read.
Sanitization erases ordinary context, while raw export preserves sensitive
prompt/tool/path data. A successful import does not authorize suspension or
resume: see [interactive suspension design](interactive-suspension-design.md)
for the required private checkpoint, fresh authorization and segmented
journal changes.

The subsequent inactive checkpoint qualifier and independent encrypted
native-state envelope were exercised against actual pinned read/write
exports. A fresh synthetic runtime at the same fixed mount imports the
qualified context, preserves its idle anchor, has no old pending permission,
and receives only a new explicit follow-up. Native import changes just the
monotonic updated timestamp in the tested exact re-export. That single
metadata difference is allowed for restoration verification, not for capture
idempotency. Actual suspended resource lifecycle and fresh authorization
remain separate unimplemented gates.
