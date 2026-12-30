# Private interactive journal design

Status: cryptographic envelope and transactional journal are private
primitives. Managed schema revision 10 adds a narrow private login projection
for a future independently authenticated owner management service; the
opaque browser cookie and digest are never shared. Revision 9 adds an explicit owner finish
receipt; revision 8 pins the original model connection
generation; revision 7 adds encrypted native session
creation intent/checkpoint to the revision 6 mode and runtime grant,
revision 5 pending permissions, revision 4 command admission and revision
3 event journal tables. No public authorized SSE endpoint,
runtime command dispatch or interactive admission is enabled.
This is the next dependency of [#29](https://github.com/NLstn/delegrove/issues/29),
not evidence that interactive sessions are ready for a live deployment.

The pinned OpenCode runtime supplies a live event stream, not a durable public
replay cursor. Delegrove must own the replay and command journal. The runner is
not an authority for a user's identity, permission decision, policy, task state
or execution result.

## Trust boundaries

- Bind private ingress to independently authenticated exact workload identity,
  session, execution, original launch fence, active lease, environment and
  current owner/team authorization. Check the existing workspace journal and
  access-policy lock before accepting data. Never take scope from a source
  event. A raw event ID is opaque input, not an authorization token.
- Keep the runtime server and credentials on loopback. A broker-side typed
  bridge accepts only the versioned projection, not arbitrary HTTP methods,
  URLs, source JSON, tool arguments/results, file paths or reasoning.
- Journal tables are private, not OData entities. Only the trusted control
  service receives journal grants. A future owner replay path requires
  independently authorized mediation, not a broad API database grant.
  The managed API and preview/workspace workers reject every effective grant
  on all three private tables. The control grant permits immutable event
  inserts/deletes, cursor sequence/floor changes and command state/claim/
  observation changes; it does not permit event updates, cursor deletion,
  scope changes or overwriting encrypted prompts, identity, expiry or keyed
  digests.
- Keep source IDs and exact content fingerprints keyed, not plain or unkeyed
  hashes. Encrypt retained completed assistant text using the authenticated
  scope/sequence/source/retention envelope in `internal/interactive`.
  Derive separate keys for AEAD, source tags, content tags and command tags from
  operator-managed result keys. Retain the old keys through expiration of
  their dependent records; removal fails closed. Rotate well before random
  nonce encryption limits. Never pass the result keys into a workload.

The envelope accepts only a complete assistant message, concatenating adjacent
text parts before sanitizing against trusted canaries. Do not retain or expose
raw deltas: a token can span multiple parts. The trusted control path must
supply the current runtime/bridge capability canaries, including the complete
Basic auth credential representation. Redaction is defense in depth, not a
general secret detector: an attacker may encode secrets or split them across
multiple independent messages. Isolation, restricted inputs and output
authorization remain required. Do not display or durably retain tool arguments,
tool results, reasoning, paths, or arbitrary runtime permission fields.

## Journal invariants

- Each session has a monotonically increasing sequence and persisted replay
  floor, initialized once and never reset by retry or pruning. Serialize
  mutation under the established policy/session/lease lock order. Journal
  append and cursor advancement must commit in a single transaction.
- Immutable source identity is scoped by execution and fence. For retries,
  search the keyed tags generated under all retained keys; authenticate the
  row, compare exact content under its recorded key, and return the same
  sequence only for identical input. A conflict is not another append.
  A retained row whose key is unavailable prevents safe reconciliation.
  Use the same canonical stable message identity for a completed assistant
  message observed in the live stream or in a reconciling snapshot;
  namespace other distinct runtime and trusted control-generated events.
- Persist only bounded normalized events. Bound record bytes, event count,
  owner storage and concurrent streams. Retention pruning must advance a
  replay floor only for a removed contiguous prefix; never reset the sequence
  or silently hide a gap. If a client cursor is older than that floor or
  source reconciliation cannot establish continuity, report an explicit gap,
  not a fabricated complete history.
- Authorize the requested session and current membership/repository access
  before replay, and recheck during each bounded delivery batch/heartbeat.
  Do not hold a database lock during a network write. The public SSE transport
  owns Delegrove IDs, not runtime IDs. Revocation terminates the stream;
  reconnecting with a valid old cursor does not confer access. SSE text is
  inert JSON data rendered as text, not executable markup.
- Use durable per-command idempotency, exact scope/fence and immutable expiry,
  keyed digest of the canonical typed request, and explicit once/reject
  decisions against the exact still-pending permission. A cached match cannot
  renew a deadline, bypass policy or dispatch a second time. No persistent
  wildcard approval. A lost runtime response must be reconciled against
  authenticated source state; never retry the prior grant on takeover. Keep
  action admission separate from external dispatch and make ambiguous outcomes
  visible rather than guessing whether an operation happened.

## Private persistence and verification gates

The journal transaction locks the existing policy row, then the scoped session
and active lease. Its live/owner callbacks are internal dependencies supplied
by a future trusted ingress, not credentials or production authorization.
The independent DB checks reject terminal, stale, expired or revoked scope.
The per-session cursor starts once, sequences and authenticated encrypted rows
commit atomically, and current-key and retained-key retries deduplicate across
connections. Capacity is bounded to 512 events/16 MiB per session and 2048
events/64 MiB per owner across teams. The owner replay snapshot is limited to
32 rows; expired entries trigger an explicit gap. Trusted maintenance can
remove at most 32 expired rows of a contiguous prefix from a terminal session
with no live lease, keeping the cursor and floor. There is no scheduled
interactive sweep or public route in this revision. A real authenticated
ingress and independently authorized per-delivery replay still need to be
wired and qualified.

The envelope suite checks scope and index tampering, expiry, fresh random
nonce, result-key domain separation, key rotation and retirement, split and
encoded canaries, exact duplicate content comparison, command binding, and
size bounds. The journal fixtures exercise independent PostgreSQL control-role connections,
concurrent append/deduplication, rollback, stale fence denial, current membership
checks, explicit replay floor, capacity and restrictive grants with synthetic
guards. The following still require integration tests:

1. Current authorized replay and cross-team/owner denial; reconnect without
   duplicates; revocation while a stream is open; bounded idle/disconnect
   resource cleanup with real HTTP clients.
2. Pinned OpenCode server behind the isolated worker with follow-up prompts,
   exact single permission decision, expired and conflicting actions,
   disconnect, cancellation during a tool call, and worker loss. Run a
   synthetic two-team pilot without enabling real-user admission. The existing
   one-shot adapter remains unchanged.

## Private follow-up command admission (not dispatched)

The journal admits exact owner SendMessage commands, not permission
decisions disguised as text. It encrypts the original prompt
without changing it in a separate AES-GCM command domain. An immutable keyed
digest binds the owner/session/execution/fence, idempotency UUID, kind, deadline
and exact text; no raw prompt or unkeyed hash is indexed. The owner-facing
guard must independently validate the expected execution and upstream access
on every command. There is a separate monotonically increasing command
sequence, bounded retention and storage (128/8 MiB per session, 512/32 MiB
per owner across teams). An exact retry returns metadata only, never renews
the at-most-60-second admission lifetime or resets a claimed command.

A bridge claim commits under the live guard before the exact plaintext is
returned once for a fixed runtime call. A second claim receives an explicit
indeterminate result. An unresolved claimed command blocks later prompts in
that execution, including after its deadline or an accidental fence change.
Expired unclaimed commands are skipped, not executed. The source message ID
is assigned from the immutable command UUID, not from untrusted input.
Only an independently authenticated observation of the exact source
admission ID AND returned exact payload can acknowledge a prior claim.
A late positive observation may reconcile an ambiguous response while the
original scope and fence are still live; it neither re-dispatches nor proves
the task ran. A source event with only an ID does not suffice. The runtime
bridge must validate the actual pinned response, and an ambiguous response
requires a verified source read or explicit unresolved status, not a second
prompt API call. The actual pinned runtime exact user-message GET provides
a positive read-only receipt; a 404 (including the consumed inbox) remains
unobserved and never licenses a second dispatch. A live bridge can recover
only the previously claimed command identity, not a new plaintext delivery. The management status read checks current owner/team and
upstream guard, and returns no prompt even after terminal state.

The private maintenance primitive removes at most 32 command records past
seven-day retention from a terminal session with no live lease; it never
opens expired prompt text or resets the command sequence. No public API,
scheduled sweep, authenticated bridge or actual runtime command management is
wired in this revision.

## Private permission admission (not publicly dispatched)

Only the pinned native read request has a qualified permission projection.
A trusted bridge must read the exact current pending request through the
fixed session endpoint, not register a bare source event. Relative resources
are conservatively validated and checked against independent trusted
canaries; a changed or unprojectable description is rejected rather than
asking the owner to approve misleading data. Shell commands, wildcards,
absolute paths, and persistent grants are not supported. The runtime ID
never appears in an owner view.

Private pending state has a random server-assigned UUID, independent scoped
keyed source/content tags and AES-GCM encryption domain, and immutable
expiry (at most five minutes or the lease deadline). Identical observations
across key rotation retain the original UUID and deadline; differing payload
or missing retained keys fail closed. Storage is bounded to 64/1 MiB per
session and 256/4 MiB per owner across teams. The owner sees only the exact
safe resource list for a live undecided request and metadata thereafter.

Once/reject decisions bind one pending UUID and its exact encrypted request
evidence to an application idempotency UUID, the original scope/fence and a
command expiry of at most 60 seconds or the pending deadline. The conditional
pending binding and command cursor update commit in the same transaction.
All commands share a single ordered one-shot claim; a lost decision response
blocks later messages and decisions in that execution. A legacy message-only
claim cannot skip a decision. The trusted bridge must recheck the native
pending request and current scope/access/expiry immediately before one reply.
Only positive exact native admission evidence can acknowledge it. Absence,
cancellation, timeout or unknown response does not imply approval and never
licenses retry. Native permission UX is not a sandbox or provider security
boundary. Pending rows can be pruned only after terminal/lease-free seven-day
retention, in batches of 32; a linked command cannot be pruned first.

All six private tables remain unavailable to the management API and workers.
The control role may update only the pending decision binding; source, scope,
expiry and ciphertext are immutable. Real workload and owner authentication,
trusted canary provisioning, live bridge dispatch, and owner SSE exposure
remain separate unimplemented integration gates. Synthetic fixtures exercise
actual native held-read approval through the encrypted journal, not a
production listener or user session.


## Reserved interactive runtime identity (inactive)

The canonical agent input has an explicit versioned interactive mode,
separately pinned by the authorized preactivation control operation.
An omitted mode preserves the exact original one-shot encoding and Pod
plan. Unknown modes, mode changes, and mode/encoded-input mismatches fail
closed. The existing one-shot runner, phase planner, Kubernetes provider,
credential issuance and inference path reject the reserved interactive
mode. No public admission or interactive Pod template is enabled.

A separate control-only keyring derives three distinct purpose-bound
capabilities: local inference, native server Basic password and private
interactive bearer. Installation must verify that this root is distinct
from all result/artifact roots. The immutable generation is newly random;
the derivation also binds owner/team/session/execution, original holder
and fence, installation, Pod ID, exact agent input and phase plan digests,
credential fingerprint, current durable access epoch, mode and deadline.
No key material is persisted or placed in a log. The keyring must be kept
only in trusted control, with live keys retained until their grants expire.

The private workspace journal independently checks the exact authorized
current stage/agent/workload graph, reserved mode, current owner/policy
and leaf evidence. Grant issuance is permitted before secret creation only
once per execution, with expiry capped at the leaf/lease deadline and ten
minutes. The immutable generation commits before any secrets are returned;
a lost issuance response is cleanup-only, not a mint retry. During use the
journal additionally requires positive observed immutable secret projection.
It checks the separate interactive bearer, current exact proof and grant;
a local token, Basic password, one-shot credential or expired/stale grant
cannot substitute. The trusted control can reconstruct the exact canaries
for output sanitization without accepting caller-supplied values. The API
and worker cannot read this grant table; the control has only SELECT/INSERT,
not UPDATE/DELETE. The initial epoch zero is supported only when independently
read from the current durable access-epoch evidence.

The remaining integration must supply an actually authenticated distinct
controller provisioning and workload transport, upstream entitlement checks,
the isolated interactive Pod/sidecar, and management-mediated owner SSE.
Local tests against actual PostgreSQL use synthetic positive phase evidence
and real restricted role grants, not an installed interactive Pod or user
credential. No live dispatch or public owner command ingress is enabled.

The private workload verifier requires an independently pinned direct
interactive client CA, distinct public signing key from both the ordinary
workload and controller issuers, and the canonical installation/Pod/
execution/interactive/v1 URI. Verified TLS chain and exact leaf
fingerprint/expiry are mandatory. The ordinary inference URI is not an
interactive certificate and the interactive URI is not an inference
certificate. Actual HTTPS fixtures prove direct issuer and purpose
separation even when both CAs are accepted by the TLS listener. This
verifier is not mounted on a public or production listener; the remaining
authenticated bridge must combine it with the current runtime grant and
repository policy for each journal operation.

### Private runtime source reauthorization

The private source authorization adapter combines the separate-purpose
mTLS proof, exact immutable runtime grant, active workspace and original
acknowledged GitHub staging receipt. It independently checks the current
approved source connection generation and exact repo/commit. The actual
upstream identity and pinned commit/tree are reauthorized outside database
locks, with local grant/scope/source checks around every provider call.
The journal guard repeats the exact local checks in the append/claim/
receipt transaction; a stale source receipt or changed entitlement cannot
be substituted by a valid credential. Control-owned canaries include the
runtime secrets and source credential; raw canaries are neither sent to the
browser nor retained in event rows.

A disposable actual TLS fixture tests the real native GitHub mock stage
handoff, purpose-specific runtime TLS, the separate restricted-control
grant and encrypted journal append. Foreign leaf and wrong-purpose token
are denied before upstream access; upstream access removal, mismatched
pinned tree and a source mutation between authorization and journal
transaction fail closed. Exact duplicate append and redaction are verified.
The active interactive phase receipt in this fixture is synthetic; it
does not represent a chart-installed interactive Pod. The fixture
listener is test-only. Typed workload ingress, real interactive phase
provisioning, management-mediated owner stream and finish/cleanup
remain separate integration gates.

### Typed private workload transport and native bridge

The dedicated interactive listener has only fixed versioned POST operations
for a whole completed assistant message, one durable ordered claim,
read-only ambiguous message identity, current claim check, exact message
admission receipt, safe pending read request and exact once/reject receipt.
Strict bounded canonical JSON rejects duplicate/unknown fields, tenant
scope input, arbitrary native URL/proxy routes and trailing or ambiguous
encodings before accessing upstream. mTLS and distinct runtime bearer
prove the task; the control reauthorizes the exact pinned source and
current grant before journal access and again before any response. A
short command deadline or changed scope between claim and response
withholds plaintext rather than requeueing or releasing the claim.

The outbound bridge has a fixed private numeric TLS origin, explicit
roots and client certificate, no redirects, ambient proxy, generic
request method, caller-supplied route or automatic replay. It checks the
current claim immediately before the single native action. A lost
message receipt is reconciled via the exact native read-only admission
route, not another prompt. A positive native permission reply retained
inside the trusted process may be re-acknowledged, never re-dispatched;
without positive evidence the claim remains ambiguous. The bridge
publishes actual qualified pending reads and whole messages from an
overlapping completed snapshot, retaining its previous anchor until
all durable append responses arrive. A lost append ACK retries an
identical stable source. The bridge recovers its current native session and settled anchor from
the encrypted control checkpoint (below). A separate explicit finish
mechanism remains required.

Actual disposable qualification joins the checksum-pinned OpenCode CLI
to this real typed TLS transport, independently restricted control
database, native GitHub synthetic stage, current source reauthorization,
encrypted journal and fixed synthetic local model. It exercises lost
control message/permission and completed-event responses, one-use native
read allow/reject, exact read-only recovery, upstream removal after a
durable claim (no plaintext response or redispatch), and invalid/foreign
protocol inputs before provider access. This is a private test listener
and synthetic active phase receipt, not a chart-installed interactive
workload or browser ingress. No production dispatch is enabled.


### Durable native session creation and settled checkpoint

The private journal admits one creation intent for the exact interactive
runtime grant generation and current execution/fence before a native
session can be created. A lost creation response remains ambiguous; it
does not authorize a new session. A positive exact creation receipt binds
the private native session ID once; an exact retry returns the existing
binding, a conflicting native ID fails closed. The separate encrypted
native binding uses an independent HKDF AEAD/content domain and immutable
scope/generation/creation ID, retention and CAS revision. Both raw native
session and source anchor IDs remain encrypted; only the same current
authenticated bridge may recover them.

The initial source anchor may be established only from the first durably
acknowledged message command in this execution (positive exact native
admission). It cannot skip a prior command or reset an existing anchor.
An advance binds the exact previous revision and anchor to the new
settled native idle identity and the complete ordered list of durable
event acknowledgments. The control checks all event sequences after the
previous watermark are present and contiguous, and each keyed source
tag matches the exact scoped completed native message. Missing, foreign,
expired or conflicting receipts fail closed. An exact lost advance ACK
returns the current checkpoint using its keyed advance evidence. A
settled native turn with no assistant text may advance without inventing
an event. The trusted outbound bridge remains responsible for proving
the complete native snapshot; source runtime output is not authoritative
workload completion.

Native creation/checkpoint state is separate from events, commands and
runtime credentials. All six private tables remain unavailable to the
management API and workers. Only the trusted control may mutate the
native state/checkpoint ciphertext, never the scope, grant generation,
creation intent or retention fields. Terminal lease-free retention
removes at most 32 expired native records without decrypting them or
resetting the monotonic event/command cursor.

The fixed private transport now has separate creation-intent, positive
bind, recover, initial anchor and exact advance operations. Every normal
runtime request carries the exact native session ID inside its canonical
private payload; the control compares it with the encrypted binding
inside the journal transaction, independently of source/grant proof.
A completed append establishes its initial anchor from the first
acknowledged command in the same transaction if needed. No append before
that witness is accepted. A restarted bridge reads its existing binding;
a missing creation response or unbound creating record is ambiguous, not
permission for another native POST. It derives initial anchor from
durable first-command state and advances with all exact event receipts.
The actual pinned CLI/TLS fixture restarts the bridge after message and
completed append response loss, then after a durable advance ACK loss.
Only one native create is observed when a positive creation response
is deliberately lost. The owner/browser route, trusted explicit finish,
installed interactive runtime and production dispatch remain disabled.

### Reserved interactive Pod and credential issuance

The separate reserved-mode Pod plan uses the existing gated admission,
exclusive writable workspace claim, restricted container identities and
budgeted runtime class. Its immutable digest includes the run mode,
exact installation, private interactive issuer and approved control origin.
The native agent sees its input plus the local inference capability and
native Basic password. The separate trusted sidecar has only those local
capabilities and its dedicated client key/certificate, server CA and
interactive bearer; it cannot mount the task workspace, scratch or input.
No ordinary inference ticket, reusable provider credential or service
account token is projected. The initial plan reserves 150 millicores and
96 MiB of memory for the trusted sidecar and requires at least 350
millicores / 384 MiB total, within the original storage and 600-second
budget. Both native and inference addresses are fixed numeric loopback.

The private controller issuer requires the current directly authenticated
controller certificate, exact original holder/fence and positively
activated reserved phase. The independently restricted coordinator records
a one-time credential request; the signer cannot fabricate that intent.
The signer atomically commits the dedicated leaf digest/expiry and immutable runtime
grant generation before returning the derived capabilities. The CSR
must be empty-subject P256 without extensions; the server constructs the
exact purpose-specific URI. The signing key is separate from controller,
transfer and ordinary workload authorities. An uncertain issuance
response cannot be repeated. The immutable Secret provider independently
validates the exact leaf/issuer/Pod/execution/installation, input digest,
distinct purpose capabilities and the exact plan before projection.
Read-only recovery and deletion use the same receipt, not another issuance.

The synthetic control fixture exercises actual mTLS issuance, CSR and
holder rejection, duplicate issuance denial, native workload proof and
restricted journal roles. Pod projection and cleanup are separately
qualified against the strict fake Kubernetes API. The reserved executable and finish path are developed separately below.
The actual installed interactive Pod and production signer wiring remain
disabled.

### Dedicated model transport

Every newly issued interactive runtime pins the exact approved LiteLLM
connection ID, revision, vault generation, policy digest and frozen
model alias in its immutable runtime grant, inside the issuance
transaction. Older private grants have no model pin and cannot use
inference. No ordinary inference ticket is created, repurposed or
renewed. Model discovery may occur before native creation, but chat
requires a positively bound native session for the exact current grant.
The dedicated interactive mTLS listener accepts only model discovery
and strict streaming chat completions in addition to the fixed typed
journal protocol. No MCP or generic proxy route is allowed.

Each model request independently checks the exact active scope, current
original GitHub source entitlement, interactive proof and original
model connection generation. Vault/provider verification, stream
cancellation, model alias validation, redaction and exact spend
attribution use the same narrow transport code as one-shot inference,
not its authorization mechanism. A connection rotation, revocation,
expired lease or source denial does not pick up a new provider key;
the gateway stream is cancelled and no successful DONE is emitted.
The loopback bridge exposes only the independent local capability,
never the private mTLS credential or bearer.

The disposable actual pinned native CLI now uses the real private
loopback inference bridge, dedicated mTLS runtime handler, and
synthetic TLS LiteLLM protocol fixture for its read tool and final
text (not a local provider shortcut). Exact connection generation and
call attribution, wrong model/purpose/MCP rejection, unbound chat
denial, rotation during a held stream and zero one-shot tickets are
also tested. No external model usage, live dispatch or installed
interactive runtime is enabled.

### Readiness and explicit owner finish

The trusted local agent launcher binds a dedicated authenticated
numeric-loopback readiness gate before starting the pinned native
server. The gate returns only its exact input digest after the positive
authenticated fresh-empty-session witness. The init sidecar starts
first but cannot consume durable native creation intent until this
barrier is ready. The bridge independently checks an empty native
session list before creation, or the exact already-bound identity after
restart. A source listing is never used to invent a durable identity.

Idle is not successful completion. The trusted bridge obtains a
private finish challenge bound to the exact runtime generation, native
revision, retained event sequence and command watermark. It must observe
the newest actual native snapshot is the exact settled idle anchor and
no native pending permissions. The independent control verifies no
unacknowledged commands, unresolved permission links or active model
attempts, and stores a short-lived opaque readiness identifier without
raw native identities. New activity invalidates that readiness.

Only an explicit owner finish with the exact current readiness ID and
idempotency ID can commit a request. From that transaction onward new
commands, permission registration, output advancement and model
attempts fail closed. The bridge must reobserve current settled native
state after it sees the explicit owner request, before accepting it.
Acceptance atomically records keyed finish evidence and a nonsecret
opaque proof in a separate immutable control-insert-only table, readable by the worker. An exact
accepted receipt is recoverable without repeating native actions.
A successful provider stop without this proof remains positive cleanup
evidence but is a failed interactive execution, not collectible
success. The existing one-shot behavior remains unchanged. Terminal,
lease-free retention prunes at most 32 expired private finish records
without resetting event or command sequences.

Readiness is not a browser authorization path and does not enable
dispatch. The two dedicated executable entry points and image templates use
these same private process loops. The actual pinned native process
and trusted sidecar loop were qualified together on a disposable local
host: sidecar-before-agent readiness, an exact owner prompt, one
authenticated model call, held idle, explicit owner finish, positive
local native termination, and a drained sidecar. A local stop signal is
only an idempotent termination affordance (the native process could
already stop itself); it can never authorize collection without the
independent control-insert-only proof and positive stopped provider
receipt. The private control listener provisioning and actual installed
interactive Pod are separate next steps. The initial polling loop is
conservative and its source checks are independently reauthorized;
measure latency and GitHub request volume in the installed qualification
before opening shared pilot dispatch. Browser owner authorization is
also separate subsequent work.

### Private coordinator and historical result redaction

The reserved-mode coordinator derives its gated Pod from the exact frozen
input, observed allocation and admitted resources. It uses a separate
private controller method for canonical input and one-time credential
issuance; the ordinary controller cannot select this mode. The controller
client generates the leaf key locally, verifies the direct approved
interactive issuer, exact purpose, CSR, Pod and execution, deadline, and
distinct capability values. Its restricted worker records issuance intent
first, compares the positive credential receipt, and installs the exact
immutable seven-key projection. A lost Secret response permits verified
read-only recovery without another key, issuance, input read, or Pod.
The ordinary adapter and reserved mode reject each other's durable pins.

After the independent native readiness and binding, the sidecar requests
the initial prompt through a typed operation with no text or scope
parameters. Current control checks the exact original owner-submitted
prompt against the frozen input digest, under the same authorization
transaction as the first encrypted command. Its deterministic execution-
scoped idempotency ID is reserved and never renews the command deadline.
It cannot follow an earlier command or duplicate an already claimed
native action. The actual local process fixture checks the original prompt
reaches the synthetic inference endpoint exactly once.

The reserved-mode collector requires the independently verified current
collector TLS proof, positive stopped agent and accepted finish generation,
and exact original grant/phase fingerprints. Only the trusted control
retains the independent runtime root long enough to reconstruct historical
redaction canaries, even after expiry; it never reauthorizes the stopped
credential. Files, names and encoded variants containing these canaries
are rejected. Bounded retained output is redacted before encrypted
persistence. Missing historical key material and an ordinary collector
both fail closed; an interactive candidate is pinned to the exact accepted
finish generation. Disposable tests use actual mTLS, native CLI, scoped
database operations and a synthetic stopped-provider/collector receipt to
verify rejection, redaction and owner-only final result. This is not yet a
live installed interactive Pod or browser session.

### Explicit disposable installation

The private control and worker now have mutually exclusive one-shot and
reserved-mode startup paths. The latter requires a separate interactive
client issuer and independent control-only runtime keyring; it does not
load an ordinary workload signing key. Controller, transfer and runtime
listeners use distinct direct client trust. The reserved controller omits
ordinary input and issuance; the runtime port combines only the qualified
typed command and inference routes. The worker stores only the public
interactive issuer pin and obtains each leaf key locally.

The mode and exact installation/issuer digest are also pinned in Kubernetes
admission. The reserved agent and bridge commands, five and two exact
volume mounts, and seven-key Secret replace, rather than broaden, the
one-shot definitions. Ordinary credentials, alternate mode/issuer pins,
foreign secret references and Secret-backed injected environment values
are denied. The actual disposable node-free Kubernetes API server and its
policy status controller checked both variants (including exact positive
gated Pod/Secret requests, dry-run activation and negative authorization).
This is an admission qualification, not an installed interactive execution.

The Helm package requires an explicit matching mode in both immutable
configuration bundles and refuses a text catalog in reserved mode. It
preserves the existing network and credential boundaries, with no public
admission, production dispatch, provider access or additional privilege.

### Owner conversation view

A scoped local availability check exposes only the latest owned execution ID
when its workspace is pinned to the reserved interactive mode. It is not a
transcript grant or an upstream source request. The optional browser panel
opens on demand and uses an authorized SSE stream for completed assistant
responses while the live panel is visible. Pending read permissions and the
finish challenge remain separate typed reads. Retained replay is
explicit, paginated, rendered as text and bounded in memory. An invalid or
failed authorization response clears the visible private data. Closing,
switching scope or hiding the tab also clears the transcript. No interactive
content is saved to browser storage. The UI supplies a unique command ID for
a follow-up, one-time permission decision or explicit finish; it never
automatically resubmits after an ambiguous response. A separate status read
can reconcile the same command ID. The panel does not enable dispatch or
expose native IDs, credentials, raw tool interactions or a public chat API.

### Bounded owner SSE delivery

The optional owner management API also serves
`GET /interactive/sessions/{session}/executions/{execution}/stream` with the
same authenticated cookie and `X-Delegrove-Team` scope. The first request
may use `after=0` (or omit the cursor); reconnect with a canonical decimal
`Last-Event-ID`, not both. The ID is the last delivered Delegrove journal
sequence, never a native OpenCode ID. Every `replay` frame contains one
bounded typed replay page and its exact last sequence. `gap` has no new ID:
the reader must acknowledge the missing prefix and explicitly request the
retained floor. `heartbeat` and `end` are empty control frames, with no
private output and no sequence advancement.

Each batch makes a fresh signed, scoped private management replay call,
which reauthorizes current source entitlement and journal access. The API
independently rechecks the same browser login, owner/team and workspace
fence before and after the call. A denial, timeout, malformed response or
lost authorization closes an already-open stream without a normal end
marker. No database lock is held while writing. The transport is bounded
by a 60-second lifetime, eight pages, 25-second read and five-second flush
budgets, and an eight-second polling interval when caught up. It is not a
raw runtime stream or real-time delivery of tool internals. The small pilot
limits streams to two per API process and one per owner across teams so
private management capacity remains available for mutations. This limit
is not global across replicas; further capacity testing precedes any wider
rollout. An authorized JSON replay remains available on stream saturation.

The browser fetch transport sends the team header, consumes only the fixed
typed frame grammar, bounds bytes before UTF-8/JSON decoding, deduplicates
by the exact sequence and reconnects only after an authorized normal end.
Unexpected EOF or access failure clears the visible private data. Manual
recheck can independently reopen a stream. Ingress must disable buffering
for this route and allow the bounded response time; the API requests no-store
and sends `X-Accel-Buffering: no`. No browser reconnect grants new access,
renews a command, or retries a mutation. The separately hosted synthetic
fixture checks first delivery, a last-ID reconnect and source revocation and
logout on an open stream. Local real OIDC/mTLS HTTP tests cover membership
revocation while a reply is held, stale cursors, duplicates, explicit gaps,
connection saturation/disconnect, and a normal bounded end.
