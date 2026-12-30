# Interactive suspension and resume (#30): qualification boundary

This is the next private design, not an enabled status transition or a
production checkpoint implementation. The existing Finish path remains
unchanged until all requirements below are implemented and qualified.

## Pinned native contract

The actual OpenCode 2.2.0 contract fixture, after a completed authorized
read, now tests `session export`, `session export --sanitize`, and
`session import --directory` against a fresh authenticated local runtime.
Both exports contain the `info` and `messages` objects. Unsanitized export
retains the original prompt, assistant response, tool output and absolute
workspace paths. The sanitized export removes even the harmless synthetic
prompt, response and marker content, so it cannot substitute for a faithful
conversation checkpoint. Importing the raw synthetic export into the fresh
runtime preserves the original native session ID and message content; the
session list identifies the fresh project directory, while nested history
still contains old paths. Export/import performs no model request. The
separate fresh runtime has a different local capability and password; this
fixture sees neither credential in its ordinary export. That observation
is **not** a guarantee that arbitrary transcript or tool output contains
no secrets.

Consequences: do not copy the whole old HOME, SQLite database, process
environment or configuration; do not claim `--sanitize` preserves context;
never permit an import URL or a caller-provided native session ID. Any
future import must be bounded, pinned to the exact runtime schema, use the
same controlled workspace mount, and treat its contents as untrusted data.

## First supported checkpoint

Start with an explicit owner Suspend at a verified quiet checkpoint, using
the existing idle/native anchor machinery. No in-flight model request,
unacknowledged or indeterminate command, pending permission, or active tool
is eligible. A permission wait is not automatically a safe checkpoint: the
old approval expires, and an implementation must not silently restore a
pending grant or repeat a tool call. Show why suspension is unavailable;
qualify a deliberate permission-wait behavior separately before automatic
idle suspension. Choose any idle timeout later from measured pilot demand.

1. Under current policy, team, repo, session, lease, and exact run-mode/fence
   checks, reserve the exact checkpoint generation and idle observation.
   Once the durable intent commits, freeze new command admission. A new
   message, changed readiness evidence, or revoked entitlement makes the
   old intent unusable.
2. The trusted local bridge requests a bounded typed native export while
   the runtime is quiet. Transfer only the explicitly allowed fields over
   a separate execution-scoped authenticated path. Validate structure,
   sizes, native IDs, message/part state, paths and known credential canaries
   (including encoded variants); reject rather than silently mutate unsafe
   or unknown state. The workload and its export are untrusted. Provider
   keys are never granted to the agent in the first place. Raw user content
   remains sensitive, even after known grant material is excluded.
3. Encrypt the checkpoint with a distinct versioned key domain, scope,
   expiry and exact digest, before acknowledging transfer. Obtain an exact
   positive stopped/absent agent and sidecar receipt. Collect the bounded
   verified workspace tree through the existing trusted read-only collector
   only after all writers are gone. Preserve the authorized base and exact
   resulting tree; never collect a live or symlinked root. No native export
   file in the user's captured workspace or persistent plaintext state.
4. Atomically record the sealed checkpoint and stopped/reclaimed evidence.
   Release allocation and settle usage once only after the actual Pods,
   immutable credentials and PVC/PV have been reclaimed. Then switch the
   logical session to suspended. It accrues no compute reservation. If a
   checkpoint is incomplete after stopping, fail closed with auditable
   recoverable evidence rather than reactivating the previous generation.

## Resuming a logical session

Resume is a bound, idempotent command targeting the exact suspended
checkpoint ID and generation. A transaction checks state and scope, and
admits at most one new execution. Current user/team, repository access and
commit, exact frozen profile and assets, model/tools and quotas must pass
again. If a required connection, approved asset or version changed, show
which constraint blocks the resume. Never silently substitute defaults or
renew a prior command/permission/grant. A new execution reserves its own
quota, lease/fence, certificates and execution-scoped credentials. Snapshot
expiry or revocation blocks restoration before any plaintext is delivered.

Create a fresh workspace and HOME. Rehydrate only the exact authorized
bounded workspace tree and schema-qualified encrypted session export;
import via a local file, restricted native client and fixed directory. No
model calls during import. Verify the resulting native session identity,
imported exact transcript digest, safe project mount, and quiet state with
no pending grants before accepting a new message. Native identity within a
new isolated runtime is not an authorization identity. Prior native messages
and tool decisions are read-only context; no previous command is dispatched
on restore, and any subsequent tool requires current policy and grants.

The private native-state qualifier and envelope now implement the first
inactive, deliberately narrow subset. Only pinned successful quiet
text/read/write turns and exact admitted user prompts, native session,
current frozen model, fixed workspace directory and idle anchor qualify.
It rejects duplicate/unknown fields, malformed UTF-8/JSON, excessive size
and depth, pending/failed/truncated/native provider tools and unqualified
parts, old or foreign paths, credential-shaped material and known raw,
encoded, escaped or split canaries. It does not silently redact or copy
unrecognized native state. The initial cap is 512 KiB, 256 messages, 64
admitted prompts and 32 parts per message. Other native tools must get actual
pinned compatibility tests before they qualify; this is not full suspend
support for arbitrary coding tasks.

The checkpoint envelope uses independent versioned AEAD and keyed content
domains from the operator result keyring. Owner/team/session/execution,
launch fence, grant generation, checkpoint ID, creation/expiry and exact
keyed qualified content are authenticated; native IDs and raw transcript
are not indexed. Retired keys, stale expectations, expiry, altered scope,
unsafe or newly detected canaries fail closed. A revision-11 private candidate table and storage primitive now provide
an immutable, encrypted record for each exact execution and grant
generation. Conflicting checkpoint IDs fail closed; an exact scoped
retry validates the winning encrypted content and never renews retention.
The primitive is used only inside a guarded capture transaction, and it
does not itself reserve quietness or prove stop/reclaim. The dedicated
private control role has immutable insert/read access; browser-facing,
worker and workload roles have none. Startup rejects accidental broad
grants. Actual lifecycle retention/purging and future restoration require
separate current authorization and positive cleanup evidence. No API is
exposed.

The private prompt-history qualifier derives the exact original and
follow-up user messages from authenticated, acknowledged command rows
in sequence, beginning with the reserved initial prompt identity. It
checks the trusted high-water mark, scope, retention, count and bytes,
and the one-to-one authenticated retained permission-decision bindings.
It also returns the earliest source-record retention deadline: the
checkpoint expiration cannot exceed that deadline or the independent
native/workspace snapshot retention limits.
Expired dispatch is not renewed; old permission decisions are never
returned as prompts or dispatched. Missing, mixed, unacknowledged,
tampered or retired-key history fails closed. The future coordinator
must invoke it under the same quiet checkpoint reservation and current
authorization transaction; it is not itself a reservation or grant.

The actual read/write native fixture also restored the encrypted checkpoint
into a fresh synthetic fixed mount and HOME, with a different local
capability and password. Old read/write history and the native idle anchor
were preserved, no pending permission was restored, and only the explicitly
new synthetic follow-up invoked inference. OpenCode 2.2.0 updates
`info.time.updated` on import; restore verification allows only that one
monotonic metadata change and requires every other qualified field and
message/tool content to match. Exact capture idempotency never relaxes that
comparison or renews expiry. This is native/cryptographic qualification,
not a real stopped CSI checkpoint, quota settlement, or fresh authorization
flow.

The current owner replay implementation and the underlying encrypted
journal require the exact independently authorized execution/fence
before returning any page or cursor metadata. They intentionally refuse
mixed execution/fence events within a session-scoped cursor, including
foreign rows below the requested replay position. Managed schema revision
12 also binds each new single-execution cursor to an immutable execution
ID and fence before any live activity. The one-time legacy migration
binds only a unique exact scope corroborated by all retained evidence;
mixed, foreign or unprovable legacy cursors remain unbound and unavailable
to live or replay operations. Re-running migration after retention cannot
silently rebind them. This preserves existing counters and provides a
safe basis for the future multi-segment migration. Before implementing
Resume, change the persistence/reader contract to explicit execution
segments: a new segment starts an independently authorized cursor and is
bound by an immutable checkpoint link to the previous execution. Present
segments as one logical session in the dashboard only after each segment's
owner/source entitlement is independently checked. No direct cross-fence
replay, cursor reuse, or relabeling historical events. Exact last-ID replay
within a segment stays unchanged. Old segments remain subject to retention.

## Qualification before enabling

- Actual pinned OpenCode export/import with completed synthetic messages,
  nested paths and positive fresh native identity proof (contract above).
- Schema and credential-canary rejection, tampered checkpoint digest and
  owner/team/fence denial; expired snapshot, missing retained key, revoked
  source/connection or changed policy; no plaintext in logs or scratch.
- Concurrent Resume commands admit one execution, gate admission until
  fresh grants and actual workspace/import evidence; overlapping attempts
  impossible, including lost responses and worker takeover.
- Checkpoint interrupted before transfer acknowledgement, after candidate
  persistence, before/after actual stop, during collection and reclaim;
  idempotent cleanup and immutable generation, exactly one usage receipt,
  zero charged compute while suspended. No earlier command or grant replay.
- Disposable hosted two-team end-to-end checkpoint/resume after #29's
  installed interactive gate passes; actual UI blocked/resume states,
  restore and cancellation tested with synthetic identities, no real
  provider credentials, production shared dispatch or publication.

### Quiet reservation (managed schema revision 13)

The private journal can now reserve a native quiet checkpoint before export. It requires the exact current owner/source/lease guard, positively witnessed latest readiness, no outstanding command/permission/inference, the immutable runtime/model grant and independently authenticated admitted prompt history. An immutable, keyed reservation binds the execution, grant generation, readiness and exact journal watermark, with a bounded capture deadline and retention ceiling. A repeated exact request reads the same reservation without extending it; a different request or Finish cannot win after it. New prompts, permission requests, claims, inference, output and native-anchor advancement are fenced, including after timeout or a lost response. Historical exact replay/idempotent receipts remain available under their existing guards.

The control role can only insert/read the reservation and encrypted candidate; workers, browser APIs and workloads cannot access either. The private capture primitive now rechecks the exact current reservation tag, model/source authorization, native anchor and independently retained admitted prompt history, with the installed fixed source directory. The qualified export's nonempty assistant text projections must also match every independently authenticated journal event in order. Retention is bounded by the earliest source record, assistant event and native retention deadline. No first capture after the immutable deadline; only an exact already-stored receipt can be recovered while the current guard and retention still pass. No installed owner action or runner-loop capture is enabled; successful stop, reclamation, usage settlement and Resume remain separate. Positive native stop/reclaim evidence and fresh resume authorization remain separately necessary. An expired reservation never automatically unfreezes the execution.

The observed pinned OpenCode 2.2.0 CLI GETs `/api/experimental/session/{id}/export` with an exact `data` wrapper. The bridge can now read that fixed local authenticated route directly, bounded to 512 KiB inner JSON, without installing a CLI in the bridge image or making an inference call. The private mTLS capture-only protocol has a dedicated canonical base64 request limit; other request and response limits are unchanged. The bridge independently checks newest successful native idle and absence of pending requests before and after read-only export. The current runner loop does not call the capture entrypoint and no management/UI reservation action is exposed until positive stop, reclaim and settlement are complete.

### Exact workspace snapshot envelope

A separate private workspace checkpoint envelope can retain the complete framed stopped source tree, including exact file bytes, binary additions, deletions and executable modes, instead of assuming a reviewable patch is a sufficient recovery object. Its independent encryption domain authenticates the exact old execution/fence, native reservation and captured checkpoint tags, authorized source/commit/base proof, positive terminal/collector evidence supplied by trusted control, result tree/wire proof and expiry. It only opens under a freshly authorized matching base and lineage, with current known credential canaries and conservative generic changed-file detection. The framed snapshot is bounded to 32 MiB for this initial in-memory candidate primitive (larger repositories need a separately qualified streaming store). The actual local fresh stage receiver can materialize it byte-for-byte, never overwrite an existing source.

Managed schema revision 14 adds an immutable private full-workspace candidate row, keyed by exact execution, generation and checkpoint ID. The storage primitive authenticates unmodified retries without replacing ciphertext or extending expiry. It is not wired into the live collector; every runtime role is denied access. The future stopped collector must independently prove stop and access, persist it before cleanup, and the admission/settlement state machine must validate corresponding native and workspace evidence. No successful stop or Resume is enabled.

Managed schema revision 15 introduces a separate immutable stop-authorization row. The private control primitive accepts a current trusted native guard, the exact capture receipt and the current quiet challenge only after a new successful idle observation. It opens the encrypted candidate and independently authenticates its retained prompt and assistant event history under the same policy/session/lease lock. The keyed receipt binds installation, execution/fence, native generation, reservation tag, model pin, captured content and a nonrenewable stop window (at most 15 seconds and never beyond the original capture or current lease deadline). A timeout or corrupt proof cannot unfreeze commands. Only control can read or insert the row; all worker and management roles are denied. This is not a stopped or reclaimed receipt: no native stop, collector, usage settlement or Resume endpoint is enabled.

The private stop-authorization wire uses the existing workload mTLS and bearer identity with canonical bounded JSON. The bridge obtains a fresh challenge and observes the actual latest successful idle and absence of pending requests after capture. Control rechecks current upstream authorization and the exact still-live immutable proof before sending it. The bridge rejects a response beyond the capture window. The qualification entrypoint makes no signal or exit request; it is not called by the installed worker loop.

The private stopped-candidate verifier is a separate step, not a live native grant. It requires the caller's current authenticated collector/source guard and the original fenced cleaning allocation with the reserved suspended outcome, plus persisted exact successful agent termination, absence and removed secret evidence. It rechecks current owner, access epoch, historical native generation, installation, phase identity, immutable stop proof and captured ciphertext, including prompt and event history, without trusting the old agent bearer. Terminal time must be inside the actual short stop window; uncertain or rounded timestamps outside it fail closed. No ordinary Finish proof, public artifact, reclamation, cancellation or expired retention can qualify. The isolated fixture tests this predicate with synthetic provider rows; no actual Pod is stopped and no installed transition emits the suspended outcome yet.

The restricted workspace coordinator may read only the nonsecret immutable suspend-stop proof, alongside ordinary Finish evidence. It cannot create, rewrite or delete proof rows or access retained native/workspace ciphertext. A separate read-only terminal qualification checks the current original allocation, actual exact agent identity and terminal receipt, successful exit within the short stop window, completed source staging, no conflicting Finish and current authorization. The fixture validates that no lease outcome or phase observation changes. The coordinator's installed transition and collector remain unchanged until the full suspend path is available.

Trusted control now has SELECT and INSERT on the immutable encrypted full-tree candidate table. It cannot update or delete existing checkpoint ciphertext; management, preview worker and workspace coordinator still have no access. The restricted PostgreSQL storage test uses the exact deployed control role grants to race identical and competing candidates and verifies encrypted immutable recovery. This is only storage qualification; no installed collector is allowed to create a checkpoint or reclaim a suspended allocation yet.

Managed schema revision 16 adds a separate immutable non-plaintext full-tree collection receipt. Trusted control atomically inserts the encrypted candidate and receipt in the same nested transaction. A distinct derived HMAC key authenticates ciphertext and the entire AEAD expectation (source and base/result proof, exact scope/generation/checkpoint, terminal/collector/reservation/native lineage and retention). Exact retries recover the same receipt without extending retention; opening independently checks both the receipt and AEAD. Browser, preview and workspace worker roles are denied the table at this stage. No installed collection or reclaim operation uses it yet.

Managed schema revision 17 adds a bounded separately encrypted result transfer manifest to the private full-tree candidate. Settlement and restore can recover the exact tree/byte proof from the retained ciphertext rather than trusting a new caller to supply it. The manifest uses its own derived AEAD key and binds the exact randomized workspace ciphertext and independently supplied old lineage. Recovery authenticates the manifest, immutable receipt, full ciphertext and fresh base; altered, expired or legacy empty manifests fail closed. No result hashes or file bytes are exposed to workers.

The private stopped collector now has a distinct suspended transfer branch. A current original allocation can enter suspended cleaning only from the exact successful provider terminal receipt inside the immutable stop window, never from ordinary Finish. The collector phase must be separately authenticated with its own mTLS certificate, after positive agent terminal/absence and secret removal; current source handoff, repository access, model generation and policy are rechecked. Only the fixed suspension output marker is accepted, and the complete bounded tree is sealed with its native and collector provenance plus immutable receipt in the same journal transaction that records the collector digest. No public patch is generated. The synthetic-provider fixture uses actual source transfer, restricted roles, native and collector mTLS, revoked/stale entitlement negatives, lost acknowledgement recovery, and a fresh full-tree restore. Actual stop dispatch, worker reclaim and suspension settlement remain disabled pending the subsequent lifecycle qualification.

The restricted coordinator can read only the nonsecret immutable full-tree receipt, not either encrypted candidate. Suspended collector termination qualifies only with the matching durable receipt and positive provider exit at or after receipt creation. The collector waits one full monotonic timestamp bucket following the positive transfer acknowledgement, preserving strict millisecond-to-second ordering. Reclaim observes exact terminal/absence and removed-secret evidence for all phases, with live receipt before intent and structural historical evidence afterward. An ordinary result finalizer refuses suspension. The separate end-to-end cryptographic settlement must be connected before enabling native suspend stop.

Managed schema revision 18 adds a distinct control-authored verified-suspension marker. The private controller independently reauthorizes the exact historical source and model, stages a fresh authorized base, and opens retained native and full-tree ciphertext/manifest/receipt before the marker permits reclaim. After positive provider reclamation and capability revocation a separate controller route repeats cryptographic and policy authorization before settling logical session and execution as suspended, with one usage receipt. Cancellation, changed access, expired or invalid candidates cannot report suspended success, and ordinary artifact finalization cannot substitute. Workers read only the marker and nonsecret proof; they never access retained ciphertext. The synthetic-provider fixture qualifies real dedicated controller mTLS, restricted roles, foreign and revoked pre-verification refusal, exact immutable marker retry, actual full encrypted tree recovery, synthetic positive reclaim and one terminal usage record. Native suspend signaling and resume still require independent real installed qualification.

The trusted bridge and launcher now distinguish the local suspended stop mechanism from Finish. A frozen admission may trigger the existing exact capture and fresh post-capture positive idle authorization, then a cancellable full timestamp bucket before the bounded loopback signal carrying checkpoint identity and strict stop deadline. The launcher accepts only one mutually exclusive Finish or Suspend request, and the suspended launcher writes only the fixed private suspension marker. A lost local response never resumes command polling. The owner-facing reservation action remains unexposed; no installed Suspend is claimed until real end-to-end qualification and an authenticated resume path are ready.

### Native stop signal and retained suspension qualification

The private native bridge can now capture and obtain the separate fresh
stop authorization after the quiet reservation has frozen command polling.
A distinct bounded, authenticated loopback signal selects Suspend, not
Finish. An accepted signal is not proof of process termination: positive
terminal and reclaim evidence and the two independent ciphertext checks
remain mandatory. The private collector and worker settlement fixtures use
synthetic Kubernetes provider evidence; native export and local stop gate
use the pinned native binary. Installed suspension is still unqualified.

An independently authorized retained-suspension check requires the old
session and execution to be suspended, its exact lease terminal, its
workspace positively reclaimed and finalized, and its immutable verified
receipt intact. It rechecks current owner, source, model and access policy,
materializes the currently authorized exact Git base, and independently
opens both retained native and full-tree ciphertexts, manifest and receipt.
No old workload grant is renewed and no execution is admitted. Expired
retention, changed model generation, revoked source, another owner or
changed receipt fail closed. The PostgreSQL fixture verifies these cases
with real restricted database roles and synthetic upstream identities.

### Execution lineage before resume admission

Keep the original execution cursor and history immutable across resume.
The session-wide event and command sequence uniqueness constraints already
prevent duplicate global IDs; a future segment starts at its predecessor's
final event and command watermark, then allocates strictly increasing IDs.
It must have its own explicitly bound execution/fence, segment ordinal,
predecessor execution and checkpoint linkage. Neither an unbound legacy
cursor nor a mismatch among retained evidence can seed a new segment.
The one-time migration must preserve existing counters and replay floor
without inferring scope from a newer lease, and refuse ambiguous history.

Authorize replay in the exact requested segment before returning metadata;
validate the segment's sequence range and current owner/source policy.
A valid event in another explicitly linked segment is not corruption, but
an unexplained scope/range mismatch remains an error even when it lies
before the requested position. Pruning must be bounded and per segment;
retaining an old cursor does not retain expired ciphertext. Permission,
command, idempotency and native anchors stay in their original execution
and fence. A UI may order authorized segments in a single conversation but
must not reuse the predecessor's event IDs or silently choose its grant.

An exact immutable Resume intent can create one successor execution only
after independent retained-candidate qualification, current explicit owner
consent, and admission/quota rechecks. Exact retries read that intent;
conflicting IDs, stale lineage, revoked authorization, unexpired old active
leases or a second successor are denied. Fresh source and workspace restore,
fresh isolated native runtime import and actual ready evidence precede any
admission. The original prompt must not be sent again. No public Resume or
Suspend button is enabled merely because these qualification primitives
exist. The installed real two-team lifecycle and interrupted/revoked cases
remain release gates.

### Execution segment storage (managed schema revision 19)

The runtime journal now stores execution-keyed segment cursors. The
migration copies a previously bound root cursor, including fully pruned
history, only when retained scope-bearing evidence does not contradict it.
Unbound or contradictory legacy rows remain immutable on the old table and
cannot seed a fresh cursor. A collision on an execution ID also prevents
migration. The control role may read legacy witnesses but cannot modify or
delete them; only monotonic cursor counters can be updated on the new table.
Reapply the matching control grants after the migration, before starting the
new private control process. Management and worker roles are denied both
tables. The initial segment has zero offsets and no predecessor or checkpoint.
The schema can describe successors, but this revision's runtime refuses any
session with more than one segment; a later independently qualified resume
transaction must authorize successor insertion and use. Existing owner replay
and terminal retention retain exact execution/fence boundaries. No new
execution is admitted by this migration.

### Immutable resume intent (managed schema revision 20)

The private control can now qualify a retained suspension and atomically
reserve one prospective successor ID for an explicit request. Both
ciphertexts, the manifest and receipt, the current authorized source, model
pin and access epoch must still pass in the same locked qualification. The
separate keyed intent binds the old execution/fence/generation, checkpoint,
receipt, exact event/command watermark, current policy epoch and request to
that prospective successor, with no expiry extension. Exact retries read
the same reservation; conflicting requests, stale authorization and corrupt
intent tags fail closed. No successor execution, lease, segment, grant or
compute usage is created. The later successor admission operation must
independently requalify the retained proof again, consume this precise
lineage once, and validate current capacity. The browser API and workers
cannot access the immutable intent table. No installed owner action or
resume functionality is enabled by this step.

### Non-claimable successor preparation (managed schema revision 21)

The private control role remains unable to insert arbitrary executions.
A narrow managed PostgreSQL function can prepare only the specific successor
reserved in an authenticated, still retained resume intent. It uses a fixed
trusted-schema search path, denies PUBLIC execution, serializes policy and
session locks, and checks current membership/epoch, exact terminal lease,
reclaimed workspace and receipt, native retention, original cursor watermark,
current model generation and absence of another successor. The trusted control
must first requalify both ciphertexts and actual source and authenticate the
intent tag in the same transaction. The function inserts a `resume_pending`
execution without changing the Suspended session, creating a lease/segment,
issuing credentials, or reserving capacity. Exact retries read the existing
pending execution. Ordinary schedulers claim only queued sessions and queued
executions; this status is deliberately unclaimable. A later qualified
activation must validate fresh capacity and restore-capable dispatch before
transitioning to queued. No owner endpoint invokes preparation yet.


Defense in depth at the existing scheduler: until a restore-aware successor
workflow is available, a workspace session with another execution is not
claimable by the ordinary source/agent path even if a pending successor is
mistakenly transitioned to queued. The worker needs only existing execution
metadata, not private lineage or checkpoint access. Other fresh sessions
remain schedulable. This prevents accidental replay of a logical session's
original prompt and avoids charging capacity for an unsupported restore.


### Bounded resumed source frame

The retained full-tree manifest can now open a one-use in-memory frame for a
future independently authorized destination. The original verified Git base
proof and actual restored tree/wire proof are distinct: a restored transfer
must not be treated as the original Git base, otherwise the final reviewable
patch would omit pre-suspension edits. Opening authenticates the manifest,
receipt, full ciphertext and current independently staged base in one path.
A mandatory current destination guard runs before each bounded transfer
chunk and after the last; partial/denied/closed frames clear their plaintext
and cannot be replayed. A new attempt requires fresh authorization and a new
ciphertext opening. The real bounded receiver fixture restores changed and
deleted text, binary additions and executable mode into a fresh private
synthetic directory; the original Git base proof cannot validate that frame.
This is not yet a mounted stage transport or active dispatch route.

### Restore-aware dispatch integration gates

Before activating a pending successor, the scheduler and installed stage
helper must explicitly support restoring it. The current source stage
receipt uses one proof for both Git base and delivered bytes. Resume must
split those meanings: keep the exact fresh authorized original Git commit
and base proof for eventual patch construction, and bind a separate actual
restored frame proof to the acknowledged new transfer and immutable old
intent/checkpoint. Sender/receiver evidence and the fresh volume are
qualified against the restored proof; a reviewable patch is still computed
against the original independently authorized Git base. Ordinary source
staging cannot silently fall back to the original tree on a restore error.

The successor's stage credential must be independently authorized for its
new execution/lease/fence. The predecessor remains a positively reclaimed
historical execution, not a live grant. Once the logical session runs again,
retained proof inspection must specifically authorize that successor and
verify the exact immutable predecessor linkage; do not simply relax the
Suspended-state check for any historical scope. A distinct private native
import handoff then reopens the authenticated retained native export,
imports into the new isolated pinned runtime, and qualifies actual native
identity and re-export before new message or inference admission. Its
segment begins at the predecessor's final event/command watermark; the
original admitted prompt and permissions must not be replayed. Cancellation,
revocation and expiry before activation or during transfer must not produce
a live successor or release an uncertain allocation. A pending successor
requires an explicit terminal abandonment path before public controls ship.


### Private source receipt proof split (managed schema revision 22)

The durable stage receipt now distinguishes the original Git proof and the
actual delivered snapshot proof. A normal stage has no restore lineage and
cannot record different delivered bytes. The reserved restore form binds
an exact predecessor execution, checkpoint and immutable intent tag from
the independently authenticated successor resolver; unique constraints
prohibit reusing the predecessor or checkpoint for another execution.
Both original and restored proofs must be present before the receipt can
be ready, and sender/receiver checks compare the delivered proof, not the
Git base. Collector/native historical checks reconstruct the committed
stage digest from the stored stage Pod identity and delivered proof,
while later patch construction retains the original base. The migration
preserves old ordinary receipt fields and leaves new fields empty.
The ordinary stage authorization also rejects a workspace session with
any other execution before accessing the upstream source. No installed
resolver can yet admit a restored stage; it cannot silently fall back.

### Authenticated restored source handoff

The isolated restore-aware stage handler can now qualify an actual new
stage mTLS certificate and exact current successor lease against the
keyed predecessor intent and positive terminal/reclaimed native evidence.
The ordinary handler still refuses a successor. The private control
stages the exact freshly authorized original Git base, verifies both
retained ciphertexts and opens the bounded restored frame. It commits
both original and delivered proofs before streaming. Current successor
scope, immutable intent, old stopped lineage, model/epoch and repository
checks remain in the transport guard; actual upstream access and the
full historical native proof are requalified before and after transfer.
The frame is bound to the exact source credential generation and cannot
be reused after partial delivery, revocation or failure. An ACK must use
the actual restored proof, not the original Git proof, and match the
positive sender and current upstream authorization. No failure falls
back to the original tree. The installed control configuration still
uses the ordinary handler until native resume is fully qualified.

The disposable real TLS/DB fixture prepares a synthetic successor lease
and Stage credential, restores the pre-suspension file edit into a fresh
receiver and verifies exact durable sender/receiver proof. It rejects
old/foreign leaf, stale model, changed intent, revoked initial source,
revocation during the actual body write, original-base ACK and revoked
ACK. An interrupted or transparently retried GET spends its bounded
attempt and cannot obtain a positive receipt. The worker's production
resume dispatch guard remains disabled for this path; the test uses
only synthetic provider lifecycle rows and no real credentials.

### Completed successor stage qualification

Before a successor agent can be considered, the private controller must
independently qualify the current starting lease after the restored stage
has positively terminated, removed its exact phase secret, and been
observed absent. The durable source receipt must match the stage's
actual provider identity, sender and receiver evidence, and separate
original and restored proofs. Current membership, workspace epoch, frozen
environment, model connection, keyed predecessor intent and retained
native proof are checked again, then current upstream access and the
original Git tree are verified outside the database transaction. A final
local transaction rechecks the same qualification. An old controller,
unobserved terminal, pending cleanup, revoked source, or changed restored
proof cannot qualify. This operation creates no agent, grant, cursor or
usage and remains unmounted until the distinct native import path exists.

Ordinary workspace agent-input preparation and interactive runtime
credential issuance/authorization reject sessions with another execution.
A restored stage therefore cannot cause the original prompt to be encoded,
or authorize an existing ordinary bearer as a continuation. A distinct
resume-aware input and grant path is required before dispatch.

### Dedicated restored input pin

A private controller-only resume-input endpoint is implemented but not
mounted by the installed management or runtime service. It authenticates
the exact current controller leaf and request reference, rechecks
completed restored stage evidence and current upstream access, and pins
a separate canonical workspace-resume-v1 input. Its schema has no prompt,
permission replay, native export, credentials, or caller-selected path.
The input includes the exact new execution/fence, prior checkpoint and
intent, original Git base, restored wire/tree, stage identity and durable
stage receipt digest, and the frozen authorized environment. Selected
assets not already supported by the interactive runtime remain denied.
The original prompt is never queried by this preparation path. The
ordinary input decoder, planner, create and credential paths remain
fail-closed for a successor; the separate input is not executable yet.
A retry before activation returns exactly the same bytes and pin only
after current authorization; late revocation cannot return an input.
The disposable mTLS/PostgreSQL test exercises an actual restored stage,
denied old stage leaf, foreign controller, unknown prompt field, upstream
revocation, positive exact input and positive identical retry.

### Prompt-free fresh native start and direct import

The reserved restored launcher decodes the distinct input and prepares a
fresh isolated HOME, fixed source and version-pinned native server with
no original or placeholder prompt. It does not signal the ordinary bridge
readiness or start a model turn. A private, one-attempt local import gate
checks the bound input, expected native identity, exact qualified export
digest, same fixed workspace and successful idle anchor. The pinned
OpenCode 2.2.0 CLI was observed using the experimental import POST; the
direct local transport adds only its required top-level location to the
canonical qualified payload. It uses no shell, native export file or
external endpoint and rejects an occupied native runtime. After import,
it checks exact listed session/model/directory, no outstanding permission
and exact idle anchor, then obtains the independent bounded native
re-export. It cannot grant model, command or permission admission. An
ambiguous import is never retried by this process; durable delivery and
receipt fencing across processes are still required before installation.

The actual checksum-verified pinned CLI read/write fixture restores the
pre-suspension edit to a fresh fixed mount, launches via the prompt-free
input, imports directly, rejects duplicate import, and verifies the
independently re-exported prior history under the original keyed
checkpoint. Only a new synthetic follow-up after that verification calls
the model. No real credentials or hosted dispatch are used.

### Live successor pre-import authorization

The private source qualification can now separately check an executing
successor using its independently authenticated current interactive mTLS
leaf and exact new bearer. The workspace journal reconstructs the same
canonical prompt-free input from the completed stage, immutable
predecessor and current frozen environment, matches its durable pin and
active phase/secret/lease graph, and verifies the new grant. The retained
native verifier has a distinct live-successor mode requiring that exact
new grant, the same authorized model, owner/team/fence, old finalized
terminal suspension and keyed intent, and no new native session, commands,
events, permissions or inference attempts. Current upstream source and
base Git tree are reauthorized outside locks and the full local proof
is rechecked. The ordinary runtime and inference paths remain denied;
the starting-stage authorization cannot admit a live successor.
The local restricted PostgreSQL/mTLS fixture simulates a distinct new
grant and positive active provider phase using only its disposable schema
owner, then tests actual distinct leaf/bearer, required observed
projection, source revocation, model/immutable input integrity, and no
mixed pre-import history. No new launcher, issuer, native export,
command, inference or production route is enabled by these checks.

### Private qualified native export candidate

The live-successor verifier can visit the canonical previous native
checkpoint only after all old retained ciphertext, quiet history,
watermark, stopped/reclaimed evidence and exact current successor proof
have passed. The trusted control callback sees only the scoped native ID,
idle anchor and canonical bytes for that checkpoint; the verifier clears
its temporary buffer. The candidate copies bounded bytes only under
that exact current transaction and independently reauthorizes actual
upstream source before and after opening. It records an integrity digest
for later framing and explicitly clears its copy on error or release.
It is intentionally not an HTTP response or delivery authorization:
durable one-use reservation, bounded authenticated wire and independent
import acknowledgement remain necessary. The real disposable mTLS/
PostgreSQL fixture uses the private candidate in-process, checks
canonical import shape, credential exclusion and explicit zeroing, and
returns no plaintext to the fixture client. Wrong bearer, revoked source
and unexpected new native creation all deny opening.

### Immutable spent native delivery reservation (managed schema revision 23)

A separate private control-only reservation now binds the exact new
execution, fence, grant and restored input/stage to the old keyed intent,
checkpoint and ciphertext content tag and the canonical bounded wire
length/digest. It is integrity-tagged under a distinct native delivery
domain, committed once under current source and live-successor
qualification, and expires within 30 seconds or earlier retained/grant
expiry. No native ID, anchor, plaintext, ciphertext or credentials are
stored. The control role may insert/read but not update or delete these
rows; management API, workers and PUBLIC have no access. Migration from
revision 22 creates no historical receipts and maintenance must not erase
spent reservations. An ambiguous or revoked result never permits another
reservation. The private candidate is cleared on failure and the same
durable tag and current proof are checked again before returning the
control-owned result. This is not yet a transport or import ACK; the
future wire sender must use the exact one-shot candidate and reserved
receipt and reauthorize current source throughout delivery.

### One-shot authenticated native transfer (managed schema revision 24)

The private pre-import native transfer endpoint is implemented but not
mounted by the installed control service. It accepts only the new
interactive workload's direct pinned mTLS leaf, exact purpose bearer
and fixed canonical empty request. No owner, session, predecessor,
checkpoint, path or source is selected by a caller. The current qualified
candidate is reserved exactly once before any bytes are sent.

The bounded canonical binary frame contains private typed metadata
(binding, immutable input, native session/anchor, one-use delivery and
exact export size/digest) followed by the unchanged retained canonical
export. It is not a JSON/browser response. The sender checks current
lease, grant, retained native/source and exact reservation before
each bounded write, with a nonrenewable write deadline. After the whole
body is handed to the transport and flushed, actual upstream source
is reauthorized. Only then may the control transaction commit a distinct
insert-only positive sender witness, bound by a separate keyed tag to
the exact reservation and canonical header digest. The final fixed
authenticated footer is withheld until the positive witness commits
and current authorization is checked again. Revocation, expiry,
uncertain body/flush/commit, or ambiguous footer produces an incomplete
frame; the spent reservation is never reset. The receiving private
client rejects malformed, wrong-input, altered, truncated, oversized,
missing-footer or trailing data, clears failed plaintext, and never
automatically retries. A positive sender witness is not receiver
acknowledgement or authorization to bind history; the later exact
native re-export and import receipt remain necessary.

Migration from revision 23 preserves existing spent reservations and
creates no positive sent proof. Control may insert/read but not modify
or delete sent evidence; management, workers and PUBLIC remain denied.

### Independently verified native import acknowledgement (managed schema revision 25)

The private pre-import ACK endpoint is implemented but not installed.
Only the exact newly authenticated interactive leaf and bearer can
acknowledge its complete transfer. The typed bounded canonical request
contains its exact private header/footer and the independently observed
native re-export. Control rechecks current source, exact spent reservation,
positive sender witness and ACK deadline, then opens and fully qualifies
the retained stopped/reclaimed predecessor and native history in the
current transaction. The original runtime identifier, idle anchor,
wire content/size and canonical header are recomputed from that
checkpoint, not accepted from the request. The observed re-export must
match every qualified prior message, tool result and field except the
pinned allowed monotonic import timestamp update. Any altered native
identity, header/footer, checkpoint, result, model, source or credential
denies the operation.

Only an immutable distinct keyed import proof is inserted, bound to the
exact successor grant/fence, sender evidence, old native content and
observed re-export digest/size. It stores no raw export, native identifiers
or bearer. Management, workspace workers and PUBLIC remain denied;
the trusted control role can only insert/read. Migration from revision
24 preserves spent/sent evidence and invents no import proof. A failed
or ambiguous ACK is not retried. Fresh upstream and local proof checks
must still pass before the small private receipt is returned. Import
proof does not create a native binding, segment cursor, prompt,
permission or model entitlement.

The separate local bridge helper consumes the authenticated complete
frame, performs the actual fixed native import and obtains the independent
re-export before sending an ACK. Real pinned OpenCode 2.2.0 read/write
fixture exercises this helper with a disposable framed TLS control
fixture that cryptographically verifies the actual re-export; only a
new synthetic follow-up afterwards invokes inference. The restricted
PostgreSQL/mTLS broker fixture exercises the exact sender/ACK history
verification using a synthetic previously qualified checkpoint; wrong
identity/footer/result, upstream revocation, tampered proof, duplicate
ACK and interrupted transfer are denied. Installed resume-aware
dispatch and history activation remain gated.

### Atomic successor history initialization (private, not installed)

After a positively verified native import, private control can initialize
exactly one successor cursor and its encrypted native binding in a
single locked transaction. It rechecks current upstream source access,
the exact live restore grant, retained stopped predecessor and signed
delivery/import lineage. The successor starts at the predecessor's exact
event and command high-water marks; its replay floor starts there too.
The original cursor, retention and history remain unchanged. The new
binding uses the imported runtime identity and idle anchor, sealed
against the successor scope and grant, and the delivery ID as its
creation identity. No initial message, permission, event or inference
is admitted. Failed writes roll back both records together.

The independent initialization inspector accepts only the exact root and
successor cursors, matching signed import proof and encrypted binding,
with no successor activity. Ordinary single-segment replay, native
lookup and initial-message admission still fail closed. A separate
post-initialization source and lineage guard, segmented replay and
restore-aware runtime admission are required before installing this
operation or enabling live resume.

### Post-initialization source qualification (private, not installed)

Separate read-only control qualification freshly checks the new
workload certificate, exact bearer and live restore grant, current
upstream repository access, exact source handoff, old suspended and
reclaimed native/workspace proof, and the complete initialized
successor history. It verifies the old root explicitly only after the
two-segment inspector succeeds; ordinary single-segment lookup and
pre-import qualification remain fail-closed. It neither visits native
plaintext nor admits commands, model requests or permissions. The
short import deadline remains mandatory at this pre-activation step.
A later durable activation witness and activity-aware guards must
establish ongoing authority without extending that import deadline
or resetting existing event and command sequence numbers.

### Timely private activation witness (managed schema revision 26)

Private control can now persist a single, immutable positive witness for
the exact initialized successor. It independently rechecks source access
and the current workload leaf, bearer, restore grant, model pin and
historical source/checkpoint before recording the witness in the locked
transaction, while the short import acknowledgement deadline is still
live. It repeats source and local checks before reporting success.
The witness binds the exact signed import and resume intent, initial
native payload tag and immutable creation/retention, predecessor,
successor and both sequence origins to the original full grant and model
pin using a distinct keyed tag. No native runtime identifiers, raw
history, access credentials or reusable capability are stored.

A subsequent private read can prove that activation was timely even
after the original short ACK deadline, but only with the exact current
live persisted grant, owner/team access epoch and native binding.
Import and transfer deadlines are never extended. An expired original
history or grant, inconsistent persisted evidence, or invalidated access
fails closed. This proof is insufficient to admit activity: a separate
ongoing source and activity-aware segment guard remains mandatory.
No new route, runtime admission, model request, command or permission
is enabled by this step. The migration preserves all prior evidence and
does not invent activation witnesses. Trusted control may only insert
and read the table; management, workers and PUBLIC remain denied.

### Ongoing activated lineage qualification (private, not installed)

An activated successor has a separate read-only current source
qualification. It freshly authenticates the exact live workload and
source, validates the durable timely activation witness, and locks and
checks the precise immutable root/successor cursors. All journal rows
touching either execution or the session must fall inside the exact
owner/team/fence and the bounded, disjoint global sequence ranges.
The running history is not pruned: the current replay floor is its
original event offset; counts and unique sequence constraints must
prove both contiguous intervals. The live encrypted native binding
must stay within the current event watermark.

The original checkpoint is independently verified from its exact root
scope, not from successor rows; prior command and event content is
authenticated using the original root while the successor may have new
scoped messages. The ordinary single-segment, pre-import and
initialization guards remain distinct and reject mixed/new activity
where appropriate. No old command or permission is redispatched; no
retained native bytes are visited. The short transfer/ACK deadline is
not reopened. Current source, grant and retention remain mandatory
on every use. This qualification does not itself permit an owner
replay, model request, command, event write or permission; each such
operation needs its own exact authenticated scope and row checks.

### Private activated message and text journal

The distinct activated message journal continues the successor's exact
session-global command and event offsets. It requires the operation's
owner or runtime guard and an independent current activation/source
guard inside the same transaction. Ordinary single-segment callers
still cannot admit activity; resumed initial prompt submission is
explicitly forbidden. New messages are admitted exactly once, claimed
at most once, and reconciled only against the exact observed native
identity and text. Old command IDs cannot be reissued or delivered as
successor commands. Duplicate same-scope completed-text receipts are
idempotent; an imported predecessor assistant source ID is explicitly
rejected rather than appended again.

The separate private broker runtime helper freshly reauthorizes
the exact mTLS leaf, bearer, source and activation before and after each
operation. It exposes runtime-only message claim/check/ack and
completed-text operations, not owner submission. No listener mounts
it; owner authorization, replay, permissions, native anchor/finish and
model access require separate qualified integration.

### Private activated owner message and global replay

The separate owner path validates the signed management identity and
current login against the exact successor grant and prompt-free restored
input. It never uses the workload bearer as owner authority. Fresh
repository/source checks precede and follow each owner operation,
with owner, exact live activation and both segment ranges qualified
again inside the locked journal transaction. The original acknowledged
initial prompt remains exclusively in the predecessor.

Owner replay opens each encrypted event only with its exact original
root or successor scope and returns bounded contiguous session-global
IDs, so a reconnect at the predecessor watermark reads only newer
successor output. It does not disclose prompts, native IDs or credentials.
A revoked login, source, grant, invalid segment or foreign scope
returns no replay. This current-live replay does not yet enable
terminal history, permissions, native anchor/finish or model admission.
The distinct private message/status/replay management handler is not
mounted by the installed management service.

### Private activated native continuation and settled Finish

The separately authenticated current workload can read its existing
imported native binding, not create, bind or initialize another one.
A resumed message/event operation can additionally require the exact
bound runtime and imported nonempty anchor. Later native advance
requires the existing revision, exact old anchor, ordered authenticated
successor event receipts and independent settled source observation.
Root event receipts cannot be substituted; exact repeated advance is
idempotent. The native binding's immutable identity and retention
remain unchanged.

The old positive suspend freeze remains intact. Only the exact
activated successor's verified predecessor reservation is permitted
as history; a new/foreign reservation still denies current activity.
After qualifying a new settled anchor, the existing explicit owner
Finish protocol can create and accept a new exact successor finish
receipt, under its current management and workload proofs. No prompt
is accepted after Finish wins. A resumed idle-at-origin session
without any new native advance still requires a separate positive
idle qualification before it can Finish; no synthetic advance is
invented. The private management Finish and runtime anchor helpers
remain unmounted, and no real workload stop or collector is authorized
by these local tests.

### Private activated read permission decisions

The activated journal can qualify a genuinely new current pending read
request and admit an explicit owner once/reject decision into its same
global command sequence. The exact predecessor scope is consulted for
native permission source deduplication: imported historical permission
IDs, old opaque request IDs and old decisions cannot be reopened.
Ordinary source and current authorization, resource validation, exact
current claim/observation, idempotency and expiry checks remain
mandatory. These local primitives do not yet install a management or
runtime permission handler, grant model access, or bypass sandbox policy.

Private resumed owner permission routes now use the same signed current
management identity, live successor and source checks as owner messages.
Workload register/claim/receipt operations remain separate and native
binding scoped. Canaries are assembled only from the actual current and
retained runtime pins and the freshly reauthorized source token, not
from the request; they are cleared after the operation. Previous
permission IDs and the deterministic successor initial-message ID
cannot be reused. No installed management or runtime service selects
the resumed handler yet.

An imported idle origin may be positively re-observed before any new
successor activity. The distinct origin-idle witness checks current
native identity, original anchor and exact immutable sequence origins,
an empty successor activity state, and the durable activation proof.
It records a new signed idle-observation revision without changing the
anchor or any event/command watermark; only the exact retry is
idempotent. This is not a fabricated assistant message or a synthetic
anchor advance. The ordinary creation and pre-import paths remain
closed, and once new activity begins this origin-only operation fails.
The private bridge observer must independently establish native idle
before submitting the witness. This allows Finish readiness at the
restored origin without requiring the owner to send another message.

### Restored workload command protocol (private, not installed)

The restored listener accepts a bounded authenticated checkpoint transfer and
one exact import receipt. A separate activation operation consumes that
receipt, durably initializes and records the successor activation proof, and
returns only the bound native identity, anchor and inherited command origin.
An ambiguous activation response is not retryable by the bridge. All subsequent
native reads, origin-idle confirmation, message/permission delivery and
acknowledgment, completed text and Finish operations require the current
activated lineage, exact workload mTLS binding and current source authorization.
The broker checks claimed-command validity again after external reauthorization
and before returning plaintext or a positive action check. The listener
cannot create or bind another native session, deliver the original prompt,
suspend again, or serve ordinary inference. The actual restricted PostgreSQL
and mTLS fixture verifies the typed protocol without enabling installed
restore dispatch or executing a real model.

### Restored model admission and discovery (private, not installed)

The restored runtime exposes only the frozen model alias for discovery
without reading the model provider secret, calling the gateway, or creating
usage attempts. The phase is selected from durable successor history and
activation evidence, never by falling back after an authorization failure.
A real chat request requires a positively activated, current native binding
and an authenticated, newly claimed or acknowledged owner message in the
successor segment. Queued or historical commands, corrupted command
ciphertext, expired unacknowledged claims, and settled Finish for that command
cannot authorize spending. Successor scope, exact frozen model generation
and owner-command identity are rechecked throughout the bounded streaming
attempt. Source revocation cancels delivery and the gateway request; model
credentials and historic/current runtime canaries are not returned. Usage
attribution remains scoped to the new execution and original owner/team.
The disposable restricted PostgreSQL fixture uses actual mTLS, a synthetic
gateway and real streamed responses without provider credentials or enabling
installed restored execution.

### Restored native bridge startup (private, not installed)

The distinct bridge startup now uses the typed transfer, actual native import
and independent re-export, one-shot activation receipt and freshly observed
successful idle with no pending permissions, then confirms the exact origin
without advancing its history. No ordinary create, initial prompt or second
suspension path is reachable. Owner replay is available after activation;
new owner messages and workload activity cannot race the origin witness.
The actual pinned OpenCode loopback contract test starts a new native HOME,
imports the previously edited workspace history, uses the typed claim for
one new synthetic follow-up, and verifies that the old edit is not repeated
and only the new message is reconciled. This exercises the actual native
binary against disposable control fixtures, not a deployed worker.

### Separate restored process assembly (private, not installed)

The reserved restored agent starts fresh from the exact digest-bound resume
input and exposes the fixed local readiness gate. Its local stop gate only
accepts Finish, not a second suspend. The reserved restored bridge consumes
the same input digest, uses the fixed agent-side directory without mounting
or inspecting the workspace itself, and performs the import/activation
before entering the existing typed command loop. The ordinary process path
still admits the initial prompt; the restored path never invokes it. No
installed executable or Kubernetes dispatcher selects the new entrypoints.

### Disposable restore fixture budget

The instrumented race test executes many independent negative and positive
authorization calls within one synthetic successor grant. An isolated run
verified the old two-minute fixture grant expired at native-anchor advance
(2 ms past expiry), after a successful streamed follow-up. The fixture
allocates a valid four-minute grant within the unchanged production maximum
and a six-minute synthetic lease for that end-to-end sequence. The actual
expired-lease denial is independently asserted through the real mTLS
listener. Production capability, command/transfer expiry and source
reauthorization deadlines are unchanged.

### Reserved restored Pod and Secret projection (not installed)

A distinct restored workload plan is constructed only from the canonical
resume input whose exact digest, frozen manifest, model and image match
the private installation policy. Its identity additionally includes the
specific successor execution/fence, checkpoint, positively restored source
binding, input kind and full rendered Pod. The agent and bridge have fixed
separate restored entrypoint names. The bridge only gains a read-only
projection of the same single `input.json` key, never a PVC or scratch
mount; the untrusted agent still has no bridge certificate or bearer.
Container identities, restricted runtime, resource limits and the five
volumes remain unchanged. The ordinary admission policy does not allow
this Pod shape.

The reserved restored provider separately qualifies the canonical input
and exact binding before installing credentials and again on read-only
recovery and cleanup. Ordinary interactive and one-shot credential
entrypoints cannot install its Secret. No installed scheduler selects
this provider, no existing admission policy accepts it, and this section
does not authorize a live restored workload.

### Reserved restored executables (not dispatched)

The separate restored agent and bridge commands independently read and
validate the same exact, bounded canonical resume projection. The bridge
uses its own read-only workload certificate and interactive capability;
agent output is only the fixed Finish marker, never native history.
Their image build includes both ordinary and restored commands so future
resumable sessions can retain their frozen agent image. Existing image
entrypoints and ordinary worker/admission behavior are unchanged. The new
commands are reachable only with a future exact restored plan, guarded
issuer, runtime listener and matching admission policy; no current
scheduler is authorized to select them.

### Reserved restored-capable admission (not installed)

A separate private admission constructor allows ordinary interactive and
restored Pod shapes only with the same pinned images, dedicated namespace,
runtime, isolation and exact authorized principal. The immutable
`workspace-resume-v1` input-kind annotation selects both restored commands
and the additional single read-only bridge input mount. Missing/unknown
kind, mixed commands, extra or writable mounts, and ordinary admission of
a restored Pod are denied. Update/Secret policies and ordinary installation
construction are unchanged. No current installer selects this reserved
admission constructor; it cannot by itself authorize a restored workload.

### Reserved restored credential journal (not installed)

The distinct worker request reconstructs the exact immutable previously
pinned resume input and only records its one-time credential intent. The
private signer must independently supply a current locked retained-source
authorization callback, and the same exact historical model generation,
connection and approval must still be authorized. Leaf and grant commit
atomically, and the post-issuance check again requires the restored source
and model pins before first delivery. Ordinary interactive issuance cannot
authorize the successor. This journal primitive requires a separate broker
issuer that independently proves the current upstream source both before
and after issuance; no installed endpoint or scheduler selects it yet.

The separate typed controller input client uses the fixed private restored
input route, verifies the returned canonical digest and exact requested
execution/session/fence, and never falls back to the ordinary prompt input
route. This is a private client primitive, not an installed scheduler or
credential issuer.

### Reserved restored issuer source proof (not installed)

Before issuance and after the exact immutable grant is recorded but not
yet projected, distinct trusted controller qualification verifies the
complete retained native checkpoint and current upstream source. The
positive active successor's precise Pod, phase and external receipt
must agree with the restored input and independent issuance intent.
Pre-issuance qualification denies an already-issued grant; first
delivery qualification binds the precise issued generation and denies
any Secret projection, transport/import proof or successor activity.
Neither qualifier admits a runtime operation or returns native history.
The ordinary live-runtime path does not automatically select either mode.
The separate broker issuer and controller route still must invoke these
proofs around actual signing and delivery.

### Reserved restored signing endpoint (not mounted)

The dedicated controller-only restored issuer route verifies the pinned
controller leaf and fixed CSR request, then the current restored source
and active exact Pod before signing. It rechecks the full locked source
and retained model pin inside the restored grant transaction, and freshly
qualifies the exact issued-but-not-projected generation and source before
delivering private credential material. Lost or denied results do not
reauthorize issuance. The separate typed client validates the canonical
restored input and its frozen policy before requesting the fixed route.
The ordinary issuer retains the initial-execution journal path. This
endpoint is not part of any installed control listener.

### Immutable restored Pod provenance (managed schema revision 27)

The private control commits a canonical, nonsecret restore binding and exact
input digest in `workspace_resume_plan_pins` atomically with the existing
input pin. The restricted coordinator has SELECT only, while private control
has SELECT and INSERT only. Browser/API, preview worker, and PUBLIC have no
access. No original prompt, native export, model key, source token, or raw
workspace is stored there. A legacy migration creates an empty table and
never invents a restored plan.

Cleanup can read the original binding after source revocation or worker
takeover; exact stored launch fence, completed stage digests, scope, immutable
input pin and Pod plan digest must still match. This does not reauthorize a
new launch, issue or restore: the live path continues to require independently
qualified current source and keyed predecessor proof. This revision does not
enable restored worker dispatch.

### Private atomic resume admission (managed schema revision 28)

The already prepared, exact pending successor can be queued by the restricted
control only after reopening the retained native and workspace checkpoints and
rechecking current membership, frozen environment, model and upstream source.
The managed function repeats the narrow preparation checks under the policy lock,
then atomically records one immutable nonsecret admission and transitions the
successor and logical session to queued. It reserves no capacity, creates no
lease and delivers no runtime credential. The controller cannot insert, change
or delete admission records directly; the coordinator has read-only access.
Preview and management API roles cannot read the record or execute the function.
A duplicate or conflicting admission cannot create another successor, even if a
response is lost. The caller must observe the logical session's status after an
ambiguous response. Ordinary schedulers still refuse a successor; a separate
verified restore-capable scheduler and current quota/policy checks are required.

Resume admission shares the ordinary user, team and member queue and per-minute
submission-rate ceilings. The exact frozen runner allocation must remain
permitted; a failed check leaves the prepared successor unqueued. Accepted
resumes count at their admission timestamp even if subsequently cancelled, and
ordinary submissions see that same rate history. No private journal is exposed
to the management API merely to compute counts.

The disposable restore-enabled worker now recognizes a queued successor only
with the exact immutable admission, historical suspended execution/terminal
lease, reclaimed workspace and matching stopped checkpoint receipt. It rechecks
access epoch, expiry, frozen environment and size under the normal fair
scheduler lock, and reserves capacity through the same transaction as a new
workspace. A resumed task enters the fairness order at its new admission time;
ordinary installations still cannot claim it. Invalid or expired provenance
leaves a visible queue block and no lease or workload. This does not enable
resume in an ordinary public deployment.

The explicitly restorable private management listener accepts signed typed
Suspend and Resume operations for the current authorized owner only. Suspend
acknowledges the existing frozen quiet capture request without claiming that
the workload stopped. Resume reopens the retained candidates once and commits
reserve, prepare, current quota checks and queue admission in one transaction.
It returns only the new execution ID and queued acknowledgement, not checkpoint
identifiers, plaintext, source credentials or a live grant. A failed quota or
source check creates no partial intent. The ordinary owner listener does not
implement these operations. The browser-facing routes remain separately gated.

Pre-admission policy blocks return only fixed, typed owner-visible explanations
for queue depth, submission rate, disabled policy or a changed frozen runner
size. The private control emits these only after the actual retained owner,
source, model and checkpoint qualification succeeds. The API rechecks the
current login and scoped target before forwarding even these bounded errors;
foreign/revoked/expired evidence is generically denied. Raw provider/error
text is never displayed. No rejected admission silently changes the frozen
environment or consumes new capacity.

Cancelling a suspended session is an explicit terminal logical action. Under
its normal owner/policy lock it verifies the stopped lease, final reclaimed
allocation and settled usage receipt without reading private journal material.
The old execution remains suspended and its compute receipt unchanged; no new
charge is recorded. An independently prepared but never admitted successor is
marked `resume_abandoned` and is not rate-charged. Any overlap or missing
positive cleanup evidence blocks cancellation. Retained history remains subject
to current access and normal retention, but the cancelled session cannot resume.
