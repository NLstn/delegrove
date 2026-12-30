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
