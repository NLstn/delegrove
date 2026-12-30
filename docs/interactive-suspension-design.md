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
The primitive can be used inside a guarded transaction, but it does not
reserve a quiet checkpoint or prove stop/reclaim. No runtime database
role is granted this inactive table, even the private control role, and
startup rejects accidental broad grants. A future lifecycle must add
explicit narrowly scoped grants, current authorization and bounded
purging before using it. No API is exposed.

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
