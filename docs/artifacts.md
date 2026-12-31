# Repository staging and reviewable patch artifacts

Issue #25 now has Linux-only, bounded GitHub source staging, patch
construction and authenticated encrypted result-storage primitives. These
are not wired to the production worker or public API. Current tests use
synthetic repositories and loopback TLS, not actual user credentials or
private GitHub repositories. The GitHub vault resolver and private workspace stage/collector mTLS handlers
now exist; production enrollment, deployment and the integrated runner
coordinator remain required before production use.

## Trusted boundaries

1. A trusted materializer independently checks the selected user's repository
   access and installation scope, resolves and verifies the pinned commit/tree,
   and provides a clean base snapshot. The agent never supplies these identities
   and does not receive reusable Git credentials. See the GitHub staging
   contract below.
2. A trusted coordinator must prove termination of the exact sandbox attempt
   and fence every writer before it collects the result. `Capture` is not a
   live-filesystem locking mechanism. It opens a confined Linux root, refuses
   symlinks, hardlinks, nested Git metadata/submodules, nonregular files and
   unsafe paths, and reads directory entries in bounded batches. Root `.git`
   metadata is ignored without opening it.
3. `BuildPatch` constructs a fresh temporary Git object database and index
   using only the captured bytes and executable modes. It checks the computed
   base tree against the verified tree, and produces a bounded binary-capable
   Git patch, base commit/tree, result tree and sorted changed-file inventory.
   No repository configuration, index, hooks, external diff, text conversion,
   remote or shell command from the workspace is consulted. It deliberately
   does not trust an agent-created commit.
4. Known credential canaries in paths, either file snapshot or the resulting
   patch fail the export; the collector does not silently rewrite patch bytes
   or claim that arbitrary unknown secrets can be reliably detected. The separate result service below adds redacted logs, encrypted
   storage, owner-only retrieval, retention and current access checks.

The initial defaults are 4,096 files, 8 MiB per file, 64 MiB total snapshot,
8 MiB maximum patch; an operator may set bounded limits. Unsupported symlink
and submodule repositories fail closed. Empty directories are not Git tree
entries. The initial implementation is SHA-1 Git tree based, consistent with
GitHub's ordinary repository format; other object formats are not accepted.

## GitHub staging contract (bounded initial adapter)

The `GitHubMaterializer` uses the official GitHub REST API with an app **user
access token**, not an installation-only token. GitHub documents user token
permissions as the intersection of app installation and authenticated user
permissions ([user access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app),
[installation repositories](https://docs.github.com/en/rest/apps/installations)).
The operator-owned binding includes numeric user, app, installation, owner and
repository IDs, the approved repository name and branch, and the task's pinned
commit. Check `/user`, the user's installations and its accessible repositories,
including an unsuspended installation with read-only Contents/Metadata and
repository pull permission. Recheck name/ID/owner against the repository endpoint.

A known commit SHA by itself does not prove it belongs to the authorized
repository's history. Require that it is the current approved branch tip or an
ancestor, verified by the GitHub compare result. A force-push that removes the
commit from the approved history denies staging. No arbitrary host, path,
provider response link, redirect, remote operation, or fallback credential is
allowed; all requests are narrowly constructed GETs with bounded bodies and
no ambient proxy. Rate limits are surfaced without automatic retry.

Resolve the exact commit/tree, validate the non-truncated recursive tree, and
independently hash the listing to prove every blob ID belongs to that tree
*before* requesting any blobs. Download unique blobs by verified SHA, validate
length, SHA-1 Git object ID, canonical paths/modes and known credential canaries,
then recompute the full tree from the actual received bytes. SHA-1 is used only
for Git object identity; authorization comes from the independently checked
GitHub token and policy binding. Unsupported gitlinks/submodules, symlinks, LFS
pointers, unsafe paths and truncated listings fail closed. No archive extraction,
checkout filters, hooks or `.git` metadata enter the workspace. Write a new
private directory through a confined root, recapture its actual bytes and modes,
and confirm the exact tree again. Recheck live user/installation/branch/commit
access before returning the directory; revocation discards the staged copy.
The coordinator must repeat authorization before dispatch and artifact retrieval.

This REST-first adapter intentionally caps unique blob requests at 512, with
four concurrent reads, bounded total workspace bytes and a two-minute operation
budget. Identical blob content is downloaded once. Large monorepos will need a
separately reviewed, disk/network-bounded shallow Git pack materializer; do not
silently expand the REST budget or bypass GitHub rate limits. Explicitly approve
any future additional GitHub Enterprise origins instead of accepting arbitrary
repository URLs.

## Tests

The disposable test builds a real Git base commit, includes nested text,
binary, executable-mode, added and deleted files, and constructs the patch
without reading the result's deliberately untrusted `.git/config`. It applies
the patch to the original verified base using `git apply --index`, proves the
exact resulting Git tree, checks unchanged/wrong-base/oversized cases, and
rejects symlinks, hardlinks, unsafe filenames, nested Git data and a known
credential canary. No external repository or real credential is used.

The loopback GitHub fixture constructs real disposable Git commits and verifies
historic authorized branch ancestry, distinct user/app/repository scopes,
permission drift, disabled/suspended installation, redirects, externally supplied
links, tree and blob integrity, duplicate-content fetches, bounded sizes and
known credential canaries. It stages the exact original commit rather than the
new tip and proves a patch from the staged result applies to that original Git
base. A token revoked after blob reads causes removal of the local stage. These
are synthetic official-protocol tests, not a claim that a real GitHub App has
been installed or authenticated.

## Encrypted result storage and retrieval

The trusted `ResultStore` is a private database-backed primitive and a
separate HTTP handler, not an OData entity. The OIDC API mounts the read
handler only when explicitly configured with the operator's protected result
keyring and the existing broker credential resolver. Otherwise the route
returns no artifact. The synthetic preview does not mount these secrets
or enable shared workspace admission.
It will not accept a token, owner identity, repository URL, key, storage path
or receipt from a browser or from an agent pod.

The storage path validates a current owner/team membership, immutable pinned
session/repository, terminal execution, matching lease/fence and durable
sandbox termination/cleanup evidence. The coordinator must capture the
immutable stopped snapshot before destroying the filesystem and pass only
trusted snapshots and bounded output to this service. The exit code comes
from the actual terminal container receipt, not agent-authored text.
Cancelled or unproven attempts cannot publish a result. The terminal receipt
identity is authenticated inside the encrypted result.

- The database holds only indexed ownership/execution/session IDs, expiry,
  key ID and authenticated ciphertext. The ciphertext contains base SHA,
  changed-file inventory, patch bytes, sanitized output, exit code and
  the exact repository and terminal proof. Worker grants do not permit
  reads or writes on this table.
- AES-256-GCM uses random nonces and authenticates all plaintext index fields
  as associated data. A trusted operator supplies a separate active data key
  and a bounded ring of previous keys. They are never provided to a runner or
  stored with the result rows. Rotation writes new results with the active key;
  retained older keys can decrypt previous results. Removing a key denies
  decryption of its old artifacts. A production key provisioning/rotation
  process is still required (for example via existing vault infrastructure).
- Known raw credential canaries and common encodings cause patch export to
  fail rather than corrupting a patch by editing it. Conservative token
  patterns also deny changed files containing likely reusable credentials,
  including binary changes. Bounded diagnostic output is normalized to
  inert UTF-8, known tokens and common encodings are redacted; suspected
  residual credentials/private keys cause the log to be withheld. No scanner
  can establish that arbitrary unknown or transformed secrets are absent.
  Reusable credentials must remain outside the agent sandbox.
- Defaults: seven days from the execution's terminal timestamp (not the
  time of a retry), at most 100 retained artifacts and 128 MiB of ciphertext
  per owner across teams; 1 MiB of diagnostic output and changed-path inventory, bounded patch/snapshot
  limits above, and one immutable result per execution. Operator configuration
  can lower or raise these within documented code bounds. Read checks expire
  the result even before maintenance deletes the row. The trusted purge
  removes at most 100 expired rows per pass; recurring maintenance and backup
  retention must be configured with the production service. This does not
  promise physical erasure from old database backups.

For every metadata or patch request the service checks the requesting owner
and current team role (including for administrators), exact completion proof,
expiry and current approved credential generation. It reads a usable user
token through the trusted resolver, never the old token from a saved result,
and revalidates the live GitHub user/installation/repository/approved branch
and base tree. It rechecks local authorization immediately before and after
each upstream authorization GET and again before returning content. Local
membership removal, disconnection, suspended or removed GitHub installation,
repository access removal or removal of the pinned commit from approved
history all deny retrieval. A freshly authorized replacement credential can
retrieve the prior result if still authorized. The token is not stored in
the artifact. No GitHub writes or installation-only fallback credentials.

The authenticated handler supports `GET /artifacts/{executionId}` for JSON
metadata and `GET /artifacts/{executionId}/patch` for the binary-safe exact
Git patch attachment. Both independently recheck access and send private,
no-store responses. The patch is not embedded in JSON; downloads do not use
runner-provided filenames or reusable presigned URLs. No generic listing or
write route is provided. The standard OIDC/team middleware must wrap the
handler. A production user interface is deferred until the coordinator and
credential resolver are integrated.

The synthetic integration tests exercise the exact HTTP handler over loopback
and apply the **downloaded** patch to a real pinned disposable Git commit,
verifying the exact result tree and terminal exit code. They test two users,
two teams, platform/team admins without cross-owner access, no upstream reads
on unauthorized requests, live GitHub and local mid-request revocation, key
rotation and tamper denial, expiry and purge, concurrent immutable saves,
cross-team storage quota and known token redaction. Tests run on SQLite and
PostgreSQL 17 in CI; no production credential, private repository, real
user data, push or PR operation is exercised.

## Bounded snapshot handoff between trusted services

Source staging and stopped-workspace capture run in different trusted
components from the agent. The initial transfer codec is a deterministic,
uncompressed, versioned stream of sorted canonical file paths, executable
bits, lengths and file bytes. It has no archive extraction, symlink,
ownership, timestamp, Git configuration, working directory or command
metadata. It permits at most the approved file and byte limits, including a
4 MiB total path inventory cap, and denies unsafe/duplicate/non-canonical
paths, unknown modes, excessive lengths, trailing data and known credential
canaries/common encodings before filesystem materialization. Context and
transport deadlines must bound the caller's reader/writer.

The trusted producer independently verifies the Git tree and computes a
SHA-256 digest of the *entire* exact wire stream plus counts and total
content bytes. The coordinator must authenticate that proof and bind it
to the exact authorized owner/team/session, execution lease and workspace;
a proof supplied by an untrusted process is not an authorization or fenced
termination receipt. The receiver checks the full digest and independently
recomputes the Git tree, then writes only to a new confined private directory
and recaptures/re-encodes the actual files and modes before returning it.
Failure never returns a workspace path; the coordinator remains responsible
for durable cleanup. Git object SHA-1 is not a substitute for an authenticated
integrity receipt. No arbitrary compression or untrusted extraction is used.

The disposable tests transfer a real pinned Git tree over loopback HTTP,
including nested files, Unicode paths, binary data and executable bits;
modify the fresh workspace, transfer the result and apply a generated patch
to the original commit to prove its exact resulting tree. Malformed paths,
frames, wrong sizes and digests, encoded canaries and cancellation are
rejected. This codec is not itself a transport endpoint or scheduler: the
authenticated workload transfer, source-token resolver, stopped-writer proof
and workspace volume lifecycle must be wired by the trusted coordinator.

## Trusted pre-launch staging and source handoff receipt

The connection broker now implements the artifact service's
`RepositoryCredentials` contract using the native, operator-approved
GitHub App source connection described in [connections.md](connections.md).
The source-only credential is separate from the task environment's MCP or
model credentials; never pass it to the agent. The trusted staging method
derives the repo URL, pinned commit and owner/team from the current session,
not from caller-provided source arguments. It requires the exact current
starting worker lease, holder, fence and installation binding, current
team membership and approved frozen environment, running session/execution
with no external workload create/activation intent, and bounded size within
the session scratch limit. It chooses the unique approved repository
mapping and rechecks the same local authorization before/after vault access,
each native GitHub GET (including concurrent bounded blob reads), and before
returning the verified source. A local policy or credential change, source
access denial, lease loss or cancellation aborts the operation.

A private `SourceStageReceipt` records only owner/team/session/execution,
launch fence/holder, connection generation/revision/policy, source
repository IDs, frozen environment digests, pinned commit and authenticated
wire/tree/count proof. No source bytes, local path, PAT, provider metadata
or credential are persisted in the receipt. Each execution has at most four
stage reservations across worker takeovers; the current stage has a bounded
two-minute reservation, constrained by the execution deadline. Duplicate
live reservations and duplicate completed same-fence handoffs are denied;
a failed or expired reservation can be recovered without restoring its spent
attempt. An old stage ID cannot invalidate a newer fence/reservation.
The worker DB role cannot read or modify these private receipts.

The trusted handoff takes the same live pre-launch claim and staged object,
not a repository selector or raw token. It separately verifies current
GitHub access, exact tree and branch ancestry, recaptures the actual staged
directory to reproduce the original SHA-256 wire proof, and rechecks local
authorization around actual streaming writes and again at completion. Small frames are
coalesced into bounded (64 KiB) writes before the guarded transport, avoiding
three redundant policy-lock round trips per tiny file. The 131-unique-file
disposable PostgreSQL/TLS fixture checks the bounded stage/handoff and
deduplicated blob retrieval; these local timings are not a benchmark of
production GitHub latency. It transitions
the exact receipt to handed-off only after the stream and final local/upstream
checks succeed. In-flight bytes cannot be recalled after revocation, so
the trusted receiver must discard failed transfers and must not mount/use
the workspace until it has the authenticated matching final proof and
independently verified actual materialized bytes. A sender's handoff
receipt alone is not proof of receiver materialization. Discard the private
staging directory after handoff or abort; crash recovery must durably clean
unreferenced staging directories and reauthorize before restaging. This
receipt is not a storage-lifecycle or workload-launch receipt.

The trusted result boundary accepts only a staged object with a matching
durable handed-off source receipt and the same original external workload
launch fence. A recovery holder may advance the worker fence after launch,
but cannot relabel a different source. It then delegates to the encrypted
result store, which independently validates terminal and cleanup evidence,
current membership/credential/repository access and stopped snapshot bounds.
The production coordinator must capture a genuinely immutable stopped
workspace; the source receipt is not a writer-stop proof.

The tests exercise actual OData session admission, scoped fixture vault
connections, native TLS GitHub user/installation/repository/branch reads,
bounded source staging and transfer, fenced terminal receipt, exact Git
patch and encrypted historical artifact retrieval. They reject wrong
identity/app/repository, active write permissions, stale claims, cross-team
credential/result access, unsupported pins, policy revocation during tree
reads, credential rotation before transfer, duplicate handoff, old
reservation cleanup and modified proof/launch fence. All external evidence
and terminal workspaces are disposable synthetic fixtures; the real
GitHub OAuth exchange and production shared workload dispatch are not yet
wired. The isolated hosted tests now exercise the authenticated source/receiver
handoff, staged OpenCode edit, stopped workspace/PVC reclamation, complete
artifact authorization and revocation with synthetic credentials; they do not
establish production readiness.

For the future PVC collector, open the trusted mounted volume root, not an
agent-supplied path, and pass that descriptor to `CaptureWorkspace`. It
confines reads to the fixed, non-symlink `source` child and checks the
directory identity before and after capture. A stopped agent may replace
its workspace directory with a symlink; opening that path as a fresh root
would defeat confinement. The lower-level `Capture` also rejects a final
root symlink but is for control-plane-owned paths. Neither helper establishes
that a mount is correct, read-only or that the previous writer has stopped;
the durable coordinator must prove those conditions independently.


## Private workspace collection

The collector POST is separate from public HTTP and inference. A pinned
phase certificate and exact active collector journal grant are required.
The request has no user-selected repository, execution ID, credentials,
patch, or storage destination. The source receipt binds the original
stage, GitHub user/App/installation/repository, credential generation,
environment and canonical framed bytes. The trusted collector reloads
the same pinned source with current repository permission, rechecks
local authorization around every GitHub request, and independently
decodes the uploaded tree and proof.

The collector framing includes bounded output bytes and their independently
verified digest before the unchanged snapshot frames. The agent wrapper
keeps its sanitized tool/test output in a fixed private file outside the
source tree, not the Git patch or Kubernetes logs. Treat it as untrusted
text; the broker re-sanitizes against its current credential canaries,
strips controls and withholds recognizable tokens. Exact replay includes
the output digest; a different output with the same tree is rejected.

The encrypted candidate uses the existing result keyring, owner-wide
storage quota and retention anchored to the agent's positive terminal
timestamp. Its authenticated payload includes the stage ID, collector
proof and original launch fence. An exact replay leaves the original
ciphertext unchanged; a different proof is rejected. The journal stores
the digest of the authenticated envelope and ciphertext only after
collector terminal status and absence. The final transaction rechecks
the candidate before success. Cancellation/failure deletes the candidate
and never exposes a patch; expiration and current repository/user access
are enforced on every read. No upstream GitHub write is performed.
The existing legacy result path is unchanged.

This is exercised with synthetic repository bytes, actual loopback
mutual TLS, deterministic Git patch construction and durable journal
transitions. The disposable hosted combined Kubernetes/CSI/OpenCode run and actual
private worker process are verified: the pinned CLI edits synthetic source,
returns an owner-only exact patch, revokes scoped grants and reclaims the
volume. See #93. Production public dispatch remains gated; the result UI is explicitly opt-in.

### Owner-facing retained result downloads

In the trusted OIDC API service, set `ARTIFACT_RESULT_KEYRING_FILE` only when
the operator has provisioned the credential broker and the same result keyring
used by the private control service. Mount that keyring as a protected regular
file (0600 or 0400), readable by the trusted API process UID, with only the required active and retention-period keys.
Do not mount it into queue workers or execution Pods. Disposable deployments
use generated fixture keys only. This opt-in enables the authenticated artifact read routes; it does
not admit real execution. The API consults the existing broker's current GitHub
credential mapping, rechecks upstream repository access, local membership,
execution evidence and expiry for every metadata or patch request. No artifact
is returned solely because a session is complete. An owner sees retained
result details in the session UI on demand rather than repeatedly contacting
GitHub during status polling. The patch download repeats authorization and
uses a fixed binary attachment name.

### Deploy the optional result reader

The synthetic-preview Helm chart supports `results.enabled=true` with
`results.keyringSecretRef` naming a separate existing Secret containing
only `keyring.json` (the same independently provisioned data-key ring
used by the trusted collector; never paste keys into values or Git).
The API and approved credential broker must be enabled. An init
container copies the bounded keyring to an owner-only file in a memory
volume; only the API mounts that copy read-only. The database migration,
demo worker, and vault-token init container never receive the key.
Restart the API when rotating the Secret, retaining old authorized
decryption keys until their artifacts expire. Disable results for
migration-only installs. The reader fails startup on invalid or partial
configuration. This is still a synthetic preview chart, not permission
to enable real shared workspace dispatch.

### Experimental reviewed draft publication

The publication workflow is opt-in and separate from session execution.
It is intended for a disposable qualification installation, not production
deployment. The default preview and API do not enable it. Both publication
actors must be provisioned independently with the exact database grants
in `scripts/publication-grants.sql`, dedicated OpenBao **read-only**
connection-token access, the retained artifact keyring, and isolated
private TLS listeners. Neither the approver nor publisher should share
the browser API, runner, control, or migration database login. The worker
uses direct/session-affine PostgreSQL connections for advisory coordination;
transaction-pooling proxies are not supported for that worker.

Use distinct GitHub Apps for source reading and publishing, with exact
operator-approved owner/team/repository/user/branch mappings. See
[connections](connections.md). Only the publisher receives the independently
provisioned publication App signing key. Neither user access tokens nor
App keys are sent to the browser or execution Pod. The publisher requests
an installation token for only the approved repository and contents/PR
write plus metadata read. Grant only the required provider and network
access to the trusted publisher.

The private executable `workspace-publication` accepts a protected JSON
configuration file; use `--config /absolute/path --confirm-disposable
--check-config` for local validation without starting a listener or
provider operation. Run separately as `approver` (no App signing keys or
worker) and `publisher` (exact keys for approved publication Apps). Each
uses an explicit `WORKSPACE_PUBLICATION_DATABASE_URL`. Provision distinct
client issuers for the two private routes, separate from management,
controller, workload and transfer issuers. All key files must be owner-only.
The API's optional `OWNER_PUBLICATION_CONFIRM_DISPOSABLE=1`,
`OWNER_PUBLICATION_BINDING` and both `OWNER_PUBLICATION_APPROVER_*` and
`OWNER_PUBLICATION_STATUS_*` sets (`ORIGIN`, `CLIENT_CERT_FILE`,
`CLIENT_KEY_FILE`, `SERVER_CA_FILE`) require managed OIDC mode and a
configured retained reader. Do not mount publisher keys into the API.
These experimental executables are not yet provisioned by the preview
Helm chart.

The owner reviews a verified SHA-256 patch and exact source/target branch
proposal; large patches must be downloaded and reviewed in full. An
explicit draft-only confirmation records a five-minute bounded approval,
tied to the original browser login and artifact. The worker rechecks that
login, current repository rights, target base, exact
Git object manifest and durable one-use intents before writing. It creates
only the deterministic new branch and draft PR, never merges, force-pushes,
or writes to the target branch. A lost provider response is reconciled by
positive exact readback, not a second POST. Uncertain writes are shown as
uncertain. Logout, access revocation or expiry prevents further writes.
An expired or revoked unclaimed approval can be reviewed and approved again;
a claimed result cannot acquire another write approval.
An already recorded draft receipt is historical, not a guarantee of
current provider state. A long approval or large change may expire before
publication completes; the retained patch remains the fallback. The explicit read-only upstream inspection can confirm an exact already
recorded mutable intent under fresh source and write-user access, without
minting a token, changing the journal, or authorizing another write.
An unconfirmed inspection is not proof of absence. Continuing an expired
partially written operation requires a separate explicit reviewed renewal;
that renewal is not implemented yet.

Qualification uses synthetic TLS GitHub responses, actual read-only
KV2 TLS fixture, actual PostgreSQL role and journal checks, and Chromium
component tests. Two independently provisioned compiled private actors
were exercised through their real role-specific mTLS protocol and
asynchronous worker, including a lost draft reply. A compiled managed OIDC
API, using a seeded disposable browser login and an independent runtime
role without publication-table grants, completed review, approval and
status through those actors; wrong origin, foreign access and logout were
denied. A test-only build tag
allows loopback fixture providers and cannot fall back to the real host;
normal builds refuse alternate provider origin/CA variables. No production
credentials or real GitHub repository writes have been validated by this
workflow.
