# Repository staging and reviewable patch artifacts

Issue #25 now has Linux-only, bounded GitHub source staging and patch
construction primitives. Neither is wired to the worker or public API. The
current tests use synthetic repositories and loopback TLS, not actual user
credentials or private GitHub repositories. The OAuth flow, encrypted credential
storage, execution authorization, artifact access and expiry remain required.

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
   or claim that arbitrary unknown secrets can be reliably detected. Redacted
   diagnostic logs, owner-only artifact retrieval, encryption, durable
   lifecycle/retention and revocation checks remain separately required.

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
