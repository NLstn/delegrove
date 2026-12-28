# Reviewable patch artifacts (initial collector)

Issue #25 starts with a Linux-only, bounded collector. It is not wired to the
worker or API yet. In particular it does not fetch private repositories, grant
access, publish patches upstream, or provide an artifact download service.

## Trusted boundaries

1. A future trusted materializer must independently authorize the selected
   user's repository access and installation scope, resolve the exact commit
   and its Git tree, and provide a clean, immutable base snapshot. The user
   agent never supplies those identities. No reusable Git credential should
   enter the runner.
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

## Tests

The disposable test builds a real Git base commit, includes nested text,
binary, executable-mode, added and deleted files, and constructs the patch
without reading the result's deliberately untrusted `.git/config`. It applies
the patch to the original verified base using `git apply --index`, proves the
exact resulting Git tree, checks unchanged/wrong-base/oversized cases, and
rejects symlinks, hardlinks, unsafe filenames, nested Git data and a known
credential canary. No external repository or real credential is used.
