# OpenCode environment manifests

The environment compiler is the first part of issue #20. It is not yet attached to
profile editing, session submission or runtime execution.

## Inputs and precedence

The platform policy pins the runner image by digest and OpenCode CLI version. It
lists permitted logical model aliases and content-addressed asset approvals.
Teams may narrow that catalog and set defaults. Approved, immutable user and
repository revisions provide preferences; a repository revision also identifies
the exact commit. Effective preferences resolve in this order:

1. Platform defaults.
2. Team defaults.
3. User revision.
4. Approved repository revision.

An omitted preference inherits the previous value. An explicit empty asset list
clears the inherited list. Each list replaces the earlier selection rather than
merging unknown executable assets. The final model and every selected asset must
still be permitted by platform and team policy and must not be revoked. Policy
cannot be broadened by a preference.

The compiler accepts only typed preferences: logical model alias, build/plan
agent, snapshots, bounded tool output, and ordered asset references. Instructions
and skills use SHA-256 content digests. Plugins require an exact npm package
version and SHA-512 integrity; MCPs identify approved logical broker bindings and
credential names. An approval does not grant network access. No URLs, commands,
arbitrary provider settings, inline keys, headers or secret values are imported.

A resolution contains the effective manifest, its SHA-256 digest, and the scope,
ID, revision, commit (when applicable) and canonical digest of each source. A
separate resolution digest covers both effective content and provenance.
Unchanged preferences produce reproducible content; changing a source revision
changes the provenance digest even if content stays the same. Next, session
submission must persist this snapshot atomically and revalidate current policy
before launch.

## Checkout preflight and non-executing preview

The trusted provisioner must own a fresh checkout with no concurrent writer during
preflight. The scan rejects unexpected OpenCode/Claude compatibility discovery
roots (including ancestor and nested directories), unapproved instruction files,
stale instruction digests, and escaping, directory or discovery-path symlinks.
Only explicitly approved, bounded regular instruction files are recognized.
This is intentionally conservative and may reject repositories with existing
OpenCode project configuration until their assets can be reviewed and
materialized separately. It is not a general source-code security scanner.

The preview renders only non-executable settings against the pinned CLI. It
disables updates, sharing, provider use and integration use. It never loads an
approved plugin, skill, instruction, MCP or actual model. The real provisioner
must use a fresh, controlled HOME/config environment, disable implicit project
discovery, verify and materialize immutable content outside writable checkout
paths, and enforce the broker/egress policy. Neither the compiler nor the
preflight alone establishes a runnable or secure environment.

See [verification](verification.md) for the actual CLI fixture. Shared real agent
execution remains disabled.
