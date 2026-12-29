# OpenCode environment manifests

The environment compiler and immutable submission receipts implement the
configuration foundation of issue #20. A trusted operator can provision
revisions and users can edit their own preferences in OIDC mode. Shared
real workspace assignment remains disabled.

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
changes the provenance digest even if content stays the same. Session submission persists this snapshot atomically and the prelaunch
check revalidates current policy.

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

## Provisioning and submission

In OIDC mode, a trusted platform operator can apply a strict JSON bundle with:

```sh
server environment apply approved-bundle.json
```

Use the server's ordinary administrative database configuration. Bootstrap the
platform administrator and create the intended users and teams first. This
command is a local provisioner, not an API for browser users. The bundle may
contain a platform policy, team policies, personal profile revisions and
repository revisions in the same transaction. For example (replace the example
UUIDs and image digest with verified values):

```json
{
  "platform": {
    "id": "platform", "version": 1,
    "image": "registry.example.test/delegrove/runner@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "cli": "2.2.0", "allowedModels": ["small"], "assets": [],
    "defaults": {"model": "small"}
  },
  "teams": [{"teamId": "11111111-1111-4111-8111-111111111111", "version": 1}],
  "profiles": [{
    "profileId": "22222222-2222-4222-8222-222222222222",
    "ownerId": "33333333-3333-4333-8333-333333333333",
    "name": "Personal defaults", "version": 1,
    "preferences": {"defaultAgent": "plan"}
  }]
}
```

Personal profiles belong to one user and may be reused across their teams;
each selected team's policy still controls what is allowed. To add an approved
repository layer, provide a `repositories` entry containing `teamId`,
`repository` (HTTPS GitHub URL), `commit` (full Git object ID), `version` and
`preferences`. The repository layer is selected only when an OData session
submission provides that exact repository commit. Without a commit, the
session can be demonstrated but cannot pass the prelaunch environment check.
No repository is fetched by this command.

Revisions are append-only and monotonically increasing per scope. The same
current version can be replayed with exactly the same content. A conflicting
version, ownership reassignment, unknown scope or invalid approval rejects
the entire bundle. Once a platform catalog exists, every new shared session
requires an explicitly configured team policy. The legacy shared demo works
without a catalog, with no executable manifest. Existing local and shared demo
sessions are not silently upgraded or given new credentials.

The native OData session creation transaction snapshots the manifest and source
provenance alongside its execution and initial event. The session exposes
`EnvironmentDigest` (read-only) and an optional immutable `RepositoryCommit`;
the detailed receipt, revision payloads and logical credential names are private,
not OData entities and not granted to the demo worker. A future external
worker must recheck the exact frozen receipt and current membership, model,
runtime and asset approvals under the access-policy lock before launch.
Changed defaults do not rewrite accepted sessions; revoking or replacing an
approval blocks the affected snapshot. This is a prerequisite, not a fully
enabled execution path. The personal profile editor, credential broker and pinned source checkout
now have synthetic qualification; approved instruction and text-only skill content can be materialized through
an explicitly configured private control catalog. Executable plugin delivery
remains separate work.

## Personal profile editor

In shared OIDC mode, **Profiles** allows a member to create, clone, validate,
publish and roll back their own preferences. Team defaults are the starting
template; "inherit" preserves the current team's policy while an explicit
empty asset list clears inherited assets. Publishing or restoring creates a
new immutable revision and rechecks the selected team's live policy; stale
expected versions are rejected. Historical revisions stay private to their
owner, including from team administrators. Existing sessions retain their
frozen receipt. The selected profile can be previewed for a repository and
exact commit in the new-session form before submission.

Selective import takes place in the browser: only eligible model aliases,
supported agent/snapshot/output settings and explicit approved asset references
are selected. Raw JSON, authentication/credential files, URLs, local executable
configuration, provider settings, remote instructions and secret values are
never uploaded. A local Markdown skill can match an already approved exact
file digest; unapproved material is not uploaded or installed. The user can
select a remote approved plugin/MCP/skill in the editor instead. This feature
does not transfer a home directory or materialize executable assets. The
preview explicitly distinguishes successful policy compilation from private
workspace compatibility. Selected instruction and text-only skill references
need the exact approved content in the private control catalog. The current
isolated agent rejects plugins, multiple MCP connections, unsupported skill
IDs and over-limit asset sets; it never silently omits them. A single native
Jira MCP still requires current broker approval and authorization.

### Approved text content catalog

The optional private control setting `WorkspaceTextCatalogDir` names an
explicit owner-only mounted local directory, reviewed by the trusted operator.
Keep the directory private (0700/0500) and regular files owner-only
(0400/0600), readable by the trusted control process. Do not mount
Kubernetes projected symlink entries directly into this catalog; use a
trusted owner-only copy of reviewed bytes on a dedicated read-only mount.
Keep each selected immutable Markdown file as
`instruction-<64 lowercase hex SHA-256>.md` or
`skill-<64 lowercase hex SHA-256>.md`. The catalog reads only the exact
digests selected in the currently authorized frozen manifest, with bounded
regular-file reads and SHA validation. No arbitrary path, URL, symlink,
credential upload, script or executable loader is accepted. Skill IDs must
be lowercase kebab-case, with at most 63 characters; at most 16 combined text
assets, 16 KiB per file and 64 KiB total. These are plain text fixtures and
operator-approved local content, not an arbitrary skill-directory importer.
The digest in the platform approval is the SHA-256 of the exact file bytes,
including line endings, not a digest of a directory or normalized Markdown.
The operator must never put reusable credentials in asset text; this is not
a general-purpose secret detector. This is presently an IT-provisioned
catalog, not a private user content upload service. A personal profile
selection alone does not make the approved asset private; set explicit
team allowed-asset lists for proprietary content rather than leaving
teams to inherit the whole platform catalog. A missing catalog/content, changed digest
or revoked approval refuses the private attempt before activation.

The trusted controller embeds only selected text in the exact hashed agent
input. The worker and agent independently validate the canonical envelope
and every digest. A fresh private scratch directory stores the selected
instructions and flat skill Markdown files (no supporting files) before CLI
launch; the staged source is not overwritten. The pinned OpenCode 2.2.0
config retains provider/integration deny defaults, adds only exact
`integration.use: skill:<approved-id>` allowances, and disables implicit
project configuration. This differs from later OpenCode versions; upgrades
must re-test the policy semantics (see [2.2.3 release notes](https://opencode.ai/changelog/v2.2.3)).
The per-execution input mount is immutable; local scratch files are owned
by the agent UID. File modes and generated configuration are defense in
depth, not a sandbox boundary or a guarantee against agent modifications
within its own running sandbox. The existing external network, provider
and credential isolation remains authoritative. No real workspace assignment
is enabled.

The protected `/environments/` endpoints use the same verified browser session,
active team and exact mutation Origin as native OData session submission.
`GET catalog`, `POST preview`, `POST profiles`, `GET/POST profiles/{id}/revisions`
and `POST profiles/{id}/rollback` expose only approved model/asset metadata and
owner-scoped typed preferences, never raw credential values. Catalogs are
bounded to 100 personal profiles; revision history is paged. Both publish and
rollback resolve and validate policy in the same access-policy-locked
transaction; rollback appends a new version rather than rewriting history.
