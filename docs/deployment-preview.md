# Kubernetes control-plane preview

This versioned Helm chart packages the OIDC API, a separate transactional
PostgreSQL migration job, and an optional independent **synthetic simulation
worker**. It is not the production shared OpenCode runner installer. The
private worker has completed a full isolated source-edit/patch/cleanup test in
Kubernetes/gVisor, but live shared task admission remains disabled. Do not
expose real repository credentials to a preview or treat it as pilot approval.

## Prerequisites

- A trusted Kubernetes namespace and node pool, Kubernetes 1.30+, Helm 3,
  an enforcing CNI, and a private TLS gateway/Ingress if browser access is
  needed. The chart provisions no cluster-role grants, host mounts, privileged
  containers or service-account API tokens. Use a separate runner cluster or
  dedicated isolated nodes for the later real workspace deployment.
- An external dedicated PostgreSQL database/schema with direct or session-
  pooled connections (advisory locks are incompatible with transaction pooling).
  Provision three distinct direct LOGIN roles, not database administrators or
  inherited memberships: schema owner/migration, API runtime DML, demo worker.
- HTTPS OIDC issuer, client ID and secret, and an explicit authorized email
  list. Register the exact `https://<host>/auth/callback`; optionally configure
  the explicit OIDC group mappings described in the README. A complete PEM
  ConfigMap `ca-bundle.pem` may supply the company's private CA together with
  any public roots needed for OIDC, PostgreSQL and broker destinations.
- Image access: build the pinned control-plane image using the repository root
  as its build context:

  ```sh
  docker build -f deploy/Dockerfile -t registry.example.internal/delegrove:preview .
  ```

  Publish to your approved registry and copy the **actual manifest digest**
  into `image` as `registry.example.internal/delegrove@sha256:...`. No image is
  automatically published by the fixture. The chart rejects floating tags.

## Prepare a fresh preview

Do not put passwords, tokens or private keys in Helm values or Git. Create
existing Secrets using your normal IT secret delivery process; the separate
references and required keys are:

| Value | Secret key |
| --- | --- |
| `database.migrationSecretRef` | `database-url` |
| `database.apiSecretRef` | `database-url` |
| `database.workerSecretRef` (optional worker) | `database-url` |
| `oidc.clientSecretRef` | `client-secret` |
| `broker.vaultTokenSecretRef` (optional broker) | `token` |
| `ingress.tlsSecretRef` (optional Ingress) | Standard TLS Secret |

Use a hostname and PostgreSQL `sslmode=verify-full` against the approved
issuer and server TLS certificate. For a mounted private database CA, set
`sslrootcert=/trust/ca-bundle.pem` in the DSN. Set `search_path` to the
dedicated schema.
The disabled-by-default broker can use a separate existing OpenBao/Vault KV-v2
mount and an approved `policy.json` ConfigMap; see [connections](connections.md).
The init container copies the projected token into a bounded memory volume
with owner-only mode 0600; the API does not mount the original Secret, workers
and migrations receive neither. Rotate the Secret and restart the API pod to
refresh this copy. Broker configuration does not permit real agent tasks.

```sh
kubectl create namespace delegrove-preview
kubectl label namespace delegrove-preview pod-security.kubernetes.io/enforce=restricted
```

Copy `deploy/helm/preview-test-values.yaml` as a starting point. Replace every
synthetic value and documentation-range address, turn off the broker unless
configured, and include exact PostgreSQL, OIDC and optional broker/provider
CIDRs and ports. NetworkPolicy allows only those and matching cluster DNS;
only the chosen ingress-controller namespace can reach the API port. The
migration and worker have no OIDC/Vault/provider egress. Validate the actual
CNI's enforcement and DNS labels (including service NAT) before deployment.
Keep the preview service private and do not add a public LoadBalancer.

1. Install **only the migration job** with existing database/identity secret
   refs and trusted node placement. API and worker remain disabled:

   ```sh
   helm upgrade --install delegrove deploy/helm/delegrove -n delegrove-preview \
     -f my-preview-values.yaml --set api.enabled=false,worker.enabled=false,ingress.enabled=false \
     --wait --wait-for-jobs --timeout 5m
   ```

   The migration job runs `delegrove-server migrate` using only the schema
   owner's PostgreSQL URL. It serializes concurrent migrations using a scoped
   advisory lock and commits DDL plus a schema revision together. Failed
   migrations do not publish a new revision. For future schema changes, bump
   `model.ManagedSchemaRevision` and keep backward migration tests current.
   Schema revision 2 adds private authorization epoch state. Stop all old
   API, worker and control processes before migrating and reapply the matching
   database role grants; mixed-version execution is unsupported. Migration
   advances the global floor past the former authorization counter, so prior
   tickets cannot become newly valid and prior private workspace allocations
   may only be reconciled/cleaned up. Repeated migration does not advance it.
   Schema revision 3 adds two private encrypted interactive journal tables,
   with no enabled interactive admission or public read route. Reapply the
   narrower role grants before restarting.
   Schema revision 4 adds the private command admission journal and
   a separate monotonic command sequence. It preserves prior event rows
   and replay floors; no command dispatch or public route is enabled.
   Schema revision 5 adds private encrypted pending permission records.
   Existing command IDs, event cursors and authorization epochs are preserved;
   only the trusted control may bind an exact once/reject decision.
   Schema revision 6 adds a reserved immutable interactive mode pin and
   a separate private runtime grant. Legacy one-shot input/Pod encodings
   remain unchanged; no normal admission or interactive dispatch is enabled.
   Schema revision 10 adds a nullable independent browser login identifier
   and a restricted read-only management-login view. Existing sign-ins
   continue to work for ordinary API operations; only a newly authenticated
   browser can obtain a private management attestation. No public owner route
   or shared dispatch is enabled by the migration.
   Schema revision 9 adds private explicit finish evidence and a restricted
   control-written workspace proof. No historical run receives a finish
   proof; one-shot runs retain the existing terminal semantics.
   Schema revision 8 adds immutable private interactive model connection
   generation pins. Pre-inference grants remain non-inference-capable;
   no current connection is backfilled into an old grant.
   Schema revision 7 adds private encrypted native session creation intent
   and a settled-message checkpoint. Existing grant/event/command evidence
   is preserved; no native session is created by migration.
   Do not delete epoch rows when a membership is removed; they are durable
   fences, not disposable audit records.
2. As the database owner, grant the API role schema `USAGE`, table SELECT,
   INSERT, UPDATE, DELETE and required sequences within the dedicated schema;
   grant marker-table `schema_revisions` SELECT **only** (revoke all write
   grants). Revoke **all** privileges on `interactive_cursors`, `interactive_segment_cursors`,
   `interactive_events`, `interactive_commands`, `interactive_permissions`
   `interactive_runtime_grants`, `interactive_native_sessions`, `interactive_finishes`,
   `interactive_finish_proofs`, `interactive_native_checkpoints`, `interactive_suspend_intents`, `interactive_resume_intents`, `interactive_resume_deliveries`, `interactive_resume_delivery_sents`, `interactive_resume_import_proofs`, `interactive_resume_activation_proofs`, `workspace_resume_plan_pins`, `workspace_resume_admissions`, `interactive_workspace_checkpoints`, `interactive_workspace_checkpoint_proofs`, `interactive_suspend_stop_proofs` and `management_login_sessions` from the API role (including
   inherited or column grants). The API refuses to start if any of those
   tables is accessible. Do not grant CREATE on the database/schema or role
   memberships.
   If enabling the demo worker, grant its role schema `USAGE` and run
   `scripts/preview-worker-grants.sql` as schema owner with the intended
   `search_path`. Both runtime executables refuse broad administrative roles;
   the worker also refuses access to prompts, repositories, credentials,
   environment payloads, workspace/controller evidence and result data.
3. Enable the API and optionally the demo worker, and configure the optional
   TLS Ingress with its existing TLS Secret or private gateway:

   ```sh
   helm upgrade delegrove deploy/helm/delegrove -n delegrove-preview \
     -f my-preview-values.yaml --set api.enabled=true,worker.enabled=true \
     --wait --wait-for-jobs --timeout 5m
   ```

   API readiness verifies database connectivity and the exact committed
   schema revision; the liveness endpoint only confirms the HTTP process is
   alive. The worker starts only as the deterministic simulation process. It
   does not need a Service or credentials other than the restricted DB login.
   There is no arbitrary env override or production assignment setting in the
   chart. Do not manually mutate the chart's mode/pod identity to bypass this.
4. Bootstrap the first trusted platform administrator using the installed
   API command and verified immutable OIDC subject (not email):

   ```sh
   kubectl -n delegrove-preview exec deploy/delegrove-delegrove-api -- \
     /usr/local/bin/delegrove-server user bootstrap-admin OIDC_SUBJECT
   ```

   Sign in through the configured HTTPS gateway; configure teams, group
   mapping, per-user/team quotas and runner sizes through the admin UI. Submit
   a synthetic session (no private source or provider dependencies needed),
   verify events and status, cancel a task, and verify another team cannot
   access its contents. Use `/readyz` to distinguish database/schema problems.

## Change and rollback

The chart deliberately uses one API replica and a Recreate strategy in preview.
Follow the [pilot operations and review gates](pilot-operations.md) for the
platform-wide pause, drain, retention and rollback procedure. Before an
upgrade, stop new admissions, allow all synthetic work to finish,
then scale API and worker to zero and take a tested PostgreSQL backup. Apply
new images, migrations and grants together; check `/readyz`, worker startup
and the synthetic scenario. The API refuses a missing or mismatched managed
schema, including an older binary against a newer revision. Do not use Helm
rollback as a schema downgrade. For a failed schema-changing upgrade, stop
work and restore the tested database backup or perform a separately reviewed
forward migration; Helm rollback is only safe at the same schema revision.
A failed migration Job is retained for up to an hour and must be inspected
without dumping credentials. Chart uninstall leaves the external data, vault
and secrets under IT's ownership. Delete the preview namespace only when
its resources are no longer needed.

The `Control plane preview deployment` CI workflow builds the actual image,
uses a fresh disposable kind/Calico cluster, tests migration and runtime roles,
Helm installation, OIDC discovery, frontend/readiness and real network-policy
denials. Only synthetic fixture credentials are used. Successful results on
CI validate this **preview**, not a production identity provider, vault or
private agent admission. Local checks render and inspect the Helm resources
and validate transactional migrations against disposable PostgreSQL. The
remaining #27/#28 work includes the independently attested real workspace
control/runner services, installation preflight, artifact endpoint/UI and the
end-to-end two-team pilot including actual revocation and cleanup.

## Private workspace control process (disposable qualification only)

The trusted image includes `delegrove-workspace-control` and
`delegrove-workspace-worker`. Neither is started by the Helm preview chart.
The separate control executable has only three private mutual-TLS listeners:
worker control operations, phase-scoped source/result transfer, and
workload-scoped inference and approved MCP. It does not expose a browser,
OData or general credential endpoint and does not enable shared task admission.

For a **dedicated disposable runner installation**, use
[the configuration shape](examples/disposable-workspace-control.json) as a
template only. Its UIDs, digests, addresses and image are placeholders; replace
them with the actual independently verified installation pins. Set the
workspace template ExecutionID, LaunchFence and SizeMiB to zero as shown;
the individual execution fills them. The control namespace must be distinct
from the sandbox and trusted identities namespace. Provision three separate
service accounts for static management, storage inspection, and the live
installation probe. Use explicit, expiring credentials tied to those
identities with the pinned API server CA; the probe kubeconfig must contain
one context with embedded CA and static token, no credential helper. Restart
the preview process before token or certificate expiry; automatic credential
rotation is not yet provided. Use a separate CA for worker controller clients,
and separate P-256 signing CA/key pairs for phase and workload certificates.
The TLS server keys must be distinct from those client keys; certificates must
verify against the exact advertised private IP. The phase and inference
ports must match the approved artifact/broker gateway routes. Use dedicated
0600 mounts for tokens, keys, result keyring and configuration; create the
transfer scratch directory with mode 0700. The optional upstream CA bundle
contains only explicitly trusted private provider/vault roots, never a
workload/client CA. The broker policy and result keyring use their existing
documented formats, and no secret values belong in this example. Optional
`WorkspaceTextCatalogDir` points to the independently provisioned owner-only
[approved text catalog](environment-manifest.md#approved-text-content-catalog);
empty means no text catalog. Selected text assets fail closed if the catalog
or content is missing. Mount this catalog only into the trusted control
process, not the browser API, queue worker or agent.

With the reviewed config on a trusted host, run the no-network validation
and print the proposed Kubernetes roles for inspection:

```sh
delegrove-workspace-control --config /etc/delegrove/workspace-control/config.json \
  --confirm-disposable --check-config
delegrove-workspace-control --config /etc/delegrove/workspace-control/config.json \
  --confirm-disposable --render-admission > reviewed-admission.json
delegrove-workspace-control --config /etc/delegrove/workspace-control/config.json \
  --confirm-disposable --render-roles > reviewed-roles.json
```

These commands do not configure a cluster or attest an installation. The sandbox namespace, RuntimeClass, workload account, priority class and network policies must be provisioned and verified separately. The
rendered static manager permissions cover creation and binding of narrower
short-lived execution roles without wildcard, bind, escalate or impersonate
privileges. Kubernetes RBAC cannot constrain dynamic ClusterRole creation
and deletion to a name prefix. The separately rendered fail-closed Kubernetes
admission policies constrain cluster-level creates and deletes to the exact
installation-owned reclaim-reader role and binding shape. They limit the
manager rather than granting authority. Three additional policies restrict the
probe and scoped phase identities to the exact named Pod/Secret authorization,
isolated, gated phase shapes with the exact three distinct reviewed image
digests in `RuntimeImages` and phase-specific local mounts.
They deny Pod image mutation and arbitrary Secret creation. Set the sandbox
namespace's `delegrove.io/workspace-runtime-uid` label to its actual UID
during trusted provisioning; the independent inspector checks both the label
and UID. CEL checks the pinned label, not the actual namespace UID.
Inspect and install all five policies and denying bindings before the
management roles; the private controller requires completed warning-free
type checking and rechecks the exact specs at startup and capability allocation.
The guard does not replace the dedicated runner cluster, per-execution journal,
resource quota or preactivation resource-quantity checks. The manager and
cluster operators remain trusted; CEL does not enforce exact resource quantities. Drain and positively
revoke existing capabilities before upgrading from older objects without
installation labels; never hand-label an existing grant to bypass
reconciliation. Inspect and provision the roles and identities explicitly. Run the managed migration,
then as database owner grant schema USAGE to the separate
`delegrove_workspace_control` login and apply
`scripts/workspace-control-grants.sql` using the intended schema's search
path. Do not assign these grants to the API, queue worker or workloads.
The control process refuses broad administrative credentials and writes to
browser identity, membership, stored connections, worker fences and stop
evidence. With `WORKSPACE_CONTROL_DATABASE_URL` mounted independently,
starting the executable without a dry-run flag performs live runner
verification and checks the exact role and storage pins before opening any
listener. The hosted lifecycle test uses restricted control DB/manager/
inspection identities; the hosted standalone startup test also requires
rejected stale pins and missing admission guard, live isolation/resource
probes, distinct TLS route boundaries and clean shutdown. The complete
two-team preview deployment remains a qualification gate. Do not expose
these listeners publicly or use real provider credentials before that review.

### Private workspace worker configuration

Use [the worker configuration shape](examples/disposable-workspace-worker.json)
with the same independently verified installation binding, sandbox policy,
control namespace UID and storage template as the control process. Do not
copy a cluster administrator kubeconfig. Provision a separate static
storage-provisioner service account in a reviewed trusted namespace. It may
create/get PVCs in the dedicated runner namespace and read the pinned
storage class, CSI driver and namespace, plus GET of PV names assigned by the
provisioner (no list/watch/mutation or Pod/Secret access). Use a dedicated
runner cluster because the PV GET is cluster-scoped.

For an already-created trusted storage account, render the existing narrow
provisioner roles from the reviewed control config:

```sh
delegrove-workspace-control --config /etc/delegrove/workspace-control/config.json \
  --confirm-disposable --render-storage-roles \
  --storage-namespace delegrove-trusted-workers --storage-account provisioner \
  > reviewed-storage-roles.json
```

This does not create the account, apply a grant or run preflight. The identity
must be separate from the manager, inspection and probe identities and
outside the dynamically managed capability namespace. Review the objects
before applying them. Issue short-lived, explicitly audience-bound tokens
through the trusted installation process. The worker's probe kubeconfig must
have the matching runner API CA and a different token from its restricted
storage credential. Neither token is a workload credential.

Mount the dedicated controller client certificate and key. Its direct
controller issuer must be distinct from the workload and phase issuers;
the leaf URI is `spiffe://delegrove/controller/<64-hex-installation-binding>/<holder-uuid>`
with client-auth usage only and adequate expiry for the runtime window.
Every independent worker holder uses its own certificate/key. Do not
increase the replica count of an existing worker Deployment: that would
duplicate its holder identity and mounted credentials. The disposable private
chart supports a primary worker and up to three explicit additional worker
entries, each with a distinct name, nonzero canonical holder UUID,
configuration bundle Secret and separate database-login Secret. The primary
also needs an explicit holder ID when adding workers. Set
`ExpectedHolderID` in each typed configuration to that exact ID; package
staging verifies the chart pin and startup independently verifies the
controller certificate holder. Separate Secret names do not prove separate
credential contents; provision separate database logins, scoped probe/storage
tokens and unique controller keypairs through the reviewed installation.
Upgrade or remove one worker's own entry only after its work and identity
are safely drained or reconciled. The installed pilot is synthetic-only.
The worker
receives only public issuer/CA certificates and its own client key, not the
control, workload or phase signing keys, reusable provider credentials or
artifact encryption keys. Ensure the private controller, transfer and
inference origins, exact pinned helper/bridge images and TLS server CAs
match the actual control configuration. Keep all private credential files
owner-only.

Provision a separate PostgreSQL LOGIN with no inherited/admin grants, and
as schema owner run `scripts/workspace-worker-grants.sql` on the intended
schema. The worker checks that it cannot access prompts, repository details,
raw environment payloads or credentials. Start only after the control
service's live preflight succeeds. Run the file-only check first:

```sh
delegrove-workspace-worker --config /etc/delegrove/disposable/config.json \
  --confirm-disposable --check-config

# Supply WORKSPACE_WORKER_DATABASE_URL through the approved secret injection
# mechanism, separately from WORKSPACE_CONTROL_DATABASE_URL.
delegrove-workspace-worker --config /etc/delegrove/disposable/config.json \
  --confirm-disposable
```

The check validates the exact local configuration and TLS/controller identity
without a database connection, listener, external API request or allocation.
The live command independently performs the actual storage-role and sandbox
verification and opens its private claim loop only after success. It rejects
local development mode. Do not use shared real task assignment or copy
the synthetic fixture's direct database enqueue operation into production.
The private processes still require operator-provisioned addresses, secrets,
RBAC and installation pins; they are not automatically deployed by the Helm
preview chart. The separate [disposable private process chart](../deploy/helm/delegrove-private/README.md)
packages both trusted processes, including independent Secret preparation,
read-only configuration, reserved service addresses and readiness probes.
It does not provision the gateways/observer/runner cluster, enable dispatch,
or qualify the full installed pilot. Do not bind these listeners to wildcard/public interfaces.

For retained result reads in a separately configured OIDC API, follow the
[protected result keyring and owner access instructions](artifacts.md#owner-facing-retained-result-downloads).
The synthetic Helm chart can optionally mount its own broker credentials and
protected result keyring for authorized reads; it cannot admit a real
workspace session.
