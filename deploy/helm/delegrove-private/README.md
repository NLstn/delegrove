# Private disposable process package

This versioned chart packages the trusted `workspace-control` and
`workspace-worker` processes on a **single-cluster synthetic pilot**. It is
separate from the [API/preview chart](../delegrove). Public real workspace
assignment remains disabled. It creates no database, OpenBao, provider
credential, Kubernetes cluster role, runner workload, or public ingress.
It is not a production runner installer and does not qualify a real deployment.

## Operator prerequisites

1. Install the matching managed database revision and OIDC API preview as
   described in [deployment](../../../docs/deployment-preview.md). Use
   independent restricted control and worker PostgreSQL LOGIN roles and
   `scripts/workspace-control-grants.sql` / `workspace-worker-grants.sql`.
   Do not reuse the API or migration login. Pause admissions before changes.
2. Provision the dedicated runner namespace, gVisor runtime class, protected
   node pool, Calico policy and RWOP CSI storage. Review the exact
   namespace/driver/class pins. Run the existing independent host limit
   observer on the trusted runner node; make its live, bounded regular
   `host-observations.jsonl` journal readable by UID 65532 through an existing
   protected claim in the trusted platform namespace. The writer is a
   separately trusted observer, never an agent, gateway, API, worker or
   control Pod. Do not copy stale/synthetic evidence into a real installation.
   Use a compatible shared volume for both consumers with a read-only mount,
   and ensure that the writer remains the exclusive writer. The chart neither
   creates that claim nor grants node/host privileges to read cgroups.
3. Provision the independent manager, inspection, probe and static storage
   credentials and apply the reviewed static RBAC and admission objects
   rendered by the exact installed control binary. No privileges are granted
   to the chart-created service accounts; token automount is disabled. Install
   the role bindings and live preflight canaries **before** starting control.
4. Reserve a private IPv4 ClusterIP for the chart control Service (the chart
   binds 9444 for worker mTLS, 9443 for transfer, 8443 for inference). The
   worker's `ControllerOrigin` and control's `Controller.Origin` must be
   `https://<reserved-service-ip>:9444`, with the exact IP SAN. Use `127.0.0.1`
   placeholder *bind addresses* at those respective three ports in the control
   bundle. The init container replaces only these three binds with the actual
   private Pod IP from the downward API. Origins, client CAs, storage,
   authorization and runner pins never change during preparation. There is no
   wildcard or public bind.
5. Independently provision the protected gateway namespace with two distinct
   reviewed TCP pass-through endpoints (artifact and broker). Each endpoint
   uses its own `delegrove.io/sandbox-route` label and is the only allowed
   caller of its corresponding private control Service port. The gateway
   addresses/ports and their independent positive/negative preflight canaries
   must match the frozen sandbox routes and the transfer/inference TLS origins.
   End-to-end mTLS terminates at the private control process, never at the
   gateways. The chart does not provision relays or grant access from runner
   Pods directly to the control namespace. Verify actual Calico/CNI DNAT/routing
   and cross-route denial; a chart render alone is not network qualification.
6. Use a distinct `delegrove-trusted-*` platform namespace and trusted node
   label `delegrove.io/trusted-pool=<value>` that is not the runner pool.
   Restrict workloads and Kubernetes access to this namespace. The existing
   gateway namespace must likewise be protected from untrusted label changes.
   Do not place account credentials in values or committed manifests.

## Configuration and installation

Build the exact platform image from `deploy/Dockerfile`, verify and pin the
immutable digest. Copy the typed [control example](../../../docs/examples/disposable-workspace-control.json)
and [worker example](../../../docs/examples/disposable-workspace-worker.json)
into independently reviewed operator bundles, replacing all placeholders with
actual **disposable** pins and certificates. For this chart only:

- Each bundle is a separate, versioned immutable Kubernetes Secret, with
  `config.json` and one flat key for every required local credential/CA/policy
  file. Each file path in config points to `/package-runtime/files/<key>`;
  use distinct simple basenames. `HostObservations` is always
  `/package-observations/host-observations.jsonl`; control `TransferParent`
  is `/package-transfer/private`. Optional `TrustedCAFile` is in the same
  control bundle. Keep the approved broker policy and keys protected.
- Optional text catalog is an independent versioned immutable Secret
  containing only `instruction-<sha256>.md` / `skill-<sha256>.md` keys. Set
  the config's `WorkspaceTextCatalogDir` to `/package-runtime/files/catalog`
  only when the chart catalog reference is set. Exact digest checks and
  scoped asset approval still apply; arbitrary plugins remain unsupported.
- Optional `control.systemTrustBundleConfigMap` is a separate operator-
  reviewed complete PEM system trust bundle (`ca-bundle.pem`, including
  ordinary public roots if needed), mounted read-only into control only.
  This is explicit trust for system-TLS clients such as the fixed official
  GitHub API origin, not a way to set arbitrary provider URLs. Do not copy
  the private controller, phase or workload signing roots into this bundle.
  It is distinct from the optional `TrustedCAFile` used by the private
  credential broker. Without this setting the platform's default system roots
  remain unchanged. No worker/agent receives this operator trust mount.
- The DB references are separate Secrets containing only `database-url`.
  The private control bundle contains its protected result keyring; the
  separate API preview's reader keyring must hold the same independently
  provisioned encryption keys. Rotate via coordinated versioned references
  after drain, not by modifying a projected file or swapping a single live
  signing key. Keep recovery backup of the keyring and protected trust data.
- Raw bundle/certificate/key files are mounted only in `prepare-package`,
  readable by its nonroot UID in that init container. Preparation copies only
  config-selected basenames from one pinned projection generation into a
  bounded memory `emptyDir` as UID-owned mode 0400 files in a mode 0700
  directory. Catalog contents are separately digest-checked; projected links
  never become runtime catalog files. The main and file-check containers see
  only the private read-only copy and the read-only observation claim. The
  transfer working directory is a separate bounded disk scratch volume with
  mode 0700; only trusted control may access it. Both control's file-check
  and main container use this scratch parent as `TMPDIR` for isolated Git
  patch construction; the image includes Git and file-check performs a
  fixed offline synthetic patch before any listener starts. No permission
  on the read-only root filesystem or additional mount is needed. No group-readable
  runtime key, node mount, host namespace or automatically mounted token is needed.
- Configure exact IPv4 /32 `databaseEgress` and `runnerAPIEgress` endpoints,
  plus `verificationEgress` for every approved **and denied** synthetic TCP
  canary. Both trusted verifiers must reach all canaries before proving the
  sandbox denies the negative one. Init rejects additions/omissions relative
  to the exact typed config. DNS is optional through exact `dnsEgress`. Only control receives the
  additional `control.upstreamEgress` vault and approved provider endpoints.
  The worker does not have a general extra-egress setting. No open internet or broad
  catch-all ranges. If DNS changes, update reviewed network policy rather than
  disabling isolation. Review other existing policies: NetworkPolicy allows
  are additive. No broad policy may bypass the chart's scope.

Use a private values file with the exact references and `confirmDisposable:
true`. See the **illustrative only** `../private-test-values.yaml` for structure.
The following commands are for an isolated, approved disposable cluster, not
an existing production cluster:

```sh
helm template private deploy/helm/delegrove-private \
  -n delegrove-trusted-pilot -f reviewed-private-values.yaml
helm upgrade --install private deploy/helm/delegrove-private \
  -n delegrove-trusted-pilot -f reviewed-private-values.yaml \
  --set worker.enabled=false --wait --timeout 15m
# After independent live control preflight passes:
helm upgrade private deploy/helm/delegrove-private \
  -n delegrove-trusted-pilot -f reviewed-private-values.yaml \
  --set worker.enabled=true --wait --timeout 15m
```

A successful file-only check is **not** live readiness. The real control
binds its three sockets only after the actual restricted PostgreSQL role,
independent API identities, node/route/cgroup and installation verification
pass. The worker readiness marker is written only after its independent
verification and restricted worker assembly; its probe matches the current
PID 1 start time, so a leftover marker from a crash cannot pass. All
preflights fail closed; the startup time budget allows the actual isolation
probes. Do not add a permissive health endpoint or bypass a failed preflight.
Inspect bounded diagnostic messages and actual K8s metadata only; avoid
printing Secret values or DB connection strings. If an init preparation fails
after publication, fix reviewed versioned references and recreate the Pod
rather than overwriting its private staging directory.

## Upgrade/rollback and qualification

Use [the admissions pause/drain and go/no-go checklist](../../../docs/pilot-operations.md).
Do not roll this private worker or its independent control service while
accepted work still holds reservations. Drain, establish positive cleanup and
revocation, preserve protected state and backup, then upgrade the matching
binaries and schema. A same-schema Helm rollback does not roll back external
RBAC, claims, certificates, or database migrations; coordinate these separately.
Never start older binaries against a newer managed revision. A failed gate
is a stop, not approval to loosen it. Verify the same installed topology with
actual synthetic two-team tasks, active revocation, worker interruption,
artifact retrieval, usage and cleanup; retain the operator report and make an
explicit go/no-go decision. The chart does not enable public task dispatch.

The hosted clean-preview smoke renders this chart, validates its objects with
the Kubernetes API and runs the **actual init-only preparation/check commands**
from both rendered Pod templates with disposable keys and read-only mounts.
It also requires malformed config to fail before the test main container can
start. This is file/mount qualification, not a fully installed live control
and worker end-to-end session. The real CSI/gVisor workflow additionally exercises installed private chart
startup, independent restricted roles, live verification egress, protected
relay mTLS, CNI route separation, failed pin and same-schema rollback. It
also qualifies actual worker task execution independently. The subsequent
installed two-team test exercises both actual chart processes, scoped TLS
OpenBao, locally routed synthetic GitHub/model/Jira, approved text, queued
cancellation, active revocation and exact cleanup. The installed interruption
fixture stops the exact worker process while synthetic inference is active,
scales its deployment to zero, proves original process and Pod death, then
starts a distinct holder using a fresh immutable bundle. Recovery must wait
for genuine lease expiry and release quota exactly once after cleanup, with
no new launch grant. The installed preview API in a separate namespace uses independent migration
and API roles, synthetic OIDC login and the same protected result keyring.
Actual public OData admissions stay demo-only; the test alone assigns its
exact disposable queued records to the private worker. The API must serve
owner-scoped patches and usage, deny foreign access, honor revocation and
revoke browser cookies on logout. The candidate must pass all these checks; the operator
go/no-go decision remains a separate gate. No production data or providers
are used.

### Reserved interactive disposable mode

The default `agentRunMode: ""` continues to use the one-shot private
worker and its legacy direct workload issuer. The separate
`agentRunMode: interactive-v1` is an explicit synthetic qualification
option, not public assignment or a production feature. Both typed bundles
must declare the same reserved mode, or init fails before staging files.

For an isolated interactive installation, configure:

- Control `RuntimeImages.RunMode: "interactive-v1"`,
  `RuntimeImages.InteractiveInstallation` equal to `ExpectedBinding`,
  and `RuntimeImages.InteractiveIssuerDigest` equal to the lowercase
  SHA-256 of the separately provisioned interactive CA DER certificate.
  Pin the dedicated `Dockerfile.workspace-interactive-agent` and
  `Dockerfile.workspace-interactive-bridge` images, and use the exact
  approved frozen agent image. Render and apply the exact corresponding
  *reserved* admission objects; they reject one-shot commands and
  projections. Do not mix modes in one installation.
- Control only: `InteractiveCAFile`, `InteractiveKeyFile`, and
  `InteractiveRuntimeKeyringFile`. Use a separate P-256 client issuer
  and independent 32-byte roots in the same `Active` / `Keys` format.
  The root may not equal any result key; keep historical runtime roots
  until their stopped results have been collected. `WorkloadCAFile`
  is still a public trust-separation pin but omit `WorkloadKeyFile`.
  Do not set `WorkspaceTextCatalogDir`; native integrations and selected
  catalog assets are not qualified in this interactive path.
- Worker: `RunMode: "interactive-v1"`, `InteractiveIssuerPath`
  and the identical `InteractiveIssuerDigest`. Only the public issuer
  certificate is projected into the worker configuration, never the
  control runtime root or interactive signing key. Keep the existing
  controller, transfer and server trust pins.

The chart rejects a text catalog reference in reserved mode and applies
the same restrictive network policies. The broker port serves only the
dedicated typed workload and inference routes under the distinct direct
issuer; the controller port omits ordinary workload provision/renewal and
ordinary input. The private control collector independently verifies the
exact stopped grant and finish evidence and rejects files containing its
retained runtime secrets. Browser owner authorization and the live
installed interactive Pod qualification remain separate prerequisites.

### Optional private owner management listener

For the isolated interactive-v1 installation only, set
`ownerManagement.enabled=true`, reserve a distinct private IPv4
`ownerManagement.serviceIP`, and name the exact trusted OIDC API deployment
using `ownerManagement.apiNamespace` and `ownerManagement.apiRelease`.
This creates a separate ClusterIP Service on TCP 9445. Ingress matches both
that namespace and API pod labels, not runner, gateway or worker identities.
The control bundle must explicitly include the `OwnerManagement` listener
with initial address `127.0.0.1:9445`, origin equal to the new Service IP,
its separate server certificate/key/CA and the separate management client
CA. The package init checks the exact origin and rewrites only the bind
address to the private Pod IP. Missing or unexpected settings fail closed.
Grant the designated control DB role the optional
`scripts/workspace-management-login-grants.sql` projection before startup.
Do not place the API's management client private key in the control bundle.
The default chart has no such service or listener. This does not enable
public shared task assignment. Verify actual CNI ingress and API egress
before using the optional endpoint.

For the separate disposable suspend/resume qualification only, set
`restorableInteractive: true` with `agentRunMode: interactive-v1`, enabled
worker and dedicated owner management. Both private configuration bundles must
contain `RestoredInteractive: true`. Package preparation rejects a mismatch.
The control must render and independently recheck the restored-capable
admission-policy shape; ordinary policies do not permit the restored commands.
The API chart must separately opt in to `ownerManagement.restorable: true`.
This does not enable public root workspace assignments or production dispatch.
