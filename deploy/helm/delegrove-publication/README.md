# Disposable publication actors

This chart packages two independently authenticated, trusted processes for
an isolated synthetic qualification environment. It does not enable workspace
dispatch, create a GitHub App, provision credentials, or authorize a real
repository write. Installation is explicitly disabled by default.

Use a separate `delegrove-trusted-*` namespace, a trusted node pool, and
two reserved private IPv4 ClusterIPs. The API preview is a separate
namespace/release. Provision distinct database LOGINs with the precise grants
from `scripts/publication-grants.sql` and distinct role Bundles
before rendering. The operator must independently verify these credentials,
installation binding, current source authorization and network policies.

Each bundle Secret contains only the following projected filenames:

- `config.json`: strict actor configuration, with the exact `Role`
  (`approver` or `publisher`), independent `DatabaseRole`, installation
  `Binding`, empty `Address`, and `Origin` set to its own
  `https://<reserved-Service-IP>:9444`.
- `server-cert.pem`, `server-key.pem`, `server-ca.pem`, `client-ca.pem`:
  the dedicated listener's identities. Its server certificate must identify
  the reserved Service IP, not the ephemeral Pod IP.
- `opposite-publication-ca.pem`, `management-ca.pem`, `controller-ca.pem`,
  `one-shot-ca.pem`, `transfer-ca.pem`, `interactive-ca.pem`: independently
  provisioned public issuer certificates used to reject cross-role trust.
- `vault-ca.pem`, `vault-token`, `policy.json`, `result-keyring.json`:
  explicitly approved role policy, TLS trust, restricted read-only Vault
  credential, and protected result keyring.
- Only the publisher receives the exact approved `app-<numeric-app-id>.pem`
  files listed in `publisher.appKeyNames`. The approver cannot receive an App key.

File paths in the actor configuration must point to the named files under
`/publication-config/`. Provide `VaultOrigin` and `VaultMount`, and for the
publisher only an `AppKeys` map from canonical App ID to its exact filename.
Database Secrets each contain one `database-url`. The init container copies
only the projected files into an owner-only bounded memory volume; the running
actor receives no source Secret mount, Kubernetes credential, or browser access.
Use an explicitly reviewed image digest built from the trusted Dockerfile.

The chart admits only the API preview's exact pod identity on TCP 9444. Its
outbound rules require explicit database, Vault and provider CIDRs/ports plus
optional DNS. Use narrow, operator-approved fixture endpoints; account for how
your CNI enforces Service translation and preserve default-deny outside this
chart. Do not select untrusted runner nodes. Never reuse live GitHub App
credentials for synthetic qualification.

On the preview API chart, enable retained results and set
`ownerPublication.enabled=true`, the identical installation `binding`,
`approverServiceIP`, `statusServiceIP` (the publisher), and exact publication
namespace/release. Its separate `clientSecretRef` must hold six files
`approver-client.pem`, `approver-client.key`, `approver-server-ca.pem`,
`status-client.pem`, `status-client.key`, and `status-server-ca.pem`.
These are API client credentials only, never actor signing keys or provider
credentials. The preview remains demo mode; no real source or dispatch is
enabled by this configuration.

Render checks cover independent Secret projection, service origins, exact
network identities, disabled configuration, and role isolation.
This package has not yet been qualified by installing both actors in a real
Kubernetes cluster; the compiled actor and API binaries have been exercised
against independent disposable PostgreSQL and TLS provider fixtures.
