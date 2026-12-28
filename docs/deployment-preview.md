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
2. As the database owner, grant the API role schema `USAGE`, table SELECT,
   INSERT, UPDATE, DELETE and required sequences within the dedicated schema;
   grant marker-table `schema_revisions` SELECT **only** (revoke all write
   grants). Do not grant CREATE on the database/schema or role memberships.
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
Before an upgrade, stop new admissions, allow all synthetic work to finish,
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
