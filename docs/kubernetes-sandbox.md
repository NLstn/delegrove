# Kubernetes sandbox runner preview

This is the isolated Kubernetes workload contract and installation verification tool for [#18](https://github.com/NLstn/delegrove/issues/18). It does **not** enable real shared agent execution. The ordinary worker still only accepts `RUNNER_MODE=demo`; the old Docker adapter is local development only. Do not connect real source code, task prompts, credentials, or model providers to these probes.

## Why an ephemeral Pod rather than a Job?

Delegrove already owns scheduling, per-team/user reservations, deadlines and one fenced attempt. The Kubernetes adapter uses one Pod per execution ID and fence with `restartPolicy: Never`, no owner controller that could recreate it, a digest-pinned image, an initial scheduling gate, and a cleanup finalizer. The trusted controller validates the actual admitted Pod before removing the gate with UID and resourceVersion preconditions. An ambiguous create or patch, unexpected admission mutation, wrong UID, missing runtime, or missing termination proof fails closed.

A graceful deletion is not proof of cleanup. A missing Pod may have been force-deleted while still running on a disconnected node. The controller requires a terminal Pod phase and positive terminated-container evidence for the observed UID, then removes only its own finalizer and verifies disappearance. No force-delete or automatic retry is performed. Lost node or lost API evidence requires operator fencing/reconciliation. The internal synthetic coordinator now persists launch intent and the original namespace/Pod UID, a canonical non-secret plan digest and a terminal receipt before cleanup. It is not exposed as a worker mode. Its durable recovery path is described below.

## Required installation controls

Use a dedicated sandbox node pool and an exclusive `delegrove-sandbox-*` namespace on Kubernetes 1.34 or newer. An administrator must provision and verify the actual isolation runtime (gVisor/runsc or Kata), not simply create a RuntimeClass with an appropriate name. Require a protected `delegrove.node-restriction.kubernetes.io/pool` node label with Node authorizer and NodeRestriction enabled. Set the RuntimeClass scheduling selector to the matching pool, and configure its actual handler and overhead. Use a dedicated kubelet `podPidsLimit` for that pool. The initial adapter deliberately uses a verified pool-wide PID ceiling, not the experimental per-Pod PID API; attempts whose requested host PID allowance is smaller than the pool cap are rejected. The effective cap can therefore be more restrictive than the named runner size. In gVisor, guest processes have a separate virtual PID table; host cgroups limit host tasks used by the sandbox, not an exact number of guest processes. The `Processes` size field denotes this host resource ceiling for the Kubernetes/gVisor adapter.

The rendered Namespace pins restricted Pod Security Admission and a dedicated non-preempting PriorityClass prevents sandbox Pods from evicting other workloads. The workload ServiceAccount has its token automount disabled and must have no grants, token secrets or image pull secrets. Use a separate trusted controller identity in another namespace. Never grant workloads Pod creation, mutation/exec, cluster credentials, broker administration or node access; no admission exemptions or untrusted controllers/mutating webhooks in the namespace. Restrict changes to RuntimeClasses, node labels, network policies and gateway labels to cluster administrators. Keep registry access and image pulls under trusted infrastructure control.

Each Pod has one non-root container, UID/GID 10001, strict supplementary groups, read-only root filesystem, no host network/IPC/PID or host mounts, no privilege escalation, drop all capabilities and RuntimeDefault seccomp. Use dedicated Linux nodes with swap disabled (and kubelet `failSwapOn: true`) for this initial verified runtime: a resident-memory ceiling with swap may allow a larger guest allocation to continue by paging. CPU and memory requests/limits are set at both Pod level (Kubernetes 1.34+ with PodLevelResources enabled) and container level, bounding the whole sandbox cgroup as well as the sole container; ephemeral-storage requests equal limits; a single bounded emptyDir is mounted at workspace and temporary paths. Kubelet ephemeral-storage limits can be enforced through eviction rather than immediate filesystem write denial; use a node/filesystem implementation that enforces the desired scratch budget and verify it under load. RuntimeClass overhead must be included in node scheduling capacity. The configured PID limit is independently enforced by the node, not by an environment variable or an in-container ulimit.

The namespace's network policies deny all ingress/egress except TCP ports on explicitly labeled broker, artifact and mirror gateway Pods in designated namespaces. No wildcard CIDRs, arbitrary internet or DNS policy; no ambient service-link environment. Use controlled gateway addresses (with verified TLS for real services) and broker-side allowlists rather than enabling general DNS or direct provider access. Kubernetes NetworkPolicy alone does **not** guarantee blocking node-local services, metadata, control-plane addresses, non-TCP traffic, or service NAT paths. Provision the CNI and host/cloud firewall to enforce those restrictions outside the workload; verify actual ingress/egress behavior on every eligible node/runtime configuration. Prevent unauthorized gateway labeling and changes to policies. Verify positive and negative canaries, not just objects existing in the API.

See upstream [RuntimeClass](https://kubernetes.io/docs/concepts/containers/runtime-class/), [process ID limits](https://kubernetes.io/docs/concepts/policy/pid-limiting/), [network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) and [Pod lifecycle](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/) documentation.

## Offline rendering

Build the probe and verifier (Go 1.26.12):

```sh
cd backend
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ../runner/sandbox-probe ./cmd/sandbox-probe
go build -o /tmp/sandbox-check ./cmd/sandbox-check
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /tmp/sandbox-host-observer ./cmd/sandbox-host-observer
```

For an actual disposable cluster, the administrator can build and push the fixed synthetic image using `runner/Dockerfile.sandbox-probe` in the runner directory. Use the resulting registry digest (and appropriate platform architecture); the verifier rejects mutable tags. Do not reuse the experimental OpenCode Docker image.

Example non-secret policy JSON (replace the digest and identifiers with the actual disposable installation):

```json
{
  "namespace": "delegrove-sandbox-test",
  "runtimeClass": "delegrove-gvisor",
  "handler": "runsc",
  "pool": "sandbox-test",
  "probeImage": "registry.example.invalid/delegrove/sandbox-probe@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "pidLimit": 128,
  "routes": [
    {"name": "broker", "namespace": "delegrove-fixtures", "port": 8443},
    {"name": "artifact", "namespace": "delegrove-fixtures", "port": 9443}
  ]
}
```

```sh
/tmp/sandbox-check render --policy policy.json \
  --controller-namespace delegrove-control --controller-account sandbox-check \
  > sandbox-baseline.json
```

Rendering makes no cluster calls. Inspect the nine objects. The scoped Role and bindings belong to the separate, pre-provisioned trusted controller. They permit only Pod lifecycle/logs in this exclusive namespace and exact read access to installation objects. They do not configure a runtime, node pool, gateways, CNI or firewall. An administrator must review and explicitly install the baseline in a disposable cluster, never apply it unchanged to production or an existing shared namespace.

## Synthetic installation verification (requires a real sandbox cluster)

Place listening synthetic TCP canaries on controlled addresses, with no sensitive service or data. The fixed probe executable has a `serve <unprivileged-port>` mode for a trusted fixture Pod. For example, label the fixture in `delegrove-fixtures` with `delegrove.io/sandbox-route=broker` and make its TCP listener available on port 8443. Create corresponding artifact/mirror fixtures and negative fixtures without the approved label, on a different port, in another namespace and in any other controlled network zone where access must be denied. The trusted verifier must reach the same numeric IP:port canaries before and after the checks to avoid mistaking an unavailable endpoint for an enforced denial. No DNS names, link-local addresses or real external services are used by this fixture. Separately test node-local/metadata and other platform-specific restrictions with the administrator's controlled fixture infrastructure.

Run from a trusted process with network access to the fixtures and a deliberately selected disposable TLS API server. The verifier never uses the default kubeconfig/context implicitly:

```sh
/tmp/sandbox-check verify --policy policy.json \
  --kubeconfig /path/to/disposable-test-kubeconfig --context disposable-test \
  --confirm-disposable \
  --allow-canary <broker-pod-ip>:8443 \
  --allow-canary <artifact-pod-ip>:9443 \
  --deny-canary <unapproved-fixture-ip>:8443
```

For runtimes such as gVisor, a guest may encounter `ENOMEM` or the whole sandbox may terminate instead of returning `EAGAIN` / reporting a kubelet `OOMKilled` reason. Do not interpret that generic failure as a passing verification. On each **trusted dedicated node**, an administrator may run the read-only cgroup v2 observer before starting the probes, for example:

```sh
umask 077
/path/to/sandbox-host-observer --node <exact-kubernetes-node-name> > observations.jsonl
```

Keep it running throughout the probe verification. Arrange a protected append-only JSONL observation channel from the trusted node collectors, readable but not writable by the trusted verifier and inaccessible to sandbox workloads. For multiple nodes, securely aggregate their positive observations without changing the Pod UID, node identity, limit, event counter or timestamp; keep node clocks synchronized. Add `--host-limit-observations /path/to/observations.jsonl` to the explicit verify command. The verifier then requires a fresh, exact Pod UID/node match for the configured `pids.max` plus positive `pids.events max`, and the configured Pod memory limit (including any RuntimeClass overhead) plus positive `memory.events oom_kill`. It also requires actual terminal status and confirmed cleanup. Memory pressure (`max`) or ordinary error alone is insufficient. The memory fixture must not explicitly report that it survived the bounded allocation. This is administrator-trusted independent measurement, not cryptographic node attestation; do not use workload-provided logs or editable/untrusted evidence files. Without this channel, the original strict guest-visible EAGAIN / kubelet OOMKilled checks remain required.

Repeat canary flags as needed; replace the placeholders before running. The check rejects missing static configuration and any extra NetworkPolicy in the sandbox namespace (allows are additive). It then runs two fresh workspace probes, positive/negative TCP connectivity tests, a bounded process-limit probe, bounded memory OOM fixture (touches four times the deliberately small allocation), deadline and graceful cancellation. It verifies exact UID termination and cleanup. The output names the nodes exercised. A failure is not an attestation; do not enable shared tasks if runtime, network, storage or cleanup is uncertain. A successful sample does not prove all nodes or all network paths are safe; repeat on every eligible pool/node configuration and after installation changes. For a stuck gated or unscheduled Pod, the finalizer may deliberately remain. An administrator may reconcile only after proving that no process ran (or independently fencing the affected node); never force-delete as a substitute for proof.

## Durable external probe lifecycle

The PostgreSQL scheduler's existing atomic capacity reservation is reused for the internal `kubernetes-probe` adapter. The ordinary worker still only calls the demo adapter. An external probe record is private database state, not an OData entity. No task prompt, provider credential, repository contents or output enters it.

1. Reserve capacity and fence the attempt in PostgreSQL. Freeze the original launch fence, exact namespace UID, desired Pod name, plan digest and runtime budget. Recheck live static installation objects, membership and deadline.
2. Commit a one-shot create intent before a provider Create request; if the reply is ambiguous, never repeat Create. Recover by reading the original still-gated Pod and comparing its admitted spec and immutable plan. Bind its UID without replacing a previously bound identity.
3. Commit a one-shot activation intent before opening the scheduling gate; validate the real admitted spec and current installation again. An expired/recovered owner cannot activate an existing Pod. It cancels or inspects that original workload instead. The synthetic probe has no user data, so it cannot obtain provider credentials even if a cancellation races activation.
4. Keep the reservation through cancellation, expiry and provider failure. Observe exact UID/container terminal evidence, and persist the digest and positive evidence **before** removing the finalizer. Revalidate the namespace incarnation and check the same terminal status if the Pod still exists. Absence after a *durable matching terminal receipt* can complete recovery; absence after ambiguous create cannot.
5. Persist confirmed cleanup, then atomically finalize execution/session, terminal event and capacity release. DB event failure rolls the transaction back. A fence takeover preserves the original launch identity and receipts, never retries an abandoned execution or releases an uncertain workload. A never-requested create can safely finish; a request with unknown outcome or a gated/unscheduled Pod without positive termination proof remains held for operator reconciliation.

The coordinator is tested with a synthetic provider and the real node-free Kubernetes API plus disposable PostgreSQL. It does not expose a worker command or permit real OpenCode launches. The demo DB role cannot read/write the receipt table. A future explicitly verified external worker will require a separately provisioned restricted role (including receipt insertion/update, not deletion), adapter-specific admission/worker selection and protection against using a different cluster or runtime configuration. Do not mix independently configured demo/external workers before that policy exists. Live runtime and CNI verification is separate; an uncertain cleanup can leave capacity charged rather than risking a duplicate execution.

## Current limitations

- The CLI and driver are for installation probes only; the worker is intentionally **not integrated** with external workloads.
- The development workspace itself has no live runtime or CNI. The separate disposable GitHub-hosted gVisor/Calico smoke is used for real runtime checks; unit/API tests alone exercise the requested spec, admission and exact UID lifecycle, but cannot prove isolation, real memory/PID enforcement or network enforcement.
- The durable lifecycle and fixed probe adapter exist internally; enabling the external worker, actual per-pool runtime/network/storage verification, execution-scoped broker grants and real OpenCode invocation remain prerequisites. Keep issue #18 open until the runner-specific prerequisites are met.

Adapter partitioning is server-owned: a new shared session records its selected
execution adapter, and leases, claims and reconciliation require the same
partition. Demo remains the default; the shared server command does not yet
enable external execution. Existing demo roles must receive
`GRANT SELECT (execution_adapter) ON sessions TO delegrove_worker` when the
schema gains this column. The separate external role and explicit cluster /
installation verification are still required before enabling the external
worker command. Existing shared demo tasks remain assigned to the demo adapter.
