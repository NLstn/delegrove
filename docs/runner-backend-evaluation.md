# Optional runner backends

Decision for [#45](https://github.com/NLstn/delegrove/issues/45), reviewed
30 December 2026. **Kubernetes remains the first backend.** This is a
documented capability comparison, not a supported provider list or a
cloud benchmark. No cloud resources were provisioned and no cloud
credentials were used. Current implementation evidence is in
[pilot qualification](pilot-qualification.md) and
[scale evaluation](pilot-scale-evaluation.md).

## Which option would be worth testing?

| Option | Useful deployment | Isolation and lifecycle | Qualification cost |
| --- | --- | --- | --- |
| Kubernetes + gVisor + network policy + CSI | Internal pilot, existing cluster | Disposable Pods, verified runsc boundary, separate trusted staging/collector and reclaimed RWOP storage; current synthetic path | Already tested; repeat at intended topology and scale |
| AKS + Kata | Azure organization with a managed Kubernetes platform | Separate guest kernel per Pod, Kubernetes scheduling and policy; storage/network/control plane are separate concerns | Closest to current lifecycle; verify actual runtime, CSI exclusivity, CNI and host observation instead of trusting a RuntimeClass name |
| AWS ECS Fargate | AWS organization without a runner cluster | Dedicated isolated task per execution; task-level compute/storage/network boundary. Separate tasks for trust tiers are necessary | New provider adapter, scoped control identity, transfer/proof/reconciliation protocol; no access to underlying host observation APIs |
| Azure Container Apps Sandboxes | Azure organization without a runner cluster, particularly interactive use | Managed microVM, resource tiers, policy-driven egress, native suspension/snapshot options | Promising for interactive tasks; new provider adapter and fresh authorization semantics, availability and exact cleanup must be proven |
| Rootless Docker in a dedicated Linux VM | Small, trusted, single-operator deployment | Fresh disposable container, still shares host kernel; no untrusted multitenancy | Smallest deployment footprint, but verify effective CPU/memory/PID controls and restricted egress before enabling |
| Standalone KVM microVM (e.g. Firecracker) | Self-hosted installation requiring a VM boundary without Kubernetes | Per-VM guest kernel; operator owns jailer, guest images, private networking, process/disk cleanup and patching | Highest infrastructure burden; evaluate only if a real non-Kubernetes use case emerges |

AKS is a variation on the first backend rather than a new scheduler.
The [official AKS sandboxing guide](https://learn.microsoft.com/en-us/azure/aks/use-pod-sandboxing)
distinguishes generally available Kata isolation from its preview runtime
and lists node/image/storage limitations. Do not select a preview runtime
for production without an explicit operator decision. A VM boundary alone
does not authorize sharing storage or lowering network/credential controls.

Rootless Docker avoids running the daemon as root, but requires cgroup v2
and systemd to enforce its cgroup-related resource flags; unsupported setup
can ignore those flags. Fail startup if effective controls cannot be
demonstrated. See [rootless operation](https://docs.docker.com/engine/security/rootless/)
and [resource limitations](https://docs.docker.com/engine/security/rootless/tips/).
No socket/host-path mount into the workload, fallback to rootful Docker,
or untrusted tenant sharing. Firecracker needs Linux/KVM and an independently
hardened host; its [production host guide](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)
and [getting-started guide](https://github.com/firecracker-microvm/firecracker/blob/main/docs/getting-started.md)
are prerequisites, not proof of Delegrove integration.

## Managed-provider design constraints

**Fargate:** use a dedicated task for each untrusted execution, never a shared
service that accepts arbitrary user tasks. Do not put trusted credential
materialization or result collection into a sidecar in the same security
boundary as untrusted code. ECS task IAM permissions are accessible to
workload containers; keep provider control IAM outside the task, with no
write-capable or reusable user credential injected in it. The separate
execution role supports image pull and logging by the service. See
[Fargate isolation](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-security-considerations.html),
[task roles](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)
and [execution roles](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html).

Persist the planned task definition digest, cluster/account/region and
launch fence before creating a task. ECS [idempotency](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ECS_Idempotency.html)
can assist within its documented token lifetime but never replaces the
durable one-attempt ledger. Exact Task ARN and positively observed
terminal state must precede cleanup/release; [DescribeTasks](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DescribeTasks.html)
does not retain stopped tasks indefinitely. Missing data or a lost create
response remains uncertain. Independently validate private transfer,
credential revocation, positive stop, result collection, volume cleanup
and runtime telemetry. No library-owned access to production AWS APIs.

**Container Apps Sandboxes:** [Microsoft's overview](https://learn.microsoft.com/en-us/azure/container-apps/sandboxes-overview)
describes isolated microVMs, programmable lifecycle, private networking and
different image/storage options. Its [egress policies](https://learn.microsoft.com/en-us/azure/container-apps/sandboxes-egress-policies)
can restrict traffic outside the guest; still require Delegrove's broker
authorization and exact per-attempt retirement. The cloud sandbox manager
role stays in the trusted controller, not an agent.

The provider's [snapshot lifecycle](https://learn.microsoft.com/en-us/azure/container-apps/sandboxes-snapshots-state-management)
may preserve memory, disk or both. **Do not directly resume a suspended
provider VM as a Delegrove authentication mechanism.** It could preserve
old process credentials, active sockets, queued actions or agent state.
Keep the existing verified logical checkpoint boundary: stop the old
attempt, retire grants, release capacity only after evidence, reauthorize
and allocate a fresh attempt, restore only independently qualified content.
Consider native provider snapshots solely after a separately reviewed
design proves equivalent identity, isolation, revocation and no-write-replay
semantics. No public anonymous ingress. Check region availability, API and
service limits, and subscription-specific security and billing rules before
any pilot.

## Compare actual cost and latency, not advertised startup

Use the same pinned runner, two synthetic teams, resource tiers, repository
fixture, packaging and model stub for every backend. Measure cold and warm
submission-to-ready, actual work, stop-to-reclaim and end-to-end p50/p95
separately. Include failures, cancellation, credential retirement, large
workspaces, interrupted transfer, lost create/cleanup replies and recovery
by another worker; assert identical owner isolation and one usage receipt
per attempt. Measure idle capacity, volume/snapshot retention, image pulls,
network, storage and logs separately from compute. Unknown telemetry stays
unknown; do not compare guest CPU with reserved host allocation as if equal.

- **Fargate:** [AWS pricing](https://aws.amazon.com/fargate/pricing/) charges
  Linux tasks per billed resource-second starting with image download and
  ending at termination, with a 60-second minimum. Estimate each trusted
  phase and agent task separately: max(60, billed seconds) × the selected
  regional vCPU/memory/storage per-second rates; include network/log/image
  costs. A platform allocation interval is not the AWS billing interval.
- **Azure:** [Container Apps pricing](https://azure.microsoft.com/en-us/pricing/details/container-apps/)
  describes per-second charging for Sandboxes. Verify the actual regional
  resource tier, suspension/snapshot and storage meters with the selected
  account. Do not assume suspended snapshots are free, or that a generic
  Consumption plan's grants apply to every sandbox meter.
- **Self-hosted/AKS:** compare measured worker-node occupancy, idle and
  reserved capacity, node/cluster cost and paid storage/network, plus
  administrator and security-maintenance time.

Use [pilot budget analysis](compute-budget-evaluation.md) as the current
synthetic baseline; do not infer provider costs from its simulated weights.
Publish actual rates with region, date, SKU and currency only when the
operator has chosen a deployment and provided approved pricing context.

## Recommendation

Finish the Kubernetes pilot. If a team already operates AKS, test its
approved Kata variant before writing a new adapter. If it explicitly needs
a cluster-free Azure runner, Container Apps Sandboxes is the first managed
alternative to qualify; use ECS Fargate for an AWS-first customer. Rootless
Docker can be a separately labeled trusted developer deployment. Do not
implement each backend speculatively: an optional provider can implement
the same reviewed lifecycle and evidence boundary only after the actual
pilot identifies the need. This environment has no Docker/KVM or cloud
runner available to execute the comparison; all provider-specific runtime,
cost and isolation tests above remain pending.
