# Architecture and implementation roadmap

Delegrove separates an authenticated management plane from trusted execution
coordination and isolated agent workloads. See the [milestones](https://github.com/NLstn/delegrove/milestones)
for the current work rather than treating this architecture as a release claim.

There are three deliberately different execution paths:

| Path | Current status |
| --- | --- |
| Local development | Loopback-only simulation or experimental Docker; not a hardened isolation boundary. |
| Shared management preview | OIDC, PostgreSQL, OData and an optional independent resource-free simulation worker. |
| Private Kubernetes workspace | Real, one-shot OpenCode execution qualified in disposable hosted Kubernetes with synthetic identities, sources and provider endpoints. Public real workspace assignment is still disabled. |

## Management plane

The React dashboard uses go-odata for scoped session reads and navigation. Native
POST to Sessions admits a task, resolves quota and an immutable environment
snapshot, and creates the initial execution and event in one transaction.
The API owns lifecycle and scope fields; callers cannot select an execution
adapter, owner, lease holder or installation. Cancellation uses a bound
action. OIDC determines the user and team membership on every scoped request.

Personal environments can be edited, cloned and rolled forward or back to an
approved immutable revision. The compiler resolves personal preferences,
team and platform approval, and commit-specific repository preferences, then
freezes the model, settings, asset digests and credential references at
submission. It never imports raw credentials into a profile. Actual workspace
execution supports approved text instructions, skills and native Jira MCP.
Unimplemented asset types (including arbitrary plugins) fail closed. See
[environment manifests](environment-manifest.md).

## Private workspace lifecycle

The following diagram describes the **disposable private qualification**
topology. It is not a public dispatch path. The preview API still admits
demo work only; the hosted qualification fixture assigns only its own known
synthetic queued records to the private workspace partition.

```mermaid
flowchart TD
 Browser[OIDC browser] --> API[Management API and owner artifact reader]
 API --> DB[(PostgreSQL: scoped sessions, snapshots, usage and journals)]
 API --> Vault[OpenBao KV-v2: reusable owner credentials]
 API --> GitHub[Approved GitHub API: read entitlement]
 Worker[Restricted trusted workspace worker] --> DB
 Worker <-->|Private mTLS, fenced authority| Control[Independent trusted workspace control]
 Control --> DB
 Control --> Vault
 Control --> GitHub
 Control --> Gateway[Approved LiteLLM gateway and Jira endpoints]
 Control <-->|Scoped named operations| Kube[Kubernetes API and CSI]
 Kube --> Stage[1. Isolated source-staging Pod]
 Kube --> Agent[2. Isolated OpenCode agent and inference sidecar]
 Kube --> Collect[3. Read-only result collector Pod]
 Stage --> Volume[(Single-execution RWOP CSI workspace)]
 Agent --> Volume
 Volume --> Collect
 Stage <-->|Phase identity via private relay| Control
 Agent <-->|Workload identity via inference relay| Control
 Collect -->|Scoped transfer, no upstream write| Control
 Control -->|Verified encrypted result| DB
```

The scheduler reserves capacity transactionally using team, member and user
ceilings. Claims and recovery are partitioned by a verified installation
binding. A small trusted worker obtains only the scoped Kubernetes privileges
necessary for the current phase; neither the worker nor the agent receives
reusable user provider credentials.

The independent control process owns phase signing, current authorization,
source/collector transfer, inference/MCP brokering and encrypted result
construction. The stage, agent and collector have separate immutable Pod
identities; only the approved phase accesses the workspace at any moment.
The agent runs pinned OpenCode CLI, receives no GitHub/PAT/model key or general
Kubernetes token, and reaches approved provider operations through fixed
private mTLS relays. The collector reads the exact workspace and the trusted
control process builds and encrypts the patch. There is no upstream write
in this path. Owner downloads recheck current repository and team access.

See [workspace storage](workspace-storage.md), [sandbox qualification](kubernetes-sandbox.md),
[connections](connections.md), [inference](inference.md) and [artifacts](artifacts.md).
For the qualified topology and installation prerequisites, follow the
[separate private package](../deploy/helm/delegrove-private/README.md) and
[API preview deployment](deployment-preview.md). A small internal pilot can
use dedicated trusted and isolated runner nodes/namespaces; a broader
enterprise deployment should use distinct trusted platform and runner clusters.

## State and recovery

A Session is the logical user task, Execution is a worker attempt, and
SessionEvent stores scoped state/output records. Currently the one-shot
workspace path creates one execution; interactive resume is not implemented.

```text
queued -> running -> succeeded / failed
queued -> cancelled
running -> cancel_requested -> cancelled
```

An internal WorkerLease progresses through startup, executing, cleaning and
terminal. Mutations require the matching worker, fence and valid
database-clock lease. The workspace journal records original launch identity
and exact namespace, claim, PV, Pod and credentials, one-shot creation and
activation intents, positive stop and storage reclaim evidence.

A lost worker cannot be replaced by replaying the launch. The distinct
successor waits for genuine lease expiry, obtains a new cleanup-only fence
and must positively reconcile the original workload. An absent Pod or expired
lease alone is not proof of safe completion. Capacity stays reserved until the
stop, credential retirement, exact storage reclamation and terminal usage
receipt are committed. The older local Docker prototype does not provide
these guarantees.

## Review boundaries

- **API trust:** OIDC/session authentication, immutable owner/team scope,
  current membership and authorization epochs; verify denied navigations,
  collections, counts, mutations and result URLs.
- **Trusted services:** PostgreSQL, the control/API processes and approved
  infrastructure are in the trusted boundary. Use independent DB roles,
  controller/phase/workload signing material, protected artifact keys and a
  credential vault. The worker's static and execution-specific permissions
  remain narrower than control/API permissions.
- **Workloads:** dedicated gVisor runtime, enforcing CNI and exact egress,
  restricted admission and scoped RBAC, pinned images, isolated storage,
  memory/CPU/process limits. No ambient host tools, socket, shared user keys
  or general work-to-control access.
- **Results:** bounded output and encrypted owner-scoped artifacts; approval
  of downloads is not authorization to publish or merge upstream changes.
- **Operational trust:** actual deployment pins, backup, retention, key
  rotation and incident recovery are operator responsibilities. Green
  disposable CI is not evidence that a different installation is secure.

For current evidence, see [pilot qualification](pilot-qualification.md)
and [verification](verification.md); use the [operator go/no-go checklist](pilot-operations.md)
before any rollout. Real-user execution and production dispatch require a
separate reviewed implementation and explicit sign-off.

## Next milestones

1. **Interactive sessions ([#29](https://github.com/NLstn/delegrove/issues/29))**:
   versioned private OpenCode server client, authorized durable event replay,
   SSE and bounded owner follow-ups/permission decisions. The existing
   one-shot adapter remains the noninteractive fallback.
2. **Suspend and resume ([#30](https://github.com/NLstn/delegrove/issues/30))**:
   encrypted bounded workspace/state checkpoint, release capacity while
   suspended, then reacquire fresh authorization and a new execution lease.
3. **Draft PR publishing ([#31](https://github.com/NLstn/delegrove/issues/31))**:
   separate trusted GitHub App publisher, exact reviewed diff/destination,
   idempotent reconciliation; no agent write privilege and no auto-merge.
4. **Operations and capacity ([M6](https://github.com/NLstn/delegrove/milestone/6))**:
   operator dashboards, audit export, restore drills, measured budget decisions
   and multi-worker scale. Short-task orchestration overhead is tracked in
   [#114](https://github.com/NLstn/delegrove/issues/114).
5. **Optional runner backends ([#45](https://github.com/NLstn/delegrove/issues/45))**:
   evaluate standalone Docker only for trusted, dedicated small deployments,
   managed container/microVM options and their measured isolation/lifecycle.
   See the [backend evaluation and qualification plan](runner-backend-evaluation.md).
   Kubernetes remains first.

## Implementation decisions

- Use go-odata v1.2.0 and Go 1.26.12; management CRUD, navigation and bound
  lifecycle actions are OData, private coordination protocols are not.
- Local development is explicit and loopback-only; shared admission remains
  synthetic until reviewed. Do not equate ordinary containers with a strong
  untrusted-workload security boundary.
- The current frontend polls scoped state. Do not expose a stub SSE endpoint
  as interactive support before #29's replay and revocation tests pass.
- Project: Delegrove; Go module: `github.com/nlstn/delegrove/backend`.
