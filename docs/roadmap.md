# Delegrove roadmap

**First workplace release · M4** — An engineer signs in, selects a team and asks OpenCode to fix a bug described in Jira. Delegrove checks out an authorized private repository, applies the engineer’s approved settings and skills, and runs tests. The engineer gets a patch, a test report and a usage breakdown. The sandbox is destroyed. No upstream writes are enabled.

The [current scaffold](architecture.md) is a local development tool. It already creates sessions transactionally, runs one worker and shows events in React. The Docker adapter uses a development key and a one-shot CLI. Keep it local. Shared deployment depends on the gates below.

## Delivery sequence

Milestones describe demonstrable outcomes. Independent issues may proceed in parallel once their linked dependencies are complete. Dates depend on staffing and the pilot infrastructure.

| Milestone | Exit test | Implementation issues |
| --- | --- | --- |
| [M1 · Identity and team access](https://github.com/NLstn/delegrove/milestone/1) | Two teams sign in to the demo. Peers and admins cannot read or change someone else’s tasks. | [#11](https://github.com/NLstn/delegrove/issues/11) [#12](https://github.com/NLstn/delegrove/issues/12) [#13](https://github.com/NLstn/delegrove/issues/13) [#14](https://github.com/NLstn/delegrove/issues/14) |
| [M2 · Isolated runners and quotas](https://github.com/NLstn/delegrove/milestone/2) | Concurrent workers respect all limits. Killing a worker leaves no orphan job or duplicate charge. | [#15](https://github.com/NLstn/delegrove/issues/15) [#16](https://github.com/NLstn/delegrove/issues/16) [#17](https://github.com/NLstn/delegrove/issues/17) [#18](https://github.com/NLstn/delegrove/issues/18) [#19](https://github.com/NLstn/delegrove/issues/19) |
| [M3 · Personal environments and LiteLLM](https://github.com/NLstn/delegrove/milestone/3) | Two users pick different skills and models. Gateway records show the right user and team for each execution. | [#20](https://github.com/NLstn/delegrove/issues/20) [#21](https://github.com/NLstn/delegrove/issues/21) [#22](https://github.com/NLstn/delegrove/issues/22) [#23](https://github.com/NLstn/delegrove/issues/23) [#24](https://github.com/NLstn/delegrove/issues/24) |
| [M4 · Self-hosted pilot](https://github.com/NLstn/delegrove/milestone/4) | IT installs from scratch. Two teams complete the private-repository workflow and pass the revocation drill. | [#25](https://github.com/NLstn/delegrove/issues/25) [#26](https://github.com/NLstn/delegrove/issues/26) [#27](https://github.com/NLstn/delegrove/issues/27) [#28](https://github.com/NLstn/delegrove/issues/28) |
| [M5 · Interactive sessions and draft PRs](https://github.com/NLstn/delegrove/milestone/5) | An owner resumes work after suspension and can publish exactly the diff they reviewed, once. | [#29](https://github.com/NLstn/delegrove/issues/29) [#30](https://github.com/NLstn/delegrove/issues/30) [#31](https://github.com/NLstn/delegrove/issues/31) |
| [M6 · Production operations and capacity planning](https://github.com/NLstn/delegrove/milestone/6) | Operators demonstrate recovery under load and publish a tested capacity envelope and budget decision. | [#32](https://github.com/NLstn/delegrove/issues/32) [#33](https://github.com/NLstn/delegrove/issues/33) [#34](https://github.com/NLstn/delegrove/issues/34) |

**Start with [OIDC and stable identity](https://github.com/NLstn/delegrove/issues/11).** After memberships exist, split work between OData ownership checks and the quota policy model. Once both are ready, profile compilation can proceed alongside the worker changes. Test the gateway against a synthetic repository before connecting private code.

## Who controls what

Use one organization per installation initially. Model a user once by OIDC issuer and subject. A membership connects that user to one team with a role, defaults and optional exceptions. A user can join several teams. Every session has one immutable owner and one accountable team.

| Actor | Allowed responsibilities | Boundary |
| --- | --- | --- |
| Platform admin | Configure identity, team mappings, runner pools, global ceilings, approved services and retention. Suspend users or stop workloads for safety. | Administrative operations expose operational metadata only. No implicit access to prompts, code, transcripts or credentials. |
| Team admin | Manage permitted memberships, templates, member exceptions within ceilings and team usage. | Cannot change managed IdP grants, widen platform limits or impersonate members. |
| Member | Manage personal profiles and connections, delegate work and inspect, cancel or resume owned sessions. | Team membership alone never grants access to a colleague’s session. |
| Worker | Claim an execution, report events and release its lease. | Only the active attempt can use its grants. No user impersonation or vault browsing. |

Keep a searchable **Users → Teams → Members** administration flow. Show inherited defaults beside exceptions, their expiry and the effective result. An IdP group mapping can grant a membership on login. Reconcile membership changes outside login too. On removal, block queued work, end active grants and streams, stop affected executions and require fresh authorization before resume. Audit actor, action, scope, outcome and time.

Preserve native `POST /odata/Sessions`, title-only `PATCH` and bound `Delegrove.Cancel`. Accept a team selection and size, derive the owner from the authenticated principal and validate all references in the creation transaction. Freeze the profile revision and resolved inputs. Keep mutable policy checks live. Apply row scoping before filtering, expansion, counting or aggregation, including direct access to executions, events and artifacts. Leave unsupported query paths disabled.

## A remote environment in the user’s context

A profile describes the tools and preferences to load. A connection identifies the account that may perform an operation. Keeping them separate lets a team share a profile without sharing credentials.

1. **IT publishes a baseline.** Pin the image, OpenCode version, toolchains and approved plugin builds. Define allowed model aliases, MCP endpoints, skills, outbound destinations and runner sizes.
2. **The team supplies a template.** For example, a Go template can select an approved Go image, testing instructions, a code-review skill and the Jira reader. The template contains logical connection names.
3. **The user personalizes it.** Import selected settings and skills after a local preview. Map local commands to approved remote equivalents. Exclude authentication files, local paths and embedded secrets. Show which settings were rejected and why.
4. **Delegrove resolves the session.** Apply preference defaults in platform, team, user and approved repository order. Enforce all hard restrictions independently. Save a manifest digest, asset revisions, model alias, size and source commit. A later template edit cannot silently change an existing task.
5. **The worker starts a fresh sandbox.** A trusted fetcher stages the selected commit. Render a clean OpenCode home from the manifest. Treat repository configuration, plugin discovery, skills and MCP output as untrusted. Prevent unexpected executable extensions from loading. Enforce network and credential policy outside OpenCode.
6. **The broker grants narrow access.** Bind each grant to the owner, team, execution, lease, audience, allowed operations and expiry. Prefer user OAuth. Store reusable PATs and API keys in a vault behind the broker. Revoke on cancellation, completion, suspension, lease loss or access removal. Never restore grants from a checkpoint.

### Example access path

```mermaid
flowchart TD
    U["Engineer"] -->|"OIDC and selected team"| A["Delegrove API"]
    A --> D[("PostgreSQL")]
    W["Worker"] -->|"Claim and reserve"| D
    W -->|"Create isolated execution"| S["OpenCode sandbox"]
    S -->|"Execution grant"| B["Credential broker"]
    B -->|"Resolve connection"| V["Vault"]
    B -->|"Inference"| L["LiteLLM"]
    B -->|"Approved MCP tool"| J["Jira"]
    B -->|"Authorized checkout"| G["Git provider"]
    S -->|"Diff and test report"| R["Private artifact store"]
    A -->|"Owner access check"| R
```

The diagram shows trust relationships. Repository checkout runs in the trusted fetcher behind the broker. A sandbox receives a clean tree and can propose changes locally. A Jira grant can read the nominated issue within the user’s project permissions. Neither path gives the sandbox a reusable credential. In M5 a separate publisher rechecks write permission and requires approval tied to the exact repository, base commit, branch and diff digest.

## Capacity and fairness

**Enforce concurrency, size, submission rate and deadlines first.** Measure CPU seconds and size-weighted runtime from day one. Decide whether to enforce recurring compute budgets after observing the pilot. The following numbers are starting points for load tests. Operators can tune them without rebuilding the service.

| Size | vCPU | RAM | Scratch disk | Runtime factor |
| --- | ---: | ---: | ---: | ---: |
| Small | 1 | 2 GiB | 5 GiB | 1× |
| Medium | 2 | 4 GiB | 10 GiB | 2× |
| Large | 4 | 8 GiB | 20 GiB | 4× |

| Example policy | Allowed sizes | Active per member | Active in team | Team CPU / RAM ceiling | Submissions per minute per member / team | Max execution |
| --- | --- | ---: | ---: | --- | --- | --- |
| Standard | S, M | 2 | 6 | 12 vCPU / 24 GiB | 5 / 20 | 30 min |
| Build | S, M, L | 3 | 10 | 24 vCPU / 48 GiB | 10 / 40 | 60 min |

- **Resolve policy.** Take the intersection of allowed sizes and the tightest applicable hard ceilings. A time-limited member exception replaces only the team’s member default. Cap each user at three active executions across all teams in this example. An unset value inherits its default. Zero capacity disables starts.
- **Check submission.** Reject unauthorized sizes or teams immediately. Limit queued jobs per user and team. Rate-limit new submissions with a token bucket and return retry guidance on HTTP 429. Keep cancellation available. Queue valid work when capacity is temporarily full and show the binding reason.
- **Reserve on claim.** Rotate across eligible teams, then users. Age waiting jobs and reserve room for large jobs that would otherwise starve. In one PostgreSQL transaction, recheck access, reserve active slots, CPU and RAM at all scopes and acquire a fenced lease. Reserve through startup and teardown. Release exactly once when the workload is confirmed gone.
- **Example.** A user with two Standard executions can start one Build execution if capacity permits. A fourth waits even if Build has free slots. Six Large executions already consume Build’s 24 vCPU. Its seventh job waits despite the ten-slot limit.

### When to add a time budget

CPU seconds measure actual processing. They miss the memory and capacity held while an agent waits for inference. Raw container seconds count a small and a large sandbox equally. For a fixed runner pool, start with **weighted minutes = allocated seconds × frozen size factor / 60**. Ten minutes on Medium consumes 20 weighted minutes. Five minutes in the queue consumes zero.

Meter from allocation until release, including waits while the sandbox holds capacity. Record queue delay, active CPU, peak RAM, inference latency, startup failures and cleanup lag separately. Stop metering suspended work once resources are released. Apply storage limits to retained data. Deduplicate settlement by execution and interval. Credit infrastructure failures separately.

Review the first full pilot usage cycle. If a few users can monopolize capacity despite fair scheduling, replay demand against member and team budgets. Start with warnings at 80% and 100%. If enforcement is justified, reserve short intervals against both budgets, reconcile actual time, and reset monthly at 00:00 UTC on the first day. At exhaustion, block new starts and resumes. Checkpoint active work before its reserved interval ends where supported. Show the reset time and exception path. Keep enforcement optional.

## LiteLLM integration

Borrow LiteLLM’s team membership, default allowance, per-member exception and shared ceiling concepts. Use the existing gateway as the authority for model access, requests and tokens per minute, parallel inference requests, pricing and spend. Delegrove owns execution policy, sandbox lifecycle and compute accounting. One session may make many inference calls.

| Mode | Integration contract |
| --- | --- |
| Pilot · existing virtual key | IT maps a Delegrove team to a LiteLLM team and verifies the user association. Bind a team-scoped, user-owned key through trusted provisioning or gateway metadata. The broker injects it upstream. No gateway administration privileges are required at runtime. |
| Optional · managed virtual keys | Where a suitably scoped issuer exists, mint short-lived keys for the mapped user and team with a restricted model list, duration and budget. Revoke on termination and reconcile failed revocations. Keep master keys outside Delegrove. |
| Optional · federated identity | When the gateway edition supports JWT authentication, use a short-lived token issued for the gateway with verified user and team claims. Never forward a browser session token as a worker credential. |

Use the pinned OpenCode LiteLLM provider through a restricted endpoint. Test model discovery, streaming and tool calling against the deployed versions. Intersect gateway visibility with local policy. Strip caller-supplied identity and routing headers. If mapping or authorization fails, stop and explain the missing connection. Never fall back to a shared provider key.

Associate gateway request IDs with the execution. Show tokens, cost and freshness next to runtime. Reconcile delayed records without double-counting. Mark unavailable spend as unknown. Respect retry guidance for transient throttling and surface a hard budget denial immediately. Do not copy prompts into usage reports.

## Operating the pilot

Ship one documented Helm installation for the shared pilot. Use external PostgreSQL, a sandbox-capable Kubernetes runtime, enforced network policy, encrypted artifact storage, a vault, OIDC and an existing LiteLLM gateway. Keep the local SQLite demo for contributors. Run isolation and egress checks before accepting real data.

The [pilot checklist](https://github.com/NLstn/delegrove/issues/28) includes offboarding during execution, worker failure, quota recovery, artifact expiry and denial of cross-team reads. IT must be able to halt admissions and revoke grants. Delay general availability until recovery, retention, capacity and upgrade drills pass.

Defer webhook-triggered automation, service identities, GitLab publishing, Jira writes and automatic provisioning of gateway accounts until there is a concrete pilot need. Any future webhook must verify the sender, deduplicate deliveries and map the actor to authorized access. Keep automatic merging out of scope.

## Design references

- [LiteLLM identities](https://docs.litellm.ai/docs/proxy/identities_and_budgets), [team member budgets](https://docs.litellm.ai/docs/proxy/team_member_budgets), [virtual keys](https://docs.litellm.ai/docs/proxy/virtual_keys) and [JWT mappings](https://docs.litellm.ai/docs/proxy/jwt_user_team_auth) inform the role and gateway split. Confirm edition requirements before enabling optional features.
- [OpenCode provider setup](https://opencode.ai/docs/providers/), [configuration](https://opencode.ai/docs/config/), [plugin loading](https://opencode.ai/docs/plugins/) and [API](https://opencode.ai/docs/build/api) define the compatibility tests needed for each pinned runner release.
- [Coder quotas](https://coder.com/docs/admin/users/quotas) illustrate template costs and group allowances. [GitLab compute minutes](https://docs.gitlab.com/ci/pipelines/compute_minutes/) provide the runtime multiplier precedent. Delegrove uses one accountable team per session and a separate cross-team user limit.
- [Kubernetes multi-tenancy](https://kubernetes.io/docs/concepts/security/multi-tenancy/) covers workload boundaries. [Kueue fair sharing](https://kueue.sigs.k8s.io/docs/concepts/fair_sharing/) is a reference for larger pools. Keep admission in PostgreSQL for the pilot.
