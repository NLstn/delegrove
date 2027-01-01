# Recurring compute budget evaluation

Decision for [#33](https://github.com/NLstn/delegrove/issues/33): **keep
reporting, not monthly enforcement**. We have evidence that short isolated
workspace sessions carry considerable orchestration cost. We do not yet
have a representative production demand distribution or actual CPU data
for the installed workspace cases. The existing per-user/team active,
queue, rate, size, CPU/memory reservation and runtime ceilings remain the
enforcement mechanism.

## Frozen measured evidence

The actual installed two-team fixture in [#116, CSI job
162528227537](https://github.com/NLstn/delegrove/actions/runs/52532191655/job/162528227537)
emitted a status-only schema-1 report at 14:29:56 UTC. The exact
microseconds and synthetic team association used here are copied in
[compute-budget-pilot-samples.json](fixtures/compute-budget-pilot-samples.json);
the ownership association follows the fixture's Alpha/Beta cases, Alpha's
preclaim cancellation and active revocation, and Beta's worker-loss
recovery. These were **synthetic qualification tasks**, not employee
activity or chargeable production usage. The actual elapsed time includes
the guarded setup, evidence collection and cleanup costs.

| Synthetic team | Terminal attempts | Allocated minutes | Observed queue seconds | Agent runtime seconds | Allocation outside observed agent runtime, s | Measured CPU seconds |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Alpha | 3 | 6.692 | 153.303 | 15 (2 attempts) | 386.537 (2 attempts) | Unknown (0/3) |
| Beta | 2 | 8.801 | 48.238 | 141 (2 attempts) | 387.063 (2 attempts) | Unknown (0/2) |

Alpha's preclaim cancellation reserved exactly zero compute. Allocation
outside the observed agent runtime includes source/volume staging, runner
activation, collection, evidence checks, pauses between orchestration
phases and reclaim; it is **not measured CPU idle time**. No actual
resource usage or accepted runner size weights were present in that
schema-1 measurement log. At an illustrative 1× weight those allocated
minutes would equal weighted minutes; at 2× they would be 13.385 and 17.602.
These are sensitivity examples, not the pilot's actual weights or costs.

The later [#131 installed native interactive validation](https://github.com/NLstn/delegrove/actions/runs/52691482748/job/163069168109)
also printed actual 288.383 and 281.693 seconds allocated for the first two
reported interactive completions, with 54 and 52 seconds observed agent runtime;
CPU/memory again unknown. That report is a subset of the scenario, not the
complete suspended/resumed-session accounting ledger. Do not mix it into
the earlier team totals. See the [actual validation PR](https://github.com/NLstn/delegrove/pull/131)
and its successful interactive CSI job for the exact qualification.

## Deterministic hypothetical mixed-workload replay

Run the offline, dependency-free sensitivity exercise:

```sh
python3 scripts/compute-budget-replay.py
python3 scripts/test-compute-budget-replay.py
```

This simulation is deliberately **not** a model of measured demand. It
assumes 20 workdays, two worker slots, two teams each submitting four jobs
simultaneously per day, alternating available team turns. A model-heavy
job assumes 300 reserved seconds, 30 CPU seconds and weight 1×. A build-heavy
job assumes 600 reserved seconds, 900 CPU seconds (parallel CPU work) and
weight 2×. These values are invented scenario inputs, not claims about
OpenCode, the runner or provider. The model-mix team has 3 model-heavy
and 1 build-heavy job per day; build-mix has 3 build-heavy and 1 model-heavy.
The hypothetical equal cap is 800 weighted minutes, with a warning at
80% of the cap.

| Policy | Model-mix completed / denied | Build-mix completed / denied | Model-mix weighted min | Build-mix weighted min |
| --- | ---: | ---: | ---: | ---: |
| Reporting | 80 / 0 | 80 / 0 | 700 | 1,300 |
| Warning only | 80 / 0 | 80 / 0 | 700 | 1,300 |
| Strict admission | 80 / 0 | 49 / 31 | 700 | 800 |

In the reporting/optional warning scenario, allocated wall-clock minutes
are 500 and 700, assumed CPU seconds 19,800 and 54,600 respectively. Both
warning-only and reporting admit exactly the same jobs. The admitted
queue p95 is 1,500s for model-mix and 1,200s for build-mix under these
artificial simultaneous bursts. Strict admission still leaves those
p95s unchanged in this scenario, but rejects 23 build-heavy and 8
model-heavy jobs in build-mix. The rejected jobs are excluded from the
wait percentile: a shorter queue after denial is not improved service.
The exercised strict route reserves each entire, already known,
hypothetical job allocation and settles it once, so simultaneous simulated
admissions cannot exceed the fictional cap. **There is no production
enforcement implementation.**

## Pilot measurement and decision gate

Use the existing authorized Personal/Team usage reports: raw reserved
seconds, exact size-weighted minutes from frozen accepted size revision,
queue delay, measured CPU seconds and peak memory where available; all
include coverage rather than substituted zero. Use the platform operations
snapshot for aggregate startup and cleanup latency. Track request mix
independently, without inspecting prompts, in an operator-approved
synthetic or explicitly authorized pilot; compare compilation-heavy,
model-heavy, suspended/restarted, cancellation and infrastructure failure
cases under identical sizes and isolation. Capture actual CPU measurement
availability and separate observed agent runtime from reservation
overhead. Derive a defensible workload-independent metric only after
these measurements. A CPU metric says nothing about model spend and
reserved-but-unused capacity still costs a slot.

### Distinguish sampled consumption from final receipts

The schema-6 synthetic qualification report adds per-phase and
per-attempt `host_sampled_cpu_lower_bound_us` and
`host_sampled_peak_lower_bound_bytes`, with explicit counts of sampled
CPU and peak-memory phases. These use the latest retained cumulative
cgroup sample for the exact positively stopped Pod UID and node, bounded
by its recorded bound/absence observations. The sum (CPU) and maximum
(peak memory) cover only the sampled phases, so even complete
phase coverage does **not** make them final consumption or a cost
estimate. No sample is zero-filled; a duplicate Pod identity or invalid
journal cannot supply evidence.

The existing `host_workspace_cpu_us` and `host_workspace_peak_bytes`
remain null unless every applicable phase has a qualifying
post-terminal sample. The runtime ledger's `measured_cpu_us` and
`peak_memory_bytes` are unchanged. This distinction matters because a
short-lived cgroup may disappear before the controller observes the
terminal Pod status. Use the independent sampled bounds to investigate
that coverage gap, not to settle usage or enforce a budget. A hosted
qualification is needed to establish that these bounds are observable on
the actual isolated nodes.

First reduce the measured startup/cleanup overhead under [#114](https://github.com/NLstn/delegrove/issues/114)
without weakening any stop, revocation or reclamation witness. Evaluate
whether existing instantaneous limits are sufficient for a representative
month's queue and infrastructure cost. Run a read-only replay on approved,
minimized aggregate data with warning thresholds first; decide how
workload mixes, size weights, UTC month boundaries, cancellation,
suspensions, infrastructure failure credits, and time-limited exceptions
should be treated. Measure completed/denied demand and queue times, not
just utilization.

Only if the pilot demonstrates a real recurring-cost or fairness problem,
and the operator approves, consider interval reservations, exact-once
settlement, UTC rollover, explicit infrastructure credits, and clear
exhaustion/reset UI. Do not reserve a job's fictional known completion
duration in production. No default cap, automatic credit, policy mutation
or forced interruption is introduced by this evaluation.
