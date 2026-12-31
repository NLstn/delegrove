#!/usr/bin/env python3
"""Offline capacity-policy sensitivity exercise, never a production scheduler.

Observed data is the frozen synthetic pilot's exact printed microseconds.
The illustrative month below is a separate, deterministic hypothetical workload.
It does not connect to a database, provider, cluster or billing service.
"""
from collections import defaultdict, deque
from dataclasses import dataclass
from decimal import Decimal
import heapq
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MINUTE_US = 60_000_000
WEIGHTED_MINUTE_NS = 60_000_000_000


def rounded(value, unit):
    return float((Decimal(value) / unit).quantize(Decimal("0.001")))


def known_total(rows, key, unit=1_000_000):
    vals = [row[key] for row in rows if row[key] is not None]
    return {"known": len(vals), "total": len(rows),
            "observed_sum": rounded(sum(vals), unit) if vals else None}


def observed_report(document):
    rows = document["cases"]
    if document["schema"] != 1:
        raise ValueError("unexpected frozen measurement schema")
    groups = defaultdict(list)
    for row in rows:
        if row["team"] not in ("alpha", "beta"):
            raise ValueError("unexpected fixture team")
        for key in ("queue_wait_us", "allocated_us", "agent_runtime_us", "measured_cpu_us"):
            if row[key] is not None and (type(row[key]) is not int or row[key] < 0):
                raise ValueError("invalid observed value")
        if row["agent_runtime_us"] is not None and (row["allocated_us"] is None or row["agent_runtime_us"] > row["allocated_us"]):
            raise ValueError("invalid agent interval")
        groups[row["team"]].append(row)
    report = {}
    for team, cases in sorted(groups.items()):
        matched = [c for c in cases if c["agent_runtime_us"] is not None]
        allocated = sum(c["allocated_us"] for c in cases if c["allocated_us"] is not None)
        report[team] = {
            "receipts": len(cases),
            "allocated_minutes": known_total(cases, "allocated_us", MINUTE_US),
            "queue_seconds": known_total(cases, "queue_wait_us"),
            "agent_seconds": known_total(cases, "agent_runtime_us"),
            "cpu_seconds": known_total(cases, "measured_cpu_us"),
            "non_agent_observed_seconds": rounded(sum(c["allocated_us"]-c["agent_runtime_us"] for c in matched), 1_000_000) if matched else None,
            "non_agent_matched_attempts": len(matched),
            # Schema 1 did not emit accepted runner weight. Do not invent it.
            "actual_weighted_minutes": None,
            "hypothetical_weight_1x_minutes": rounded(allocated, MINUTE_US) if all(c["allocated_us"] is not None for c in cases) else None,
            "hypothetical_weight_2x_minutes": rounded(allocated*2, MINUTE_US) if all(c["allocated_us"] is not None for c in cases) else None,
        }
    return report


@dataclass(frozen=True)
class Job:
    id: int
    team: str
    arrival: int   # seconds on a synthetic timeline
    duration: int  # reserved wall-clock seconds, assumed known
    cpu: int       # assumed CPU seconds, may exceed wall time
    weight_milli: int
    profile: str

    @property
    def debit(self):
        return self.duration * 1_000_000 * self.weight_milli


def illustrative_month():
    """20 hypothetical workdays; two teams with deliberately different mixes."""
    result = []
    for day in range(20):
        # Four simultaneous submissions per team, every synthetic workday.
        # These are scenario assumptions, not measured provider/build data.
        for team, workloads in (
            ("model-mix", ["model", "model", "model", "build"]),
            ("build-mix", ["build", "build", "build", "model"]),
        ):
            for profile in workloads:
                duration, cpu, weight = (300, 30, 1000) if profile == "model" else (600, 900, 2000)
                result.append(Job(len(result), team, day*24*3600, duration, cpu, weight, profile))
    return result


def percentile_nearest_rank(values, n=95):
    return sorted(values)[(len(values)*n+99)//100-1] if values else None


def replay(jobs, policy, cap_minutes=800, slots=2):
    """Simulated admission with exact known scenario lengths, not runtime billing.

    Reporting and warning never change admission. Strict enforcement reserves a
    complete job's known weighted allocation before admission and refuses a job
    that cannot fit. This only tests sensitivity; real jobs have unknown run
    lengths and would need a separate transactional interval design.
    """
    if policy not in ("report", "warn", "strict") or slots < 1 or cap_minutes < 0:
        raise ValueError("invalid scenario")
    future = deque(sorted(jobs, key=lambda x: (x.arrival, x.id)))
    if len({j.id for j in jobs}) != len(jobs) or any(
        job.duration <= 0 or job.arrival < 0 or job.cpu < 0 or job.weight_milli <= 0 for job in jobs
    ):
        raise ValueError("invalid synthetic workload")
    teams = sorted({j.team for j in jobs})
    waiting = {t: deque() for t in teams}
    stats = {t: {"completed": 0, "denied": 0, "allocated_s": 0,
                 "cpu_s": 0, "weighted_ns": 0, "reserved_ns": 0,
                 "waits": [], "warning_at": None, "profile_completed": defaultdict(int),
                 "profile_denied": defaultdict(int)} for t in teams}
    running = []
    cap = cap_minutes * WEIGHTED_MINUTE_NS
    next_turn = 0
    while future or running or any(waiting.values()):
        next_events = ([future[0].arrival] if future else []) + ([running[0][0]] if running else [])
        if not next_events:
            raise AssertionError("waiting jobs made no progress")
        now = min(next_events)
        # Settle exactly once before admitting jobs at the same timestamp.
        while running and running[0][0] <= now:
            _, _, job = heapq.heappop(running)
            s = stats[job.team]
            s["reserved_ns"] -= job.debit
            s["weighted_ns"] += job.debit
            s["completed"] += 1
            s["allocated_s"] += job.duration
            s["cpu_s"] += job.cpu
            s["profile_completed"][job.profile] += 1
        while future and future[0].arrival <= now:
            job = future.popleft()
            waiting[job.team].append(job)
        while len(running) < slots and any(waiting.values()):
            idx = next((i for i in ((next_turn+k) % len(teams) for k in range(len(teams))) if waiting[teams[i]]), None)
            assert idx is not None
            team = teams[idx]
            next_turn = (idx+1) % len(teams)
            job = waiting[team].popleft()
            s = stats[team]
            projected = s["weighted_ns"]+s["reserved_ns"]+job.debit
            if policy == "strict" and projected > cap:
                s["denied"] += 1
                s["profile_denied"][job.profile] += 1
                continue
            if policy != "report" and s["warning_at"] is None and projected*5 >= cap*4:
                s["warning_at"] = rounded(projected, WEIGHTED_MINUTE_NS)
            s["reserved_ns"] += job.debit
            s["waits"].append(now-job.arrival)
            heapq.heappush(running, (now+job.duration, job.id, job))
    for team, s in stats.items():
        assert s["reserved_ns"] == 0
        assert s["completed"]+s["denied"] == sum(j.team == team for j in jobs)
        if policy == "strict":
            assert s["weighted_ns"] <= cap
    return {team: {
        "completed": s["completed"], "denied": s["denied"],
        "allocated_minutes": rounded(s["allocated_s"], 60),
        "assumed_cpu_seconds": s["cpu_s"],
        "weighted_minutes": rounded(s["weighted_ns"], WEIGHTED_MINUTE_NS),
        "warning_at_weighted_minutes": s["warning_at"],
        "admitted_queue_p95_seconds": percentile_nearest_rank(s["waits"]),
        "admitted_queue_max_seconds": max(s["waits"]) if s["waits"] else None,
        "completed_by_profile": dict(sorted(s["profile_completed"].items())),
        "denied_by_profile": dict(sorted(s["profile_denied"].items())),
    } for team, s in stats.items()}


def main():
    document = json.loads((ROOT / "docs/fixtures/compute-budget-pilot-samples.json").read_text())
    jobs = illustrative_month()
    print(json.dumps({
        "observed_synthetic_pilot": observed_report(document),
        "illustrative_month_not_measured": {
            "assumptions": {"workdays": 20, "slots": 2, "cap_weighted_minutes": 800,
                            "warning_fraction": 0.8, "model": {"allocated_s": 300, "assumed_cpu_s": 30, "weight": 1},
                            "build": {"allocated_s": 600, "assumed_cpu_s": 900, "weight": 2}},
            "policies": {p: replay(jobs, p) for p in ("report", "warn", "strict")},
        },
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
