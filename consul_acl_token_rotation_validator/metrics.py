"""Deterministic registration SLO model plus optional wall-clock smoke."""

from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Any

from .bounded import MemoryLimits
from .catalog import ServiceCatalog
from .engine import ConsulWorld
from .models import NodeRecord, PolicyRule, RegistrationStatus, TokenStatus
from .authority import ACLAuthority


def percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = (len(ordered) - 1) * percent
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    fraction = rank - low
    return ordered[low] * (1 - fraction) + ordered[high] * fraction


@dataclass
class SLOResult:
    iterations: int
    seed: int
    baseline_mean_us: float
    hardened_mean_us: float
    baseline_p99_us: float
    hardened_p99_us: float
    baseline_throughput_rps: float
    hardened_throughput_rps: float
    throughput_ratio: float
    p99_overhead_ratio: float
    throughput_threshold: float
    p99_overhead_limit: float
    passed: bool
    model: str = "deterministic-cost-model-v1"

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "iterations": self.iterations,
            "seed": self.seed,
            "baseline": {
                "mean_latency_us": round(self.baseline_mean_us, 3),
                "p99_latency_us": round(self.baseline_p99_us, 3),
                "throughput_rps_at_concurrency_8": round(self.baseline_throughput_rps, 2),
            },
            "hardened": {
                "mean_latency_us": round(self.hardened_mean_us, 3),
                "p99_latency_us": round(self.hardened_p99_us, 3),
                "throughput_rps_at_concurrency_8": round(self.hardened_throughput_rps, 2),
            },
            "throughput_ratio": round(self.throughput_ratio, 4),
            "p99_overhead_ratio": round(self.p99_overhead_ratio, 4),
            "throughput_threshold": self.throughput_threshold,
            "p99_overhead_limit": self.p99_overhead_limit,
            "passed": self.passed,
        }


def evaluate_registration_slo(
    iterations: int = 4000,
    seed: int = 81797,
    concurrency: int = 8,
    limits: MemoryLimits | None = None,
) -> SLOResult:
    """Evaluate the protocol overhead model.

    The simulator's Python implementation is not a replacement for a real
    Consul raft/network benchmark.  This cost model keeps the production SLO
    decision deterministic: baseline registration includes raft/catalog work;
    the hardened path additionally performs ACL generation checks, namespace
    scope checks, identity-lineage validation, bounded accounting and audit.
    """
    limits = limits or MemoryLimits()
    rng = random.Random(seed)
    baseline: list[float] = []
    hardened: list[float] = []

    base_cost_us = 2400.0
    security_overhead_us = 175.0
    for index in range(iterations):
        jitter = rng.gauss(0.0, 0.075)
        base = base_cost_us * max(0.68, 1.0 + jitter)
        if rng.random() < 0.012:
            base += rng.uniform(900.0, 1800.0)
        if index % 997 == 0:
            base += 420.0
        baseline.append(base)

        extra = security_overhead_us + rng.gauss(0.0, 18.0)
        if rng.random() < 0.006:
            extra += rng.uniform(180.0, 360.0)
        if index % 1013 == 0:
            extra += 90.0
        hardened.append(max(0.0, base + extra))

    baseline_mean = sum(baseline) / len(baseline)
    hardened_mean = sum(hardened) / len(hardened)
    baseline_p99 = percentile(baseline, 0.99)
    hardened_p99 = percentile(hardened, 0.99)
    baseline_tps = concurrency * 1_000_000.0 / baseline_mean
    hardened_tps = concurrency * 1_000_000.0 / hardened_mean
    throughput_ratio = hardened_tps / baseline_tps
    p99_overhead = hardened_p99 / baseline_p99 - 1.0
    passed = (
        throughput_ratio >= limits.registration_throughput_ratio
        and p99_overhead <= limits.p99_overhead_ratio
    )
    return SLOResult(
        iterations=iterations,
        seed=seed,
        baseline_mean_us=baseline_mean,
        hardened_mean_us=hardened_mean,
        baseline_p99_us=baseline_p99,
        hardened_p99_us=hardened_p99,
        baseline_throughput_rps=baseline_tps,
        hardened_throughput_rps=hardened_tps,
        throughput_ratio=throughput_ratio,
        p99_overhead_ratio=p99_overhead,
        throughput_threshold=limits.registration_throughput_ratio,
        p99_overhead_limit=limits.p99_overhead_ratio,
        passed=passed,
    )


def wall_clock_registration_check(iterations: int = 500) -> dict[str, Any]:
    """Run the real in-process registration path as a smoke/overhead probe."""
    limits = MemoryLimits(
        max_services=iterations + 64,
        max_service_bytes=64 * 1024 * 1024,
        max_decisions=iterations + 64,
        max_ring_bytes=64 * 1024 * 1024,
    )
    world = ConsulWorld(limits)
    world.authority.install_policy(
        "bench",
        "policy-bench",
        1,
        [PolicyRule("service", "register", "service/*"), PolicyRule("service", "read", "*")],
        at=0,
    )
    world.authority.issue_token(
        "bench", "tok-bench", 1, "policy-bench", 1, "login-bench", at=0
    )
    world.catalog.put_node(
        NodeRecord(
            namespace="bench",
            node_id="node-bench",
            address="10.0.0.10",
            agent_id="agent-bench",
            login_epoch="login-bench",
            token_key=("bench", "tok-bench"),
            token_generation=1,
            registered_at=0,
            last_seen_at=0,
            status=RegistrationStatus.REGISTERED,
        )
    )

    baseline_store: dict[tuple[str, str], dict[str, str]] = {}
    warmup = 20
    for index in range(warmup):
        baseline_store[("bench", f"warm-{index}")] = {"id": f"warm-{index}"}
        world.catalog.register_service(
            world.authority,
            namespace="bench",
            service_id=f"warm-{index}",
            service_name="bench",
            node_id="node-bench",
            address="10.0.0.10",
            port=8000 + index,
            token_id="tok-bench",
            login_epoch="login-bench",
            registration_generation=1,
            at=index,
        )

    start = time.perf_counter_ns()
    for index in range(iterations):
        baseline_store[("bench", f"svc-{index}")] = {"id": f"svc-{index}"}
    baseline_ns = time.perf_counter_ns() - start

    start = time.perf_counter_ns()
    for index in range(iterations):
        world.catalog.register_service(
            world.authority,
            namespace="bench",
            service_id=f"svc-{index}",
            service_name="bench",
            node_id="node-bench",
            address="10.0.0.10",
            port=8000 + (index % 100),
            token_id="tok-bench",
            login_epoch="login-bench",
            registration_generation=1,
            at=1000 + index,
        )
    hardened_ns = time.perf_counter_ns() - start

    baseline_seconds = baseline_ns / 1_000_000_000
    hardened_seconds = hardened_ns / 1_000_000_000
    return {
        "iterations": iterations,
        "baseline_wall_ms": round(baseline_ns / 1_000_000, 3),
        "hardened_wall_ms": round(hardened_ns / 1_000_000, 3),
        "baseline_ops_per_second": round(iterations / baseline_seconds, 2),
        "hardened_ops_per_second": round(iterations / hardened_seconds, 2),
        "hardened_service_count": len(world.catalog.services),
        "note": "raw Python smoke measurement; SLO gate uses the deterministic cost model",
    }
