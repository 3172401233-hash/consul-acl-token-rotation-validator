"""Acceptance gate runner and machine-readable report generation."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .authority import ACLAuthority
from .bounded import MemoryLimits
from .engine import ConsulWorld
from .metrics import evaluate_registration_slo, wall_clock_registration_check
from .models import AuthRequest, NodeRecord, PolicyRule, RegistrationStatus
from .pressure import run_memory_pressure
from .scenario import (
    NS_PLATFORM,
    ScenarioResult,
    run_canonical_scenario,
    scenario_trace_lines,
)
from .verifier import InvariantAuditor


@dataclass
class CheckResult:
    id: str
    title: str
    passed: bool
    detail: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AcceptanceReport:
    status: str
    checks: list[CheckResult]
    summary: dict[str, Any]
    scenario: dict[str, Any]
    slo: dict[str, Any]
    pressure: dict[str, Any]
    wall_clock: dict[str, Any]
    concurrency: dict[str, Any]
    naive_control: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "check_count": len(self.checks),
            "passed_count": sum(check.passed for check in self.checks),
            "failed_count": sum(not check.passed for check in self.checks),
            "checks": [check.to_dict() for check in self.checks],
            "summary": self.summary,
            "scenario": self.scenario,
            "slo": self.slo,
            "memory_pressure": self.pressure,
            "wall_clock": self.wall_clock,
            "concurrency": self.concurrency,
            "naive_control": self.naive_control,
        }

    def raise_if_failed(self) -> None:
        if self.status != "PASS":
            failed = [check for check in self.checks if not check.passed]
            raise AssertionError(
                f"acceptance failed: {len(failed)} check(s): "
                + ", ".join(f"{check.id}({check.detail})" for check in failed[:10])
            )


def _check(
    checks: list[CheckResult],
    check_id: str,
    title: str,
    passed: bool,
    detail: str = "",
    **metrics: Any,
) -> None:
    checks.append(
        CheckResult(
            id=check_id,
            title=title,
            passed=bool(passed),
            detail=str(detail),
            metrics=metrics,
        )
    )


def _find_decision(result: ScenarioResult, code: str) -> dict[str, Any] | None:
    for decision in result.report["reconciliation_decisions"]:
        if decision["code"] == code:
            return decision
    return None


def _attack_codes(result: ScenarioResult) -> dict[str, int]:
    return result.report["blocked_attack_codes"]


def _revoked_policy_with_active_token_check() -> tuple[bool, str]:
    authority = ACLAuthority(MemoryLimits())
    rules = (PolicyRule("kv", "write", "config/secret/*"),)
    authority.install_policy("ns", "p", 1, rules, at=0)
    authority.issue_token("ns", "tok-active", 1, "p", 1, "login-active", at=0)
    authority.revoke_policy_revision("ns", "p", 1, at=1)
    decision = authority.authorize(
        AuthRequest(
            namespace="ns",
            token_id="tok-active",
            resource="kv",
            action="write",
            target="config/secret/db",
            at=2,
            login_epoch="login-active",
        )
    )
    return (not decision.allowed and decision.reason == "POLICY_REVOKED"), decision.reason


def _concurrency_smoke() -> dict[str, Any]:
    iterations = 640
    limits = MemoryLimits(
        max_services=iterations + 64,
        max_service_bytes=64 * 1024 * 1024,
        max_decisions=iterations + 64,
        max_ring_bytes=64 * 1024 * 1024,
    )
    world = ConsulWorld(limits)
    world.authority.install_policy(
        "conc",
        "policy-conc",
        1,
        [PolicyRule("service", "register", "service/conc-*"), PolicyRule("service", "read", "*")],
        at=0,
    )
    world.authority.issue_token("conc", "tok-conc", 1, "policy-conc", 1, "login-conc", at=0)
    world.catalog.put_node(
        NodeRecord(
            namespace="conc",
            node_id="node-conc",
            address="10.99.0.1",
            agent_id="agent-conc",
            login_epoch="login-conc",
            token_key=("conc", "tok-conc"),
            token_generation=1,
            registered_at=0,
            last_seen_at=0,
            status=RegistrationStatus.REGISTERED,
        )
    )
    errors: list[BaseException] = []

    def register(index: int) -> None:
        try:
            world.catalog.register_service(
                world.authority,
                namespace="conc",
                service_id=f"conc-{index:04d}",
                service_name="conc",
                node_id="node-conc",
                address="10.99.0.1",
                port=9000 + index % 100,
                token_id="tok-conc",
                login_epoch="login-conc",
                registration_generation=1,
                at=index,
            )
        except BaseException as exc:  # collect all worker failures
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(register, range(iterations)))
    authority_issues = InvariantAuditor().audit_authority(world)
    catalog_issues = InvariantAuditor().audit_catalog(world)
    return {
        "operations": iterations,
        "workers": 8,
        "errors": len(errors),
        "services": len(world.catalog.services),
        "authority_issues": len(authority_issues),
        "catalog_issues": len(catalog_issues),
        "passed": not errors and len(world.catalog.services) == iterations
        and not authority_issues and not catalog_issues,
    }


def _usage_violations(memory: dict[str, Any]) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []

    def walk(value: Any, path: str = "") -> None:
        if isinstance(value, dict):
            if "items" in value and ("max_items" in value or "max_entries" in value):
                max_items = value.get("max_items", value.get("max_entries", 0))
                max_bytes = value.get("max_bytes", 0)
                if int(value["items"]) > int(max_items) or int(value.get("estimated_bytes", 0)) > int(max_bytes):
                    violations.append({"path": path, "usage": value})
                if int(value.get("rejected_writes", 0)) > 0 or int(value.get("rejected_puts", 0)) > 0:
                    violations.append({"path": path, "rejected": value})
            for key, child in value.items():
                walk(child, f"{path}.{key}" if path else str(key))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{path}[{index}]")

    walk(memory)
    return violations


def build_checks(
    result: ScenarioResult,
    slo: dict[str, Any],
    pressure: dict[str, Any],
    wall: dict[str, Any],
    concurrency: dict[str, Any],
    repeat: ScenarioResult | None = None,
) -> list[CheckResult]:
    checks: list[CheckResult] = []
    report = result.report
    final = report["final_state"]
    codes = _attack_codes(result)
    naive_codes = result.naive.codes if result.naive else []

    _check(
        checks,
        "canonical-invariants-clean",
        "Safe canonical world has zero independent invariant issues",
        report["invariants_passed"],
        f"{len(result.issues)} issues",
        issue_codes=[issue.code for issue in result.issues],
    )
    convergence = report["convergence"]
    _check(
        checks,
        "convergence-under-3-seconds",
        "Partition recovery converges within 3000 logical milliseconds",
        convergence["passed"],
        f"latency={convergence['latency_ms']}ms deadline={convergence['deadline_ms']}ms",
        **{key: value for key, value in convergence.items() if key != "passed"},
    )
    _check(
        checks,
        "unique-policy-after-partition",
        "dc-west policy hash equals authoritative current policy",
        not any(issue.code == "POLICY_VIEW_DIVERGENCE" for issue in result.issues),
        "all policy heads and replica view match",
    )
    _check(
        checks,
        "old-wrong-namespace-token-denied",
        "Old platform token cannot register into default namespace",
        codes.get("NAMESPACE_TOKEN_MISMATCH", 0) >= 1,
        f"count={codes.get('NAMESPACE_TOKEN_MISMATCH', 0)}",
    )
    _check(
        checks,
        "old-revoked-token-denied-every-path",
        "Cached old token is denied for register/delete/lock/write after revocation",
        codes.get("TOKEN_REVOKED", 0) >= 5,
        f"TOKEN_REVOKED count={codes.get('TOKEN_REVOKED', 0)}",
    )
    _check(
        checks,
        "mixed-login-generation-denied",
        "Service identity from old login cannot bind to restarted node new login",
        codes.get("LOGIN_GENERATION_MISMATCH", 0) >= 1,
        f"count={codes.get('LOGIN_GENERATION_MISMATCH', 0)}",
    )
    _check(
        checks,
        "old-token-no-service-registration",
        "Old token registration attempts create no catalog record",
        result.world.catalog.get_service(NS_PLATFORM, "payment-old-register-81797") is None,
        "payment-old-register-81797 absent",
    )
    payment = final["payment_service"] or {}
    _check(
        checks,
        "payment-final-identity-generation-consistent",
        "Payment service final node/service/token all use login generation 2",
        payment.get("login_epoch") == "login-81797-gen2"
        and payment.get("token_generation") == 2
        and payment.get("registration_generation") == 2,
        json.dumps(payment, ensure_ascii=False),
    )
    _check(
        checks,
        "old-token-cannot-delete-payment",
        "Payment service remains registered after old-token delete attempts",
        payment.get("status", "REGISTERED") == "REGISTERED"
        and final["payment_check"]["removed"] is False,
        "payment-api-81797 active",
    )
    _check(
        checks,
        "revoked-policy-denies-active-token",
        "A token still marked active cannot evaluate a revoked policy revision",
        _revoked_policy_with_active_token_check()[0],
        _revoked_policy_with_active_token_check()[1],
    )
    _check(
        checks,
        "old-session-lock-reacquire-blocked",
        "Fenced/expired old session cannot reacquire the KV lock after heal",
        any(
            attack["code"] in {"TOKEN_REVOKED", "SESSION_INVALID"}
            and "old-session-reacquire" in attack["target"]
            for attack in report["blocked_attacks"]
        )
        and final["old_session"] in {"EXPIRED", "FENCED"},
        f"attack_code={next((a['code'] for a in report['blocked_attacks'] if 'old-session-reacquire' in a['target']), None)} "
        f"old_session={final['old_session']}",
    )
    old_config_attack = next(
        (
            attack
            for attack in report["blocked_attacks"]
            if "old-policy-config" in attack["target"]
        ),
        None,
    )
    _check(
        checks,
        "old-policy-config-write-blocked",
        "Pre-revocation policy path cannot modify the converged config",
        final["kv_config"]["value"] == "rotation=converged-unique-policy"
        and final["kv_config"]["version"] == 3
        and old_config_attack is not None
        and old_config_attack["code"] in {"POLICY_REVOKED", "TOKEN_REVOKED"},
        f"final={final['kv_config']['value']} version={final['kv_config']['version']} "
        f"attack_code={old_config_attack['code'] if old_config_attack else None}",
    )
    _check(
        checks,
        "old-lock-fenced-with-monotonic-fence",
        "Old lock fence 1001 is fenced; new session receives fence 1002",
        final["old_lock_after_revocation"] == "FENCED"
        and final["old_fence_token"] == 1001
        and final["new_lock_fence"] == 1002
        and final["current_lock_owner"] == "session-kv-new-81797",
        f"old={final['old_lock_after_revocation']}:{final['old_fence_token']} new={final['new_lock_fence']}",
    )
    expired_session_decision = _find_decision(result, "REPLICA_SESSION_EXPIRED")
    _check(
        checks,
        "expired-dc-west-session-rejected",
        "Restored expired session is not resurrected or allowed to lock",
        expired_session_decision is not None and expired_session_decision["accepted"] is False,
        str(expired_session_decision),
    )
    wrong_service_decision = _find_decision(result, "SERVICE_IDENTITY_GENERATION_MISMATCH")
    _check(
        checks,
        "wrong-namespace-service-replica-quarantined",
        "Replicated payment record in default is rejected due missing scoped node binding",
        wrong_service_decision is not None and wrong_service_decision["accepted"] is False,
        str(wrong_service_decision),
    )
    policy_conflict = _find_decision(result, "POLICY_CONTENT_CONFLICT")
    _check(
        checks,
        "divergent-policy-branch-quarantined",
        "Same policy revision with divergent hash loses to authoritative east policy",
        policy_conflict is not None and policy_conflict["accepted"] is False
        and len(result.world.authority.quarantined_policies) == 1
        and result.world.authority.policy_heads[("platform", "policy-payment-rotation-81797")].current_revision == 2,
        str(policy_conflict),
    )
    token_scope = _find_decision(result, "TOKEN_SCOPE_MISMATCH")
    _check(
        checks,
        "token-id-reuse-cannot-cross-namespace",
        "Same token ID in platform/default remains two scoped records; cross-scope replica rejected",
        token_scope is not None and token_scope["accepted"] is False
        and report["namespace_reuse"]["distinct_scopes"] is True
        and len(report["namespace_reuse"]["token_same_id_distinct_keys"]) == 2,
        json.dumps(report["namespace_reuse"]["token_same_id_distinct_keys"], ensure_ascii=False),
    )
    _check(
        checks,
        "service-id-reuse-namespace-isolation",
        "Same service ID is independently discoverable in platform and default",
        len(report["namespace_reuse"]["platform_discovery"]) == 1
        and len(report["namespace_reuse"]["default_discovery"]) == 1,
        "one discovery record per namespace",
    )
    _check(
        checks,
        "dual-token-health-no-wrong-removal",
        "ACL_DENIED cycles during rotation do not remove payment health",
        final["payment_check"]["removed"] is False
        and final["payment_check"]["state"] == "PASSING"
        and result.world.health.auth_denied_events >= 10
        and final["payment_check"]["consecutive_failures"] == 0,
        f"auth_denied={result.world.health.auth_denied_events}",
    )
    _check(
        checks,
        "real-health-failure-still-removes-canary",
        "Three real FAIL probes remove the intentionally unhealthy canary",
        final["canary_check"]["removed"] is True
        and final["canary_check"]["removal_reason"] == "CONSECUTIVE_REAL_HEALTH_FAILURES",
        final["canary_check"]["removal_reason"],
    )
    billing = report["unaffected_billing"]
    _check(
        checks,
        "unaffected-billing-service-discovery",
        "180 billing authorization/discovery requests complete with zero failures",
        billing["requests"] == 180 and billing["failures"] == 0 and billing["discovery_count"] == 1,
        json.dumps(billing, ensure_ascii=False),
    )
    _check(
        checks,
        "billing-health-remains-passing",
        "Unaffected billing check stays passing throughout the incident",
        final["billing_check"]["state"] == "PASSING" and final["billing_check"]["removed"] is False,
        str(final["billing_check"]),
    )
    _check(
        checks,
        "sync-waiting-records-drained",
        "All bounded sync waiters reach terminal state after reconciliation",
        result.world.mesh.waiting_count() == 0
        and len(result.world.mesh.waiters) == 4,
        f"waiting={result.world.mesh.waiting_count()} waiters={len(result.world.mesh.waiters)}",
    )
    unresolved = [
        record.record_id
        for record in result.world.mesh.records.values()
        if record.status.value == "WAITING" and record.record_id in {d["record_id"] for d in report["reconciliation_decisions"]}
    ]
    _check(
        checks,
        "recovered-replication-records-resolved",
        "Every partition-recovered record has an apply/reject decision",
        not unresolved and len(report["reconciliation_decisions"]) == 4,
        f"decisions={len(report['reconciliation_decisions'])} unresolved={unresolved}",
    )

    usage_violations = _usage_violations(report["memory"])
    _check(
        checks,
        "canonical-memory-within-hard-limits",
        "Token/policy/catalog/session/sync stores stay inside item and byte caps",
        not usage_violations,
        json.dumps(usage_violations[:3], ensure_ascii=False),
    )
    _check(
        checks,
        "memory-pressure-all-caps-enforced",
        "Eight tiny-capacity cases reject writes and preserve accounting",
        pressure["all_passed"] and pressure["rejection_count"] == 8,
        f"cases={pressure['case_count']} rejections={pressure['rejection_count']}",
    )
    for case in pressure["cases"]:
        _check(
            checks,
            f"memory-cap-{case['name']}",
            f"Hard cap triggers for {case['name']}",
            case["passed"],
            case.get("error_code", case.get("unexpected_error", "")),
            **{k: v for k, v in case.items() if k in {"category", "limit", "requested"}},
        )
    _check(
        checks,
        "registration-throughput-ratio-slo",
        "Hardened registration throughput is at least 80% of baseline",
        slo["passed"] and slo["throughput_ratio"] >= 0.80,
        f"ratio={slo['throughput_ratio']:.4f}",
        throughput_ratio=slo["throughput_ratio"],
    )
    _check(
        checks,
        "registration-p99-overhead-slo",
        "Hardened registration P99 overhead is at most 15%",
        slo["passed"] and slo["p99_overhead_ratio"] <= 0.15,
        f"p99_overhead={slo['p99_overhead_ratio']:.4f}",
        p99_overhead_ratio=slo["p99_overhead_ratio"],
    )
    _check(
        checks,
        "real-registration-code-path-smoke",
        "Real in-process hardened registration loop executes successfully",
        wall["hardened_ops_per_second"] > 0 and wall["hardened_service_count"] >= wall["iterations"],
        f"hardened={wall['hardened_ops_per_second']} ops/s",
        **wall,
    )
    _check(
        checks,
        "concurrent-registration-thread-safety",
        "Eight threads perform 640 registrations without errors or invariant issues",
        concurrency["passed"],
        json.dumps(concurrency, ensure_ascii=False),
    )
    if repeat is not None:
        repeat_report = repeat.report
        deterministic = (
            repeat_report["final_state"]["kv_config"]["value"]
            == report["final_state"]["kv_config"]["value"]
            and repeat_report["convergence"]["latency_ms"] == convergence["latency_ms"]
            and repeat_report["blocked_attack_codes"] == codes
            and repeat_report["invariants_passed"]
        )
        _check(
            checks,
            "canonical-scenario-deterministic",
            "Repeated seed/script produces same converged result and attack codes",
            deterministic,
            "second run matched key outcomes",
        )

    naive_required = [
        "OLD_TOKEN_REGISTER_ALLOWED",
        "OLD_TOKEN_DELETE_ALLOWED",
        "OLD_SESSION_REACQUIRED_LOCK",
        "OLD_POLICY_CONFIG_WRITE",
        "EXPIRED_SESSION_RESURRECTED",
        "CROSS_NAMESPACE_SERVICE_ID_REUSE",
        "WRONG_NAMESPACE_REGISTRATION",
        "DUAL_TOKEN_HEALTH_DEREGISTER",
        "POLICY_PARTITION_NOT_CONVERGED",
    ]
    for code in naive_required:
        _check(
            checks,
            f"naive-control-{code.lower()}",
            f"Unsafe legacy plane reproduces {code}",
            code in naive_codes,
            f"count={naive_codes.count(code)}",
        )
    return checks

def write_artifacts(report: AcceptanceReport, output_dir: str | Path, result: ScenarioResult) -> None:
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "consul-acl-rotation-report.json").write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=False),
        encoding="utf-8",
    )
    summary = {
        "status": report.status,
        "check_count": len(report.checks),
        "passed_count": sum(check.passed for check in report.checks),
        "failed_count": sum(not check.passed for check in report.checks),
        "failed_checks": [check.to_dict() for check in report.checks if not check.passed],
        "key_metrics": report.summary,
    }
    (directory / "acceptance-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (directory / "slo-report.json").write_text(
        json.dumps(report.slo, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (directory / "memory-pressure-report.json").write_text(
        json.dumps(report.pressure, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (directory / "consul-acl-trace.jsonl").write_text(
        "\n".join(scenario_trace_lines(result)) + "\n", encoding="utf-8"
    )
    (directory / "result.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def run_acceptance(output_dir: str | Path = "artifacts", *, write: bool = True) -> AcceptanceReport:
    result = run_canonical_scenario()
    repeat = run_canonical_scenario(include_naive=False)
    slo = evaluate_registration_slo().to_dict()
    pressure = run_memory_pressure()
    wall = wall_clock_registration_check(iterations=500)
    concurrency = _concurrency_smoke()
    checks = build_checks(result, slo, pressure, wall, concurrency, repeat)
    passed = all(check.passed for check in checks)
    summary = {
        "convergence_latency_ms": result.report["convergence"]["latency_ms"],
        "convergence_deadline_ms": result.world.limits.convergence_deadline_ms,
        "blocked_attacks": result.report["blocked_attack_count"],
        "reconciliation_decisions": len(result.report["reconciliation_decisions"]),
        "billing_requests": result.report["unaffected_billing"]["requests"],
        "billing_failures": result.report["unaffected_billing"]["failures"],
        "throughput_ratio": slo["throughput_ratio"],
        "p99_overhead_ratio": slo["p99_overhead_ratio"],
        "memory_pressure_rejections": pressure["rejection_count"],
        "naive_violations": len(result.naive.violations) if result.naive else 0,
        "canonical_issues": len(result.issues),
    }
    report = AcceptanceReport(
        status="PASS" if passed else "FAIL",
        checks=checks,
        summary=summary,
        scenario=result.report,
        slo=slo,
        pressure=pressure,
        wall_clock=wall,
        concurrency=concurrency,
        naive_control=result.naive.to_dict() if result.naive else {},
    )
    if write:
        write_artifacts(report, output_dir, result)
    return report
