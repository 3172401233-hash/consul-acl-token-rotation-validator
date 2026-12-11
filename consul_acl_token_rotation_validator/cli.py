"""Command-line interface for the Consul ACL rotation validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .acceptance import run_acceptance
from .metrics import evaluate_registration_slo, wall_clock_registration_check
from .naive import run_naive_incident
from .pressure import run_memory_pressure
from .scenario import run_canonical_scenario


def _print_json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _cmd_demo(_args: argparse.Namespace) -> int:
    result = run_canonical_scenario()
    report = result.report
    summary = {
        "status": "PASS" if report["invariants_passed"] else "FAIL",
        "convergence_ms": report["convergence"]["latency_ms"],
        "blocked_attacks": report["blocked_attack_count"],
        "blocked_codes": report["blocked_attack_codes"],
        "reconciliation": [
            {
                "accepted": decision["accepted"],
                "code": decision["code"],
                "scope": f"{decision['namespace']}/{decision['entity_key']}",
            }
            for decision in report["reconciliation_decisions"]
        ],
        "final_config": report["final_state"]["kv_config"],
        "payment_health": report["final_state"]["payment_check"],
        "billing": report["unaffected_billing"],
        "issues": report["issues"],
        "naive_violations": len(result.naive.violations) if result.naive else 0,
    }
    _print_json(summary)
    return 0 if report["invariants_passed"] else 1


def _cmd_acceptance(args: argparse.Namespace) -> int:
    report = run_acceptance(args.output, write=not args.no_write)
    print(
        f"acceptance {report.status}: "
        f"{sum(check.passed for check in report.checks)}/{len(report.checks)} checks passed"
    )
    for check in report.checks:
        if not check.passed:
            print(f"FAIL {check.id}: {check.title} -- {check.detail}")
    print(json.dumps(report.summary, ensure_ascii=False, indent=2))
    if report.status != "PASS" and args.strict:
        return 1
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    result = evaluate_registration_slo(iterations=args.iterations, seed=args.seed)
    payload = result.to_dict()
    if args.real:
        payload["wall_clock_smoke"] = wall_clock_registration_check(
            iterations=args.real_iterations
        )
    _print_json(payload)
    return 0 if result.passed or not args.strict else 1


def _cmd_pressure(args: argparse.Namespace) -> int:
    report = run_memory_pressure()
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    _print_json(report)
    return 0 if report["all_passed"] else 1


def _cmd_naive(_args: argparse.Namespace) -> int:
    report = run_naive_incident()
    _print_json(report.to_dict())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="consul-acl-token-rotation-validator",
        description="Deterministic Consul ACL rotation, replication, session and catalog validator",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="run the canonical safe incident timeline")
    demo.set_defaults(func=_cmd_demo)

    acceptance = subparsers.add_parser("acceptance", help="run all acceptance gates and write reports")
    acceptance.add_argument("--output", default="artifacts", help="report output directory")
    acceptance.add_argument("--no-write", action="store_true", help="do not write artifact files")
    acceptance.add_argument("--strict", action="store_true", help="return nonzero on any failed gate")
    acceptance.set_defaults(func=_cmd_acceptance)

    benchmark = subparsers.add_parser("benchmark", help="evaluate registration throughput/P99 SLO model")
    benchmark.add_argument("--iterations", type=int, default=4000)
    benchmark.add_argument("--seed", type=int, default=81797)
    benchmark.add_argument("--real", action="store_true", help="also run a real in-process wall-clock smoke")
    benchmark.add_argument("--real-iterations", type=int, default=500)
    benchmark.add_argument("--strict", action="store_true")
    benchmark.set_defaults(func=_cmd_benchmark)

    pressure = subparsers.add_parser("pressure", help="run bounded-memory capacity pressure cases")
    pressure.add_argument("--output", default="", help="optional JSON report path")
    pressure.set_defaults(func=_cmd_pressure)

    naive = subparsers.add_parser("naive", help="run the intentionally unsafe legacy control plane")
    naive.set_defaults(func=_cmd_naive)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BrokenPipeError:  # pragma: no cover - piping to head
        return 0
    except KeyboardInterrupt:  # pragma: no cover
        print("interrupted", file=sys.stderr)
        return 130
