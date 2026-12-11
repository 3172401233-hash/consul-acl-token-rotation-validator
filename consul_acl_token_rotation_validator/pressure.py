"""Deterministic hard-cap pressure checks for all bounded state families."""

from __future__ import annotations

from typing import Any, Callable

from .authority import ACLAuthority
from .bounded import MemoryLimits
from .catalog import ServiceCatalog
from .errors import CapacityExceeded
from .models import SessionRecord, ServiceRecord
from .replication import ReplicationMesh
from .storage import SessionManager


def _service(index: int) -> ServiceRecord:
    return ServiceRecord(
        namespace="pressure",
        service_id=f"svc-{index}",
        service_name="pressure",
        node_id="node-pressure",
        address="10.0.0.9",
        port=8080 + index,
        login_epoch="login-pressure",
        token_key=("pressure", "tok-pressure"),
        token_generation=1,
        registration_generation=1,
        registered_at=index,
        updated_at=index,
    )


def _session(index: int) -> SessionRecord:
    return SessionRecord(
        namespace="pressure",
        session_id=f"session-{index}",
        agent_id="agent-pressure",
        node_id="node-pressure",
        token_key=("pressure", "tok-pressure"),
        token_generation=1,
        login_epoch="login-pressure",
        created_at=index,
        ttl_ms=1000,
        expires_at=index + 1000,
    )


def _case(
    name: str,
    action: Callable[[], None],
    usage_provider: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    rejection: CapacityExceeded | None = None
    try:
        action()
    except CapacityExceeded as exc:
        rejection = exc
    except Exception as exc:  # pragma: no cover - pressure setup errors are test failures
        return {
            "name": name,
            "passed": False,
            "rejected": False,
            "unexpected_error": f"{type(exc).__name__}: {exc}",
            "usage_after_rejection": usage_provider(),
        }
    usage = usage_provider()
    usage_ok = (
        int(usage.get("items", 0)) <= int(usage.get("max_items", 10**12))
        and int(usage.get("estimated_bytes", 0)) <= int(usage.get("max_bytes", 10**12))
    )
    return {
        "name": name,
        "passed": rejection is not None and usage_ok,
        "rejected": rejection is not None,
        "error_code": rejection.code if rejection else None,
        "category": rejection.category if rejection else None,
        "limit": rejection.limit if rejection else None,
        "requested": rejection.requested if rejection else None,
        "usage_after_rejection": usage,
    }


def run_memory_pressure() -> dict[str, Any]:
    cases: list[dict[str, Any]] = []

    token_limits = MemoryLimits(max_tokens=2, max_token_bytes=10_000_000)
    authority = ACLAuthority(token_limits)
    cases.append(
        _case(
            "token-item-cap",
            lambda: [
                authority.issue_token(
                    "pressure", f"tok-{i}", 1, "policy", 1, "login", at=i
                )
                for i in range(3)
            ],
            authority.tokens.usage,
        )
    )

    token_byte_limits = MemoryLimits(max_tokens=100, max_token_bytes=128)
    byte_authority = ACLAuthority(token_byte_limits)
    cases.append(
        _case(
            "token-byte-cap",
            lambda: byte_authority.issue_token(
                "pressure", "tok-large", 1, "policy", 1, "login-generation", at=1
            ),
            byte_authority.tokens.usage,
        )
    )

    policy_limits = MemoryLimits(max_policies=2, max_policy_bytes=10_000_000)
    policy_authority = ACLAuthority(policy_limits)
    cases.append(
        _case(
            "policy-item-cap",
            lambda: [
                policy_authority.install_policy(
                    "pressure",
                    f"policy-{i}",
                    1,
                    [],
                    at=i,
                    set_head=False,
                )
                for i in range(3)
            ],
            policy_authority.policy_versions.usage,
        )
    )

    policy_byte_limits = MemoryLimits(max_policies=100, max_policy_bytes=128)
    policy_byte_authority = ACLAuthority(policy_byte_limits)
    cases.append(
        _case(
            "policy-byte-cap",
            lambda: policy_byte_authority.install_policy(
                "pressure",
                "policy-large",
                1,
                [],
                at=1,
                set_head=False,
            ),
            policy_byte_authority.policy_versions.usage,
        )
    )

    service_limits = MemoryLimits(max_services=2, max_service_bytes=10_000_000)
    catalog = ServiceCatalog(service_limits)

    def put_services() -> None:
        for index in range(3):
            catalog.services[("pressure", f"svc-{index}")] = _service(index)

    cases.append(
        _case(
            "service-catalog-item-cap",
            put_services,
            catalog.services.usage,
        )
    )

    session_limits = MemoryLimits(max_sessions=2, max_session_bytes=10_000_000)
    sessions = SessionManager(session_limits)

    def put_sessions() -> None:
        for index in range(3):
            sessions.sessions[("pressure", f"session-{index}")] = _session(index)

    cases.append(
        _case(
            "session-item-cap",
            put_sessions,
            sessions.sessions.usage,
        )
    )

    waiter_limits = MemoryLimits(max_sync_waiters=2, max_sync_bytes=10_000_000)
    mesh = ReplicationMesh(waiter_limits)
    cases.append(
        _case(
            "sync-waiter-item-cap",
            lambda: [
                mesh.create_waiter(
                    dc="dc-west",
                    record_id=f"rec-{i}",
                    namespace="pressure",
                    created_at=i,
                    deadline_at=i + 1000,
                )
                for i in range(3)
            ],
            mesh.waiters.usage,
        )
    )

    record_limits = MemoryLimits(max_replication_records=2, max_ring_bytes=10_000_000)
    record_mesh = ReplicationMesh(record_limits)
    cases.append(
        _case(
            "replication-record-item-cap",
            lambda: [
                record_mesh.make_record(
                    kind="session",
                    namespace="pressure",
                    entity_key=f"session-{i}",
                    version=1,
                    lamport=i,
                    origin_dc="dc-west",
                    created_at=i,
                    payload_digest=f"hash-{i}",
                )
                for i in range(3)
            ],
            record_mesh.records.usage,
        )
    )

    return {
        "all_passed": all(case["passed"] for case in cases),
        "case_count": len(cases),
        "rejection_count": sum(1 for case in cases if case.get("rejected")),
        "cases": cases,
    }
