"""Independent invariant auditor for a converged Consul validator world."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .engine import ConsulWorld
from .models import LockStatus, RegistrationStatus, SessionStatus


@dataclass
class Issue:
    code: str
    message: str
    severity: str = "error"
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
            "details": self.details,
        }


class InvariantAuditor:
    def audit(self, world: ConsulWorld, at: int) -> list[Issue]:
        issues: list[Issue] = []
        issues.extend(self.audit_authority(world))
        issues.extend(self.audit_catalog(world))
        issues.extend(self.audit_sessions_and_locks(world, at))
        issues.extend(self.audit_health(world))
        issues.extend(self.audit_convergence(world))
        return issues

    def audit_authority(self, world: ConsulWorld) -> list[Issue]:
        issues: list[Issue] = []
        authority = world.authority
        for token in authority.tokens.values():
            if token.status.value == "ACTIVE":
                policy = authority.policy_versions.get(
                    (token.namespace, token.policy_id, token.policy_revision)
                )
                if policy is None:
                    issues.append(
                        Issue(
                            "ACTIVE_TOKEN_WITHOUT_POLICY",
                            f"active token {token.key} references missing policy revision",
                            details={"token": token.to_dict()},
                        )
                    )
                elif policy.status.value in {"REVOKED", "QUARANTINED"}:
                    issues.append(
                        Issue(
                            "ACTIVE_TOKEN_BOUND_TO_DEAD_POLICY",
                            f"active token {token.key} is bound to {policy.status.value} policy",
                            details={"token": token.to_dict(), "policy": policy.to_dict()},
                        )
                    )
        for head in authority.policy_heads.values():
            version = authority.policy_versions.get(
                (head.namespace, head.policy_id, head.current_revision)
            )
            if version is None:
                issues.append(
                    Issue(
                        "POLICY_HEAD_MISSING_VERSION",
                        f"policy head {head.key} points to missing revision {head.current_revision}",
                    )
                )
            elif version.status.value == "QUARANTINED":
                issues.append(
                    Issue(
                        "QUARANTINED_POLICY_IS_CURRENT",
                        f"quarantined policy remains current for {head.key}",
                        severity="error",
                    )
                )
        uniqueness = authority.unique_permission_results()
        if uniqueness["contradictory_results"]:
            issues.append(
                Issue(
                    "CONTRADICTORY_PERMISSION_RESULTS",
                    "same authority generation and operation produced allow and deny",
                    details=uniqueness,
                )
            )
        return issues

    def audit_catalog(self, world: ConsulWorld) -> list[Issue]:
        issues: list[Issue] = []
        for service in world.catalog.services.values():
            if service.namespace != service.key[0] or service.service_id != service.key[1]:
                issues.append(
                    Issue("SERVICE_SCOPE_KEY_MISMATCH", "service record key does not match scope")
                )
            if service.status is RegistrationStatus.REGISTERED:
                node = world.catalog.get_node(service.namespace, service.node_id)
                if node is None:
                    issues.append(
                        Issue(
                            "SERVICE_WITHOUT_NODE",
                            f"service {service.key} references missing node {service.node_id}",
                        )
                    )
                    continue
                if node.login_epoch != service.login_epoch:
                    issues.append(
                        Issue(
                            "NODE_SERVICE_LOGIN_GENERATION_MISMATCH",
                            f"service {service.key} uses {service.login_epoch}, node uses {node.login_epoch}",
                            details={
                                "service_login_epoch": service.login_epoch,
                                "node_login_epoch": node.login_epoch,
                            },
                        )
                    )
                if node.token_key != service.token_key:
                    issues.append(
                        Issue(
                            "NODE_SERVICE_TOKEN_BINDING_MISMATCH",
                            f"service {service.key} token {service.token_key} != node {node.token_key}",
                        )
                    )
        return issues

    def audit_sessions_and_locks(self, world: ConsulWorld, at: int) -> list[Issue]:
        issues: list[Issue] = []
        for session in world.sessions.sessions.values():
            if session.status is SessionStatus.ACTIVE and at >= session.expires_at:
                issues.append(
                    Issue(
                        "ACTIVE_SESSION_PAST_EXPIRY",
                        f"session {session.key} is active after {session.expires_at}",
                        details={"expires_at": session.expires_at, "at": at},
                    )
                )
        for lock in world.kv.locks.values():
            if lock.status is LockStatus.HELD:
                session = world.sessions.get(lock.namespace, lock.session_id)
                if session is None:
                    issues.append(
                        Issue("LOCK_WITHOUT_SESSION", f"lock {lock.map_key} has no session")
                    )
                elif session.status is not SessionStatus.ACTIVE:
                    issues.append(
                        Issue(
                            "LOCK_HELD_BY_DEAD_SESSION",
                            f"lock {lock.map_key} held by {session.status.value} session",
                        )
                    )
                elif at >= lock.expires_at:
                    issues.append(
                        Issue("LOCK_PAST_EXPIRY", f"lock {lock.map_key} expired")
                    )
        return issues

    def audit_health(self, world: ConsulWorld) -> list[Issue]:
        issues: list[Issue] = []
        issues.extend(
            Issue(
                "DUAL_TOKEN_HEALTH_REMOVAL",
                item["reason"],
                details=item,
            )
            for item in world.health.assert_no_dual_token_removal()
        )
        return issues

    def audit_convergence(self, world: ConsulWorld) -> list[Issue]:
        issues: list[Issue] = []
        if not world.converged:
            issues.append(Issue("WORLD_NOT_CONVERGED", "convergence coordinator did not finish"))
        if world.convergence_latency_ms is None or world.convergence_latency_ms > world.limits.convergence_deadline_ms:
            issues.append(
                Issue(
                    "CONVERGENCE_DEADLINE_MISSED",
                    f"convergence latency {world.convergence_latency_ms} exceeds "
                    f"{world.limits.convergence_deadline_ms}ms",
                    details={"latency_ms": world.convergence_latency_ms},
                )
            )
        if world.mesh.waiting_count() != 0:
            issues.append(
                Issue(
                    "SYNC_WAITERS_REMAINING",
                    f"{world.mesh.waiting_count()} sync waiters are still waiting",
                )
            )
        west = world.dc_views.get("dc-west")
        if west is None:
            issues.append(Issue("WEST_VIEW_MISSING", "dc-west converged view was not built"))
            return issues
        for head in world.authority.policy_heads.values():
            key = f"{head.namespace}/{head.policy_id}"
            view = west["policy"].get(key)
            version = world.authority.policy_versions[
                (head.namespace, head.policy_id, head.current_revision)
            ]
            if view is None or view.get("content_hash") != version.content_hash:
                issues.append(
                    Issue(
                        "POLICY_VIEW_DIVERGENCE",
                        f"dc-west policy view for {key} does not match authoritative hash",
                        details={"canonical_hash": version.content_hash, "view": view},
                    )
                )
        return issues


def verify_world(world: ConsulWorld, at: int) -> list[Issue]:
    return InvariantAuditor().audit(world, at)
