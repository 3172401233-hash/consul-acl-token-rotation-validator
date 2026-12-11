"""Composable safe Consul control-plane world and partition reconciliation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .agent import AgentRuntime
from .authority import ACLAuthority
from .bounded import BoundedMap, MemoryLimits, RingLog
from .catalog import ServiceCatalog
from .health import HealthMonitor
from .models import EventRecord, ReplicationRecord, SyncStatus
from .replication import ReplicationMesh
from .storage import KVStore, SessionManager


@dataclass
class ReconcileDecision:
    record_id: str
    kind: str
    namespace: str
    entity_key: str
    accepted: bool
    code: str
    action: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "kind": self.kind,
            "namespace": self.namespace,
            "entity_key": self.entity_key,
            "accepted": self.accepted,
            "code": self.code,
            "action": self.action,
            "details": self.details,
        }


class ConsulWorld:
    def __init__(
        self,
        limits: MemoryLimits | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.limits = limits or MemoryLimits()
        self.clock = clock or (lambda: 0)
        self.authority = ACLAuthority(self.limits, clock)
        self.catalog = ServiceCatalog(self.limits)
        self.sessions = SessionManager(self.limits)
        self.kv = KVStore(self.limits)
        self.health = HealthMonitor(self.limits)
        self.mesh = ReplicationMesh(self.limits)
        self.logins = BoundedMap[str, Any](
            "login_generations",
            self.limits.max_nodes,
            self.limits.max_service_bytes,
        )
        self.events = RingLog[EventRecord](
            "world_events",
            self.limits.max_ring_entries,
            self.limits.max_ring_bytes,
        )
        self.agents: dict[str, AgentRuntime] = {}
        self.reconciliation_decisions: list[ReconcileDecision] = []
        self.blocked_attacks: list[dict[str, Any]] = []
        self.dc_views: dict[str, dict[str, Any]] = {}
        self.convergence_started_at: int | None = None
        self.convergence_completed_at: int | None = None
        self.convergence_latency_ms: int | None = None
        self.converged = False
        self._event_ordinal = 0

    def now(self) -> int:
        return int(self.clock())

    def event(self, at: int, kind: str, message: str, **details: Any) -> EventRecord:
        self._event_ordinal += 1
        record = EventRecord(
            at=at,
            ordinal=self._event_ordinal,
            kind=kind,
            message=message,
            details=details,
        )
        self.events.append(record)
        return record

    def add_agent(self, agent: AgentRuntime) -> AgentRuntime:
        self.agents[agent.agent_id] = agent
        return agent

    def register_login_node(
        self,
        agent: AgentRuntime,
        token_id: str,
        login_epoch: str,
        at: int,
        *,
        address: str,
    ) -> Any:
        login = agent.login(self.authority, token_id, login_epoch, at)
        self.logins[login.login_epoch] = login
        node = self.catalog.get_node(agent.namespace, agent.node_id)
        if node is None:
            from .models import NodeRecord, RegistrationStatus

            node = NodeRecord(
                namespace=agent.namespace,
                node_id=agent.node_id,
                address=address,
                agent_id=agent.agent_id,
                login_epoch=login.login_epoch,
                token_key=(agent.namespace, token_id),
                token_generation=login.token_generation,
                registered_at=at,
                last_seen_at=at,
                status=RegistrationStatus.REGISTERED,
            )
            self.catalog.put_node(node)
        else:
            node.login_epoch = login.login_epoch
            node.token_key = (agent.namespace, token_id)
            node.token_generation = login.token_generation
            node.last_seen_at = at
        self.event(
            at,
            "login-node-bound",
            f"{agent.node_id} bound to {login_epoch} with {token_id}",
            namespace=agent.namespace,
            node_id=agent.node_id,
            login_epoch=login_epoch,
            token_generation=login.token_generation,
        )
        return node

    def record_blocked_attack(
        self, at: int, code: str, target: str, reason: str, **details: Any
    ) -> dict[str, Any]:
        attack = {
            "at_ms": at,
            "code": code,
            "target": target,
            "reason": reason,
            "details": details,
        }
        self.blocked_attacks.append(attack)
        self.event(at, "attack-blocked", f"{code} blocked for {target}", **attack)
        return attack

    def start_convergence(self, at: int) -> None:
        self.convergence_started_at = at
        self.convergence_completed_at = None
        self.convergence_latency_ms = None
        self.converged = False
        self.event(at, "convergence-start", "partition recovery reconciliation started")

    def apply_replica_record(
        self, record: ReplicationRecord, at: int
    ) -> ReconcileDecision:
        decision: ReconcileDecision
        if record.kind == "acl_policy":
            decision = self._reconcile_policy(record, at)
        elif record.kind == "acl_token":
            decision = self._reconcile_token(record, at)
        elif record.kind == "service":
            decision = self._reconcile_service(record, at)
        elif record.kind == "session":
            decision = self._reconcile_session(record, at)
        else:
            decision = ReconcileDecision(
                record.record_id,
                record.kind,
                record.namespace,
                record.entity_key,
                False,
                "UNSUPPORTED_REPLICATION_KIND",
                "QUARANTINE",
            )

        record.status = SyncStatus.APPLIED if decision.accepted else SyncStatus.REJECTED
        self.reconciliation_decisions.append(decision)
        self._complete_waiters(record.record_id, record.status)
        self.event(
            at,
            "reconcile-record",
            f"{record.kind}/{record.namespace}/{record.entity_key}: {decision.code}",
            decision=decision.to_dict(),
        )
        return decision

    def _complete_waiters(self, record_id: str, status: SyncStatus) -> None:
        for waiter in self.mesh.waiters.values():
            if waiter.record_id == record_id and waiter.status is SyncStatus.WAITING:
                self.mesh.complete_waiter(
                    waiter.key,
                    SyncStatus.APPLIED if status is SyncStatus.APPLIED else SyncStatus.REJECTED,
                )

    def _reconcile_policy(self, record: ReplicationRecord, at: int) -> ReconcileDecision:
        candidate = record.payload.get("version")
        if candidate is None:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "MISSING_POLICY_PAYLOAD", "REJECT",
            )
        key = candidate.key
        canonical = self.authority.policy_versions.get(key)
        if canonical is not None:
            if canonical.status.value == "REVOKED" or key in self.authority.policy_tombstones:
                return ReconcileDecision(
                    record.record_id, record.kind, record.namespace, record.entity_key,
                    False, "POLICY_REVOKED_TOMBSTONE", "REJECT_STALE_POLICY",
                    {"candidate_revision": candidate.revision, "canonical_hash": canonical.content_hash},
                )
            if canonical.content_hash != candidate.content_hash:
                self.authority.quarantine_policy_candidate(candidate)
                return ReconcileDecision(
                    record.record_id, record.kind, record.namespace, record.entity_key,
                    False, "POLICY_CONTENT_CONFLICT", "QUARANTINE_WEST_BRANCH",
                    {
                        "canonical_hash": canonical.content_hash,
                        "candidate_hash": candidate.content_hash,
                        "authoritative_dc": "dc-east",
                        "candidate_dc": candidate.origin_dc,
                    },
                )
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                True, "POLICY_IDENTICAL_REPLICA", "ACK",
                {"content_hash": canonical.content_hash},
            )

        head = self.authority.policy_heads.get((record.namespace, candidate.policy_id))
        if head is not None and candidate.revision < head.current_revision:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "POLICY_STALE_REVISION", "REJECT",
                {"head_revision": head.current_revision, "candidate_revision": candidate.revision},
            )
        self.authority.policy_versions[key] = candidate
        if head is None or candidate.revision > head.current_revision:
            self.authority.install_policy(
                record.namespace,
                candidate.policy_id,
                candidate.revision,
                candidate.rules,
                at=at,
                origin_dc=candidate.origin_dc,
                commit_epoch=candidate.commit_epoch,
                set_head=True,
            )
        return ReconcileDecision(
            record.record_id, record.kind, record.namespace, record.entity_key,
            True, "POLICY_REPLICATED", "APPLY",
            {"revision": candidate.revision, "content_hash": candidate.content_hash},
        )

    def _reconcile_token(self, record: ReplicationRecord, at: int) -> ReconcileDecision:
        candidate = record.payload.get("token")
        if candidate is None:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "MISSING_TOKEN_PAYLOAD", "REJECT",
            )
        if candidate.namespace != record.namespace or candidate.token_id != record.entity_key:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "TOKEN_SCOPE_MISMATCH", "QUARANTINE",
            )
        canonical = self.authority.tokens.get(candidate.key)
        if canonical is not None:
            if canonical.status.value == "REVOKED" or candidate.generation < canonical.generation:
                return ReconcileDecision(
                    record.record_id, record.kind, record.namespace, record.entity_key,
                    False, "TOKEN_STALE_OR_REVOKED", "REJECT",
                    {
                        "canonical_generation": canonical.generation,
                        "candidate_generation": candidate.generation,
                        "canonical_status": canonical.status.value,
                    },
                )
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                True, "TOKEN_IDENTICAL_REPLICA", "ACK",
                {"generation": canonical.generation},
            )
        self.authority.tokens[candidate.key] = candidate
        return ReconcileDecision(
            record.record_id, record.kind, record.namespace, record.entity_key,
            True, "TOKEN_REPLICATED", "APPLY",
            {"generation": candidate.generation},
        )

    def _reconcile_service(self, record: ReplicationRecord, at: int) -> ReconcileDecision:
        candidate = record.payload.get("service")
        if candidate is None:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "MISSING_SERVICE_PAYLOAD", "REJECT",
            )
        if candidate.namespace != record.namespace or candidate.service_id != record.entity_key:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "SERVICE_SCOPE_MISMATCH", "QUARANTINE",
            )
        node = self.catalog.get_node(candidate.namespace, candidate.node_id)
        if node is None or node.login_epoch != candidate.login_epoch:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "SERVICE_IDENTITY_GENERATION_MISMATCH", "QUARANTINE",
                {"node_login_epoch": node.login_epoch if node else None,
                 "service_login_epoch": candidate.login_epoch},
            )
        canonical = self.catalog.get_service(candidate.namespace, candidate.service_id)
        if canonical is not None:
            if canonical.registration_generation >= candidate.registration_generation:
                return ReconcileDecision(
                    record.record_id, record.kind, record.namespace, record.entity_key,
                    False, "SERVICE_STALE_REGISTRATION", "REJECT",
                    {
                        "canonical_generation": canonical.registration_generation,
                        "candidate_generation": candidate.registration_generation,
                    },
                )
            self.catalog.services[candidate.key] = candidate
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                True, "SERVICE_REGISTRATION_REPLICATED", "APPLY",
            )
        self.catalog.services[candidate.key] = candidate
        return ReconcileDecision(
            record.record_id, record.kind, record.namespace, record.entity_key,
            True, "SERVICE_REPLICATED_NEW_SCOPE", "APPLY",
        )

    def _reconcile_session(self, record: ReplicationRecord, at: int) -> ReconcileDecision:
        candidate = record.payload.get("session")
        if candidate is None:
            return ReconcileDecision(
                record.record_id, record.kind, record.namespace, record.entity_key,
                False, "MISSING_SESSION_PAYLOAD", "REJECT",
            )
        _replica_session, accepted, reason = self.sessions.accept_replica_session(candidate, at)
        if not accepted:
            self.kv.fence_session(candidate.namespace, candidate.session_id, at)
        return ReconcileDecision(
            record.record_id, record.kind, record.namespace, record.entity_key,
            accepted,
            reason,
            "ACCEPT" if accepted else "FENCE_AND_REJECT",
            {"expires_at": candidate.expires_at, "at": at},
        )

    def reconcile_inbox(self, dc: str, at: int) -> list[ReconcileDecision]:
        decisions: list[ReconcileDecision] = []
        for record in self.mesh.drain_inbox(dc):
            decisions.append(self.apply_replica_record(record, at))
        return decisions

    def synchronize_views(self, at: int) -> dict[str, Any]:
        """Build the converged replica view from authoritative state."""
        policy_view: dict[tuple[str, str], dict[str, Any]] = {}
        for head in self.authority.policy_heads.values():
            version = self.authority.policy_versions[
                (head.namespace, head.policy_id, head.current_revision)
            ]
            policy_view[f"{head.namespace}/{head.policy_id}"] = {
                "revision": head.current_revision,
                "content_hash": version.content_hash,
                "status": head.status.value,
            }
        token_view = {
            f"{token.namespace}/{token.token_id}": {
                "generation": token.generation,
                "status": token.status.value,
                "policy_revision": token.policy_revision,
            }
            for token in self.authority.tokens.values()
        }
        service_view = {
            f"{service.namespace}/{service.service_id}": {
                "generation": service.registration_generation,
                "login_epoch": service.login_epoch,
                "status": service.status.value,
            }
            for service in self.catalog.services.values()
        }
        session_view = {
            f"{session.namespace}/{session.session_id}": {
                "status": session.status.value,
                "expires_at": session.expires_at,
                "token_generation": session.token_generation,
            }
            for session in self.sessions.sessions.values()
        }
        self.dc_views["dc-west"] = {
            "policy": policy_view,
            "tokens": token_view,
            "services": service_view,
            "sessions": session_view,
            "synced_at_ms": at,
            "authority_generation": self.authority.acl_generation,
        }
        return self.dc_views["dc-west"]

    def finish_convergence(self, at: int) -> int:
        if self.convergence_started_at is None:
            self.convergence_started_at = at
        self.convergence_completed_at = at
        self.convergence_latency_ms = at - self.convergence_started_at
        self.converged = True
        self.event(
            at,
            "convergence-complete",
            f"unique state converged in {self.convergence_latency_ms} ms",
            latency_ms=self.convergence_latency_ms,
        )
        return self.convergence_latency_ms

    def memory_report(self) -> dict[str, Any]:
        return {
            "authority": self.authority.memory_report(),
            "catalog": self.catalog.memory_report(),
            "sessions": self.sessions.memory_report(),
            "kv": self.kv.memory_report(),
            "health": self.health.memory_report(),
            "replication": self.mesh.memory_report(),
            "login_generations": self.logins.usage(),
            "world_events": self.events.usage(),
        }
