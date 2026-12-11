"""Domain objects for the Consul ACL rotation incident simulator."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .bounded import estimate_bytes, utf8_size


class StrEnum(str, Enum):
    def __str__(self) -> str:  # pragma: no cover - trivial formatting helper
        return self.value


class TokenStatus(StrEnum):
    ACTIVE = "ACTIVE"
    ROTATED = "ROTATED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class PolicyStatus(StrEnum):
    ACTIVE = "ACTIVE"
    SUPERSEDED = "SUPERSEDED"
    REVOKED = "REVOKED"
    QUARANTINED = "QUARANTINED"


class RegistrationStatus(StrEnum):
    REGISTERED = "REGISTERED"
    PENDING = "PENDING"
    QUARANTINED = "QUARANTINED"
    DEREGISTERED = "DEREGISTERED"


class SessionStatus(StrEnum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    FENCED = "FENCED"
    DESTROYED = "DESTROYED"


class LockStatus(StrEnum):
    HELD = "HELD"
    RELEASED = "RELEASED"
    FENCED = "FENCED"


class HealthOutcome(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    ACL_DENIED = "ACL_DENIED"
    TIMEOUT = "TIMEOUT"


class HealthState(StrEnum):
    PASSING = "PASSING"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class SyncStatus(StrEnum):
    WAITING = "WAITING"
    APPLIED = "APPLIED"
    ACKED = "ACKED"
    REJECTED = "REJECTED"
    TIMEOUT = "TIMEOUT"


class DecisionEffect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"


@dataclass(frozen=True)
class PolicyRule:
    resource: str
    action: str
    target: str
    effect: str = "allow"

    def matches(self, resource: str, action: str, target: str) -> bool:
        if self.effect != "allow":
            return False
        if self.resource != "*" and self.resource != resource:
            return False
        if self.action != "*" and self.action != action:
            return False
        return _glob_match(self.target, target)

    def memory_bytes(self) -> int:
        return (
            utf8_size(self.resource)
            + utf8_size(self.action)
            + utf8_size(self.target)
            + utf8_size(self.effect)
            + 64
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "resource": self.resource,
            "action": self.action,
            "target": self.target,
            "effect": self.effect,
        }


def _glob_match(pattern: str, value: str) -> bool:
    """Small Consul-policy-like prefix matcher.

    ``config/payment/*`` matches every key below that prefix; ``*`` matches
    one path segment-free whole value.  Exact strings also match.
    """
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        prefix = pattern[:-1]  # keep trailing slash
        return value.startswith(prefix)
    if pattern.endswith("*"):
        return value.startswith(pattern[:-1])
    return pattern == value


@dataclass
class PolicyVersion:
    namespace: str
    policy_id: str
    revision: int
    rules: tuple[PolicyRule, ...]
    created_at: int
    origin_dc: str = "dc-east"
    content_hash: str = ""
    status: PolicyStatus = PolicyStatus.ACTIVE
    commit_epoch: int = 0

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.namespace, self.policy_id, self.revision)

    def memory_bytes(self) -> int:
        return (
            128
            + utf8_size(self.namespace)
            + utf8_size(self.policy_id)
            + utf8_size(self.origin_dc)
            + utf8_size(self.content_hash)
            + sum(rule.memory_bytes() for rule in self.rules)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "policy_id": self.policy_id,
            "revision": self.revision,
            "rules": [rule.to_dict() for rule in self.rules],
            "created_at_ms": self.created_at,
            "origin_dc": self.origin_dc,
            "content_hash": self.content_hash,
            "status": self.status.value,
            "commit_epoch": self.commit_epoch,
        }


@dataclass
class PolicyHead:
    namespace: str
    policy_id: str
    current_revision: int
    authority_generation: int
    status: PolicyStatus = PolicyStatus.ACTIVE
    conflict_with: str | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.namespace, self.policy_id)

    def memory_bytes(self) -> int:
        return 96 + utf8_size(self.namespace) + utf8_size(self.policy_id) + utf8_size(
            self.conflict_with or ""
        )


@dataclass
class TokenRecord:
    namespace: str
    token_id: str
    generation: int
    policy_id: str
    policy_revision: int
    login_epoch: str
    issued_at: int
    status: TokenStatus = TokenStatus.ACTIVE
    expires_at: int | None = None
    revoked_at: int | None = None
    revoke_reason: str = ""
    secret_ref: str = ""
    origin_dc: str = "dc-east"

    @property
    def key(self) -> tuple[str, str]:
        return (self.namespace, self.token_id)

    def memory_bytes(self) -> int:
        fields = [
            self.namespace,
            self.token_id,
            self.policy_id,
            self.login_epoch,
            self.revoke_reason,
            self.secret_ref,
            self.origin_dc,
            self.status.value,
        ]
        return 160 + sum(utf8_size(item) for item in fields)

    def to_dict(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "token_id": self.token_id,
            "generation": self.generation,
            "policy_id": self.policy_id,
            "policy_revision": self.policy_revision,
            "login_epoch": self.login_epoch,
            "issued_at_ms": self.issued_at,
            "status": self.status.value,
            "expires_at_ms": self.expires_at,
            "revoked_at_ms": self.revoked_at,
            "revoke_reason": self.revoke_reason,
            "origin_dc": self.origin_dc,
        }


@dataclass
class LoginGeneration:
    login_epoch: str
    namespace: str
    agent_id: str
    node_id: str
    token_key: tuple[str, str]
    token_generation: int
    started_at: int
    status: str = "ACTIVE"

    @property
    def key(self) -> str:
        return self.login_epoch

    def memory_bytes(self) -> int:
        return 128 + sum(
            utf8_size(item)
            for item in (
                self.login_epoch,
                self.namespace,
                self.agent_id,
                self.node_id,
                *self.token_key,
                self.status,
            )
        )


@dataclass
class NodeRecord:
    namespace: str
    node_id: str
    address: str
    agent_id: str
    login_epoch: str
    token_key: tuple[str, str]
    token_generation: int
    registered_at: int
    last_seen_at: int
    status: RegistrationStatus = RegistrationStatus.REGISTERED

    @property
    def key(self) -> tuple[str, str]:
        return (self.namespace, self.node_id)

    def memory_bytes(self) -> int:
        return 144 + sum(
            utf8_size(item)
            for item in (
                self.namespace,
                self.node_id,
                self.address,
                self.agent_id,
                self.login_epoch,
                *self.token_key,
                self.status.value,
            )
        )


@dataclass
class ServiceRecord:
    namespace: str
    service_id: str
    service_name: str
    node_id: str
    address: str
    port: int
    login_epoch: str
    token_key: tuple[str, str]
    token_generation: int
    registration_generation: int
    registered_at: int
    updated_at: int
    tags: tuple[str, ...] = ()
    meta: dict[str, str] = field(default_factory=dict)
    check_ids: tuple[str, ...] = ()
    status: RegistrationStatus = RegistrationStatus.REGISTERED
    wrong_namespace_attempt: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return (self.namespace, self.service_id)

    def memory_bytes(self) -> int:
        return (
            192
            + sum(
                utf8_size(item)
                for item in (
                    self.namespace,
                    self.service_id,
                    self.service_name,
                    self.node_id,
                    self.address,
                    self.login_epoch,
                    *self.token_key,
                    self.status.value,
                    *self.tags,
                    *self.check_ids,
                )
            )
            + estimate_bytes(self.meta)
        )

    def discovery_dict(self, health: str = HealthState.PASSING.value) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "service_id": self.service_id,
            "service": self.service_name,
            "node": self.node_id,
            "address": self.address,
            "port": self.port,
            "tags": list(self.tags),
            "meta": dict(self.meta),
            "health": health,
            "login_epoch": self.login_epoch,
            "token_generation": self.token_generation,
            "registration_generation": self.registration_generation,
        }


@dataclass
class HealthCheckRecord:
    namespace: str
    check_id: str
    service_id: str
    name: str
    interval_ms: int
    deregister_after: int
    state: HealthState = HealthState.PASSING
    last_outcome: HealthOutcome | None = None
    consecutive_failures: int = 0
    consecutive_auth_denied: int = 0
    last_checked_at: int = 0
    last_real_failure_at: int | None = None
    removed: bool = False
    removal_reason: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.namespace, self.check_id)

    def memory_bytes(self) -> int:
        return 128 + sum(
            utf8_size(item)
            for item in (
                self.namespace,
                self.check_id,
                self.service_id,
                self.name,
                self.state.value,
                self.last_outcome.value if self.last_outcome else "",
                self.removal_reason,
            )
        )


@dataclass
class SessionRecord:
    namespace: str
    session_id: str
    agent_id: str
    node_id: str
    token_key: tuple[str, str]
    token_generation: int
    login_epoch: str
    created_at: int
    ttl_ms: int
    expires_at: int
    renew_count: int = 0
    status: SessionStatus = SessionStatus.ACTIVE
    fenced_at: int | None = None
    restored_from_dc: str = ""
    restore_generation: int = 0

    @property
    def key(self) -> tuple[str, str]:
        return (self.namespace, self.session_id)

    def memory_bytes(self) -> int:
        return 176 + sum(
            utf8_size(item)
            for item in (
                self.namespace,
                self.session_id,
                self.agent_id,
                self.node_id,
                *self.token_key,
                self.login_epoch,
                self.status.value,
                self.restored_from_dc,
            )
        )


@dataclass
class KVEntry:
    namespace: str
    key: str
    value: str
    version: int
    updated_at: int
    updated_by_token: tuple[str, str]
    updated_by_session: str | None = None

    @property
    def map_key(self) -> tuple[str, str]:
        return (self.namespace, self.key)

    def memory_bytes(self) -> int:
        return (
            112
            + utf8_size(self.namespace)
            + utf8_size(self.key)
            + utf8_size(self.value)
            + sum(utf8_size(item) for item in self.updated_by_token)
            + utf8_size(self.updated_by_session or "")
        )


@dataclass
class LockRecord:
    namespace: str
    key: str
    session_id: str
    fence_token: int
    acquired_at: int
    expires_at: int
    token_key: tuple[str, str]
    status: LockStatus = LockStatus.HELD
    released_at: int | None = None

    @property
    def map_key(self) -> tuple[str, str]:
        return (self.namespace, self.key)

    def memory_bytes(self) -> int:
        return 128 + utf8_size(self.namespace) + utf8_size(self.key) + utf8_size(
            self.session_id
        ) + sum(utf8_size(item) for item in self.token_key) + utf8_size(self.status.value)


@dataclass
class AuthRequest:
    namespace: str
    token_id: str
    resource: str
    action: str
    target: str
    at: int = 0
    login_epoch: str | None = None
    idempotency_key: str | None = None

    @property
    def token_key(self) -> tuple[str, str]:
        return (self.namespace, self.token_id)


@dataclass
class Decision:
    decision_id: str
    at: int
    allowed: bool
    reason: str
    namespace: str
    token_id: str
    resource: str
    action: str
    target: str
    authority_generation: int
    token_generation: int | None = None
    policy_id: str | None = None
    policy_revision: int | None = None
    matched_rule: str | None = None
    idempotency_key: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "at_ms": self.at,
            "allowed": self.allowed,
            "reason": self.reason,
            "namespace": self.namespace,
            "token_id": self.token_id,
            "resource": self.resource,
            "action": self.action,
            "target": self.target,
            "authority_generation": self.authority_generation,
            "token_generation": self.token_generation,
            "policy_id": self.policy_id,
            "policy_revision": self.policy_revision,
            "matched_rule": self.matched_rule,
        }


@dataclass
class ReplicationRecord:
    record_id: str
    kind: str
    namespace: str
    entity_key: str
    version: int
    lamport: int
    origin_dc: str
    created_at: int
    payload_digest: str
    tombstone: bool = False
    payload: dict[str, Any] = field(default_factory=dict)
    status: SyncStatus = SyncStatus.WAITING

    @property
    def scope_key(self) -> tuple[str, str, str]:
        return (self.kind, self.namespace, self.entity_key)

    def memory_bytes(self) -> int:
        return (
            160
            + sum(
                utf8_size(item)
                for item in (
                    self.record_id,
                    self.kind,
                    self.namespace,
                    self.entity_key,
                    self.origin_dc,
                    self.payload_digest,
                    self.status.value,
                )
            )
            + estimate_bytes(self.payload)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "kind": self.kind,
            "namespace": self.namespace,
            "entity_key": self.entity_key,
            "version": self.version,
            "lamport": self.lamport,
            "origin_dc": self.origin_dc,
            "created_at_ms": self.created_at,
            "payload_digest": self.payload_digest,
            "tombstone": self.tombstone,
            "status": self.status.value,
        }


@dataclass
class SyncWaiter:
    wait_id: str
    dc: str
    record_id: str
    namespace: str
    created_at: int
    deadline_at: int
    status: SyncStatus = SyncStatus.WAITING
    attempts: int = 0
    last_error: str = ""

    @property
    def key(self) -> str:
        return self.wait_id

    def memory_bytes(self) -> int:
        return 128 + sum(
            utf8_size(item)
            for item in (
                self.wait_id,
                self.dc,
                self.record_id,
                self.namespace,
                self.status.value,
                self.last_error,
            )
        )


@dataclass
class EventRecord:
    at: int
    ordinal: int
    kind: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_jsonl(self) -> str:
        import json

        return json.dumps(
            {
                "timestamp_ms": self.at,
                "ordinal": self.ordinal,
                "type": self.kind,
                "message": self.message,
                "details": self.details,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
