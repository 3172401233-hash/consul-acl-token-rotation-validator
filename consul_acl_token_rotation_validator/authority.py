"""ACL token/policy authority with generation fences and fail-closed checks."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from .bounded import BoundedMap, BoundedSet, MemoryLimits, RingLog
from .errors import AuthorizationDenied
from .hashing import policy_digest
from .identifiers import IdGenerator
from .models import (
    AuthRequest,
    Decision,
    DecisionEffect,
    PolicyHead,
    PolicyRule,
    PolicyStatus,
    PolicyVersion,
    TokenRecord,
    TokenStatus,
)


class ACLAuthority:
    """Single authoritative ACL plane for one converged control domain."""

    def __init__(
        self,
        limits: MemoryLimits | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.limits = limits or MemoryLimits()
        self.clock = clock or (lambda: 0)
        self._lock = threading.RLock()
        self.token_id_gen = IdGenerator("dec")
        self.tokens = BoundedMap[tuple[str, str], TokenRecord](
            "acl_tokens",
            self.limits.max_tokens,
            self.limits.max_token_bytes,
        )
        self.policy_versions = BoundedMap[tuple[str, str, int], PolicyVersion](
            "acl_policy_versions",
            self.limits.max_policies,
            self.limits.max_policy_bytes,
        )
        self.policy_heads = BoundedMap[tuple[str, str], PolicyHead](
            "acl_policy_heads", self.limits.max_policies, self.limits.max_policy_bytes
        )
        self.token_tombstones = BoundedSet[tuple[str, str]](
            "token_tombstones", self.limits.max_tokens, self.limits.max_token_bytes
        )
        self.policy_tombstones = BoundedSet[tuple[str, str, int]](
            "policy_tombstones", self.limits.max_policies, self.limits.max_policy_bytes
        )
        self.quarantined_policies = BoundedMap[tuple[str, str, int, str], PolicyVersion](
            "quarantined_policy_candidates",
            self.limits.max_policies,
            self.limits.max_policy_bytes,
        )
        self.decisions = RingLog[Decision](
            "authorization_decisions",
            self.limits.max_decisions,
            self.limits.max_ring_bytes,
        )
        self.idempotent_decisions = BoundedMap[str, Decision](
            "idempotent_decisions",
            self.limits.max_decisions,
            self.limits.max_ring_bytes,
        )
        self.acl_generation = 0
        self.allow_count = 0
        self.deny_count = 0

    def now(self) -> int:
        return int(self.clock())

    def _bump_generation(self) -> None:
        self.acl_generation += 1

    def install_policy(
        self,
        namespace: str,
        policy_id: str,
        revision: int,
        rules: tuple[PolicyRule, ...] | list[PolicyRule],
        *,
        at: int | None = None,
        origin_dc: str = "dc-east",
        commit_epoch: int | None = None,
        status: PolicyStatus = PolicyStatus.ACTIVE,
        set_head: bool = True,
    ) -> PolicyVersion:
        at = self.now() if at is None else at
        rules_tuple = tuple(rules)
        version = PolicyVersion(
            namespace=namespace,
            policy_id=policy_id,
            revision=revision,
            rules=rules_tuple,
            created_at=at,
            origin_dc=origin_dc,
            content_hash=policy_digest(rules_tuple),
            status=status,
            commit_epoch=self.acl_generation if commit_epoch is None else commit_epoch,
        )
        with self._lock:
            self.policy_versions[version.key] = version
            if set_head:
                head = PolicyHead(
                    namespace=namespace,
                    policy_id=policy_id,
                    current_revision=revision,
                    authority_generation=self.acl_generation + 1,
                    status=status if status is not PolicyStatus.QUARANTINED else PolicyStatus.QUARANTINED,
                )
                self.policy_heads[head.key] = head
            self._bump_generation()
        return version

    def revoke_policy_revision(
        self, namespace: str, policy_id: str, revision: int, *, at: int | None = None
    ) -> PolicyVersion:
        at = self.now() if at is None else at
        key = (namespace, policy_id, revision)
        with self._lock:
            version = self.policy_versions[key]
            version.status = PolicyStatus.REVOKED
            self.policy_tombstones.add(key)
            head = self.policy_heads.get((namespace, policy_id))
            if head is not None and head.current_revision == revision:
                head.status = PolicyStatus.REVOKED
            self._bump_generation()
            return version

    def quarantine_policy_candidate(self, candidate: PolicyVersion) -> None:
        candidate.status = PolicyStatus.QUARANTINED
        key = (
            candidate.namespace,
            candidate.policy_id,
            candidate.revision,
            candidate.content_hash,
        )
        with self._lock:
            self.quarantined_policies[key] = candidate
            head = self.policy_heads[
                (candidate.namespace, candidate.policy_id)
            ]
            head.conflict_with = candidate.content_hash
            self._bump_generation()

    def issue_token(
        self,
        namespace: str,
        token_id: str,
        generation: int,
        policy_id: str,
        policy_revision: int,
        login_epoch: str,
        *,
        at: int | None = None,
        ttl_ms: int | None = None,
        secret_ref: str = "",
        origin_dc: str = "dc-east",
        status: TokenStatus = TokenStatus.ACTIVE,
    ) -> TokenRecord:
        at = self.now() if at is None else at
        token = TokenRecord(
            namespace=namespace,
            token_id=token_id,
            generation=generation,
            policy_id=policy_id,
            policy_revision=policy_revision,
            login_epoch=login_epoch,
            issued_at=at,
            status=status,
            expires_at=(at + ttl_ms) if ttl_ms is not None else None,
            secret_ref=secret_ref or f"secret-ref:{token_id}",
            origin_dc=origin_dc,
        )
        with self._lock:
            self.tokens[token.key] = token
            self._bump_generation()
        return token

    def revoke_token(
        self, namespace: str, token_id: str, *, at: int | None = None, reason: str = "rotation"
    ) -> TokenRecord:
        at = self.now() if at is None else at
        key = (namespace, token_id)
        with self._lock:
            token = self.tokens[key]
            token.status = TokenStatus.REVOKED
            token.revoked_at = at
            token.revoke_reason = reason
            self.token_tombstones.add(key)
            self._bump_generation()
            return token

    def expire_tokens(self, at: int) -> list[TokenRecord]:
        expired: list[TokenRecord] = []
        with self._lock:
            for token in self.tokens.values():
                if token.status is TokenStatus.ACTIVE and token.expires_at is not None and at >= token.expires_at:
                    token.status = TokenStatus.EXPIRED
                    expired.append(token)
            if expired:
                self._bump_generation()
        return expired

    def get_token(self, namespace: str, token_id: str) -> TokenRecord | None:
        return self.tokens.get((namespace, token_id))

    def authorize(self, request: AuthRequest) -> Decision:
        at = request.at or self.now()
        if request.idempotency_key:
            cached = self.idempotent_decisions.get(request.idempotency_key)
            if cached is not None:
                return cached

        decision = self._evaluate(request, at)
        self.decisions.append(decision)
        if decision.allowed:
            self.allow_count += 1
        else:
            self.deny_count += 1
        if request.idempotency_key:
            self.idempotent_decisions[request.idempotency_key] = decision
        return decision

    def _evaluate(self, request: AuthRequest, at: int) -> Decision:
        decision_id = self.token_id_gen.next()
        base = {
            "decision_id": decision_id,
            "at": at,
            "namespace": request.namespace,
            "token_id": request.token_id,
            "resource": request.resource,
            "action": request.action,
            "target": request.target,
            "authority_generation": self.acl_generation,
            "idempotency_key": request.idempotency_key,
        }

        def deny(reason: str, token: TokenRecord | None = None, **extra: Any) -> Decision:
            return Decision(
                allowed=False,
                reason=reason,
                token_generation=token.generation if token else None,
                policy_id=token.policy_id if token else None,
                policy_revision=token.policy_revision if token else None,
                **base,
                **extra,
            )

        token = self.tokens.get(request.token_key)
        if token is None:
            same_id = [
                candidate
                for candidate in self.tokens.values()
                if candidate.token_id == request.token_id
            ]
            if len(same_id) == 1:
                token = same_id[0]
            elif len(same_id) > 1:
                return deny("TOKEN_ID_REUSED_ACROSS_NAMESPACES")
        if token is None:
            return deny("TOKEN_NOT_FOUND")
        if token.namespace != request.namespace:
            return deny("NAMESPACE_TOKEN_MISMATCH", token)
        if token.key in self.token_tombstones or token.status is TokenStatus.REVOKED:
            return deny("TOKEN_REVOKED", token)
        if token.status is TokenStatus.EXPIRED or (
            token.expires_at is not None and at >= token.expires_at
        ):
            token.status = TokenStatus.EXPIRED
            return deny("TOKEN_EXPIRED", token)
        if request.login_epoch is not None and request.login_epoch != token.login_epoch:
            return deny("LOGIN_GENERATION_MISMATCH", token)

        policy_key = (request.namespace, token.policy_id, token.policy_revision)
        policy = self.policy_versions.get(policy_key)
        if policy is None:
            return deny("POLICY_NOT_FOUND", token)
        if policy.key in self.policy_tombstones or policy.status is PolicyStatus.REVOKED:
            return deny("POLICY_REVOKED", token)
        if policy.status is PolicyStatus.QUARANTINED:
            return deny("POLICY_QUARANTINED", token)

        matched: PolicyRule | None = None
        for rule in policy.rules:
            if rule.matches(request.resource, request.action, request.target):
                matched = rule
                break
        if matched is None:
            return deny("NO_MATCHING_POLICY_RULE", token)

        return Decision(
            allowed=True,
            reason="POLICY_RULE_ALLOW",
            token_generation=token.generation,
            policy_id=policy.policy_id,
            policy_revision=policy.revision,
            matched_rule=f"{matched.resource}:{matched.action}:{matched.target}",
            **base,
        )

    def require(self, request: AuthRequest) -> Decision:
        decision = self.authorize(request)
        if not decision.allowed:
            raise AuthorizationDenied(decision.reason, decision=decision)
        return decision

    def memory_report(self) -> dict[str, Any]:
        return {
            "tokens": self.tokens.usage(),
            "policy_versions": self.policy_versions.usage(),
            "policy_heads": self.policy_heads.usage(),
            "token_tombstones": self.token_tombstones.usage(),
            "policy_tombstones": self.policy_tombstones.usage(),
            "quarantined_policy_candidates": self.quarantined_policies.usage(),
            "decisions_ring": self.decisions.usage(),
            "idempotent_decisions": self.idempotent_decisions.usage(),
            "acl_generation": self.acl_generation,
            "allow_count": self.allow_count,
            "deny_count": self.deny_count,
        }

    def active_token_keys(self) -> list[tuple[str, str]]:
        return [
            key
            for key, token in self.tokens.items()
            if token.status is TokenStatus.ACTIVE
        ]

    def unique_permission_results(self) -> dict[str, int]:
        """Count immutable ``(authority_generation, token, operation)`` results."""
        seen: set[tuple[Any, ...]] = set()
        conflicts = 0
        effects: dict[tuple[Any, ...], bool] = {}
        for decision in self.decisions.entries():
            key = (
                decision.authority_generation,
                decision.namespace,
                decision.token_id,
                decision.resource,
                decision.action,
                decision.target,
            )
            if key in effects and effects[key] != decision.allowed:
                conflicts += 1
            effects[key] = decision.allowed
            seen.add(key)
        return {"distinct_decision_keys": len(seen), "contradictory_results": conflicts}
