"""Agent-side token cache, restart and login-generation state."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .authority import ACLAuthority
from .models import LoginGeneration, TokenRecord, TokenStatus


@dataclass
class TokenCacheEntry:
    namespace: str
    token_id: str
    token_generation: int
    policy_id: str
    policy_revision: int
    login_epoch: str
    cached_at: int
    ttl_ms: int

    @property
    def fresh_until_ms(self) -> int:
        return self.cached_at + self.ttl_ms

    def is_fresh(self, at: int) -> bool:
        return at <= self.fresh_until_ms

    def memory_bytes(self) -> int:
        return 128 + sum(
            len(value.encode())
            for value in (
                self.namespace,
                self.token_id,
                self.policy_id,
                self.login_epoch,
            )
        )


@dataclass
class AgentRuntime:
    agent_id: str
    dc: str
    namespace: str
    node_id: str
    login_epoch: str | None = None
    token_id: str | None = None
    cache: TokenCacheEntry | None = None
    restart_count: int = 0
    events: list[dict[str, Any]] = field(default_factory=list)

    def cache_token(self, token: TokenRecord, at: int, ttl_ms: int = 10_000) -> TokenCacheEntry:
        self.cache = TokenCacheEntry(
            namespace=token.namespace,
            token_id=token.token_id,
            token_generation=token.generation,
            policy_id=token.policy_id,
            policy_revision=token.policy_revision,
            login_epoch=token.login_epoch,
            cached_at=at,
            ttl_ms=ttl_ms,
        )
        self.token_id = token.token_id
        self.login_epoch = token.login_epoch
        self.events.append(
            {
                "at": at,
                "type": "token_cached",
                "token_id": token.token_id,
                "generation": token.generation,
                "policy_revision": token.policy_revision,
            }
        )
        return self.cache

    def restart(self, at: int) -> None:
        self.restart_count += 1
        self.login_epoch = None
        self.token_id = None
        self.cache = None
        self.events.append({"at": at, "type": "agent_restart", "restart_count": self.restart_count})

    def login(
        self,
        authority: ACLAuthority,
        token_id: str,
        login_epoch: str,
        at: int,
        *,
        ttl_ms: int = 10_000,
    ) -> LoginGeneration:
        token = authority.get_token(self.namespace, token_id)
        if token is None:
            raise PermissionError(f"agent {self.agent_id} login token not found")
        if token.status is not TokenStatus.ACTIVE:
            raise PermissionError(f"agent {self.agent_id} cannot login with {token.status.value} token")
        if token.expires_at is not None and at >= token.expires_at:
            raise PermissionError("agent login token expired")
        self.login_epoch = login_epoch
        self.token_id = token_id
        self.cache_token(token, at, ttl_ms=ttl_ms)
        login = LoginGeneration(
            login_epoch=login_epoch,
            namespace=self.namespace,
            agent_id=self.agent_id,
            node_id=self.node_id,
            token_key=(self.namespace, token_id),
            token_generation=token.generation,
            started_at=at,
        )
        self.events.append(
            {
                "at": at,
                "type": "agent_login",
                "login_epoch": login_epoch,
                "token_id": token_id,
                "generation": token.generation,
            }
        )
        return login

    def stale_cache_still_uses(self, token_id: str, at: int) -> bool:
        """The pathological condition: cache is present but authority has rotated."""
        return (
            self.cache is not None
            and self.cache.token_id == token_id
            and self.token_id == token_id
        )
