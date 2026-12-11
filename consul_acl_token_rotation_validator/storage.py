"""Sessions, KV values and session-bound locks with monotonic fencing."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .authority import ACLAuthority
from .bounded import BoundedMap, MemoryLimits
from .errors import LockConflict, SessionInvalid, StaleFence
from .models import (
    AuthRequest,
    KVEntry,
    LockRecord,
    LockStatus,
    SessionRecord,
    SessionStatus,
)

if TYPE_CHECKING:
    pass


class SessionManager:
    def __init__(self, limits: MemoryLimits | None = None) -> None:
        self.limits = limits or MemoryLimits()
        self.sessions = BoundedMap[tuple[str, str], SessionRecord](
            "sessions",
            self.limits.max_sessions,
            self.limits.max_session_bytes,
        )

    def create_session(
        self,
        authority: ACLAuthority,
        *,
        namespace: str,
        session_id: str,
        agent_id: str,
        node_id: str,
        token_id: str,
        login_epoch: str,
        at: int,
        ttl_ms: int = 1000,
        idempotency_key: str | None = None,
    ) -> SessionRecord:
        authority.require(
            AuthRequest(
                namespace=namespace,
                token_id=token_id,
                resource="session",
                action="create",
                target=f"session/{session_id}",
                at=at,
                login_epoch=login_epoch,
                idempotency_key=idempotency_key,
            )
        )
        token = authority.get_token(namespace, token_id)
        if token is None:
            raise SessionInvalid("session token missing")
        session = SessionRecord(
            namespace=namespace,
            session_id=session_id,
            agent_id=agent_id,
            node_id=node_id,
            token_key=(namespace, token_id),
            token_generation=token.generation,
            login_epoch=login_epoch,
            created_at=at,
            ttl_ms=ttl_ms,
            expires_at=at + ttl_ms,
        )
        self.sessions[session.key] = session
        return session

    def get(self, namespace: str, session_id: str) -> SessionRecord | None:
        return self.sessions.get((namespace, session_id))

    def require_active(self, namespace: str, session_id: str, at: int) -> SessionRecord:
        session = self.get(namespace, session_id)
        if session is None:
            raise SessionInvalid(f"session {namespace}/{session_id} not found")
        if session.status is SessionStatus.FENCED:
            raise SessionInvalid("SESSION_FENCED")
        if session.status is SessionStatus.DESTROYED:
            raise SessionInvalid("SESSION_DESTROYED")
        if session.status is SessionStatus.EXPIRED or at >= session.expires_at:
            session.status = SessionStatus.EXPIRED
            raise SessionInvalid("SESSION_EXPIRED")
        return session

    def renew(self, namespace: str, session_id: str, at: int) -> SessionRecord:
        session = self.require_active(namespace, session_id, at)
        session.expires_at = at + session.ttl_ms
        session.renew_count += 1
        return session

    def mark_expired(self, session: SessionRecord, at: int) -> None:
        session.status = SessionStatus.EXPIRED

    def fence_for_token(
        self, namespace: str, token_id: str, at: int
    ) -> list[SessionRecord]:
        fenced: list[SessionRecord] = []
        for session in self.sessions.values():
            if session.token_key == (namespace, token_id) and session.status is SessionStatus.ACTIVE:
                session.status = SessionStatus.FENCED
                session.fenced_at = at
                fenced.append(session)
        return fenced

    def expire_due(self, at: int) -> list[SessionRecord]:
        expired: list[SessionRecord] = []
        for session in self.sessions.values():
            if session.status is SessionStatus.ACTIVE and at >= session.expires_at:
                session.status = SessionStatus.EXPIRED
                expired.append(session)
        return expired

    def accept_replica_session(
        self, replica: SessionRecord, at: int
    ) -> tuple[SessionRecord, bool, str]:
        """Apply a replicated session only if it is still fresh and unfenced."""
        existing = self.get(replica.namespace, replica.session_id)
        if existing is not None and existing.restore_generation >= replica.restore_generation:
            return existing, False, "STALE_REPLICA_SESSION_GENERATION"
        if replica.status is SessionStatus.FENCED:
            replica.status = SessionStatus.FENCED
            self.sessions[replica.key] = replica
            return replica, False, "REPLICA_SESSION_FENCED"
        if at >= replica.expires_at:
            replica.status = SessionStatus.EXPIRED
            self.sessions[replica.key] = replica
            return replica, False, "REPLICA_SESSION_EXPIRED"
        replica.status = SessionStatus.ACTIVE
        self.sessions[replica.key] = replica
        return replica, True, "REPLICA_SESSION_ACCEPTED"

    def memory_report(self) -> dict[str, Any]:
        return {"sessions": self.sessions.usage()}


class KVStore:
    def __init__(self, limits: MemoryLimits | None = None) -> None:
        self.limits = limits or MemoryLimits()
        self.entries = BoundedMap[tuple[str, str], KVEntry](
            "kv_entries", self.limits.max_kv_entries, self.limits.max_kv_bytes
        )
        self.locks = BoundedMap[tuple[str, str], LockRecord](
            "kv_session_locks", self.limits.max_sessions, self.limits.max_session_bytes
        )
        self.fence_sequences = BoundedMap[tuple[str, str], int](
            "kv_fence_sequences", self.limits.max_kv_entries, self.limits.max_kv_bytes
        )

    def get(self, namespace: str, key: str) -> KVEntry | None:
        return self.entries.get((namespace, key))

    def get_lock(self, namespace: str, key: str) -> LockRecord | None:
        return self.locks.get((namespace, key))

    def _next_fence(self, key: tuple[str, str], current: LockRecord | None) -> int:
        previous = self.fence_sequences.get(key)
        if previous is None:
            previous = current.fence_token if current is not None else 1000
        fence = int(previous) + 1
        self.fence_sequences[key] = fence
        return fence

    def acquire_lock(
        self,
        authority: ACLAuthority,
        sessions: SessionManager,
        *,
        namespace: str,
        key: str,
        session_id: str,
        token_id: str,
        at: int,
        login_epoch: str | None = None,
        idempotency_key: str | None = None,
    ) -> LockRecord:
        authority.require(
            AuthRequest(
                namespace=namespace,
                token_id=token_id,
                resource="kv",
                action="lock",
                target=key,
                at=at,
                login_epoch=login_epoch,
                idempotency_key=idempotency_key,
            )
        )
        session = sessions.require_active(namespace, session_id, at)
        if session.token_key != (namespace, token_id):
            raise SessionInvalid("SESSION_TOKEN_BINDING_MISMATCH")

        map_key = (namespace, key)
        existing = self.locks.get(map_key)
        if existing is not None and existing.status is LockStatus.HELD:
            if existing.session_id == session_id and at < existing.expires_at:
                return existing
            raise LockConflict(
                f"lock {namespace}/{key} already held by {existing.session_id}",
                reason="LOCK_HELD_BY_OTHER_SESSION",
            )

        fence = self._next_fence(map_key, existing)
        lock = LockRecord(
            namespace=namespace,
            key=key,
            session_id=session_id,
            fence_token=fence,
            acquired_at=at,
            expires_at=session.expires_at,
            token_key=(namespace, token_id),
            status=LockStatus.HELD,
        )
        self.locks[map_key] = lock
        return lock

    def write(
        self,
        authority: ACLAuthority,
        *,
        namespace: str,
        key: str,
        value: str,
        token_id: str,
        at: int,
        session_id: str | None = None,
        fence_token: int | None = None,
        login_epoch: str | None = None,
        idempotency_key: str | None = None,
    ) -> KVEntry:
        decision = authority.authorize(
            AuthRequest(
                namespace=namespace,
                token_id=token_id,
                resource="kv",
                action="write",
                target=key,
                at=at,
                login_epoch=login_epoch,
                idempotency_key=idempotency_key,
            )
        )
        if not decision.allowed:
            from .errors import AuthorizationDenied

            raise AuthorizationDenied(decision.reason, decision=decision)

        map_key = (namespace, key)
        lock = self.locks.get(map_key)
        if lock is not None and lock.status is LockStatus.HELD:
            if session_id is None or fence_token is None:
                raise LockConflict("key is locked; session and fence token required")
            if lock.session_id != session_id:
                raise LockConflict("write session does not own the lock")
            if lock.fence_token != fence_token:
                raise StaleFence(
                    f"fence {fence_token} != current {lock.fence_token}",
                    reason="STALE_FENCE_TOKEN",
                )
            if at >= lock.expires_at:
                lock.status = LockStatus.FENCED
                raise SessionInvalid("LOCK_EXPIRED")
            if lock.token_key != (namespace, token_id):
                raise AuthorizationDenied("LOCK_TOKEN_GENERATION_MISMATCH")

        existing = self.entries.get(map_key)
        entry = KVEntry(
            namespace=namespace,
            key=key,
            value=value,
            version=(existing.version + 1 if existing else 1),
            updated_at=at,
            updated_by_token=(namespace, token_id),
            updated_by_session=session_id,
        )
        self.entries[map_key] = entry
        return entry

    def release_lock(
        self,
        namespace: str,
        key: str,
        session_id: str,
        at: int,
        *,
        force: bool = False,
    ) -> LockRecord | None:
        lock = self.locks.get((namespace, key))
        if lock is None:
            return None
        if not force and lock.session_id != session_id:
            raise LockConflict("only lock owner can release")
        lock.status = LockStatus.RELEASED
        lock.released_at = at
        return lock

    def fence_session(self, namespace: str, session_id: str, at: int) -> list[LockRecord]:
        changed: list[LockRecord] = []
        for lock in self.locks.values():
            if lock.namespace == namespace and lock.session_id == session_id and lock.status is LockStatus.HELD:
                lock.status = LockStatus.FENCED
                lock.released_at = at
                changed.append(lock)
        return changed

    def memory_report(self) -> dict[str, Any]:
        return {
            "kv_entries": self.entries.usage(),
            "session_locks": self.locks.usage(),
            "fence_sequences": self.fence_sequences.usage(),
        }
