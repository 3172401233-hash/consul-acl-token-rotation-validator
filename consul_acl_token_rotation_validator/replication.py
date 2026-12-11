"""Deterministic multi-DC replication transport and bounded sync waiters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .bounded import BoundedMap, BoundedQueue, MemoryLimits
from .identifiers import IdGenerator
from .models import ReplicationRecord, SyncStatus, SyncWaiter


@dataclass
class LinkState:
    source_dc: str
    target_dc: str
    up: bool = True
    delay_ms: int = 40
    partition_since_ms: int | None = None
    healed_at_ms: int | None = None

    @property
    def key(self) -> tuple[str, str]:
        return (self.source_dc, self.target_dc)


class ReplicationMesh:
    def __init__(self, limits: MemoryLimits | None = None) -> None:
        self.limits = limits or MemoryLimits()
        self.record_ids = IdGenerator("rep")
        self.wait_ids = IdGenerator("wait")
        self.records = BoundedMap[str, ReplicationRecord](
            "replication_records",
            self.limits.max_replication_records,
            self.limits.max_ring_bytes,
        )
        self.waiters = BoundedMap[str, SyncWaiter](
            "sync_waiters",
            self.limits.max_sync_waiters,
            self.limits.max_sync_bytes,
        )
        self.inboxes: dict[str, BoundedQueue[ReplicationRecord]] = {}
        self.links: dict[tuple[str, str], LinkState] = {}
        self.events: list[dict[str, Any]] = []

    def add_dc(self, dc: str) -> None:
        self.inboxes[dc] = BoundedQueue[ReplicationRecord](
            f"inbox:{dc}",
            self.limits.max_replication_records,
            self.limits.max_ring_bytes,
        )

    def add_link(self, source: str, target: str, delay_ms: int = 40) -> LinkState:
        link = LinkState(source, target, delay_ms=delay_ms)
        self.links[link.key] = link
        reverse = LinkState(target, source, delay_ms=delay_ms)
        self.links[reverse.key] = reverse
        return link

    def partition(self, source: str, target: str, at: int) -> None:
        for key in ((source, target), (target, source)):
            link = self.links.get(key)
            if link is not None:
                link.up = False
                link.partition_since_ms = at
                link.healed_at_ms = None

    def heal(self, source: str, target: str, at: int) -> None:
        for key in ((source, target), (target, source)):
            link = self.links.get(key)
            if link is not None:
                link.up = True
                link.healed_at_ms = at

    def is_up(self, source: str, target: str) -> bool:
        link = self.links.get((source, target))
        return link is None or link.up

    def make_record(
        self,
        *,
        kind: str,
        namespace: str,
        entity_key: str,
        version: int,
        lamport: int,
        origin_dc: str,
        created_at: int,
        payload_digest: str,
        payload: dict[str, Any] | None = None,
        tombstone: bool = False,
        record_id: str | None = None,
    ) -> ReplicationRecord:
        record = ReplicationRecord(
            record_id=record_id or self.record_ids.next(),
            kind=kind,
            namespace=namespace,
            entity_key=entity_key,
            version=version,
            lamport=lamport,
            origin_dc=origin_dc,
            created_at=created_at,
            payload_digest=payload_digest,
            tombstone=tombstone,
            payload=payload or {},
        )
        self.records[record.record_id] = record
        return record

    def publish(
        self, record: ReplicationRecord, target_dc: str, *, deliver: bool = True
    ) -> bool:
        if not deliver or not self.is_up(record.origin_dc, target_dc):
            return False
        self.inboxes[target_dc].put(record)
        return True

    def enqueue(self, record: ReplicationRecord, target_dc: str) -> None:
        self.inboxes[target_dc].put(record)

    def drain_inbox(self, dc: str) -> list[ReplicationRecord]:
        return self.inboxes[dc].drain()

    def create_waiter(
        self,
        *,
        dc: str,
        record_id: str,
        namespace: str,
        created_at: int,
        deadline_at: int,
    ) -> SyncWaiter:
        waiter = SyncWaiter(
            wait_id=self.wait_ids.next(),
            dc=dc,
            record_id=record_id,
            namespace=namespace,
            created_at=created_at,
            deadline_at=deadline_at,
        )
        self.waiters[waiter.key] = waiter
        return waiter

    def complete_waiter(
        self, wait_id: str, status: SyncStatus, *, error: str = ""
    ) -> SyncWaiter:
        waiter = self.waiters[wait_id]
        waiter.status = status
        waiter.last_error = error
        if status in {SyncStatus.ACKED, SyncStatus.APPLIED, SyncStatus.REJECTED}:
            waiter.attempts += 1
        return waiter

    def timeout_waiters(self, at: int) -> list[SyncWaiter]:
        timed_out: list[SyncWaiter] = []
        for waiter in self.waiters.values():
            if waiter.status is SyncStatus.WAITING and at >= waiter.deadline_at:
                waiter.status = SyncStatus.TIMEOUT
                timed_out.append(waiter)
        return timed_out

    def waiting_count(self) -> int:
        return sum(
            1 for waiter in self.waiters.values() if waiter.status is SyncStatus.WAITING
        )

    def memory_report(self) -> dict[str, Any]:
        report: dict[str, Any] = {
            "replication_records": self.records.usage(),
            "sync_waiters": self.waiters.usage(),
            "waiting_count": self.waiting_count(),
        }
        for dc, queue in self.inboxes.items():
            report[f"inbox_{dc}"] = queue.usage()
        return report
