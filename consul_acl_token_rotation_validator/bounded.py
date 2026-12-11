"""Hard bounded in-memory containers used by every security and catalog store.

The containers enforce both an entry count and an estimated byte budget.  They
do not silently evict security records: a full authoritative store raises
:class:`CapacityExceeded`, which is part of the validator's fail-closed
behavior and is exercised by the memory-pressure tests.
"""

from __future__ import annotations

import sys
import threading
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Callable, Generic, Iterable, Iterator, TypeVar

from .errors import CapacityExceeded

K = TypeVar("K")
V = TypeVar("V")


def utf8_size(value: str) -> int:
    return len(value.encode("utf-8", errors="replace"))


def estimate_bytes(value: Any) -> int:
    """Best-effort deterministic size estimate for simulator records."""
    if value is None:
        return 0
    if hasattr(value, "memory_bytes") and callable(value.memory_bytes):
        try:
            return int(value.memory_bytes())
        except Exception:
            pass
    if isinstance(value, str):
        return utf8_size(value)
    if isinstance(value, bytes | bytearray):
        return len(value)
    if isinstance(value, dict):
        return 48 + sum(
            estimate_bytes(key) + estimate_bytes(item) for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return 40 + sum(estimate_bytes(item) for item in value)
    if isinstance(value, int | float | bool):
        return sys.getsizeof(value)
    return max(64, sys.getsizeof(value))


@dataclass(frozen=True)
class MemoryLimits:
    """Real ceilings for the five state families named by the task."""

    max_tokens: int = 512
    max_token_bytes: int = 512 * 1024
    max_policies: int = 256
    max_policy_bytes: int = 256 * 1024
    max_nodes: int = 256
    max_services: int = 1024
    max_service_bytes: int = 1024 * 1024
    max_sessions: int = 512
    max_session_bytes: int = 512 * 1024
    max_kv_entries: int = 512
    max_kv_bytes: int = 512 * 1024
    max_sync_waiters: int = 1024
    max_sync_bytes: int = 512 * 1024
    max_replication_records: int = 4096
    max_decisions: int = 4096
    max_ring_entries: int = 4096
    max_ring_bytes: int = 2 * 1024 * 1024
    convergence_deadline_ms: int = 3000
    registration_throughput_ratio: float = 0.80
    p99_overhead_ratio: float = 0.15


class BoundedMap(Generic[K, V]):
    """Ordered map with simultaneous item and byte caps."""

    def __init__(
        self,
        category: str,
        max_items: int,
        max_bytes: int,
        *,
        key_size: Callable[[K], int] | None = None,
        value_size: Callable[[V], int] | None = None,
    ) -> None:
        if max_items <= 0 or max_bytes <= 0:
            raise ValueError("bounded limits must be positive")
        self.category = category
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._key_size = key_size or estimate_bytes
        self._value_size = value_size or estimate_bytes
        self._data: OrderedDict[K, V] = OrderedDict()
        self._lock = threading.RLock()
        self.current_bytes = 0
        self.peak_items = 0
        self.peak_bytes = 0
        self.rejected_writes = 0

    def _entry_bytes(self, key: K, value: V) -> int:
        return self._key_size(key) + self._value_size(value) + 48

    def __setitem__(self, key: K, value: V) -> None:
        entry_size = self._entry_bytes(key, value)
        with self._lock:
            old_size = 0
            if key in self._data:
                old_value = self._data[key]
                old_size = self._entry_bytes(key, old_value)
                projected_bytes = self.current_bytes - old_size + entry_size
                projected_items = len(self._data)
            else:
                projected_bytes = self.current_bytes + entry_size
                projected_items = len(self._data) + 1

            if projected_items > self.max_items or projected_bytes > self.max_bytes:
                self.rejected_writes += 1
                if projected_items > self.max_items:
                    raise CapacityExceeded(
                        self.category, self.max_items, projected_items
                    )
                raise CapacityExceeded(
                    self.category, self.max_bytes, projected_bytes
                )

            self._data[key] = value
            self.current_bytes = projected_bytes
            self.peak_items = max(self.peak_items, len(self._data))
            self.peak_bytes = max(self.peak_bytes, self.current_bytes)

    def __getitem__(self, key: K) -> V:
        with self._lock:
            return self._data[key]

    def get(self, key: K, default: V | None = None) -> V | None:
        with self._lock:
            return self._data.get(key, default)

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._data

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def __iter__(self) -> Iterator[K]:
        with self._lock:
            return iter(list(self._data))

    def items(self) -> list[tuple[K, V]]:
        with self._lock:
            return list(self._data.items())

    def keys(self) -> list[K]:
        with self._lock:
            return list(self._data.keys())

    def values(self) -> list[V]:
        with self._lock:
            return list(self._data.values())

    def pop(self, key: K) -> V:
        with self._lock:
            value = self._data.pop(key)
            self.current_bytes -= self._entry_bytes(key, value)
            return value

    def discard(self, key: K) -> None:
        with self._lock:
            if key in self._data:
                self.pop(key)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self.current_bytes = 0

    def usage(self) -> dict[str, int | str]:
        with self._lock:
            return {
                "category": self.category,
                "items": len(self._data),
                "estimated_bytes": self.current_bytes,
                "max_items": self.max_items,
                "max_bytes": self.max_bytes,
                "peak_items": self.peak_items,
                "peak_bytes": self.peak_bytes,
                "rejected_writes": self.rejected_writes,
            }


class BoundedSet(Generic[K]):
    """Set with the same hard item/byte accounting as :class:`BoundedMap`."""

    def __init__(self, category: str, max_items: int, max_bytes: int = 1024 * 1024) -> None:
        self._map = BoundedMap[K, None](
            category, max_items, max_bytes, value_size=lambda _value: 0
        )

    def add(self, value: K) -> None:
        self._map[value] = None

    def __contains__(self, value: object) -> bool:
        return value in self._map

    def __len__(self) -> int:
        return len(self._map)

    def values(self) -> list[K]:
        return self._map.keys()

    def discard(self, value: K) -> None:
        self._map.discard(value)

    def usage(self) -> dict[str, int | str]:
        return self._map.usage()


class BoundedQueue(Generic[V]):
    """FIFO queue with hard count and byte limits."""

    def __init__(self, category: str, max_items: int, max_bytes: int) -> None:
        self.category = category
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._queue: deque[V] = deque()
        self._lock = threading.RLock()
        self.current_bytes = 0
        self.peak_items = 0
        self.peak_bytes = 0
        self.rejected_puts = 0

    def put(self, value: V) -> None:
        size = estimate_bytes(value) + 48
        with self._lock:
            if len(self._queue) + 1 > self.max_items or self.current_bytes + size > self.max_bytes:
                self.rejected_puts += 1
                raise CapacityExceeded(self.category, self.max_items, len(self._queue) + 1)
            self._queue.append(value)
            self.current_bytes += size
            self.peak_items = max(self.peak_items, len(self._queue))
            self.peak_bytes = max(self.peak_bytes, self.current_bytes)

    def put_many(self, values: Iterable[V]) -> None:
        for value in values:
            self.put(value)

    def get_nowait(self) -> V:
        with self._lock:
            if not self._queue:
                raise IndexError("queue is empty")
            value = self._queue.popleft()
            self.current_bytes -= estimate_bytes(value) + 48
            return value

    def peek(self) -> V | None:
        with self._lock:
            return self._queue[0] if self._queue else None

    def __len__(self) -> int:
        with self._lock:
            return len(self._queue)

    def drain(self) -> list[V]:
        with self._lock:
            values = list(self._queue)
            self._queue.clear()
            self.current_bytes = 0
            return values

    def usage(self) -> dict[str, int | str]:
        with self._lock:
            return {
                "category": self.category,
                "items": len(self._queue),
                "estimated_bytes": self.current_bytes,
                "max_items": self.max_items,
                "max_bytes": self.max_bytes,
                "peak_items": self.peak_items,
                "peak_bytes": self.peak_bytes,
                "rejected_puts": self.rejected_puts,
            }


class RingLog(Generic[V]):
    """Bounded event ring that drops oldest entries when the byte cap is hit."""

    def __init__(self, category: str, max_entries: int, max_bytes: int) -> None:
        self.category = category
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._entries: deque[V] = deque()
        self._lock = threading.RLock()
        self.current_bytes = 0
        self.dropped_entries = 0
        self.appended = 0

    def append(self, value: V) -> V:
        size = estimate_bytes(value) + 32
        with self._lock:
            self._entries.append(value)
            self.current_bytes += size
            self.appended += 1
            while (
                len(self._entries) > self.max_entries
                or self.current_bytes > self.max_bytes
            ) and self._entries:
                oldest = self._entries.popleft()
                self.current_bytes -= estimate_bytes(oldest) + 32
                self.dropped_entries += 1
            return value

    def entries(self) -> list[V]:
        with self._lock:
            return list(self._entries)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def usage(self) -> dict[str, int | str]:
        with self._lock:
            return {
                "category": self.category,
                "items": len(self._entries),
                "estimated_bytes": self.current_bytes,
                "max_entries": self.max_entries,
                "max_bytes": self.max_bytes,
                "appended": self.appended,
                "dropped_entries": self.dropped_entries,
            }
