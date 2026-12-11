"""Small deterministic ID generator used by the in-process simulator."""

from __future__ import annotations

import itertools
import threading


class IdGenerator:
    def __init__(self, prefix: str, start: int = 1) -> None:
        self.prefix = prefix
        self._counter = itertools.count(start)
        self._lock = threading.Lock()

    def next(self) -> str:
        with self._lock:
            return f"{self.prefix}-{next(self._counter):05d}"

    def reset(self, start: int = 1) -> None:
        with self._lock:
            self._counter = itertools.count(start)
