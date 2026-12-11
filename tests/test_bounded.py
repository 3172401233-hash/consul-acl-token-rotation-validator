import unittest

from consul_acl_token_rotation_validator.bounded import (
    BoundedMap,
    BoundedQueue,
    BoundedSet,
    MemoryLimits,
    RingLog,
)
from consul_acl_token_rotation_validator.errors import CapacityExceeded


class BoundedContainerTests(unittest.TestCase):
    def test_map_enforces_item_limit(self):
        store = BoundedMap[str, int]("test", max_items=2, max_bytes=10_000)
        store["a"] = 1
        store["b"] = 2
        with self.assertRaises(CapacityExceeded):
            store["c"] = 3
        self.assertEqual(len(store), 2)
        self.assertEqual(store.usage()["rejected_writes"], 1)

    def test_map_enforces_byte_limit_and_rejects_before_insert(self):
        store = BoundedMap[str, str]("test", max_items=10, max_bytes=80)
        with self.assertRaises(CapacityExceeded):
            store["very-long-key"] = "x" * 100
        self.assertEqual(len(store), 0)
        self.assertEqual(store.current_bytes, 0)

    def test_map_replacement_accounts_bytes(self):
        store = BoundedMap[str, str]("test", max_items=2, max_bytes=10_000)
        store["a"] = "short"
        before = store.current_bytes
        store["a"] = "much-longer-value-than-before"
        self.assertGreater(store.current_bytes, before)
        self.assertEqual(len(store), 1)

    def test_set_and_queue_have_hard_caps(self):
        values = BoundedSet[str]("set", max_items=2, max_bytes=10_000)
        values.add("a")
        values.add("b")
        with self.assertRaises(CapacityExceeded):
            values.add("c")

        queue = BoundedQueue[int]("queue", max_items=2, max_bytes=10_000)
        queue.put(1)
        queue.put(2)
        with self.assertRaises(CapacityExceeded):
            queue.put(3)
        self.assertEqual(queue.get_nowait(), 1)
        self.assertEqual(len(queue), 1)

    def test_ring_log_evicts_old_entries(self):
        log = RingLog[str]("ring", max_entries=3, max_bytes=10_000)
        for value in ("a", "b", "c", "d"):
            log.append(value)
        self.assertEqual(log.entries(), ["b", "c", "d"])
        self.assertEqual(log.usage()["dropped_entries"], 1)

    def test_memory_limits_include_all_required_families(self):
        limits = MemoryLimits()
        for field_name in (
            "max_tokens",
            "max_policies",
            "max_services",
            "max_sessions",
            "max_sync_waiters",
        ):
            self.assertGreater(getattr(limits, field_name), 0)
        self.assertEqual(limits.convergence_deadline_ms, 3000)
        self.assertGreaterEqual(limits.registration_throughput_ratio, 0.80)
        self.assertLessEqual(limits.p99_overhead_ratio, 0.15)


if __name__ == "__main__":
    unittest.main()
