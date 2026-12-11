import unittest

from consul_acl_token_rotation_validator.bounded import MemoryLimits
from consul_acl_token_rotation_validator.health import HealthMonitor
from consul_acl_token_rotation_validator.metrics import evaluate_registration_slo
from consul_acl_token_rotation_validator.models import HealthOutcome
from consul_acl_token_rotation_validator.pressure import run_memory_pressure


def make_monitor() -> HealthMonitor:
    monitor = HealthMonitor(MemoryLimits())
    from consul_acl_token_rotation_validator.models import HealthCheckRecord

    monitor.register_check(
        HealthCheckRecord(
            namespace="platform",
            check_id="check-1",
            service_id="svc-1",
            name="http",
            interval_ms=50,
            deregister_after=3,
        )
    )
    return monitor


class HealthAndSLOTests(unittest.TestCase):
    def test_acl_denied_during_rotation_does_not_remove_service(self):
        monitor = make_monitor()
        monitor.begin_token_rotation(0, grace_ms=3000)
        for at in range(0, 1000, 50):
            monitor.report("platform", "check-1", HealthOutcome.ACL_DENIED, at)
            should_remove, reason = monitor.should_remove("platform", "check-1", at)
            self.assertFalse(should_remove)
            self.assertEqual(reason, "ACL_AUTH_TRANSITION_NOT_HEALTH_FAILURE")
        bad = monitor.assert_no_dual_token_removal()
        self.assertEqual(bad, [])
        check = monitor.checks[("platform", "check-1")]
        self.assertEqual(check.consecutive_failures, 0)
        self.assertFalse(check.removed)

    def test_three_real_failures_trigger_removal(self):
        monitor = make_monitor()
        for at in (10, 20, 30):
            monitor.report("platform", "check-1", HealthOutcome.FAIL, at)
        should_remove, reason = monitor.should_remove("platform", "check-1", 30)
        self.assertTrue(should_remove)
        self.assertEqual(reason, "CONSECUTIVE_REAL_HEALTH_FAILURES")
        check = monitor.checks[("platform", "check-1")]
        self.assertTrue(check.removed)

    def test_pass_resets_failure_streak(self):
        monitor = make_monitor()
        monitor.report("platform", "check-1", HealthOutcome.FAIL, 10)
        monitor.report("platform", "check-1", HealthOutcome.FAIL, 20)
        monitor.report("platform", "check-1", HealthOutcome.PASS, 30)
        should_remove, _ = monitor.should_remove("platform", "check-1", 30)
        self.assertFalse(should_remove)
        self.assertEqual(monitor.checks[("platform", "check-1")].consecutive_failures, 0)

    def test_slo_model_meets_throughput_and_p99_limits(self):
        result = evaluate_registration_slo(iterations=2000, seed=81797)
        self.assertTrue(result.passed)
        self.assertGreaterEqual(result.throughput_ratio, 0.80)
        self.assertLessEqual(result.p99_overhead_ratio, 0.15)
        self.assertGreater(result.hardened_p99_us, result.baseline_p99_us)

    def test_memory_pressure_enforces_all_five_families(self):
        report = run_memory_pressure()
        self.assertTrue(report["all_passed"])
        self.assertEqual(report["case_count"], 8)
        self.assertEqual(report["rejection_count"], 8)
        families = {"token", "policy", "service", "session", "sync"}
        names = " ".join(case["name"] for case in report["cases"])
        for family in families:
            self.assertIn(family, names)
        for case in report["cases"]:
            self.assertTrue(case["passed"], case)


if __name__ == "__main__":
    unittest.main()
