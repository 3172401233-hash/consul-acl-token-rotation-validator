import unittest

from consul_acl_token_rotation_validator.scenario import (
    T_CONVERGED,
    T_HEAL,
    run_canonical_scenario,
)


class CanonicalScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = run_canonical_scenario()
        cls.report = cls.result.report

    def test_safe_world_has_no_invariant_issues(self):
        self.assertTrue(self.report["invariants_passed"])
        self.assertEqual(self.result.issues, [])

    def test_convergence_is_within_three_seconds(self):
        convergence = self.report["convergence"]
        self.assertEqual(convergence["started_at_ms"], T_HEAL)
        self.assertEqual(convergence["completed_at_ms"], T_CONVERGED)
        self.assertLessEqual(convergence["latency_ms"], 3000)
        self.assertTrue(convergence["passed"])

    def test_all_old_generation_attacks_are_blocked(self):
        codes = self.report["blocked_attack_codes"]
        self.assertGreaterEqual(codes.get("TOKEN_REVOKED", 0), 5)
        self.assertGreaterEqual(codes.get("NAMESPACE_TOKEN_MISMATCH", 0), 1)
        self.assertGreaterEqual(codes.get("LOGIN_GENERATION_MISMATCH", 0), 1)
        labels = " ".join(attack["target"] for attack in self.report["blocked_attacks"])
        self.assertIn("old-session-reacquire", labels)
        self.assertIn("old-policy-config", labels)
        self.assertIn("stale-agent-old-token-delete", labels)

    def test_replication_recovers_to_unique_policy_and_scopes(self):
        decisions = {item["code"]: item for item in self.report["reconciliation_decisions"]}
        self.assertFalse(decisions["REPLICA_SESSION_EXPIRED"]["accepted"])
        self.assertFalse(decisions["SERVICE_IDENTITY_GENERATION_MISMATCH"]["accepted"])
        self.assertFalse(decisions["POLICY_CONTENT_CONFLICT"]["accepted"])
        self.assertFalse(decisions["TOKEN_SCOPE_MISMATCH"]["accepted"])
        self.assertEqual(len(self.report["reconciliation_decisions"]), 4)
        self.assertEqual(self.result.world.mesh.waiting_count(), 0)
        self.assertEqual(
            self.result.world.authority.policy_heads[
                ("platform", "policy-payment-rotation-81797")
            ].current_revision,
            2,
        )

    def test_final_config_and_payment_identity_are_correct(self):
        final = self.report["final_state"]
        self.assertEqual(final["kv_config"]["value"], "rotation=converged-unique-policy")
        self.assertEqual(final["kv_config"]["version"], 3)
        self.assertEqual(
            tuple(final["kv_config"]["updated_by_token"]),
            ("platform", "tok-consul-new-81797"),
        )
        self.assertEqual(final["payment_service"]["login_epoch"], "login-81797-gen2")
        self.assertEqual(final["payment_service"]["token_generation"], 2)
        self.assertEqual(final["payment_service"]["registration_generation"], 2)
        self.assertFalse(final["payment_check"]["removed"])
        self.assertEqual(final["payment_check"]["state"], "PASSING")
        self.assertEqual(final["old_lock_after_revocation"], "FENCED")
        self.assertEqual(final["new_lock_fence"], 1002)

    def test_unaffected_billing_service_keeps_discovery(self):
        billing = self.report["unaffected_billing"]
        self.assertEqual(billing["requests"], 180)
        self.assertEqual(billing["failures"], 0)
        self.assertEqual(billing["discovery_count"], 1)
        self.assertEqual(self.report["final_state"]["billing_check"]["state"], "PASSING")

    def test_service_and_token_id_reuse_remains_namespace_scoped(self):
        reuse = self.report["namespace_reuse"]
        self.assertTrue(reuse["distinct_scopes"])
        self.assertEqual(len(reuse["platform_discovery"]), 1)
        self.assertEqual(len(reuse["default_discovery"]), 1)
        self.assertEqual(len(reuse["token_same_id_distinct_keys"]), 2)

    def test_naive_control_reproduces_required_pathologies(self):
        codes = self.result.naive.codes
        required = {
            "OLD_TOKEN_REGISTER_ALLOWED",
            "OLD_TOKEN_DELETE_ALLOWED",
            "OLD_SESSION_REACQUIRED_LOCK",
            "OLD_POLICY_CONFIG_WRITE",
            "EXPIRED_SESSION_RESURRECTED",
            "CROSS_NAMESPACE_SERVICE_ID_REUSE",
            "WRONG_NAMESPACE_REGISTRATION",
            "DUAL_TOKEN_HEALTH_DEREGISTER",
            "POLICY_PARTITION_NOT_CONVERGED",
        }
        self.assertTrue(required.issubset(set(codes)), sorted(required - set(codes)))
        self.assertEqual(
            self.result.naive.final_state["config"][-1]["value"],
            "rotation=legacy-pre-revocation-policy",
        )
        self.assertTrue(self.result.naive.final_state["payment_check_removed"])
        self.assertFalse(self.result.naive.final_state["billing_check_removed"])

    def test_scenario_is_deterministic(self):
        second = run_canonical_scenario(include_naive=False)
        self.assertEqual(
            second.report["final_state"]["kv_config"]["value"],
            self.report["final_state"]["kv_config"]["value"],
        )
        self.assertEqual(
            second.report["convergence"]["latency_ms"],
            self.report["convergence"]["latency_ms"],
        )
        self.assertEqual(second.report["blocked_attack_codes"], self.report["blocked_attack_codes"])
        self.assertTrue(second.report["invariants_passed"])


if __name__ == "__main__":
    unittest.main()
