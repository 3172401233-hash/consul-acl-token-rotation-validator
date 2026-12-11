import unittest

from consul_acl_token_rotation_validator.authority import ACLAuthority
from consul_acl_token_rotation_validator.bounded import MemoryLimits
from consul_acl_token_rotation_validator.models import AuthRequest, PolicyRule


def make_authority() -> ACLAuthority:
    authority = ACLAuthority(MemoryLimits())
    authority.install_policy(
        "platform",
        "policy-pay",
        1,
        (
            PolicyRule("service", "register", "service/payment"),
            PolicyRule("kv", "write", "config/payment/*"),
            PolicyRule("session", "create", "session/*"),
        ),
        at=0,
    )
    authority.issue_token(
        "platform", "tok-old", 1, "policy-pay", 1, "login-gen1", at=0
    )
    return authority


class ACLGenerationTests(unittest.TestCase):
    def test_policy_prefix_matching_is_fail_closed(self):
        authority = make_authority()
        allowed = authority.authorize(
            AuthRequest("platform", "tok-old", "kv", "write", "config/payment/runtime", at=1)
        )
        denied = authority.authorize(
            AuthRequest("platform", "tok-old", "kv", "write", "config/other/secret", at=1)
        )
        service_allowed = authority.authorize(
            AuthRequest("platform", "tok-old", "service", "register", "service/payment", at=1)
        )
        self.assertTrue(allowed.allowed, allowed.reason)
        self.assertTrue(service_allowed.allowed, service_allowed.reason)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "NO_MATCHING_POLICY_RULE")

    def test_revoked_token_is_denied_even_with_cached_identity(self):
        authority = make_authority()
        authority.revoke_token("platform", "tok-old", at=10, reason="rotation")
        decision = authority.authorize(
            AuthRequest("platform", "tok-old", "service", "register", "service/payment", at=11)
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "TOKEN_REVOKED")

    def test_revoked_policy_revision_denies_active_token(self):
        authority = make_authority()
        authority.revoke_policy_revision("platform", "policy-pay", 1, at=10)
        decision = authority.authorize(
            AuthRequest("platform", "tok-old", "kv", "write", "config/payment/runtime", at=11)
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "POLICY_REVOKED")

    def test_login_generation_mismatch_is_denied(self):
        authority = make_authority()
        decision = authority.authorize(
            AuthRequest(
                "platform",
                "tok-old",
                "service",
                "register",
                "service/payment",
                at=1,
                login_epoch="login-gen2",
            )
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "LOGIN_GENERATION_MISMATCH")

    def test_same_token_id_in_two_namespaces_are_distinct(self):
        authority = make_authority()
        authority.install_policy("default", "policy-default", 1, (PolicyRule("service", "read", "*"),), at=0)
        authority.issue_token(
            "default", "tok-shared", 1, "policy-default", 1, "login-default", at=0
        )
        authority.issue_token(
            "platform", "tok-shared", 2, "policy-pay", 1, "login-platform", at=0
        )
        platform = authority.authorize(
            AuthRequest("platform", "tok-shared", "service", "register", "service/payment", at=1,
                        login_epoch="login-platform")
        )
        default = authority.authorize(
            AuthRequest("default", "tok-shared", "service", "read", "service/anything", at=1,
                        login_epoch="login-default")
        )
        wrong_scope = authority.authorize(
            AuthRequest("default", "tok-old", "service", "register", "service/payment", at=1,
                        login_epoch="login-gen1")
        )
        ambiguous_scope = authority.authorize(
            AuthRequest("unknown", "tok-shared", "service", "read", "service/anything", at=1)
        )
        self.assertTrue(platform.allowed, platform.reason)
        self.assertTrue(default.allowed, default.reason)
        self.assertFalse(wrong_scope.allowed)
        self.assertEqual(wrong_scope.reason, "NAMESPACE_TOKEN_MISMATCH")
        self.assertFalse(ambiguous_scope.allowed)
        self.assertEqual(ambiguous_scope.reason, "TOKEN_ID_REUSED_ACROSS_NAMESPACES")

    def test_idempotent_decision_returns_same_result(self):
        authority = make_authority()
        request = AuthRequest(
            "platform", "tok-old", "service", "register", "service/payment", at=1,
            login_epoch="login-gen1", idempotency_key="reg-1",
        )
        first = authority.authorize(request)
        second = authority.authorize(request)
        self.assertIs(first, second)
        self.assertEqual(first.decision_id, second.decision_id)

    def test_same_authority_generation_has_no_contradictory_effects(self):
        authority = make_authority()
        for _ in range(20):
            authority.authorize(
                AuthRequest("platform", "tok-old", "service", "register", "service/payment", at=1)
            )
        result = authority.unique_permission_results()
        self.assertEqual(result["contradictory_results"], 0)
        self.assertGreaterEqual(result["distinct_decision_keys"], 1)


if __name__ == "__main__":
    unittest.main()
