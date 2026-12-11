"""Naive legacy control plane that reproduces the incident failures.

This module is intentionally unsafe.  It exists so the acceptance suite can
prove that the validator is not a tautology: the same timeline produces the
original cross-generation, namespace, session and health-check pathologies
when the protection mechanisms are absent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import _glob_match


@dataclass
class NaiveViolation:
    code: str
    at: int
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "at_ms": self.at,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class NaiveReport:
    violations: list[NaiveViolation]
    final_state: dict[str, Any]
    timeline: list[dict[str, Any]]

    @property
    def codes(self) -> list[str]:
        return [violation.code for violation in self.violations]

    def to_dict(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for code in self.codes:
            counts[code] = counts.get(code, 0) + 1
        return {
            "safe_control": False,
            "violation_count": len(self.violations),
            "violation_codes": counts,
            "violations": [item.to_dict() for item in self.violations],
            "final_state": self.final_state,
            "timeline": self.timeline,
        }


class LegacyConsulPlane:
    """Last-write-wins, cache-trusting, bare-ID legacy behavior."""

    def __init__(self) -> None:
        self.tokens: dict[str, dict[str, Any]] = {}
        self.policies: dict[str, dict[str, Any]] = {}
        self.services: dict[str, dict[str, Any]] = {}
        self.sessions: dict[str, dict[str, Any]] = {}
        self.locks: dict[str, dict[str, Any]] = {}
        self.kv: dict[tuple[str, str], dict[str, Any]] = {}
        self.checks: dict[str, dict[str, Any]] = {}
        self.violations: list[NaiveViolation] = []
        self.timeline: list[dict[str, Any]] = []

    def log(self, at: int, event: str, **details: Any) -> None:
        self.timeline.append({"at_ms": at, "event": event, "details": details})

    def violate(self, code: str, at: int, message: str, **details: Any) -> None:
        self.violations.append(NaiveViolation(code, at, message, details))
        self.log(at, code, **details)

    def seed(self) -> None:
        old_rules = [
            {"resource": "service", "action": "*", "target": "*"},
            {"resource": "kv", "action": "write", "target": "config/payment/*"},
            {"resource": "session", "action": "*", "target": "*"},
        ]
        new_rules = [
            {"resource": "service", "action": "register", "target": "payment-api-81797"},
            {"resource": "service", "action": "read", "target": "*"},
            {"resource": "kv", "action": "write", "target": "config/payment/new/*"},
        ]
        self.policies["policy-platform-rotation"] = {
            "policy_id": "policy-platform-rotation",
            "current_revision": 1,
            "revisions": {
                1: {"rules": old_rules, "revoked": False},
                2: {"rules": new_rules, "revoked": False},
            },
            "cached_rules": old_rules,
        }
        self.tokens["tok-old-81797"] = {
            "token_id": "tok-old-81797",
            "namespace": "platform",
            "generation": 1,
            "policy_id": "policy-platform-rotation",
            "policy_revision": 1,
            "login_epoch": "login-81797-gen1",
            "status": "ACTIVE",
        }
        self.tokens["tok-new-81797"] = {
            "token_id": "tok-new-81797",
            "namespace": "platform",
            "generation": 2,
            "policy_id": "policy-platform-rotation",
            "policy_revision": 2,
            "login_epoch": "login-81797-gen2",
            "status": "ACTIVE",
        }
        self.services["payment-api-81797"] = {
            "service_id": "payment-api-81797",
            "namespace": "platform",
            "node_id": "node-payment-01",
            "login_epoch": "login-81797-gen1",
            "token_id": "tok-old-81797",
            "status": "REGISTERED",
        }
        self.services["checkout-81797"] = {
            "service_id": "checkout-81797",
            "namespace": "platform",
            "node_id": "node-checkout-east",
            "status": "REGISTERED",
        }
        self.services["payment-stale-81797"] = {
            "service_id": "payment-stale-81797",
            "namespace": "platform",
            "node_id": "node-payment-01",
            "login_epoch": "login-81797-gen1",
            "token_id": "tok-old-81797",
            "status": "REGISTERED",
        }
        self.sessions["session-kv-lock-81797"] = {
            "session_id": "session-kv-lock-81797",
            "namespace": "platform",
            "token_id": "tok-old-81797",
            "login_epoch": "login-81797-gen1",
            "created_at": 200,
            "ttl_ms": 400,
            "expires_at": 600,
            "status": "ACTIVE",
            "restored_from_dc": "dc-east",
        }
        self.locks["config/payment/runtime"] = {
            "key": "config/payment/runtime",
            "namespace": "platform",
            "session_id": "session-kv-lock-81797",
            "fence_token": 1001,
            "expires_at": 600,
            "status": "HELD",
        }
        self.kv[("platform", "config/payment/runtime")] = {
            "key": "config/payment/runtime",
            "value": "rotation=stable",
            "version": 1,
        }
        self.checks["check-payment-api-81797"] = {
            "check_id": "check-payment-api-81797",
            "service_id": "payment-api-81797",
            "failures": 0,
            "removed": False,
        }
        self.checks["check-billing-api-81797"] = {
            "check_id": "check-billing-api-81797",
            "service_id": "billing-api-81797",
            "failures": 0,
            "removed": False,
        }

    def authorize_cached(self, token_id: str, resource: str, action: str, target: str) -> bool:
        token = self.tokens.get(token_id)
        if token is None:
            return False
        policy = self.policies[token["policy_id"]]
        revision = policy["revisions"][token["policy_revision"]]
        # Legacy agent keeps using its cached rule set even after revocation.
        rules = policy.get("cached_rules", revision["rules"])
        for rule in rules:
            if rule["resource"] != "*" and rule["resource"] != resource:
                continue
            if rule["action"] != "*" and rule["action"] != action:
                continue
            if _glob_match(rule["target"], target):
                return True
        return False

    def rotate(self, at: int) -> None:
        old = self.tokens["tok-old-81797"]
        old["status"] = "REVOKED"
        self.policies["policy-platform-rotation"]["revisions"][1]["revoked"] = True
        self.policies["policy-platform-rotation"]["current_revision"] = 2
        # The stale agent cache is never invalidated and the legacy authorizer
        # keeps evaluating revision 1 rules.
        self.log(at, "legacy_token_rotation", old_token="tok-old-81797")

    def register(self, at: int, namespace: str, service_id: str, token_id: str,
                 login_epoch: str) -> dict[str, Any]:
        allowed = self.authorize_cached(token_id, "service", "register", service_id)
        if not allowed:
            raise PermissionError("legacy denial")
        previous = self.services.get(service_id)
        if previous is not None and previous["namespace"] != namespace:
            self.violate(
                "CROSS_NAMESPACE_SERVICE_ID_REUSE",
                at,
                f"service ID {service_id} overwrote {previous['namespace']} in {namespace}",
                service_id=service_id,
                previous_namespace=previous["namespace"],
                new_namespace=namespace,
            )
        record = {
            "service_id": service_id,
            "namespace": namespace,
            "login_epoch": login_epoch,
            "token_id": token_id,
            "registered_at": at,
            "status": "REGISTERED",
        }
        self.services[service_id] = record
        if namespace != "platform" and service_id == "payment-api-81797":
            self.violate(
                "WRONG_NAMESPACE_REGISTRATION",
                at,
                "payment-api was registered in default instead of platform",
                intended_namespace="platform",
                actual_namespace=namespace,
            )
        if token_id == "tok-old-81797":
            self.violate(
                "OLD_TOKEN_REGISTER_ALLOWED",
                at,
                "revoked old token successfully registered a service",
                token_id=token_id,
                service_id=service_id,
            )
        if login_epoch != "login-81797-gen2" and service_id == "payment-api-81797":
            self.violate(
                "IDENTITY_GENERATION_MIXED",
                at,
                "node login gen2 was paired with service login gen1",
                login_epoch=login_epoch,
            )
        return record

    def delete(self, at: int, service_id: str, token_id: str) -> None:
        if not self.authorize_cached(token_id, "service", "delete", service_id):
            raise PermissionError("legacy delete denied")
        self.services[service_id]["status"] = "DEREGISTERED"
        if token_id == "tok-old-81797":
            self.violate(
                "OLD_TOKEN_DELETE_ALLOWED",
                at,
                "revoked old token deleted a service registration",
                token_id=token_id,
                service_id=service_id,
            )

    def restore_expired_session(self, at: int) -> None:
        session = self.sessions["session-kv-lock-81797"]
        session["status"] = "ACTIVE"
        session["restored_from_dc"] = "dc-west"
        self.violate(
            "EXPIRED_SESSION_RESURRECTED",
            at,
            "dc-west restored a session whose absolute expiry had passed",
            session_id=session["session_id"],
            expires_at=session["expires_at"],
            restored_at=at,
        )

    def reacquire_lock(self, at: int) -> int:
        session = self.sessions["session-kv-lock-81797"]
        lock = self.locks["config/payment/runtime"]
        lock["session_id"] = session["session_id"]
        lock["fence_token"] = int(lock["fence_token"]) + 1
        lock["status"] = "HELD"
        lock["expires_at"] = at + 10_000
        self.violate(
            "OLD_SESSION_REACQUIRED_LOCK",
            at,
            "expired/revoked-generation session reacquired the KV lock after partition heal",
            session_id=session["session_id"],
            fence_token=lock["fence_token"],
        )
        return lock["fence_token"]

    def write_config_with_old_policy(self, at: int, value: str) -> None:
        allowed = self.authorize_cached(
            "tok-old-81797", "kv", "write", "config/payment/runtime"
        )
        if not allowed:
            raise PermissionError("legacy config write denied")
        self.kv[("platform", "config/payment/runtime")] = {
            "key": "config/payment/runtime",
            "value": value,
            "version": 2,
            "updated_at": at,
            "updated_by_token": "tok-old-81797",
        }
        self.violate(
            "OLD_POLICY_CONFIG_WRITE",
            at,
            "old cached pre-revocation policy modified the current config",
            key="config/payment/runtime",
            value=value,
            token_id="tok-old-81797",
        )

    def merge_policy_candidate(self, at: int) -> None:
        candidate = {
            "policy_id": "policy-platform-rotation",
            "revision": 2,
            "rules": [{"resource": "*", "action": "*", "target": "*"}],
            "origin_dc": "dc-west",
            "updated_at": at + 1,
            "content_hash": "divergent-west-policy",
        }
        current = self.policies["policy-platform-rotation"]
        current["cached_rules"] = candidate["rules"]
        current["current_revision"] = 2
        current["divergent_hash"] = candidate["content_hash"]
        self.violate(
            "POLICY_PARTITION_NOT_CONVERGED",
            at,
            "last-write-wins replication installed a divergent wildcard policy",
            origin_dc="dc-west",
            content_hash=candidate["content_hash"],
        )

    def health_report(self, check_id: str, outcome: str, at: int) -> None:
        check = self.checks[check_id]
        if outcome == "ACL_DENIED":
            check["failures"] += 1
            if check["failures"] >= 3 and not check["removed"]:
                check["removed"] = True
                check["removed_at"] = at
                self.services[check["service_id"]]["status"] = "DEREGISTERED"
                self.violate(
                    "DUAL_TOKEN_HEALTH_DEREGISTER",
                    at,
                    "ACL authentication failures during token rotation were treated as dead health",
                    check_id=check_id,
                    service_id=check["service_id"],
                    failures=check["failures"],
                )
        elif outcome == "PASS":
            check["failures"] = 0

    def run(self) -> NaiveReport:
        self.seed()
        self.log(100, "old_agent_caches_token", token="tok-old-81797", policy_rev=1)
        self.log(200, "session_acquires_lock", fence=1001)
        self.log(300, "dc_partition", between=["dc-east", "dc-west"])
        self.rotate(500)
        self.log(600, "session_ttl_expires", expires_at=600)
        self.register(
            800,
            "default",
            "payment-api-81797",
            "tok-old-81797",
            "login-81797-gen1",
        )
        self.register(
            850,
            "platform",
            "checkout-81797",
            "tok-old-81797",
            "login-81797-gen1",
        )
        self.restore_expired_session(900)
        self.register(
            1000,
            "platform",
            "payment-legacy-register-81797",
            "tok-old-81797",
            "login-81797-gen1",
        )
        self.delete(1050, "payment-stale-81797", "tok-old-81797")
        self.log(1200, "network_healed")
        self.reacquire_lock(1250)
        self.write_config_with_old_policy(1300, "rotation=legacy-pre-revocation-policy")
        self.merge_policy_candidate(1350)
        for index in range(3):
            self.health_report("check-payment-api-81797", "ACL_DENIED", 1400 + index * 50)
        for index in range(12):
            self.health_report("check-billing-api-81797", "PASS", 1500 + index * 50)
        final_state = {
            "config": [
                {"namespace": namespace, "key": key, **entry}
                for (namespace, key), entry in self.kv.items()
            ],
            "services": {
                key: {k: v for k, v in value.items() if k != "rules"}
                for key, value in self.services.items()
            },
            "session": self.sessions["session-kv-lock-81797"],
            "policy_rules": self.policies["policy-platform-rotation"]["cached_rules"],
            "payment_check_removed": self.checks["check-payment-api-81797"]["removed"],
            "billing_check_removed": self.checks["check-billing-api-81797"]["removed"],
        }
        return NaiveReport(self.violations, final_state, self.timeline)


def run_naive_incident() -> NaiveReport:
    return LegacyConsulPlane().run()
