"""Generation-aware health checks and anti-flapping policy."""

from __future__ import annotations

from typing import Any

from .bounded import BoundedMap, MemoryLimits
from .models import HealthCheckRecord, HealthOutcome, HealthState


class HealthMonitor:
    def __init__(self, limits: MemoryLimits | None = None) -> None:
        self.limits = limits or MemoryLimits()
        self.checks = BoundedMap[tuple[str, str], HealthCheckRecord](
            "health_checks",
            self.limits.max_services,
            self.limits.max_service_bytes,
        )
        self.rotation_grace_until_ms = -1
        self.auth_denied_events = 0
        self.real_failure_events = 0
        self.incorrect_removals = 0

    def register_check(self, check: HealthCheckRecord) -> HealthCheckRecord:
        self.checks[check.key] = check
        return check

    def begin_token_rotation(self, at: int, grace_ms: int = 2000) -> None:
        self.rotation_grace_until_ms = max(self.rotation_grace_until_ms, at + grace_ms)

    def end_token_rotation(self, at: int) -> None:
        self.rotation_grace_until_ms = min(self.rotation_grace_until_ms, at)

    def in_rotation_window(self, at: int) -> bool:
        return at <= self.rotation_grace_until_ms

    def report(
        self,
        namespace: str,
        check_id: str,
        outcome: HealthOutcome | str,
        at: int,
        *,
        token_generation: int | None = None,
    ) -> HealthCheckRecord:
        outcome = HealthOutcome(outcome)
        check = self.checks[(namespace, check_id)]
        check.last_checked_at = at
        check.last_outcome = outcome

        if outcome is HealthOutcome.PASS:
            check.consecutive_failures = 0
            check.consecutive_auth_denied = 0
            check.state = HealthState.PASSING
            return check

        if outcome is HealthOutcome.ACL_DENIED:
            # A stale cached token or an in-flight rotation response is an
            # authentication-plane event, not proof that the service is dead.
            self.auth_denied_events += 1
            check.consecutive_auth_denied += 1
            check.state = HealthState.UNKNOWN
            return check

        # TIMEOUT and explicit FAIL are real probe failures.  They still need
        # the configured consecutive threshold before catalog removal.
        self.real_failure_events += 1
        check.consecutive_failures += 1
        check.last_real_failure_at = at
        if check.consecutive_failures >= check.deregister_after:
            check.state = HealthState.CRITICAL
        elif check.consecutive_failures > 0:
            check.state = HealthState.WARNING
        return check

    def should_remove(self, namespace: str, check_id: str, at: int) -> tuple[bool, str]:
        check = self.checks[(namespace, check_id)]
        if check.removed:
            return False, "already removed"
        if check.last_outcome is HealthOutcome.ACL_DENIED:
            return False, "ACL_AUTH_TRANSITION_NOT_HEALTH_FAILURE"
        if self.in_rotation_window(at) and check.consecutive_auth_denied > 0:
            return False, "TOKEN_ROTATION_GRACE"
        if check.consecutive_failures >= check.deregister_after:
            check.removed = True
            check.removal_reason = "CONSECUTIVE_REAL_HEALTH_FAILURES"
            return True, check.removal_reason
        return False, "FAILURE_THRESHOLD_NOT_REACHED"

    def remove_if_unhealthy(self, namespace: str, check_id: str, at: int) -> bool:
        should_remove, _reason = self.should_remove(namespace, check_id, at)
        return should_remove

    def assert_no_dual_token_removal(self) -> list[dict[str, Any]]:
        bad: list[dict[str, Any]] = []
        for check in self.checks.values():
            if check.removed and check.removal_reason != "CONSECUTIVE_REAL_HEALTH_FAILURES":
                self.incorrect_removals += 1
                bad.append(
                    {
                        "namespace": check.namespace,
                        "check_id": check.check_id,
                        "service_id": check.service_id,
                        "reason": check.removal_reason,
                    }
                )
            if check.removed and check.consecutive_auth_denied > 0 and check.consecutive_failures == 0:
                self.incorrect_removals += 1
                bad.append(
                    {
                        "namespace": check.namespace,
                        "check_id": check.check_id,
                        "service_id": check.service_id,
                        "reason": "REMOVED_AFTER_AUTH_DENIED",
                    }
                )
        return bad

    def memory_report(self) -> dict[str, Any]:
        return {
            "health_checks": self.checks.usage(),
            "auth_denied_events": self.auth_denied_events,
            "real_failure_events": self.real_failure_events,
            "incorrect_removals": self.incorrect_removals,
        }
