"""Typed failures for the deterministic Consul ACL rotation validator."""

from __future__ import annotations


class ConsulValidatorError(Exception):
    """Base class for all validator failures."""

    code = "CONSUL_VALIDATOR_ERROR"

    def __init__(self, message: str = "", *, reason: str | None = None) -> None:
        super().__init__(message or self.code)
        self.reason = reason or self.code


class CapacityExceeded(ConsulValidatorError):
    code = "MEMORY_CAPACITY_EXCEEDED"

    def __init__(self, category: str, limit: int, requested: int) -> None:
        self.category = category
        self.limit = limit
        self.requested = requested
        super().__init__(
            f"{category} capacity exceeded: {requested} > {limit}",
            reason=self.code,
        )


class AuthorizationDenied(ConsulValidatorError):
    code = "ACL_DENIED"

    def __init__(self, reason: str, *, decision: object | None = None) -> None:
        super().__init__(reason, reason=reason)
        self.decision = decision


class NamespaceViolation(ConsulValidatorError):
    code = "NAMESPACE_SCOPE_VIOLATION"


class GenerationMismatch(ConsulValidatorError):
    code = "IDENTITY_GENERATION_MISMATCH"


class StaleGeneration(ConsulValidatorError):
    code = "STALE_GENERATION"


class SessionInvalid(ConsulValidatorError):
    code = "SESSION_INVALID"


class LockConflict(ConsulValidatorError):
    code = "LOCK_CONFLICT"


class StaleFence(ConsulValidatorError):
    code = "STALE_FENCE_TOKEN"


class ReplicationConflict(ConsulValidatorError):
    code = "REPLICATION_CONFLICT"


class ConvergenceDeadline(ConsulValidatorError):
    code = "CONVERGENCE_DEADLINE_EXCEEDED"


class VerificationFailed(ConsulValidatorError):
    code = "INVARIANT_VERIFICATION_FAILED"


class SLOFailed(ConsulValidatorError):
    code = "SLO_THRESHOLD_FAILED"
