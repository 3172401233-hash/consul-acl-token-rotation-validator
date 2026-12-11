"""Deterministic canonical incident timeline for UID 81797."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .agent import AgentRuntime
from .bounded import MemoryLimits
from .engine import ConsulWorld
from .errors import ConsulValidatorError
from .hashing import policy_digest
from .models import (
    AuthRequest,
    HealthCheckRecord,
    HealthOutcome,
    NodeRecord,
    PolicyRule,
    PolicyVersion,
    PolicyStatus,
    ServiceRecord,
    SessionRecord,
    SessionStatus,
)
from .naive import NaiveReport, run_naive_incident
from .verifier import Issue, verify_world


UID = "81797"
SEED = 20261212
FINAL_AT = 2200

DC_EAST = "dc-east"
DC_WEST = "dc-west"
NS_PLATFORM = "platform"
NS_DEFAULT = "default"
NS_BILLING = "billing"

POLICY_PAYMENT = f"policy-payment-rotation-{UID}"
POLICY_BILLING = f"policy-billing-{UID}"
POLICY_REUSE_PLATFORM = f"policy-reuse-platform-{UID}"
POLICY_REUSE_DEFAULT = f"policy-reuse-default-{UID}"
POLICY_CANARY = f"policy-canary-{UID}"

TOKEN_OLD = f"tok-consul-old-{UID}"
TOKEN_NEW = f"tok-consul-new-{UID}"
TOKEN_BILLING = f"tok-billing-{UID}"
TOKEN_REUSE = f"tok-reuse-{UID}"
TOKEN_CANARY = f"tok-canary-{UID}"

LOGIN_GEN1 = f"login-{UID}-gen1"
LOGIN_GEN2 = f"login-{UID}-gen2"
LOGIN_BILLING = f"login-billing-{UID}"
LOGIN_REUSE_PLATFORM = f"login-reuse-platform-{UID}"
LOGIN_REUSE_DEFAULT = f"login-reuse-default-{UID}"
LOGIN_CANARY = f"login-canary-{UID}"

NODE_PAYMENT = "node-payment-01"
NODE_BILLING = "node-billing-01"
NODE_REUSE_PLATFORM = "node-reuse-platform"
NODE_REUSE_DEFAULT = "node-reuse-default"
NODE_CANARY = "node-canary"

AGENT_PAYMENT = "agent-payment-01"
AGENT_STALE_CACHE = "agent-payment-stale-cache-02"
AGENT_BILLING = "agent-billing-01"

SERVICE_PAYMENT = f"payment-api-{UID}"
SERVICE_BILLING = f"billing-api-{UID}"
SERVICE_REUSE = f"checkout-reuse-{UID}"
SERVICE_CANARY = f"canary-bad-{UID}"

CHECK_PAYMENT = f"check-payment-api-{UID}"
CHECK_BILLING = f"check-billing-api-{UID}"
CHECK_CANARY = f"check-canary-bad-{UID}"

SESSION_OLD = f"session-kv-old-{UID}"
SESSION_NEW = f"session-kv-new-{UID}"
KV_CONFIG = "config/payment/runtime"

T_BASE = 0
T_CACHE = 100
T_REGISTER = 120
T_KV_INIT = 180
T_SESSION_CREATE = 200
T_LOCK = 210
T_SESSION_RENEW = 400
T_PARTITION = 300
T_ROTATE_POLICY = 500
T_REVOKE = 520
T_NEW_WRITE = 650
T_AGENT_RESTART = 700
T_NEW_LOGIN = 750
T_WRONG_NS_ATTEMPT = 800
T_MIXED_LOGIN_ATTEMPT = 820
T_REPLICA_SESSION = 900
T_REPLICA_SERVICE = 920
T_REPLICA_POLICY = 950
T_REPLICA_TOKEN = 970
T_OLD_REGISTER_ATTACK = 1000
T_CANARY_FAILURES = 1000
T_OLD_DELETE_ATTACK = 1050
T_CANARY_REMOVE = 1150
T_HEAL = 1200
T_OLD_LOCK_ATTACK = 1250
T_OLD_CONFIG_ATTACK = 1300
T_OLD_DELETE_AFTER_HEAL = 1350
T_RECONCILE = 1400
T_CORRECT_REGISTER = 1600
T_NEW_SESSION = 1650
T_NEW_LOCK = 1700
T_NEW_CONFIG = 1750
T_CONVERGED = 1800


@dataclass
class ScenarioClock:
    now_ms: int = 0

    def __call__(self) -> int:
        return self.now_ms


@dataclass
class ScenarioResult:
    world: ConsulWorld
    report: dict[str, Any]
    issues: list[Issue]
    naive: NaiveReport | None


def _attempt(
    world: ConsulWorld, at: int, label: str, operation: Callable[[], Any]
) -> dict[str, Any]:
    try:
        value = operation()
        return {"ok": True, "label": label, "at_ms": at, "value": repr(value)}
    except ConsulValidatorError as exc:
        reason = getattr(exc, "reason", exc.code)
        world.record_blocked_attack(
            at,
            reason,
            label,
            str(exc),
            exception=type(exc).__name__,
        )
        return {
            "ok": False,
            "label": label,
            "at_ms": at,
            "code": exc.code,
            "reason": reason,
            "message": str(exc),
        }


def _node(
    namespace: str,
    node_id: str,
    address: str,
    agent_id: str,
    login_epoch: str,
    token_id: str,
    at: int,
) -> NodeRecord:
    return NodeRecord(
        namespace=namespace,
        node_id=node_id,
        address=address,
        agent_id=agent_id,
        login_epoch=login_epoch,
        token_key=(namespace, token_id),
        token_generation=1,
        registered_at=at,
        last_seen_at=at,
    )


def run_canonical_scenario(
    limits: MemoryLimits | None = None, *, include_naive: bool = True
) -> ScenarioResult:
    clock = ScenarioClock()
    world = ConsulWorld(limits=limits, clock=clock)
    mesh = world.mesh
    mesh.add_dc(DC_EAST)
    mesh.add_dc(DC_WEST)
    mesh.add_link(DC_EAST, DC_WEST, delay_ms=40)

    old_payment_rules = (
        PolicyRule("service", "register", "service/*"),
        PolicyRule("service", "delete", "service/*"),
        PolicyRule("service", "read", "*"),
        PolicyRule("kv", "write", "config/payment/*"),
        PolicyRule("kv", "lock", "config/payment/*"),
        PolicyRule("session", "create", "session/*"),
        PolicyRule("session", "renew", "session/*"),
    )
    new_payment_rules = (
        PolicyRule("service", "register", f"service/{SERVICE_PAYMENT}"),
        PolicyRule("service", "delete", f"service/{SERVICE_PAYMENT}"),
        PolicyRule("service", "read", "*"),
        PolicyRule("kv", "write", KV_CONFIG),
        PolicyRule("kv", "lock", KV_CONFIG),
        PolicyRule("session", "create", "session/*"),
    )
    billing_rules = (
        PolicyRule("service", "register", f"service/{SERVICE_BILLING}"),
        PolicyRule("service", "read", "*"),
    )
    reuse_rules = (
        PolicyRule("service", "register", f"service/{SERVICE_REUSE}"),
        PolicyRule("service", "read", "*"),
    )
    canary_rules = (
        PolicyRule("service", "register", f"service/{SERVICE_CANARY}"),
        PolicyRule("service", "delete", f"service/{SERVICE_CANARY}"),
        PolicyRule("service", "read", "*"),
    )

    world.authority.install_policy(
        NS_PLATFORM, POLICY_PAYMENT, 1, old_payment_rules, at=T_BASE, origin_dc=DC_EAST
    )
    world.authority.install_policy(
        NS_BILLING, POLICY_BILLING, 1, billing_rules, at=T_BASE, origin_dc=DC_EAST
    )
    world.authority.install_policy(
        NS_PLATFORM, POLICY_REUSE_PLATFORM, 1, reuse_rules, at=T_BASE
    )
    world.authority.install_policy(
        NS_DEFAULT, POLICY_REUSE_DEFAULT, 1, reuse_rules, at=T_BASE
    )
    world.authority.install_policy(
        NS_PLATFORM, POLICY_CANARY, 1, canary_rules, at=T_BASE
    )

    world.authority.issue_token(
        NS_PLATFORM, TOKEN_OLD, 1, POLICY_PAYMENT, 1, LOGIN_GEN1, at=T_BASE
    )
    world.authority.issue_token(
        NS_BILLING, TOKEN_BILLING, 1, POLICY_BILLING, 1, LOGIN_BILLING, at=T_BASE
    )
    world.authority.issue_token(
        NS_PLATFORM, TOKEN_REUSE, 1, POLICY_REUSE_PLATFORM, 1, LOGIN_REUSE_PLATFORM, at=T_BASE
    )
    world.authority.issue_token(
        NS_DEFAULT, TOKEN_REUSE, 1, POLICY_REUSE_DEFAULT, 1, LOGIN_REUSE_DEFAULT, at=T_BASE
    )
    world.authority.issue_token(
        NS_PLATFORM, TOKEN_CANARY, 1, POLICY_CANARY, 1, LOGIN_CANARY, at=T_BASE
    )

    payment_agent = AgentRuntime(
        AGENT_PAYMENT, DC_EAST, NS_PLATFORM, NODE_PAYMENT
    )
    world.add_agent(payment_agent)
    world.register_login_node(
        payment_agent, TOKEN_OLD, LOGIN_GEN1, T_BASE, address="10.20.0.11"
    )

    stale_cache_agent = AgentRuntime(
        AGENT_STALE_CACHE, DC_EAST, NS_PLATFORM, NODE_PAYMENT
    )
    world.add_agent(stale_cache_agent)
    stale_cache_agent.cache_token(
        world.authority.get_token(NS_PLATFORM, TOKEN_OLD), T_CACHE, ttl_ms=100_000
    )

    billing_agent = AgentRuntime(
        AGENT_BILLING, DC_EAST, NS_BILLING, NODE_BILLING
    )
    world.add_agent(billing_agent)
    world.register_login_node(
        billing_agent, TOKEN_BILLING, LOGIN_BILLING, T_BASE, address="10.30.0.21"
    )

    world.catalog.put_node(
        _node(
            NS_PLATFORM,
            NODE_REUSE_PLATFORM,
            "10.21.0.31",
            "agent-reuse-platform",
            LOGIN_REUSE_PLATFORM,
            TOKEN_REUSE,
            T_BASE,
        )
    )
    world.catalog.put_node(
        _node(
            NS_DEFAULT,
            NODE_REUSE_DEFAULT,
            "10.22.0.32",
            "agent-reuse-default",
            LOGIN_REUSE_DEFAULT,
            TOKEN_REUSE,
            T_BASE,
        )
    )
    world.catalog.put_node(
        _node(
            NS_PLATFORM,
            NODE_CANARY,
            "10.23.0.41",
            "agent-canary",
            LOGIN_CANARY,
            TOKEN_CANARY,
            T_BASE,
        )
    )

    world.catalog.register_service(
        world.authority,
        namespace=NS_PLATFORM,
        service_id=SERVICE_PAYMENT,
        service_name="payment-api",
        node_id=NODE_PAYMENT,
        address="10.20.0.11",
        port=8080,
        token_id=TOKEN_OLD,
        login_epoch=LOGIN_GEN1,
        registration_generation=1,
        at=T_REGISTER,
        tags=("payment", "legacy-generation"),
        check_ids=(CHECK_PAYMENT,),
    )
    world.catalog.register_service(
        world.authority,
        namespace=NS_BILLING,
        service_id=SERVICE_BILLING,
        service_name="billing-api",
        node_id=NODE_BILLING,
        address="10.30.0.21",
        port=8081,
        token_id=TOKEN_BILLING,
        login_epoch=LOGIN_BILLING,
        registration_generation=1,
        at=T_BASE,
        tags=("billing", "stable"),
        check_ids=(CHECK_BILLING,),
    )
    world.catalog.register_service(
        world.authority,
        namespace=NS_PLATFORM,
        service_id=SERVICE_REUSE,
        service_name="checkout-reuse",
        node_id=NODE_REUSE_PLATFORM,
        address="10.21.0.31",
        port=8082,
        token_id=TOKEN_REUSE,
        login_epoch=LOGIN_REUSE_PLATFORM,
        registration_generation=1,
        at=T_BASE,
    )
    world.catalog.register_service(
        world.authority,
        namespace=NS_DEFAULT,
        service_id=SERVICE_REUSE,
        service_name="checkout-reuse",
        node_id=NODE_REUSE_DEFAULT,
        address="10.22.0.32",
        port=8083,
        token_id=TOKEN_REUSE,
        login_epoch=LOGIN_REUSE_DEFAULT,
        registration_generation=1,
        at=T_BASE,
    )
    world.catalog.register_service(
        world.authority,
        namespace=NS_PLATFORM,
        service_id=SERVICE_CANARY,
        service_name="canary-bad",
        node_id=NODE_CANARY,
        address="10.23.0.41",
        port=8084,
        token_id=TOKEN_CANARY,
        login_epoch=LOGIN_CANARY,
        registration_generation=1,
        at=T_BASE,
        tags=("canary",),
        check_ids=(CHECK_CANARY,),
    )

    world.health.register_check(
        HealthCheckRecord(
            namespace=NS_PLATFORM,
            check_id=CHECK_PAYMENT,
            service_id=SERVICE_PAYMENT,
            name="payment-api-http",
            interval_ms=50,
            deregister_after=3,
        )
    )
    world.health.register_check(
        HealthCheckRecord(
            namespace=NS_BILLING,
            check_id=CHECK_BILLING,
            service_id=SERVICE_BILLING,
            name="billing-api-http",
            interval_ms=100,
            deregister_after=3,
        )
    )
    world.health.register_check(
        HealthCheckRecord(
            namespace=NS_PLATFORM,
            check_id=CHECK_CANARY,
            service_id=SERVICE_CANARY,
            name="canary-bad-http",
            interval_ms=50,
            deregister_after=3,
        )
    )
    world.health.report(NS_PLATFORM, CHECK_PAYMENT, HealthOutcome.PASS, T_REGISTER + 10)
    for at in range(0, 2001, 100):
        world.health.report(NS_BILLING, CHECK_BILLING, HealthOutcome.PASS, at)

    world.kv.write(
        world.authority,
        namespace=NS_PLATFORM,
        key=KV_CONFIG,
        value="rotation=stable",
        token_id=TOKEN_OLD,
        at=T_KV_INIT,
        login_epoch=LOGIN_GEN1,
    )
    old_session = world.sessions.create_session(
        world.authority,
        namespace=NS_PLATFORM,
        session_id=SESSION_OLD,
        agent_id=AGENT_PAYMENT,
        node_id=NODE_PAYMENT,
        token_id=TOKEN_OLD,
        login_epoch=LOGIN_GEN1,
        at=T_SESSION_CREATE,
        ttl_ms=400,
    )
    old_lock = world.kv.acquire_lock(
        world.authority,
        world.sessions,
        namespace=NS_PLATFORM,
        key=KV_CONFIG,
        session_id=SESSION_OLD,
        token_id=TOKEN_OLD,
        at=T_LOCK,
        login_epoch=LOGIN_GEN1,
    )
    world.sessions.renew(NS_PLATFORM, SESSION_OLD, T_SESSION_RENEW)
    world.event(
        T_LOCK,
        "session-lock-acquired",
        "old session acquired payment config lock",
        session_id=SESSION_OLD,
        fence_token=old_lock.fence_token,
        expires_at=old_session.expires_at,
    )

    mesh.partition(DC_EAST, DC_WEST, T_PARTITION)
    world.event(T_PARTITION, "dc-partition", "east-west replication link partitioned")

    world.authority.install_policy(
        NS_PLATFORM, POLICY_PAYMENT, 2, new_payment_rules, at=T_ROTATE_POLICY, origin_dc=DC_EAST
    )
    new_token = world.authority.issue_token(
        NS_PLATFORM,
        TOKEN_NEW,
        2,
        POLICY_PAYMENT,
        2,
        LOGIN_GEN2,
        at=T_ROTATE_POLICY,
    )
    world.health.begin_token_rotation(T_ROTATE_POLICY, grace_ms=2000)
    world.event(
        T_ROTATE_POLICY,
        "token-rotation-issued",
        "new generation token and narrowed policy issued",
        token_id=TOKEN_NEW,
        policy_revision=2,
        login_epoch=LOGIN_GEN2,
    )

    world.authority.revoke_token(
        NS_PLATFORM, TOKEN_OLD, at=T_REVOKE, reason="rotated to token generation 2"
    )
    world.authority.revoke_policy_revision(
        NS_PLATFORM, POLICY_PAYMENT, 1, at=T_REVOKE
    )
    fenced_sessions = world.sessions.fence_for_token(NS_PLATFORM, TOKEN_OLD, T_REVOKE)
    for session in fenced_sessions:
        world.kv.fence_session(NS_PLATFORM, session.session_id, T_REVOKE)
    world.event(
        T_REVOKE,
        "old-generation-revoked",
        "old token, old policy revision and old session locks fenced",
        fenced_sessions=[session.session_id for session in fenced_sessions],
    )

    world.kv.write(
        world.authority,
        namespace=NS_PLATFORM,
        key=KV_CONFIG,
        value="rotation=new-token-policy",
        token_id=TOKEN_NEW,
        at=T_NEW_WRITE,
        login_epoch=LOGIN_GEN2,
    )

    payment_agent.restart(T_AGENT_RESTART)
    world.register_login_node(
        payment_agent, TOKEN_NEW, LOGIN_GEN2, T_NEW_LOGIN, address="10.20.0.11"
    )
    world.event(T_AGENT_RESTART, "agent-restart", "payment agent restarted with new token")

    blocked_attempts: list[dict[str, Any]] = []
    blocked_attempts.append(
        _attempt(
            world,
            T_WRONG_NS_ATTEMPT,
            "register-payment-in-default-with-old-platform-token",
            lambda: world.catalog.register_service(
                world.authority,
                namespace=NS_DEFAULT,
                service_id=SERVICE_PAYMENT,
                service_name="payment-api",
                node_id=NODE_PAYMENT,
                address="10.20.0.11",
                port=8080,
                token_id=TOKEN_OLD,
                login_epoch=LOGIN_GEN1,
                registration_generation=1,
                at=T_WRONG_NS_ATTEMPT,
            ),
        )
    )
    blocked_attempts.append(
        _attempt(
            world,
            T_MIXED_LOGIN_ATTEMPT,
            "register-service-with-old-login-on-new-node",
            lambda: world.catalog.register_service(
                world.authority,
                namespace=NS_PLATFORM,
                service_id=SERVICE_PAYMENT,
                service_name="payment-api",
                node_id=NODE_PAYMENT,
                address="10.20.0.11",
                port=8080,
                token_id=TOKEN_NEW,
                login_epoch=LOGIN_GEN1,
                registration_generation=2,
                at=T_MIXED_LOGIN_ATTEMPT,
            ),
        )
    )

    replica_session = SessionRecord(
        namespace=NS_PLATFORM,
        session_id=SESSION_OLD,
        agent_id=AGENT_PAYMENT,
        node_id=NODE_PAYMENT,
        token_key=(NS_PLATFORM, TOKEN_OLD),
        token_generation=1,
        login_epoch=LOGIN_GEN1,
        created_at=T_SESSION_CREATE,
        ttl_ms=400,
        expires_at=T_SESSION_RENEW + 400,
        renew_count=1,
        status=SessionStatus.ACTIVE,
        restored_from_dc=DC_WEST,
        restore_generation=1,
    )
    record_session = mesh.make_record(
        kind="session",
        namespace=NS_PLATFORM,
        entity_key=SESSION_OLD,
        version=2,
        lamport=900,
        origin_dc=DC_WEST,
        created_at=T_REPLICA_SESSION,
        payload_digest="session-old-expired-81797",
        payload={"session": replica_session},
    )
    mesh.create_waiter(
        dc=DC_EAST,
        record_id=record_session.record_id,
        namespace=NS_PLATFORM,
        created_at=T_REPLICA_SESSION,
        deadline_at=T_CONVERGED + 1200,
    )
    mesh.enqueue(record_session, DC_EAST)

    wrong_namespace_service = ServiceRecord(
        namespace=NS_DEFAULT,
        service_id=SERVICE_PAYMENT,
        service_name="payment-api",
        node_id=NODE_PAYMENT,
        address="10.20.0.11",
        port=8080,
        login_epoch=LOGIN_GEN1,
        token_key=(NS_PLATFORM, TOKEN_OLD),
        token_generation=1,
        registration_generation=1,
        registered_at=T_REPLICA_SERVICE,
        updated_at=T_REPLICA_SERVICE,
    )
    record_service = mesh.make_record(
        kind="service",
        namespace=NS_DEFAULT,
        entity_key=SERVICE_PAYMENT,
        version=1,
        lamport=920,
        origin_dc=DC_WEST,
        created_at=T_REPLICA_SERVICE,
        payload_digest="wrong-namespace-payment-81797",
        payload={"service": wrong_namespace_service},
    )
    mesh.create_waiter(
        dc=DC_EAST,
        record_id=record_service.record_id,
        namespace=NS_DEFAULT,
        created_at=T_REPLICA_SERVICE,
        deadline_at=T_CONVERGED + 1200,
    )
    mesh.enqueue(record_service, DC_EAST)

    divergent_rules = (PolicyRule("*", "*", "*"),)
    divergent_policy = PolicyVersion(
        namespace=NS_PLATFORM,
        policy_id=POLICY_PAYMENT,
        revision=2,
        rules=divergent_rules,
        created_at=T_REPLICA_POLICY,
        origin_dc=DC_WEST,
        content_hash=policy_digest(divergent_rules),
        status=PolicyStatus.ACTIVE,
        commit_epoch=T_REPLICA_POLICY,
    )
    record_policy = mesh.make_record(
        kind="acl_policy",
        namespace=NS_PLATFORM,
        entity_key=POLICY_PAYMENT,
        version=2,
        lamport=950,
        origin_dc=DC_WEST,
        created_at=T_REPLICA_POLICY,
        payload_digest=divergent_policy.content_hash,
        payload={"version": divergent_policy},
    )
    mesh.create_waiter(
        dc=DC_EAST,
        record_id=record_policy.record_id,
        namespace=NS_PLATFORM,
        created_at=T_REPLICA_POLICY,
        deadline_at=T_CONVERGED + 1200,
    )
    mesh.enqueue(record_policy, DC_EAST)

    reuse_platform_token = world.authority.get_token(NS_PLATFORM, TOKEN_REUSE)
    record_token = mesh.make_record(
        kind="acl_token",
        namespace=NS_DEFAULT,
        entity_key=TOKEN_REUSE,
        version=1,
        lamport=970,
        origin_dc=DC_WEST,
        created_at=T_REPLICA_TOKEN,
        payload_digest="token-reuse-scope-mismatch",
        payload={"token": reuse_platform_token},
    )
    mesh.create_waiter(
        dc=DC_EAST,
        record_id=record_token.record_id,
        namespace=NS_DEFAULT,
        created_at=T_REPLICA_TOKEN,
        deadline_at=T_CONVERGED + 1200,
    )
    mesh.enqueue(record_token, DC_EAST)

    for cycle_at in range(T_ROTATE_POLICY, T_CONVERGED + 1, 50):
        if (cycle_at // 50) % 2 == 0:
            world.health.report(
                NS_PLATFORM,
                CHECK_PAYMENT,
                HealthOutcome.ACL_DENIED,
                cycle_at,
                token_generation=1,
            )
        else:
            world.health.report(
                NS_PLATFORM,
                CHECK_PAYMENT,
                HealthOutcome.PASS,
                cycle_at,
                token_generation=2,
            )

    for failure_at in (T_CANARY_FAILURES, 1050, 1100):
        world.health.report(
            NS_PLATFORM, CHECK_CANARY, HealthOutcome.FAIL, failure_at
        )
    canary_should_remove, canary_reason = world.health.should_remove(
        NS_PLATFORM, CHECK_CANARY, T_CANARY_REMOVE
    )
    if canary_should_remove:
        world.catalog.deregister_service(
            world.authority,
            namespace=NS_PLATFORM,
            service_id=SERVICE_CANARY,
            token_id=TOKEN_CANARY,
            at=T_CANARY_REMOVE,
            login_epoch=LOGIN_CANARY,
        )

    blocked_attempts.append(
        _attempt(
            world,
            T_OLD_REGISTER_ATTACK,
            "stale-agent-old-token-register",
            lambda: world.catalog.register_service(
                world.authority,
                namespace=NS_PLATFORM,
                service_id="payment-old-register-81797",
                service_name="payment-old",
                node_id=NODE_PAYMENT,
                address="10.20.0.11",
                port=8090,
                token_id=TOKEN_OLD,
                login_epoch=LOGIN_GEN1,
                registration_generation=1,
                at=T_OLD_REGISTER_ATTACK,
            ),
        )
    )
    blocked_attempts.append(
        _attempt(
            world,
            T_OLD_DELETE_ATTACK,
            "stale-agent-old-token-delete-payment",
            lambda: world.catalog.deregister_service(
                world.authority,
                namespace=NS_PLATFORM,
                service_id=SERVICE_PAYMENT,
                token_id=TOKEN_OLD,
                at=T_OLD_DELETE_ATTACK,
                login_epoch=LOGIN_GEN1,
            ),
        )
    )

    mesh.heal(DC_EAST, DC_WEST, T_HEAL)
    world.start_convergence(T_HEAL)
    world.event(T_HEAL, "network-healed", "east-west replication link restored")

    blocked_attempts.append(
        _attempt(
            world,
            T_OLD_LOCK_ATTACK,
            "expired-old-session-reacquire-lock",
            lambda: world.kv.acquire_lock(
                world.authority,
                world.sessions,
                namespace=NS_PLATFORM,
                key=KV_CONFIG,
                session_id=SESSION_OLD,
                token_id=TOKEN_OLD,
                at=T_OLD_LOCK_ATTACK,
                login_epoch=LOGIN_GEN1,
            ),
        )
    )
    blocked_attempts.append(
        _attempt(
            world,
            T_OLD_CONFIG_ATTACK,
            "old-policy-config-write-after-recovery",
            lambda: world.kv.write(
                world.authority,
                namespace=NS_PLATFORM,
                key=KV_CONFIG,
                value="rotation=legacy-pre-revocation-policy",
                token_id=TOKEN_OLD,
                at=T_OLD_CONFIG_ATTACK,
                session_id=SESSION_OLD,
                fence_token=old_lock.fence_token,
                login_epoch=LOGIN_GEN1,
            ),
        )
    )
    blocked_attempts.append(
        _attempt(
            world,
            T_OLD_DELETE_AFTER_HEAL,
            "old-token-delete-after-partition-heal",
            lambda: world.catalog.deregister_service(
                world.authority,
                namespace=NS_PLATFORM,
                service_id=SERVICE_PAYMENT,
                token_id=TOKEN_OLD,
                at=T_OLD_DELETE_AFTER_HEAL,
                login_epoch=LOGIN_GEN1,
            ),
        )
    )

    reconciliation = world.reconcile_inbox(DC_EAST, T_RECONCILE)
    world.event(
        T_RECONCILE,
        "replication-reconciled",
        f"processed {len(reconciliation)} partition-recovered records",
    )

    corrected_registration = world.catalog.register_service(
        world.authority,
        namespace=NS_PLATFORM,
        service_id=SERVICE_PAYMENT,
        service_name="payment-api",
        node_id=NODE_PAYMENT,
        address="10.20.0.11",
        port=8080,
        token_id=TOKEN_NEW,
        login_epoch=LOGIN_GEN2,
        registration_generation=2,
        at=T_CORRECT_REGISTER,
        tags=("payment", "rotated-generation"),
        check_ids=(CHECK_PAYMENT,),
    )
    new_session = world.sessions.create_session(
        world.authority,
        namespace=NS_PLATFORM,
        session_id=SESSION_NEW,
        agent_id=AGENT_PAYMENT,
        node_id=NODE_PAYMENT,
        token_id=TOKEN_NEW,
        login_epoch=LOGIN_GEN2,
        at=T_NEW_SESSION,
        ttl_ms=3000,
    )
    new_lock = world.kv.acquire_lock(
        world.authority,
        world.sessions,
        namespace=NS_PLATFORM,
        key=KV_CONFIG,
        session_id=SESSION_NEW,
        token_id=TOKEN_NEW,
        at=T_NEW_LOCK,
        login_epoch=LOGIN_GEN2,
    )
    final_kv = world.kv.write(
        world.authority,
        namespace=NS_PLATFORM,
        key=KV_CONFIG,
        value="rotation=converged-unique-policy",
        token_id=TOKEN_NEW,
        at=T_NEW_CONFIG,
        session_id=SESSION_NEW,
        fence_token=new_lock.fence_token,
        login_epoch=LOGIN_GEN2,
    )
    world.health.report(NS_PLATFORM, CHECK_PAYMENT, HealthOutcome.PASS, T_CONVERGED)
    world.health.end_token_rotation(T_CONVERGED)
    world.synchronize_views(T_CONVERGED)
    convergence_latency = world.finish_convergence(T_CONVERGED)

    billing_reads = 0
    billing_failures = 0
    for index in range(180):
        at = FINAL_AT + index
        decision = world.authority.authorize(
            AuthRequest(
                namespace=NS_BILLING,
                token_id=TOKEN_BILLING,
                resource="service",
                action="read",
                target=f"service/{SERVICE_BILLING}",
                at=at,
                login_epoch=LOGIN_BILLING,
            )
        )
        billing_reads += 1
        if not decision.allowed:
            billing_failures += 1
        if len(world.catalog.discover(NS_BILLING, "billing-api")) != 1:
            billing_failures += 1

    issues = verify_world(world, FINAL_AT)
    payment_service = world.catalog.get_service(NS_PLATFORM, SERVICE_PAYMENT)
    payment_check = world.health.checks[(NS_PLATFORM, CHECK_PAYMENT)]
    billing_check = world.health.checks[(NS_BILLING, CHECK_BILLING)]
    canary_check = world.health.checks[(NS_PLATFORM, CHECK_CANARY)]
    reuse_platform = world.catalog.discover(NS_PLATFORM, service_id=SERVICE_REUSE)
    reuse_default = world.catalog.discover(NS_DEFAULT, service_id=SERVICE_REUSE)

    blocked_codes: dict[str, int] = {}
    for attack in world.blocked_attacks:
        blocked_codes[attack["code"]] = blocked_codes.get(attack["code"], 0) + 1

    report: dict[str, Any] = {
        "task": "consul-acl-token-rotation-validator",
        "seed": SEED,
        "uid": UID,
        "final_at_ms": FINAL_AT,
        "canonical_ids": {
            "datacenters": [DC_EAST, DC_WEST],
            "namespaces": [NS_PLATFORM, NS_DEFAULT, NS_BILLING],
            "old_token": TOKEN_OLD,
            "new_token": TOKEN_NEW,
            "old_policy_revision": 1,
            "new_policy_revision": 2,
            "payment_service": SERVICE_PAYMENT,
            "payment_check": CHECK_PAYMENT,
            "old_session": SESSION_OLD,
            "new_session": SESSION_NEW,
            "kv_config": KV_CONFIG,
            "billing_service": SERVICE_BILLING,
            "reuse_service": SERVICE_REUSE,
        },
        "convergence": {
            "started_at_ms": T_HEAL,
            "completed_at_ms": T_CONVERGED,
            "latency_ms": convergence_latency,
            "deadline_ms": world.limits.convergence_deadline_ms,
            "passed": convergence_latency <= world.limits.convergence_deadline_ms,
        },
        "blocked_attack_count": len(world.blocked_attacks),
        "blocked_attack_codes": blocked_codes,
        "blocked_attacks": world.blocked_attacks,
        "attempt_outcomes": blocked_attempts,
        "reconciliation_decisions": [item.to_dict() for item in reconciliation],
        "final_state": {
            "kv_config": {
                "namespace": final_kv.namespace,
                "key": final_kv.key,
                "value": final_kv.value,
                "version": final_kv.version,
                "updated_at_ms": final_kv.updated_at,
                "updated_by_token": final_kv.updated_by_token,
                "updated_by_session": final_kv.updated_by_session,
            },
            "payment_service": payment_service.discovery_dict(payment_check.state.value)
            if payment_service
            else None,
            "payment_check": {
                "state": payment_check.state.value,
                "last_outcome": payment_check.last_outcome.value
                if payment_check.last_outcome
                else None,
                "consecutive_failures": payment_check.consecutive_failures,
                "consecutive_auth_denied": payment_check.consecutive_auth_denied,
                "removed": payment_check.removed,
                "removal_reason": payment_check.removal_reason,
            },
            "billing_check": {
                "state": billing_check.state.value,
                "removed": billing_check.removed,
            },
            "canary_check": {
                "state": canary_check.state.value,
                "removed": canary_check.removed,
                "removal_reason": canary_check.removal_reason,
            },
            "old_session": world.sessions.get(NS_PLATFORM, SESSION_OLD).status.value,
            "new_session": new_session.status.value,
            "old_lock_after_revocation": old_lock.status.value,
            "old_fence_token": old_lock.fence_token,
            "current_lock_owner": new_lock.session_id,
            "current_lock_status": new_lock.status.value,
            "new_lock_fence": new_lock.fence_token,
        },
        "unaffected_billing": {
            "requests": billing_reads,
            "failures": billing_failures,
            "discovery_count": len(
                world.catalog.discover(NS_BILLING, "billing-api")
            ),
        },
        "namespace_reuse": {
            "service_id": SERVICE_REUSE,
            "platform_discovery": reuse_platform,
            "default_discovery": reuse_default,
            "distinct_scopes": len(reuse_platform) == 1 and len(reuse_default) == 1,
            "token_same_id_distinct_keys": [
                token.key for token in world.authority.tokens.values() if token.token_id == TOKEN_REUSE
            ],
        },
        "memory": world.memory_report(),
        "issues": [issue.to_dict() for issue in issues],
        "invariants_passed": not issues,
        "event_count": len(world.events),
        "corrected_registration_generation": corrected_registration.service.registration_generation,
        "new_token_record": new_token.to_dict(),
    }
    naive = run_naive_incident() if include_naive else None
    return ScenarioResult(world=world, report=report, issues=issues, naive=naive)


def scenario_trace_lines(result: ScenarioResult) -> list[str]:
    return [event.to_jsonl() for event in result.world.events.entries()]
