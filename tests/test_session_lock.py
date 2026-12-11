import unittest

from consul_acl_token_rotation_validator.bounded import MemoryLimits
from consul_acl_token_rotation_validator.engine import ConsulWorld
from consul_acl_token_rotation_validator.errors import (
    LockConflict,
    SessionInvalid,
    StaleFence,
    AuthorizationDenied,
)
from consul_acl_token_rotation_validator.models import PolicyRule, SessionRecord, SessionStatus


def build_world() -> ConsulWorld:
    world = ConsulWorld(MemoryLimits())
    rules = (
        PolicyRule("session", "create", "session/*"),
        PolicyRule("session", "renew", "session/*"),
        PolicyRule("kv", "lock", "config/*"),
        PolicyRule("kv", "write", "config/*"),
    )
    world.authority.install_policy("platform", "policy", 1, rules, at=0)
    world.authority.issue_token(
        "platform", "tok", 1, "policy", 1, "login-gen1", at=0
    )
    return world


class SessionLockTests(unittest.TestCase):
    def test_session_renew_extends_expiry(self):
        world = build_world()
        session = world.sessions.create_session(
            world.authority,
            namespace="platform",
            session_id="sess-1",
            agent_id="agent",
            node_id="node",
            token_id="tok",
            login_epoch="login-gen1",
            at=0,
            ttl_ms=1000,
        )
        self.assertEqual(session.expires_at, 1000)
        renewed = world.sessions.renew("platform", "sess-1", 500)
        self.assertEqual(renewed.expires_at, 1500)
        self.assertEqual(renewed.renew_count, 1)

    def test_lock_fence_increments_and_rejects_stale_fence(self):
        world = build_world()
        world.sessions.create_session(
            world.authority, namespace="platform", session_id="sess-1",
            agent_id="agent", node_id="node", token_id="tok",
            login_epoch="login-gen1", at=0, ttl_ms=5000,
        )
        lock = world.kv.acquire_lock(
            world.authority, world.sessions, namespace="platform",
            key="config/leader", session_id="sess-1", token_id="tok",
            at=100, login_epoch="login-gen1",
        )
        self.assertEqual(lock.fence_token, 1001)
        entry = world.kv.write(
            world.authority, namespace="platform", key="config/leader",
            value="v1", token_id="tok", at=110, session_id="sess-1",
            fence_token=1001, login_epoch="login-gen1",
        )
        self.assertEqual(entry.version, 1)
        with self.assertRaises(StaleFence):
            world.kv.write(
                world.authority, namespace="platform", key="config/leader",
                value="stale", token_id="tok", at=120, session_id="sess-1",
                fence_token=1000, login_epoch="login-gen1",
            )
        with self.assertRaises(LockConflict):
            world.kv.write(
                world.authority, namespace="platform", key="config/leader",
                value="no-fence", token_id="tok", at=130,
            )

    def test_another_session_cannot_steal_held_lock(self):
        world = build_world()
        for session_id in ("sess-a", "sess-b"):
            world.sessions.create_session(
                world.authority, namespace="platform", session_id=session_id,
                agent_id="agent", node_id="node", token_id="tok",
                login_epoch="login-gen1", at=0, ttl_ms=5000,
            )
        world.kv.acquire_lock(
            world.authority, world.sessions, namespace="platform",
            key="config/leader", session_id="sess-a", token_id="tok", at=10,
            login_epoch="login-gen1",
        )
        with self.assertRaises(LockConflict):
            world.kv.acquire_lock(
                world.authority, world.sessions, namespace="platform",
                key="config/leader", session_id="sess-b", token_id="tok", at=20,
                login_epoch="login-gen1",
            )

    def test_token_revocation_fences_session_and_lock(self):
        world = build_world()
        world.sessions.create_session(
            world.authority, namespace="platform", session_id="sess-old",
            agent_id="agent", node_id="node", token_id="tok",
            login_epoch="login-gen1", at=0, ttl_ms=5000,
        )
        lock = world.kv.acquire_lock(
            world.authority, world.sessions, namespace="platform",
            key="config/runtime", session_id="sess-old", token_id="tok",
            at=100, login_epoch="login-gen1",
        )
        world.authority.revoke_token("platform", "tok", at=200)
        fenced = world.sessions.fence_for_token("platform", "tok", 200)
        self.assertEqual([session.session_id for session in fenced], ["sess-old"])
        locked = world.kv.fence_session("platform", "sess-old", 200)
        self.assertEqual(len(locked), 1)
        self.assertEqual(lock.status.value, "FENCED")
        with self.assertRaises(AuthorizationDenied):
            world.kv.acquire_lock(
                world.authority, world.sessions, namespace="platform",
                key="config/runtime", session_id="sess-old", token_id="tok",
                at=250, login_epoch="login-gen1",
            )

    def test_expired_replica_session_is_not_accepted(self):
        world = build_world()
        replica = SessionRecord(
            namespace="platform", session_id="sess-replica", agent_id="west",
            node_id="node-west", token_key=("platform", "tok"), token_generation=1,
            login_epoch="login-gen1", created_at=0, ttl_ms=100, expires_at=100,
            status=SessionStatus.ACTIVE, restored_from_dc="dc-west",
            restore_generation=1,
        )
        session, accepted, reason = world.sessions.accept_replica_session(replica, at=500)
        self.assertFalse(accepted)
        self.assertEqual(reason, "REPLICA_SESSION_EXPIRED")
        self.assertEqual(session.status, SessionStatus.EXPIRED)

    def test_new_generation_session_gets_next_fence_and_writes(self):
        world = build_world()
        world.sessions.create_session(
            world.authority, namespace="platform", session_id="sess-old",
            agent_id="agent", node_id="node", token_id="tok",
            login_epoch="login-gen1", at=0, ttl_ms=1000,
        )
        old_lock = world.kv.acquire_lock(
            world.authority, world.sessions, namespace="platform",
            key="config/runtime", session_id="sess-old", token_id="tok",
            at=100, login_epoch="login-gen1",
        )
        world.kv.fence_session("platform", "sess-old", 200)
        world.sessions.create_session(
            world.authority, namespace="platform", session_id="sess-new",
            agent_id="agent", node_id="node", token_id="tok",
            login_epoch="login-gen1", at=300, ttl_ms=5000,
        )
        new_lock = world.kv.acquire_lock(
            world.authority, world.sessions, namespace="platform",
            key="config/runtime", session_id="sess-new", token_id="tok",
            at=300, login_epoch="login-gen1",
        )
        self.assertEqual(old_lock.fence_token, 1001)
        self.assertEqual(new_lock.fence_token, 1002)
        entry = world.kv.write(
            world.authority, namespace="platform", key="config/runtime",
            value="new-config", token_id="tok", at=310, session_id="sess-new",
            fence_token=1002, login_epoch="login-gen1",
        )
        self.assertEqual(entry.value, "new-config")


if __name__ == "__main__":
    unittest.main()
