import unittest
from concurrent.futures import ThreadPoolExecutor

from consul_acl_token_rotation_validator.authority import ACLAuthority
from consul_acl_token_rotation_validator.bounded import MemoryLimits
from consul_acl_token_rotation_validator.catalog import ServiceCatalog
from consul_acl_token_rotation_validator.errors import AuthorizationDenied, GenerationMismatch, StaleGeneration
from consul_acl_token_rotation_validator.models import NodeRecord, PolicyRule, RegistrationStatus


def build_catalog(limits: MemoryLimits | None = None):
    authority = ACLAuthority(limits or MemoryLimits())
    catalog = ServiceCatalog(limits or MemoryLimits())
    authority.install_policy(
        "platform",
        "policy",
        1,
        (
            PolicyRule("service", "register", "service/*"),
            PolicyRule("service", "delete", "service/*"),
            PolicyRule("service", "read", "*"),
        ),
        at=0,
    )
    authority.issue_token("platform", "tok", 1, "policy", 1, "login-a", at=0)
    catalog.put_node(
        NodeRecord(
            namespace="platform",
            node_id="node-1",
            address="10.0.0.1",
            agent_id="agent-1",
            login_epoch="login-a",
            token_key=("platform", "tok"),
            token_generation=1,
            registered_at=0,
            last_seen_at=0,
        )
    )
    return authority, catalog


def register(catalog, authority, *, service_id="svc-1", login="login-a", generation=1,
             namespace="platform", token="tok", node="node-1", at=10):
    return catalog.register_service(
        authority,
        namespace=namespace,
        service_id=service_id,
        service_name="web",
        node_id=node,
        address="10.0.0.1",
        port=8080,
        token_id=token,
        login_epoch=login,
        registration_generation=generation,
        at=at,
    )


class CatalogNamespaceTests(unittest.TestCase):
    def test_register_and_discover_are_namespace_scoped(self):
        authority, catalog = build_catalog()
        result = register(catalog, authority)
        self.assertEqual(result.service.status, RegistrationStatus.REGISTERED)
        found = catalog.discover("platform", service_id="svc-1")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["namespace"], "platform")
        self.assertEqual(catalog.discover("default", service_id="svc-1"), [])

    def test_wrong_namespace_credentials_are_rejected(self):
        authority, catalog = build_catalog()
        with self.assertRaises(AuthorizationDenied) as ctx:
            register(catalog, authority, namespace="default", at=11)
        self.assertEqual(ctx.exception.reason, "NAMESPACE_TOKEN_MISMATCH")
        self.assertIsNone(catalog.get_service("default", "svc-1"))

    def test_same_service_id_in_two_namespaces_does_not_collide(self):
        authority, catalog = build_catalog()
        authority.install_policy(
            "default", "policy-default", 1, (PolicyRule("service", "register", "service/*"),), at=0
        )
        authority.issue_token("default", "tok-default", 1, "policy-default", 1, "login-default", at=0)
        catalog.put_node(
            NodeRecord(
                namespace="default", node_id="node-default", address="10.1.0.1",
                agent_id="agent-default", login_epoch="login-default",
                token_key=("default", "tok-default"), token_generation=1,
                registered_at=0, last_seen_at=0,
            )
        )
        register(catalog, authority, service_id="shared-id", namespace="platform")
        register(
            catalog, authority, service_id="shared-id", namespace="default",
            token="tok-default", login="login-default", node="node-default", at=11,
        )
        self.assertIsNotNone(catalog.get_service("platform", "shared-id"))
        self.assertIsNotNone(catalog.get_service("default", "shared-id"))
        self.assertEqual(len(catalog.active_services()), 2)

    def test_node_and_service_login_generations_must_match(self):
        authority, catalog = build_catalog()
        catalog.put_node(
            NodeRecord(
                namespace="platform", node_id="node-1", address="10.0.0.1",
                agent_id="agent-1", login_epoch="login-new",
                token_key=("platform", "tok"), token_generation=2,
                registered_at=0, last_seen_at=20,
            )
        )
        with self.assertRaises(GenerationMismatch):
            register(catalog, authority, at=20)

    def test_stale_registration_generation_is_rejected(self):
        authority, catalog = build_catalog()
        register(catalog, authority, generation=2, at=10)
        with self.assertRaises(StaleGeneration):
            register(catalog, authority, generation=1, at=11)

    def test_revoked_old_token_cannot_delete(self):
        authority, catalog = build_catalog()
        register(catalog, authority)
        authority.revoke_token("platform", "tok", at=20)
        with self.assertRaises(AuthorizationDenied):
            catalog.deregister_service(
                authority, namespace="platform", service_id="svc-1",
                token_id="tok", at=21, login_epoch="login-a",
            )
        service = catalog.get_service("platform", "svc-1")
        self.assertEqual(service.status, RegistrationStatus.REGISTERED)

    def test_concurrent_registrations_are_unique_and_complete(self):
        limits = MemoryLimits(max_services=1000, max_service_bytes=64 * 1024 * 1024)
        authority, catalog = build_catalog(limits)

        def add(index: int) -> None:
            register(catalog, authority, service_id=f"conc-{index}", generation=1, at=index)

        with ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(add, range(300)))
        self.assertEqual(len(catalog.active_services()), 300)


if __name__ == "__main__":
    unittest.main()
