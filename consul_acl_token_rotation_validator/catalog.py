"""Namespace-scoped node and service catalog with generation binding."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .authority import ACLAuthority
from .bounded import BoundedMap, MemoryLimits
from .errors import GenerationMismatch, StaleGeneration
from .models import (
    AuthRequest,
    Decision,
    NodeRecord,
    RegistrationStatus,
    ServiceRecord,
)


@dataclass
class RegistrationResult:
    service: ServiceRecord
    decision: Decision
    reused: bool = False


class ServiceCatalog:
    def __init__(self, limits: MemoryLimits | None = None) -> None:
        self.limits = limits or MemoryLimits()
        self.nodes = BoundedMap[tuple[str, str], NodeRecord](
            "nodes", self.limits.max_nodes, self.limits.max_service_bytes
        )
        self.services = BoundedMap[tuple[str, str], ServiceRecord](
            "service_catalog",
            self.limits.max_services,
            self.limits.max_service_bytes,
        )

    def put_node(self, node: NodeRecord) -> NodeRecord:
        self.nodes[node.key] = node
        return node

    def get_node(self, namespace: str, node_id: str) -> NodeRecord | None:
        return self.nodes.get((namespace, node_id))

    def register_service(
        self,
        authority: ACLAuthority,
        *,
        namespace: str,
        service_id: str,
        service_name: str,
        node_id: str,
        address: str,
        port: int,
        token_id: str,
        login_epoch: str,
        registration_generation: int,
        at: int,
        tags: tuple[str, ...] | list[str] = (),
        meta: dict[str, str] | None = None,
        check_ids: tuple[str, ...] | list[str] = (),
        idempotency_key: str | None = None,
    ) -> RegistrationResult:
        request = AuthRequest(
            namespace=namespace,
            token_id=token_id,
            resource="service",
            action="register",
            target=f"service/{service_id}",
            at=at,
            login_epoch=login_epoch,
            idempotency_key=idempotency_key,
        )
        decision = authority.require(request)
        token = authority.get_token(namespace, token_id)
        if token is None:  # defensive; require() already proved presence
            raise GenerationMismatch("token disappeared during registration")

        node = self.nodes.get((namespace, node_id))
        if node is None:
            raise GenerationMismatch(
                f"node {namespace}/{node_id} is not bound to this login generation"
            )
        if node.login_epoch != login_epoch or node.token_key != (namespace, token_id):
            raise GenerationMismatch(
                "node identity and service identity belong to different login generations",
                reason="IDENTITY_GENERATION_MISMATCH",
            )

        key = (namespace, service_id)
        existing = self.services.get(key)
        reused = False
        if existing is not None and existing.status is RegistrationStatus.REGISTERED:
            if (
                existing.login_epoch == login_epoch
                and existing.registration_generation == registration_generation
                and existing.service_name == service_name
            ):
                reused = True
                return RegistrationResult(existing, decision, reused=True)
            if registration_generation < existing.registration_generation:
                raise StaleGeneration(
                    f"service {key} already has registration generation "
                    f"{existing.registration_generation}; refusing {registration_generation}",
                    reason="STALE_SERVICE_GENERATION",
                )

        service = ServiceRecord(
            namespace=namespace,
            service_id=service_id,
            service_name=service_name,
            node_id=node_id,
            address=address,
            port=port,
            login_epoch=login_epoch,
            token_key=(namespace, token_id),
            token_generation=token.generation,
            registration_generation=registration_generation,
            registered_at=existing.registered_at if existing else at,
            updated_at=at,
            tags=tuple(tags),
            meta=dict(meta or {}),
            check_ids=tuple(check_ids),
            status=RegistrationStatus.REGISTERED,
        )
        self.services[key] = service
        return RegistrationResult(service, decision, reused=reused)

    def deregister_service(
        self,
        authority: ACLAuthority,
        *,
        namespace: str,
        service_id: str,
        token_id: str,
        at: int,
        login_epoch: str | None = None,
        idempotency_key: str | None = None,
    ) -> ServiceRecord:
        request = AuthRequest(
            namespace=namespace,
            token_id=token_id,
            resource="service",
            action="delete",
            target=f"service/{service_id}",
            at=at,
            login_epoch=login_epoch,
            idempotency_key=idempotency_key,
        )
        authority.require(request)
        service = self.services[(namespace, service_id)]
        service.status = RegistrationStatus.DEREGISTERED
        service.updated_at = at
        return service

    def get_service(self, namespace: str, service_id: str) -> ServiceRecord | None:
        return self.services.get((namespace, service_id))

    def active_services(
        self, namespace: str | None = None, service_name: str | None = None
    ) -> list[ServiceRecord]:
        result: list[ServiceRecord] = []
        for service in self.services.values():
            if service.status is not RegistrationStatus.REGISTERED:
                continue
            if namespace is not None and service.namespace != namespace:
                continue
            if service_name is not None and service.service_name != service_name:
                continue
            result.append(service)
        return sorted(result, key=lambda item: (item.namespace, item.service_id))

    def discover(
        self,
        namespace: str,
        service_name: str | None = None,
        *,
        service_id: str | None = None,
        health_states: dict[tuple[str, str], str] | None = None,
    ) -> list[dict[str, Any]]:
        health_states = health_states or {}
        discovered: list[dict[str, Any]] = []
        for service in self.active_services(namespace, service_name):
            if service_id is not None and service.service_id != service_id:
                continue
            health = health_states.get(service.key, "PASSING")
            if health in {"CRITICAL", "UNREGISTERED"}:
                continue
            discovered.append(service.discovery_dict(health))
        return discovered

    def mark_quarantined(self, namespace: str, service_id: str, reason: str = "") -> ServiceRecord:
        service = self.services[(namespace, service_id)]
        service.status = RegistrationStatus.QUARANTINED
        service.wrong_namespace_attempt = True
        service.meta["quarantine_reason"] = reason
        return service

    def memory_report(self) -> dict[str, Any]:
        return {
            "nodes": self.nodes.usage(),
            "service_catalog": self.services.usage(),
            "active_services": len(self.active_services()),
        }
