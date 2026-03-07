"""Service manager for Sarathyos."""

import uuid
from dataclasses import dataclass, field
from typing import Any

from sarathyos.base import HostService, ServiceStats


@dataclass
class ServiceManager:
    """Service registry and lifecycle management."""

    _services: dict[str, HostService] = field(default_factory=dict)
    _api_key: str = field(default="")

    def __post_init__(self):
        self._api_key = str(uuid.uuid4())

    @property
    def api_key(self) -> str:
        """Get current API key."""
        return self._api_key

    def register(self, service: HostService) -> None:
        """Register a service."""
        self._services[service.name] = service

    def unregister(self, name: str) -> None:
        """Unregister a service."""
        if name in self._services:
            del self._services[name]

    def get(self, name: str) -> HostService | None:
        """Get a service by name."""
        return self._services.get(name)

    def list_services(self) -> list[str]:
        """List all registered service names."""
        return list(self._services.keys())

    def get_all_stats(self) -> dict[str, ServiceStats]:
        """Get statistics for all services."""
        return {name: svc.stats for name, svc in self._services.items()}

    def get_capabilities(self) -> list[dict[str, Any]]:
        """Get capabilities of all services."""
        return [
            {
                "name": svc.metadata.name,
                "version": svc.metadata.version,
                "description": svc.metadata.description,
                "endpoints": svc.metadata.endpoints,
                "health": svc.health_check(),
            }
            for svc in self._services.values()
        ]

    def health_check(self) -> dict[str, Any]:
        """Check overall health status."""
        all_healthy = True
        service_health = {}

        for name, svc in self._services.items():
            health = svc.health_check()
            service_health[name] = health
            if not health.get("healthy", False):
                all_healthy = False

        return {
            "healthy": all_healthy,
            "services": service_health,
            "total_services": len(self._services),
            "running_services": sum(
                1 for svc in self._services.values() if svc.is_running
            ),
        }

    def start_all(self) -> None:
        """Start all registered services."""
        for svc in self._services.values():
            if not svc.is_running:
                svc.start()

    def stop_all(self) -> None:
        """Stop all registered services."""
        for svc in self._services.values():
            if svc.is_running:
                svc.stop()

    def validate_api_key(self, key: str) -> bool:
        """Validate API key."""
        return key == self._api_key


# Global service manager instance
_service_manager: ServiceManager | None = None


def get_service_manager() -> ServiceManager:
    """Get the global service manager instance."""
    global _service_manager
    if _service_manager is None:
        _service_manager = ServiceManager()
    return _service_manager


def set_service_manager(manager: ServiceManager) -> None:
    """Set the global service manager instance."""
    global _service_manager
    _service_manager = manager
