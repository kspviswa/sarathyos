"""Base service class for Sarathyos."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ServiceMetadata:
    """Metadata for a host service."""

    name: str
    version: str
    description: str
    endpoints: list[str] = field(default_factory=list)


@dataclass
class ServiceStats:
    """Statistics for a host service."""

    request_count: int = 0
    error_count: int = 0
    total_latency_ms: float = 0.0
    avg_latency_ms: float = 0.0


class HostService(ABC):
    """Abstract base class for host services."""

    def __init__(self, name: str, version: str = "0.1.0", description: str = ""):
        self.name = name
        self.version = version
        self.description = description
        self._running = False
        self._stats = ServiceStats()

    @property
    def metadata(self) -> ServiceMetadata:
        """Get service metadata."""
        return ServiceMetadata(
            name=self.name,
            version=self.version,
            description=self.description,
            endpoints=self._get_endpoints(),
        )

    @property
    def stats(self) -> ServiceStats:
        """Get service statistics."""
        return self._stats

    @property
    def is_running(self) -> bool:
        """Check if service is running."""
        return self._running

    @abstractmethod
    def _get_endpoints(self) -> list[str]:
        """Get list of service endpoints."""
        pass

    @abstractmethod
    def start(self) -> None:
        """Start the service."""
        pass

    @abstractmethod
    def stop(self) -> None:
        """Stop the service."""
        pass

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Check service health status."""
        pass

    def update_stats(self, latency_ms: float, error: bool = False) -> None:
        """Update service statistics."""
        self._stats.request_count += 1
        if error:
            self._stats.error_count += 1
        self._stats.total_latency_ms += latency_ms
        if self._stats.request_count > 0:
            self._stats.avg_latency_ms = (
                self._stats.total_latency_ms / self._stats.request_count
            )
