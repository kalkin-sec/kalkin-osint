"""Base interface for all KALKIN OSINT collectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from kalkin_osint.models import CollectorResult, EntityType


class BaseCollector(ABC):
    """Abstract base class for pluggable async OSINT collectors."""

    name: str = "base"
    description: str = ""
    supported_types: tuple[EntityType, ...] = (EntityType.DOMAIN,)

    def supports(self, target_type: EntityType) -> bool:
        """Return True if this collector can process the given target type."""
        return target_type in self.supported_types

    @abstractmethod
    async def collect(self, target: str, target_type: EntityType) -> CollectorResult:
        """Execute OSINT collection for a target and return normalized results."""
