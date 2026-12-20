"""Core data models for entities, relationships, and intelligence reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EntityType(str, Enum):
    """Supported OSINT entity types in the knowledge graph."""

    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    ASN = "asn"
    NAMESERVER = "nameserver"
    MAIL_SERVER = "mail_server"
    CERTIFICATE = "certificate"
    ORGANIZATION = "organization"
    REGISTRAR = "registrar"
    EMAIL = "email"
    URL = "url"
    TRACKER_ID = "tracker_id"
    TXT_TOKEN = "txt_token"


class Confidence(str, Enum):
    """Confidence level for an observed relationship or correlation."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Entity(BaseModel):
    """A normalized intelligence node in the KALKIN OSINT graph."""

    id: str = Field(..., description="Unique canonical ID, e.g. 'domain:example.com'")
    type: EntityType
    value: str
    source: str = Field(..., description="Collector that discovered this entity")
    attributes: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def make_id(cls, entity_type: EntityType, value: str) -> str:
        """Create a normalized canonical entity ID."""
        return f"{entity_type.value}:{value.strip().lower()}"


class Relationship(BaseModel):
    """A directed, typed edge connecting two entities."""

    source_id: str
    target_id: str
    relation: str = Field(..., description="Edge type, e.g. 'resolves_to', 'uses_ns'")
    confidence: Confidence = Confidence.HIGH
    evidence: str = ""
    collector: str = ""


class CollectorResult(BaseModel):
    """Output returned by an individual OSINT collector."""

    collector: str
    target: str
    entities: list[Entity] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0


class CorrelationFinding(BaseModel):
    """A higher-level insight inferred by connecting dots across collectors."""

    title: str
    description: str
    confidence: Confidence
    related_entities: list[str] = Field(default_factory=list)


class IntelReport(BaseModel):
    """Complete OSINT reconnaissance report for a target."""

    target: str
    target_type: EntityType
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    entities: list[Entity] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    findings: list[CorrelationFinding] = Field(default_factory=list)
    collector_stats: dict[str, dict[str, Any]] = Field(default_factory=dict)
