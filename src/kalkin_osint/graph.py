"""Knowledge graph engine for deduplicating and correlating OSINT artifacts."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

import networkx as nx

from kalkin_osint.models import (
    Confidence,
    CorrelationFinding,
    Entity,
    EntityType,
    Relationship,
)


class IntelGraph:
    """Directed multi-entity graph that connects dots across OSINT collectors."""

    def __init__(self) -> None:
        self._graph = nx.DiGraph()
        self._entities: dict[str, Entity] = {}
        self._relationships: list[Relationship] = []
        self._seen_edges: set[tuple[str, str, str]] = set()

    def add_entity(self, entity: Entity) -> None:
        """Insert or merge an entity into the graph."""
        if entity.id in self._entities:
            existing = self._entities[entity.id]
            existing.attributes.update(entity.attributes)
        else:
            self._entities[entity.id] = entity
            self._graph.add_node(
                entity.id,
                type=entity.type.value,
                value=entity.value,
                source=entity.source,
            )

    def add_relationship(self, rel: Relationship) -> None:
        """Insert a deduplicated directed relationship between two entities."""
        key = (rel.source_id, rel.target_id, rel.relation)
        if key in self._seen_edges:
            return
        self._seen_edges.add(key)
        self._relationships.append(rel)
        self._graph.add_edge(
            rel.source_id,
            rel.target_id,
            relation=rel.relation,
            confidence=rel.confidence.value,
            evidence=rel.evidence,
            collector=rel.collector,
        )

    @property
    def entities(self) -> list[Entity]:
        return list(self._entities.values())

    @property
    def relationships(self) -> list[Relationship]:
        return list(self._relationships)

    def entities_by_type(self, entity_type: EntityType) -> list[Entity]:
        return [e for e in self._entities.values() if e.type == entity_type]

    def correlate(self) -> list[CorrelationFinding]:
        """Analyze the graph to surface high-signal infrastructure patterns."""
        findings: list[CorrelationFinding] = []

        # 1. Shared IP / co-hosting correlation
        ip_to_domains: dict[str, list[str]] = defaultdict(list)
        for rel in self._relationships:
            if rel.relation == "resolves_to" and rel.target_id.startswith("ip:"):
                ip_to_domains[rel.target_id].append(rel.source_id)

        for ip_id, domains in ip_to_domains.items():
            if len(domains) > 1:
                findings.append(
                    CorrelationFinding(
                        title=f"Shared IP Infrastructure ({ip_id.removeprefix('ip:')})",
                        description=(
                            f"{len(domains)} hostnames resolve to the same IP address, "
                            "indicating shared hosting, reverse proxy, or clustered infrastructure."
                        ),
                        confidence=Confidence.MEDIUM,
                        related_entities=[ip_id, *sorted(set(domains))],
                    )
                )

        # 2. Certificate SAN expansion
        san_subdomains = self.entities_by_type(EntityType.SUBDOMAIN)
        if len(san_subdomains) >= 5:
            findings.append(
                CorrelationFinding(
                    title="Significant Subdomain Surface Discovered",
                    description=(
                        f"Discovered {len(san_subdomains)} subdomains via Certificate Transparency "
                        "and DNS records, expanding the observable attack/infra surface."
                    ),
                    confidence=Confidence.HIGH,
                    related_entities=[e.id for e in san_subdomains[:15]],
                )
            )

        # 3. Third-party verification / tracker tokens
        tokens = self.entities_by_type(EntityType.TXT_TOKEN)
        trackers = self.entities_by_type(EntityType.TRACKER_ID)
        if tokens or trackers:
            findings.append(
                CorrelationFinding(
                    title="Pivotable Service & Analytics Identifiers",
                    description=(
                        f"Extracted {len(tokens)} DNS verification tokens and {len(trackers)} "
                        "web tracker/analytics IDs useful for pivoting to related assets."
                    ),
                    confidence=Confidence.HIGH,
                    related_entities=[e.id for e in [*tokens, *trackers]],
                )
            )

        return findings

    def to_cytoscape_elements(self) -> dict[str, Any]:
        """Export nodes and edges in a clean JSON format for web visualization."""
        nodes = [
            {
                "id": e.id,
                "label": e.value,
                "type": e.type.value,
                "source": e.source,
            }
            for e in self._entities.values()
        ]
        edges = [
            {
                "from": r.source_id,
                "to": r.target_id,
                "label": r.relation,
                "confidence": r.confidence.value,
            }
            for r in self._relationships
        ]
        return {"nodes": nodes, "edges": edges}

    def to_json(self) -> str:
        return json.dumps(self.to_cytoscape_elements(), indent=2)
