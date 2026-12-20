"""Unit tests for KALKIN OSINT graph, correlation, and async engine."""

from __future__ import annotations

import asyncio
from pathlib import Path

from kalkin_osint.collectors.base import BaseCollector
from kalkin_osint.engine import ReconEngine, infer_target_type
from kalkin_osint.graph import IntelGraph
from kalkin_osint.models import (
    CollectorResult,
    Confidence,
    Entity,
    EntityType,
    Relationship,
)
from kalkin_osint.reporter import to_markdown, write_html_graph


class MockInfraCollector(BaseCollector):
    name = "mock_infra"
    description = "Mock collector for testing correlation"
    supported_types = (EntityType.DOMAIN,)

    async def collect(self, target: str, target_type: EntityType) -> CollectorResult:
        dom_id = Entity.make_id(EntityType.DOMAIN, target)
        sub_id = Entity.make_id(EntityType.SUBDOMAIN, f"api.{target}")
        ip_id = Entity.make_id(EntityType.IP, "203.0.113.10")
        tok_id = Entity.make_id(EntityType.TXT_TOKEN, "google-site-verification=abc123")

        return CollectorResult(
            collector=self.name,
            target=target,
            entities=[
                Entity(id=dom_id, type=EntityType.DOMAIN, value=target, source=self.name),
                Entity(id=sub_id, type=EntityType.SUBDOMAIN, value=f"api.{target}", source=self.name),
                Entity(id=ip_id, type=EntityType.IP, value="203.0.113.10", source=self.name),
                Entity(
                    id=tok_id,
                    type=EntityType.TXT_TOKEN,
                    value="google-site-verification=abc123",
                    source=self.name,
                ),
            ],
            relationships=[
                Relationship(
                    source_id=dom_id,
                    target_id=ip_id,
                    relation="resolves_to",
                    confidence=Confidence.HIGH,
                    evidence="DNS A",
                    collector=self.name,
                ),
                Relationship(
                    source_id=sub_id,
                    target_id=ip_id,
                    relation="resolves_to",
                    confidence=Confidence.HIGH,
                    evidence="DNS A",
                    collector=self.name,
                ),
                Relationship(
                    source_id=dom_id,
                    target_id=tok_id,
                    relation="has_txt_token",
                    confidence=Confidence.HIGH,
                    evidence="DNS TXT",
                    collector=self.name,
                ),
            ],
        )


class FailingCollector(BaseCollector):
    name = "failing"
    supported_types = (EntityType.DOMAIN,)

    async def collect(self, target: str, target_type: EntityType) -> CollectorResult:
        raise RuntimeError("Simulated network failure")


def test_infer_target_type() -> None:
    assert infer_target_type("example.in") == EntityType.DOMAIN
    assert infer_target_type("1.1.1.1") == EntityType.IP
    assert infer_target_type("2001:4860:4860::8888") == EntityType.IP


def test_graph_deduplication_and_correlation() -> None:
    graph = IntelGraph()
    d1 = Entity(id="domain:a.in", type=EntityType.DOMAIN, value="a.in", source="dns")
    d2 = Entity(id="domain:b.in", type=EntityType.DOMAIN, value="b.in", source="dns")
    ip = Entity(id="ip:198.51.100.5", type=EntityType.IP, value="198.51.100.5", source="dns")
    for ent in (d1, d2, ip, ip):
        graph.add_entity(ent)

    rel1 = Relationship(source_id=d1.id, target_id=ip.id, relation="resolves_to")
    rel2 = Relationship(source_id=d2.id, target_id=ip.id, relation="resolves_to")
    graph.add_relationship(rel1)
    graph.add_relationship(rel1)  # duplicate
    graph.add_relationship(rel2)

    assert len(graph.entities) == 3
    assert len(graph.relationships) == 2

    findings = graph.correlate()
    assert any("Shared IP Infrastructure" in f.title for f in findings)


def test_engine_runs_and_isolates_failures(tmp_path: Path) -> None:
    engine = ReconEngine(collectors=[MockInfraCollector(), FailingCollector()])
    report = asyncio.run(engine.run("Example.IN"))

    assert report.target == "example.in"
    assert len(report.entities) == 4
    assert len(report.relationships) == 3
    assert len(report.findings) >= 2  # Shared IP + Pivotable TXT token
    assert "Simulated network failure" in report.collector_stats["failing"]["warnings"][0]

    md = to_markdown(report)
    assert "KALKIN OSINT Intelligence Brief" in md
    assert "example.in" in md

    html_path = tmp_path / "graph.html"
    write_html_graph(report, html_path)
    assert html_path.exists()
    assert "vis.Network" in html_path.read_text(encoding="utf-8")
