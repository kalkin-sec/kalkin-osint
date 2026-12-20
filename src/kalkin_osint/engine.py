"""Async reconnaissance orchestration engine."""

from __future__ import annotations

import asyncio
import ipaddress
import time

from kalkin_osint.collectors import BaseCollector, get_default_collectors
from kalkin_osint.graph import IntelGraph
from kalkin_osint.models import CollectorResult, EntityType, IntelReport


def infer_target_type(target: str) -> EntityType:
    """Infer whether a target string is an IP address or a domain."""
    try:
        ipaddress.ip_address(target.strip())
        return EntityType.IP
    except ValueError:
        return EntityType.DOMAIN


class ReconEngine:
    """Runs applicable OSINT collectors concurrently and correlates the graph."""

    def __init__(self, collectors: list[BaseCollector] | None = None) -> None:
        self.collectors = collectors if collectors is not None else get_default_collectors()

    async def run(self, target: str, target_type: EntityType | None = None) -> IntelReport:
        clean_target = target.strip().lower()
        resolved_type = target_type or infer_target_type(clean_target)
        active_collectors = [c for c in self.collectors if c.supports(resolved_type)]

        async def _run_one(collector: BaseCollector) -> CollectorResult:
            start = time.perf_counter()
            try:
                res = await collector.collect(clean_target, resolved_type)
            except Exception as exc:  # noqa: BLE001 - isolate collector failures
                res = CollectorResult(
                    collector=collector.name,
                    target=clean_target,
                    warnings=[f"Unhandled collector error: {exc}"],
                )
            res.duration_ms = round((time.perf_counter() - start) * 1000, 2)
            return res

        results = await asyncio.gather(*[_run_one(c) for c in active_collectors])

        graph = IntelGraph()
        stats: dict[str, dict] = {}
        for res in results:
            for entity in res.entities:
                graph.add_entity(entity)
            for rel in res.relationships:
                graph.add_relationship(rel)
            stats[res.collector] = {
                "entities": len(res.entities),
                "relationships": len(res.relationships),
                "warnings": res.warnings,
                "duration_ms": res.duration_ms,
            }

        findings = graph.correlate()

        return IntelReport(
            target=clean_target,
            target_type=resolved_type,
            entities=graph.entities,
            relationships=graph.relationships,
            findings=findings,
            collector_stats=stats,
        )
