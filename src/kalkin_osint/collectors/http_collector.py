"""Async HTTP metadata & analytics/tracker ID collector."""

from __future__ import annotations

import re

import httpx

from kalkin_osint.collectors.base import BaseCollector
from kalkin_osint.models import (
    CollectorResult,
    Confidence,
    Entity,
    EntityType,
    Relationship,
)

TRACKER_PATTERNS = (
    ("Google Analytics", re.compile(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{6,12})\b")),
    ("Google Tag Manager", re.compile(r"\b(GTM-[A-Z0-9]{5,10})\b")),
    ("Google AdSense", re.compile(r"\b(ca-pub-\d{10,20})\b")),
)


class HTTPMetadataCollector(BaseCollector):
    """Fetches public HTTP headers and extracts pivotable analytics/tracker IDs."""

    name = "http_meta"
    description = "Public HTTP headers, server fingerprints, and analytics ID extraction"
    supported_types = (EntityType.DOMAIN, EntityType.SUBDOMAIN)

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    async def collect(self, target: str, target_type: EntityType) -> CollectorResult:
        result = CollectorResult(collector=self.name, target=target)
        target_id = Entity.make_id(target_type, target)
        url = f"https://{target}"

        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                resp = await client.get(url, headers={"User-Agent": "KALKIN-OSINT/0.1"})
        except httpx.HTTPError as exc:
            result.warnings.append(f"HTTP fetch failed: {exc}")
            return result

        interesting_headers = {
            k.lower(): v
            for k, v in resp.headers.items()
            if k.lower()
            in {"server", "x-powered-by", "strict-transport-security", "content-security-policy"}
        }
        result.entities.append(
            Entity(
                id=target_id,
                type=target_type,
                value=target,
                source=self.name,
                attributes={
                    "http_status": resp.status_code,
                    "final_url": str(resp.url),
                    "headers": interesting_headers,
                },
            )
        )

        body = resp.text[:250_000]
        seen_trackers: set[str] = set()
        for provider, pattern in TRACKER_PATTERNS:
            for match in pattern.findall(body):
                if match in seen_trackers:
                    continue
                seen_trackers.add(match)
                tracker_id = Entity.make_id(EntityType.TRACKER_ID, match)
                result.entities.append(
                    Entity(
                        id=tracker_id,
                        type=EntityType.TRACKER_ID,
                        value=match,
                        source=self.name,
                        attributes={"provider": provider},
                    )
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=tracker_id,
                        relation="embeds_tracker",
                        confidence=Confidence.HIGH,
                        evidence=f"Found {provider} ID in public HTML",
                        collector=self.name,
                    )
                )

        return result
