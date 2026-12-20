"""Async Certificate Transparency collector using public crt.sh logs."""

from __future__ import annotations

import httpx

from kalkin_osint.collectors.base import BaseCollector
from kalkin_osint.models import (
    CollectorResult,
    Confidence,
    Entity,
    EntityType,
    Relationship,
)


class CertTransparencyCollector(BaseCollector):
    """Discovers subdomains and SANs from public Certificate Transparency logs."""

    name = "crtsh"
    description = "Certificate Transparency (crt.sh) subdomain & SAN discovery"
    supported_types = (EntityType.DOMAIN,)

    def __init__(self, timeout: float = 15.0, max_subdomains: int = 100) -> None:
        self.timeout = timeout
        self.max_subdomains = max_subdomains

    async def collect(self, target: str, target_type: EntityType) -> CollectorResult:
        result = CollectorResult(collector=self.name, target=target)
        target_id = Entity.make_id(target_type, target)
        url = f"https://crt.sh/?q=%25.{target}&output=json"

        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                resp = await client.get(url)
                if resp.status_code != 200:
                    result.warnings.append(f"crt.sh returned HTTP {resp.status_code}")
                    return result
                records = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            result.warnings.append(f"crt.sh query failed: {exc}")
            return result

        seen_subs: set[str] = set()
        for rec in records:
            name_value = rec.get("name_value", "")
            for line in str(name_value).splitlines():
                host = line.strip().lower().lstrip("*.")
                if not host or host == target.lower() or not host.endswith(f".{target.lower()}"):
                    continue
                if host in seen_subs:
                    continue
                seen_subs.add(host)

                sub_id = Entity.make_id(EntityType.SUBDOMAIN, host)
                result.entities.append(
                    Entity(
                        id=sub_id,
                        type=EntityType.SUBDOMAIN,
                        value=host,
                        source=self.name,
                        attributes={"issuer": rec.get("issuer_name", "")},
                    )
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=sub_id,
                        relation="has_subdomain",
                        confidence=Confidence.HIGH,
                        evidence="Certificate Transparency log (crt.sh)",
                        collector=self.name,
                    )
                )
                if len(seen_subs) >= self.max_subdomains:
                    return result

        return result
