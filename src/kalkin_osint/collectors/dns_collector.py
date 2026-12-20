"""Async DNS-over-HTTPS (DoH) collector for A, AAAA, MX, NS, and TXT intelligence."""

from __future__ import annotations

import asyncio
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

VERIFICATION_PREFIXES = (
    "google-site-verification=",
    "facebook-domain-verification=",
    "ms=",
    "atlassian-domain-verification=",
    "apple-domain-verification=",
    "docusign=",
    "stripe-verification=",
    "v=spf1",
)

DOH_ENDPOINT = "https://dns.google/resolve"


class DNSCollector(BaseCollector):
    """Queries public DNS records over DoH and extracts infrastructure & verification tokens."""

    name = "dns"
    description = "Async DNS records (A, AAAA, NS, MX, TXT) via DoH and verification tokens"
    supported_types = (EntityType.DOMAIN, EntityType.SUBDOMAIN)

    def __init__(self, timeout: float = 8.0) -> None:
        self.timeout = timeout

    async def _query(
        self, client: httpx.AsyncClient, target: str, rtype: str
    ) -> list[dict]:
        try:
            resp = await client.get(
                DOH_ENDPOINT,
                params={"name": target, "type": rtype},
                headers={"Accept": "application/dns-json"},
            )
            if resp.status_code != 200:
                return []
            return resp.json().get("Answer", []) or []
        except (httpx.HTTPError, ValueError):
            return []

    async def collect(self, target: str, target_type: EntityType) -> CollectorResult:
        result = CollectorResult(collector=self.name, target=target)
        target_id = Entity.make_id(target_type, target)
        result.entities.append(
            Entity(id=target_id, type=target_type, value=target, source=self.name)
        )

        record_types = ("A", "AAAA", "NS", "MX", "TXT")
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            responses = await asyncio.gather(
                *[self._query(client, target, rt) for rt in record_types]
            )

        answers_by_type = dict(zip(record_types, responses))

        for rtype in ("A", "AAAA"):
            for ans in answers_by_type[rtype]:
                ip_val = str(ans.get("data", "")).strip()
                if not ip_val:
                    continue
                ip_id = Entity.make_id(EntityType.IP, ip_val)
                result.entities.append(
                    Entity(
                        id=ip_id,
                        type=EntityType.IP,
                        value=ip_val,
                        source=self.name,
                        attributes={"record_type": rtype},
                    )
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=ip_id,
                        relation="resolves_to",
                        confidence=Confidence.HIGH,
                        evidence=f"DNS {rtype} record",
                        collector=self.name,
                    )
                )

        for ans in answers_by_type["NS"]:
            ns_val = str(ans.get("data", "")).rstrip(".").lower()
            if not ns_val:
                continue
            ns_id = Entity.make_id(EntityType.NAMESERVER, ns_val)
            result.entities.append(
                Entity(id=ns_id, type=EntityType.NAMESERVER, value=ns_val, source=self.name)
            )
            result.relationships.append(
                Relationship(
                    source_id=target_id,
                    target_id=ns_id,
                    relation="uses_nameserver",
                    confidence=Confidence.HIGH,
                    evidence="DNS NS record",
                    collector=self.name,
                )
            )

        for ans in answers_by_type["MX"]:
            raw_mx = str(ans.get("data", "")).strip()
            parts = raw_mx.split()
            mx_val = (parts[-1] if parts else raw_mx).rstrip(".").lower()
            if not mx_val:
                continue
            mx_id = Entity.make_id(EntityType.MAIL_SERVER, mx_val)
            result.entities.append(
                Entity(id=mx_id, type=EntityType.MAIL_SERVER, value=mx_val, source=self.name)
            )
            result.relationships.append(
                Relationship(
                    source_id=target_id,
                    target_id=mx_id,
                    relation="uses_mail_server",
                    confidence=Confidence.HIGH,
                    evidence=f"DNS MX ({raw_mx})",
                    collector=self.name,
                )
            )

        for ans in answers_by_type["TXT"]:
            txt_val = str(ans.get("data", "")).strip().strip('"')
            if not txt_val:
                continue
            if any(txt_val.lower().startswith(p) for p in VERIFICATION_PREFIXES):
                tok_id = Entity.make_id(EntityType.TXT_TOKEN, txt_val)
                result.entities.append(
                    Entity(id=tok_id, type=EntityType.TXT_TOKEN, value=txt_val, source=self.name)
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=tok_id,
                        relation="has_txt_token",
                        confidence=Confidence.HIGH,
                        evidence="DNS TXT record",
                        collector=self.name,
                    )
                )
            for included in re.findall(r"include:([a-zA-Z0-9.-]+)", txt_val):
                inc_id = Entity.make_id(EntityType.DOMAIN, included)
                result.entities.append(
                    Entity(
                        id=inc_id,
                        type=EntityType.DOMAIN,
                        value=included.lower(),
                        source=self.name,
                    )
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=inc_id,
                        relation="spf_includes",
                        confidence=Confidence.HIGH,
                        evidence="DNS SPF TXT record",
                        collector=self.name,
                    )
                )

        return result
