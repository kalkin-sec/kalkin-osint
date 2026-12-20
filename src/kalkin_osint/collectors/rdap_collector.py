"""Async RDAP collector for domain and IP registration intelligence."""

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


class RDAPCollector(BaseCollector):
    """Queries public RDAP (Registration Data Access Protocol) over HTTPS."""

    name = "rdap"
    description = "Public RDAP registration, registrar, and abuse contact lookup"
    supported_types = (EntityType.DOMAIN, EntityType.IP)

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    async def collect(self, target: str, target_type: EntityType) -> CollectorResult:
        result = CollectorResult(collector=self.name, target=target)
        endpoint = (
            f"https://rdap.org/domain/{target}"
            if target_type == EntityType.DOMAIN
            else f"https://rdap.org/ip/{target}"
        )
        target_id = Entity.make_id(target_type, target)

        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True) as client:
                resp = await client.get(endpoint, headers={"Accept": "application/rdap+json"})
                if resp.status_code != 200:
                    result.warnings.append(f"RDAP returned HTTP {resp.status_code}")
                    return result
                data = resp.json()
        except httpx.HTTPError as exc:
            result.warnings.append(f"RDAP request failed: {exc}")
            return result

        # Extract events (registration, expiration, last changed)
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        result.entities.append(
            Entity(
                id=target_id,
                type=target_type,
                value=target,
                source=self.name,
                attributes={
                    "rdap_status": data.get("status", []),
                    "rdap_events": events,
                },
            )
        )

        # Extract registrar / organization entities and emails
        for ent in data.get("entities", []):
            roles = ent.get("roles", [])
            vcard = ent.get("vcardArray", [])
            fn_name = _extract_vcard_field(vcard, "fn")
            email = _extract_vcard_field(vcard, "email")

            if "registrar" in roles and fn_name:
                reg_id = Entity.make_id(EntityType.REGISTRAR, fn_name)
                result.entities.append(
                    Entity(id=reg_id, type=EntityType.REGISTRAR, value=fn_name, source=self.name)
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=reg_id,
                        relation="registered_with",
                        confidence=Confidence.HIGH,
                        evidence="RDAP registrar",
                        collector=self.name,
                    )
                )
            elif fn_name:
                org_id = Entity.make_id(EntityType.ORGANIZATION, fn_name)
                result.entities.append(
                    Entity(
                        id=org_id,
                        type=EntityType.ORGANIZATION,
                        value=fn_name,
                        source=self.name,
                        attributes={"roles": roles},
                    )
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=org_id,
                        relation="associated_org",
                        confidence=Confidence.MEDIUM,
                        evidence=f"RDAP roles: {', '.join(roles)}",
                        collector=self.name,
                    )
                )

            if email:
                email_id = Entity.make_id(EntityType.EMAIL, email)
                result.entities.append(
                    Entity(id=email_id, type=EntityType.EMAIL, value=email, source=self.name)
                )
                result.relationships.append(
                    Relationship(
                        source_id=target_id,
                        target_id=email_id,
                        relation="has_contact_email",
                        confidence=Confidence.MEDIUM,
                        evidence="RDAP vCard",
                        collector=self.name,
                    )
                )

        return result


def _extract_vcard_field(vcard: list, field_name: str) -> str | None:
    """Safely extract a field value from an RDAP jCard/vCard array."""
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == field_name:
            val = item[3]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None
