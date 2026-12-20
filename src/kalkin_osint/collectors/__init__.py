"""Registry of built-in OSINT collectors."""

from kalkin_osint.collectors.base import BaseCollector
from kalkin_osint.collectors.ct_collector import CertTransparencyCollector
from kalkin_osint.collectors.dns_collector import DNSCollector
from kalkin_osint.collectors.http_collector import HTTPMetadataCollector
from kalkin_osint.collectors.rdap_collector import RDAPCollector


def get_default_collectors() -> list[BaseCollector]:
    """Return instances of all default OSINT collectors."""
    return [
        DNSCollector(),
        RDAPCollector(),
        CertTransparencyCollector(),
        HTTPMetadataCollector(),
    ]


__all__ = [
    "BaseCollector",
    "CertTransparencyCollector",
    "DNSCollector",
    "HTTPMetadataCollector",
    "RDAPCollector",
    "get_default_collectors",
]
