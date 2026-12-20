# KALKIN OSINT

**High-Speed Async OSINT Correlation & Threat Infrastructure Graph Engine**

Built by [**KALKIN**](https://github.com/kalkin-sec) for civic cyber defense, threat intelligence, and rapid infrastructure reconnaissance.

Instead of dumping disconnected terminal output, **KALKIN OSINT** runs pluggable collectors **concurrently**, normalizes every artifact into a **Knowledge Graph**, and surfaces high-signal correlations—helping defenders connect the dots faster and more accurately.

---

## Architecture

```mermaid
flowchart LR
    T["Target (Domain / IP)"] --> E["Async ReconEngine"]
    E --> C1["DNS Collector"]
    E --> C2["RDAP Collector"]
    E --> C3["Cert Transparency (crt.sh)"]
    E --> C4["HTTP Metadata & Trackers"]
    C1 & C2 & C3 & C4 --> G["IntelGraph (NetworkX)"]
    G --> COR["Correlation Engine"]
    COR --> OUT["Terminal / JSON / Markdown / HTML Graph"]
```

---

## Features (v0.1.0)
- **Async Parallel Execution:** Runs DNS, RDAP, Certificate Transparency (`crt.sh`), and HTTP metadata collectors simultaneously.
- **Knowledge Graph Deduplication:** Normalizes domains, subdomains, IPs, nameservers, mail servers, registrars, emails, TXT tokens, and analytics IDs into a unified directed graph.
- **Automated Dot-Connecting:** Detects shared IP infrastructure, expanded subdomain surfaces, and pivotable verification/tracker IDs.
- **Multi-Format Exports:** Rich terminal summary, structured JSON, Markdown Intelligence Briefs, and standalone interactive HTML graphs.
- **Pluggable Collector Interface:** Add new OSINT sources in minutes by subclassing `BaseCollector`.

---

## Quickstart

```bash
# 1. Clone and install
git clone https://github.com/kalkin-sec/kalkin-osint.git
cd kalkin-osint
pip install -e ".[dev]"

# 2. List available collectors
kalkin-osint plugins

# 3. Run a scan and export reports
kalkin-osint scan example.com --md report.md --json report.json --html graph.html
```

---

## Lawful & Ethical Use
KALKIN OSINT is strictly designed for **defensive threat intelligence, authorized security research, and analysis of publicly available open-source internet data**. Do not use this tool for unauthorized access, harassment, or unlawful surveillance.

---

## Roadmap
- [ ] **ASN / BGP & Passive DNS Collectors** (Team Cymru / BGPView / OTX)
- [ ] **AI Analyst Layer** (LLM-powered entity triage, noise filtering, and automated threat briefs)
- [ ] **STIX 2.1 Export** for direct SOC / SIEM / OpenCTI ingestion
- [ ] **Public Handle & Code Pivot Collectors** (GitHub / public threat feeds)
