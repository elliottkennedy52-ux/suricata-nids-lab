# suricata-nids-lab

Rootless Python CLI wrapper and custom Suricata IDS signature pack for inspecting `.pcap` captures, parsing `eve.json` alerts, and exporting MITRE ATT&CK-mapped SIEM triage reports.

## Features

* **Rootless Suricata Execution:** Generates isolated temporary `suricata.yaml` and threshold configurations so Suricata runs cleanly in unprivileged user space without modifying `/etc/suricata`.
* **Custom HTTP/C2 Detection Signatures (`rules/local.rules`):** Detects malicious phishing host headers (`SID 1000001`), suspicious `curl/` dropper User-Agents (`SID 1000002`), and shell script payload URIs (`SID 1000003`).
* **Synthetic PCAP Generator (`--simulate`):** Builds full 3-way TCP handshake + HTTP C2 beacon captures on the fly for repeatable offline detection testing.
* **SIEM-Ready JSON Output (`--json-out`):** Normalizes `eve.json` alerts with MITRE ATT&CK mappings (`T1566.002`, `T1105`, `T1059.004`) ready for ingestion into `ioc-enricher`.

## Quick Start

    python3 nids_triage.py --simulate --json-out /tmp/nids_alerts.json

## Testing & Linting

    pytest -v
    ruff check .
