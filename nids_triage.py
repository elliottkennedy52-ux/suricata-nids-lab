#!/usr/bin/env python3
"""Rootless Suricata PCAP NIDS Runner & eve.json Alert Triage CLI."""

import argparse
import json
import shutil
import struct
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_RULES = Path(__file__).resolve().parent / "rules" / "local.rules"

MITRE_MAP = {
    1000001: ("T1566.002", "HIGH"),
    1000002: ("T1105", "HIGH"),
    1000003: ("T1059.004", "CRITICAL"),
}


def build_sample_pcap(
    pcap_path: Path,
    src_ip: str = "10.24.18.45",
    dst_ip: str = "185.220.101.42",
    host: str = "login-micros0ft-verify.xyz",
    uri: str = "/stage2.sh",
    user_agent: str = "curl/8.9.1",
) -> Path:
    def pkt(sip: str, dip: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
        ip2b = lambda ip: bytes(map(int, ip.split(".")))
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1234, 0, 64, 6, 0, ip2b(sip), ip2b(dip))
        eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
        frame = eth + ip + tcp
        return struct.pack("<IIII", int(time.time()), 0, len(frame), len(frame)) + frame

    sp, dp = 51422, 80
    http_req = (
        f"GET {uri} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {user_agent}\r\n"
        f"Accept: */*\r\n\r\n"
    ).encode("ascii")
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    stream = (
        pkt(src_ip, dst_ip, sp, dp, 1000, 0, 0x02)
        + pkt(dst_ip, src_ip, dp, sp, 2000, 1001, 0x12)
        + pkt(src_ip, dst_ip, sp, dp, 1001, 2001, 0x10)
        + pkt(src_ip, dst_ip, sp, dp, 1001, 2001, 0x18, http_req)
    )
    pcap_path.write_bytes(ghdr + stream)
    return pcap_path


def write_user_suricata_yaml(work_dir: Path) -> Path:
    for cfg in ("classification.config", "reference.config", "threshold.config"):
        (work_dir / cfg).touch()
    yaml_path = work_dir / "suricata.yaml"
    yaml_path.write_text(
        f"%YAML 1.1\n---\n"
        f"classification-file: {work_dir / 'classification.config'}\n"
        f"reference-config-file: {work_dir / 'reference.config'}\n"
        f"threshold-file: {work_dir / 'threshold.config'}\n"
        f"outputs:\n"
        f"  - eve-log:\n"
        f"      enabled: yes\n"
        f"      filetype: regular\n"
        f"      filename: eve.json\n"
        f"      types:\n"
        f"        - alert\n"
        f"        - http\n"
        f"app-layer:\n"
        f"  protocols:\n"
        f"    http:\n"
        f"      enabled: yes\n",
        encoding="utf-8",
    )
    return yaml_path


def parse_eve_alerts(eve_path: Path) -> list[dict]:
    if not eve_path.is_file():
        return []
    alerts = []
    for line in eve_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("event_type") != "alert":
            continue
        alert_obj = rec.get("alert", {})
        sid = alert_obj.get("signature_id", 0)
        tech, sev = MITRE_MAP.get(sid, ("T1071.001", "MEDIUM"))
        http_obj = rec.get("http", {})
        alerts.append(
            {
                "timestamp": rec.get("timestamp"),
                "signature_id": sid,
                "signature": alert_obj.get("signature"),
                "mitre_technique": tech,
                "severity": sev,
                "src_ip": rec.get("src_ip"),
                "dest_ip": rec.get("dest_ip"),
                "dest_port": rec.get("dest_port"),
                "http_host": http_obj.get("hostname"),
                "http_uri": http_obj.get("url"),
                "http_user_agent": http_obj.get("http_user_agent"),
            }
        )
    return alerts


def run_suricata_pcap(pcap_path: Path, rules_path: Path = DEFAULT_RULES) -> dict:
    if shutil.which("suricata") is None:
        raise RuntimeError("suricata binary not found in PATH")
    with tempfile.TemporaryDirectory(prefix="suricata_lab_") as tmp:
        work_dir = Path(tmp)
        log_dir = work_dir / "logs"
        log_dir.mkdir()
        cfg = write_user_suricata_yaml(work_dir)
        subprocess.run(
            ["suricata", "-c", str(cfg), "-r", str(pcap_path), "-S", str(rules_path), "-l", str(log_dir), "-k", "none"],
            capture_output=True,
            text=True,
            check=False,
        )
        alerts = parse_eve_alerts(log_dir / "eve.json")
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "pcap_file": str(pcap_path),
        "alert_count": len(alerts),
        "alerts": alerts,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Rootless Suricata PCAP NIDS Runner & eve.json Alert Triage CLI")
    parser.add_argument("--pcap", help="Path to existing .pcap capture file")
    parser.add_argument("--simulate", action="store_true", help="Generate and scan a synthetic C2/phishing HTTP PCAP")
    parser.add_argument("--rules", default=str(DEFAULT_RULES), help="Path to custom Suricata .rules file")
    parser.add_argument("--json-out", help="Write normalized SIEM-ready JSON alerts to file")
    args = parser.parse_args()

    if not args.pcap and not args.simulate:
        parser.error("Provide --pcap <file> or --simulate")

    with tempfile.TemporaryDirectory(prefix="pcap_gen_") as tmp:
        pcap_target = Path(tmp) / "simulated_c2.pcap" if args.simulate else Path(args.pcap)
        if args.simulate:
            build_sample_pcap(pcap_target)
        report = run_suricata_pcap(pcap_target, Path(args.rules))

    output = json.dumps(report, indent=2)
    print(output)
    if args.json_out:
        Path(args.json_out).write_text(output, encoding="utf-8")


if __name__ == "__main__":
    main()
