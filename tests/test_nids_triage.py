from pathlib import Path

from nids_triage import build_sample_pcap, parse_eve_alerts, run_suricata_pcap


def test_parse_eve_alerts(tmp_path: Path):
    eve = tmp_path / "eve.json"
    eve.write_text(
        '{"timestamp":"2026-12-19T01:00:00Z","event_type":"alert","src_ip":"10.0.0.5","dest_ip":"185.220.101.42","dest_port":80,"alert":{"signature_id":1000001,"signature":"SOC-NIDS-001 Malicious Phishing Host Header"},"http":{"hostname":"login-micros0ft-verify.xyz","url":"/stage2.sh","http_user_agent":"curl/8.9.1"}}\n',
        encoding="utf-8",
    )
    alerts = parse_eve_alerts(eve)
    assert len(alerts) == 1
    assert alerts[0]["mitre_technique"] == "T1566.002"
    assert alerts[0]["dest_ip"] == "185.220.101.42"


def test_end_to_end_rootless_suricata_simulation(tmp_path: Path):
    pcap = build_sample_pcap(tmp_path / "test.pcap")
    report = run_suricata_pcap(pcap)
    assert report["alert_count"] == 3
    sids = {a["signature_id"] for a in report["alerts"]}
    assert sids == {1000001, 1000002, 1000003}
