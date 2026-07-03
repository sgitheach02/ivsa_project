from __future__ import annotations

from ivsa.sip_analyzer_ai import _digest_infrastructure, _digest_trunk_kpi

_SNAPSHOT = {
    "metadata": {
        "pcap_filename": "capture.pcapng",
        "total_sip_messages": 4,
        "total_sip_dialogs": 2,
    },
    "topology": {
        "nodes": [
            {
                "ip": "10.10.0.1",
                "role": "IPBX",
                "fingerprint": {"vendor": "Asterisk", "model": None, "firmware": "20.5.2"},
                "mac_address": None,
            },
            {
                "ip": "10.10.0.50",
                "role": "Terminal SIP",
                "fingerprint": {"vendor": "Yealink", "model": "T46S", "firmware": "66.85.0.5"},
                "mac_address": "aa:bb:cc:dd:ee:01",
            },
        ],
        "trunks": [
            {
                "local_endpoint": {"ip": "10.10.0.1", "port": 5060},
                "remote_endpoint": {"ip": "203.0.113.20", "port": 5060},
                "transport": "UDP",
            }
        ],
    },
    "kpi": {
        "invite": {"total_transactions": 1, "successful": 0, "success_rate_percent": 0.0},
        "registration": {"total_transactions": 1, "successful": 1, "success_rate_percent": 100.0},
        "error_codes": [{"status_code": 503, "reason_phrase": "Service Unavailable", "count": 1}],
        "codecs": [{"encoding_name": "PCMA", "occurrences": 1}],
    },
}


def test_digest_infrastructure_lists_devices_with_fingerprint():
    digest = _digest_infrastructure(_SNAPSHOT)

    assert "10.10.0.1" in digest
    assert "Asterisk" in digest
    assert "IPBX" in digest
    assert "Yealink T46S" in digest
    assert "firmware 66.85.0.5" in digest
    assert "aa:bb:cc:dd:ee:01" in digest


def test_digest_infrastructure_handles_missing_nodes():
    digest = _digest_infrastructure({"metadata": {}, "topology": {"nodes": []}})
    assert "Aucun équipement identifié." in digest


def test_digest_trunk_kpi_reports_rates_errors_and_codecs():
    digest = _digest_trunk_kpi(_SNAPSHOT)

    assert "10.10.0.1 <-> 203.0.113.20:5060 (UDP)" in digest
    assert "0/1" in digest and "0.0%" in digest
    assert "1/1" in digest and "100.0%" in digest
    assert "503 Service Unavailable : 1 occurrence(s)" in digest
    assert "PCMA : 1 occurrence(s)" in digest


def test_digest_trunk_kpi_handles_empty_data():
    digest = _digest_trunk_kpi({"topology": {"trunks": []}, "kpi": {}})
    assert "Aucun lien de Trunk identifié." in digest
    assert "Aucun code d'erreur observé." in digest
    assert "Aucun codec négocié observé." in digest
