"""Tests du moteur de campagne d'interopérabilité (`ivsa.core.campaign`).

Les scénarios reproduisent, sur messages SIP synthétiques (sans TShark), les
écarts documentés dans les rapports de tests d'interopérabilité de référence :
en-tête interdit sur transfert, appel masqué sans P-Asserted-Identity, ordre
de codecs non conforme, périodicité OPTIONS, appel d'urgence sans NDI...
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ivsa.core.campaign import (
    CampaignEnvironment,
    CampaignVerdict,
    CaseStatus,
    TestPlan,
    run_campaign,
)
from ivsa.core.exceptions import ConfigError
from ivsa.core.guide_builder import build_markdown_guide
from ivsa.core.interop_reporter import build_docx_report, build_markdown_report
from ivsa.core.models import (
    NetworkEndpoint,
    SdpCodec,
    SdpMediaDescription,
    SipDialog,
    SipMessage,
    Transport,
)

_NOW = datetime(2026, 7, 1, 12, 0, 0, tzinfo=timezone.utc)
_IPBX = NetworkEndpoint(ip="172.30.105.1", port=5060)
_SBC = NetworkEndpoint(ip="203.0.113.10", port=5060)


def _message(frame: int, **overrides) -> SipMessage:
    defaults = dict(
        frame_number=frame,
        timestamp=_NOW + timedelta(seconds=frame),
        transport=Transport.UDP,
        source=_IPBX,
        destination=_SBC,
        is_request=True,
        method="INVITE",
        call_id=f"call-{frame}",
    )
    defaults.update(overrides)
    return SipMessage(**defaults)


def _dialogs(messages: list[SipMessage]) -> list[SipDialog]:
    grouped: dict[str, list[SipMessage]] = {}
    for message in messages:
        grouped.setdefault(message.call_id, []).append(message)
    return [SipDialog(call_id=call_id, messages=msgs) for call_id, msgs in grouped.items()]


def _audio_media(*names: str) -> SdpMediaDescription:
    return SdpMediaDescription(
        media_type="audio",
        port=10000,
        protocol="RTP/AVP",
        codecs=[SdpCodec(encoding_name=name) for name in names],
    )


def _run(messages: list[SipMessage], **kwargs):
    return run_campaign(messages=messages, dialogs=_dialogs(messages), **kwargs)


def _case(report, case_id: str):
    for category in report.categories:
        for case in category.cases:
            if case.case_id == case_id:
                return case
    raise AssertionError(f"Cas {case_id} absent du rapport")


# ---------------------------------------------------------------- Plan YAML


def test_default_plan_loads_with_all_categories():
    plan = TestPlan.from_yaml()
    category_ids = {category.id for category in plan.categories}
    assert {"BC", "RT", "IF", "FX", "SO", "RC", "EU", "RG"} <= category_ids
    assert plan.trunk_profile.codec_order


def test_plan_missing_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError):
        TestPlan.from_yaml(tmp_path / "absent.yaml")


def test_profile_override_merges_nested_keys():
    plan = TestPlan.from_yaml()
    updated = plan.with_profile_overrides(
        {"codec_order": ["PCMA"], "options_keepalive": {"period_seconds": 30}}
    )
    assert updated.trunk_profile.codec_order == ["PCMA"]
    assert updated.trunk_profile.options_keepalive.period_seconds == 30
    # La tolérance d'origine est conservée par la fusion.
    assert updated.trunk_profile.options_keepalive.tolerance_seconds == plan.trunk_profile.options_keepalive.tolerance_seconds


def test_profile_override_unknown_key_raises():
    plan = TestPlan.from_yaml()
    with pytest.raises(ConfigError):
        plan.with_profile_overrides({"inconnu": True})


# ------------------------------------------------------------- Appel de base


def test_invite_established_ok():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE"),
        _message(2, call_id="c1", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=1, cseq_method="INVITE"),
    ]
    report = _run(messages)
    assert _case(report, "BC-01").status == CaseStatus.OK


def test_invite_rejected_is_nok_and_blocking():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE"),
        _message(2, call_id="c1", is_request=False, method=None, status_code=503,
                 reason_phrase="Service Unavailable", cseq_number=1, cseq_method="INVITE"),
    ]
    report = _run(messages)
    case = _case(report, "BC-01")
    assert case.status == CaseStatus.NOK
    assert case.blocking is True
    assert report.verdict == CampaignVerdict.NON_VALIDE


def test_empty_capture_is_non_evaluable():
    report = _run([])
    assert report.verdict == CampaignVerdict.NON_EVALUABLE
    assert _case(report, "BC-01").status == CaseStatus.NON_TESTE


def test_codec_order_violation_detected():
    media = _audio_media("PCMA", "G729")  # ordre inversé par rapport au profil G729,PCMA
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE", sdp_media=[media]),
        _message(2, call_id="c1", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=1, cseq_method="INVITE"),
    ]
    report = _run(messages)
    case = _case(report, "BC-03")
    assert case.status == CaseStatus.NOK
    assert "ordre" in case.summary.lower()


def test_dtmf_missing_telephone_event_is_nok_for_rfc4733_profile():
    media = _audio_media("G729", "PCMA")
    messages = [_message(1, call_id="c1", cseq_number=1, cseq_method="INVITE", sdp_media=[media])]
    report = _run(messages)
    assert _case(report, "BC-04").status == CaseStatus.NOK


def test_allow_whitelist_flags_forbidden_methods():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE",
                 allow_methods=["INVITE", "ACK", "BYE", "MESSAGE", "PUBLISH"]),
    ]
    report = _run(messages)
    case = _case(report, "BC-05")
    assert case.status == CaseStatus.NOK
    assert any("MESSAGE" in item for item in case.evidence)


# -------------------------------------------------------- Renvoi et transfert


def test_referred_by_header_is_nok_with_rfc1918_leak():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE"),
        _message(2, call_id="c1", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=1, cseq_method="INVITE"),
        _message(3, call_id="c1", cseq_number=2, cseq_method="INVITE", to_tag="t1",
                 referred_by="sip:8003@172.30.105.1"),
        _message(4, call_id="c1", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=2, cseq_method="INVITE"),
    ]
    report = _run(messages)
    case = _case(report, "RT-03")
    assert case.status == CaseStatus.NOK
    assert any("RFC 1918" in item for item in case.evidence)
    # Non bloquant : la campagne reste VALIDE AVEC RESERVES (pas de NOK bloquant).
    assert report.verdict == CampaignVerdict.VALIDE_AVEC_RESERVES


def test_reinvite_observed_marks_forward_ok():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE"),
        _message(2, call_id="c1", cseq_number=2, cseq_method="INVITE", to_tag="t1"),
    ]
    report = _run(messages)
    assert _case(report, "RT-01").status == CaseStatus.OK


# ------------------------------------------------------- Interaction Features


def test_clir_with_privacy_and_pai_is_ok():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE",
                 from_uri="sip:anonymous@anonymous.invalid", privacy="id",
                 p_asserted_identity="<sip:0100000001@example.invalid>"),
    ]
    report = _run(messages)
    assert _case(report, "IF-01").status == CaseStatus.OK
    assert _case(report, "IF-02").status == CaseStatus.OK


def test_clir_without_pai_is_blocking_nok():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE",
                 from_uri="sip:anonymous@anonymous.invalid", privacy="id"),
    ]
    report = _run(messages)
    case = _case(report, "IF-02")
    assert case.status == CaseStatus.NOK
    assert report.verdict == CampaignVerdict.NON_VALIDE


def test_no_clir_calls_makes_if_category_non_testee():
    messages = [_message(1, call_id="c1", cseq_number=1, cseq_method="INVITE")]
    report = _run(messages)
    assert _case(report, "IF-01").status == CaseStatus.NON_TESTE


# ----------------------------------------------------------------------- Fax


def test_t38_negotiation_is_nok_on_g711a_profile():
    t38_media = SdpMediaDescription(
        media_type="image", port=14000, protocol="udptl", codecs=[SdpCodec(encoding_name="T38")]
    )
    messages = [_message(1, call_id="c1", cseq_number=1, cseq_method="INVITE", sdp_media=[t38_media])]
    report = _run(messages)
    assert _case(report, "FX-01").status == CaseStatus.NOK


def test_t38_negotiation_is_ok_when_profile_allows_it():
    t38_media = SdpMediaDescription(
        media_type="image", port=14000, protocol="udptl", codecs=[SdpCodec(encoding_name="T38")]
    )
    messages = [_message(1, call_id="c1", cseq_number=1, cseq_method="INVITE", sdp_media=[t38_media])]
    report = _run(messages, profile_overrides={"fax_transport": "t38"})
    assert _case(report, "FX-01").status == CaseStatus.OK


# --------------------------------------------------------------- SIP OPTIONS


def test_options_keepalive_within_period_is_ok():
    messages = [
        _message(10 + i, call_id=f"opt-{i}", method="OPTIONS", cseq_number=1,
                 cseq_method="OPTIONS", timestamp=_NOW + timedelta(seconds=60 * i))
        for i in range(3)
    ] + [
        _message(20 + i, call_id=f"opt-{i}", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=1, cseq_method="OPTIONS")
        for i in range(3)
    ]
    report = _run(messages)
    assert _case(report, "SO-01").status == CaseStatus.OK
    assert _case(report, "SO-02").status == CaseStatus.OK


def test_options_keepalive_out_of_period_is_nok():
    messages = [
        _message(10 + i, call_id=f"opt-{i}", method="OPTIONS", cseq_number=1,
                 cseq_method="OPTIONS", timestamp=_NOW + timedelta(seconds=20 * i))
        for i in range(3)
    ]
    report = _run(messages)
    assert _case(report, "SO-01").status == CaseStatus.NOK
    assert _case(report, "SO-02").status == CaseStatus.NOK  # aucun 200 OK observé


# ----------------------------------------------------------- Appel d'urgence


def test_emergency_call_with_pai_is_ok():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE",
                 from_uri="sip:0100000001@example.invalid",
                 to_uri="sip:112@example.invalid",
                 p_asserted_identity="<sip:0100000001@example.invalid>"),
    ]
    report = _run(messages)
    assert _case(report, "EU-01").status == CaseStatus.OK


def test_emergency_call_without_pai_is_blocking_nok():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE",
                 from_uri="sip:0100000001@example.invalid",
                 to_uri="sip:18@example.invalid"),
    ]
    report = _run(messages)
    case = _case(report, "EU-01")
    assert case.status == CaseStatus.NOK
    assert report.verdict == CampaignVerdict.NON_VALIDE


# -------------------------------------------------------------- Enregistrement


def test_register_required_but_absent_is_nok():
    messages = [_message(1, call_id="c1", cseq_number=1, cseq_method="INVITE")]
    report = _run(messages, profile_overrides={"registration": "required"})
    assert _case(report, "RG-01").status == CaseStatus.NOK


def test_register_success_is_ok():
    messages = [
        _message(1, call_id="r1", method="REGISTER", cseq_number=1, cseq_method="REGISTER"),
        _message(2, call_id="r1", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=1, cseq_method="REGISTER"),
    ]
    report = _run(messages)
    assert _case(report, "RG-01").status == CaseStatus.OK


# ------------------------------------------------------------------ Livrables


def _sample_report():
    messages = [
        _message(1, call_id="c1", cseq_number=1, cseq_method="INVITE",
                 sdp_media=[_audio_media("G729", "PCMA", "telephone-event")]),
        _message(2, call_id="c1", is_request=False, method=None, status_code=200,
                 reason_phrase="OK", cseq_number=1, cseq_method="INVITE"),
        _message(3, call_id="c1", cseq_number=2, cseq_method="INVITE", to_tag="t1",
                 referred_by="sip:8003@10.0.0.1"),
    ]
    environment = CampaignEnvironment(
        organization="Organisation Démo", operator="Opérateur X",
        ipbx_vendor="IPBX Y", ipbx_version="1.0",
    )
    return _run(messages, environment=environment, pcap_filenames=["demo.pcapng"])


def test_markdown_report_follows_reference_structure():
    markdown = build_markdown_report(_sample_report())
    for expected in (
        "## 1. Introduction",
        "## 2. Environnement de test",
        "Caractéristiques du trunk SIP",
        "## 3. Tests d'interopérabilité",
        "#### Scénario de test",
        "#### Problèmes rencontrés",
        "#### Analyse et recommandation",
        "## 4. Conclusion",
        "PRODUIT TESTÉ",
        "## 5. Références",
        "RFC 3261",
    ):
        assert expected in markdown
    assert "Opérateur X" in markdown
    assert "IPBX Y" in markdown


def test_docx_report_is_generated(tmp_path):
    output = tmp_path / "rapport_interop.docx"
    build_docx_report(_sample_report(), output)
    assert output.is_file()
    assert output.stat().st_size > 0


def test_configuration_guide_is_generic_and_complete():
    report = _sample_report()
    guide = build_markdown_guide(report.environment, report.trunk_profile, campaign=report)
    for expected in (
        "Guide de configuration",
        "NAT — Port Forward",
        "Paramètres à fournir à l'intégrateur",
        "Configuration du trunk SIP",
        "P-Asserted-Identity",
        "Opérateur X",
    ):
        assert expected in guide
