from __future__ import annotations

from datetime import datetime, timezone

from ivsa.core.kpi import build_kpi_report
from ivsa.core.models import (
    NetworkEndpoint,
    SdpCodec,
    SdpMediaDescription,
    SipDialog,
    SipMessage,
    Transport,
)


def _endpoint(ip: str, port: int = 5060) -> NetworkEndpoint:
    return NetworkEndpoint(ip=ip, port=port)


def _message(**overrides) -> SipMessage:
    defaults = dict(
        frame_number=1,
        timestamp=datetime.now(timezone.utc),
        transport=Transport.UDP,
        source=_endpoint("10.10.0.1"),
        destination=_endpoint("203.0.113.20"),
        is_request=True,
        call_id="call-1",
    )
    defaults.update(overrides)
    return SipMessage(**defaults)


def test_build_kpi_report_computes_invite_and_register_success_rates():
    dialogs = [
        SipDialog(
            call_id="call-ok",
            messages=[
                _message(frame_number=1, call_id="call-ok", method="INVITE", cseq_number=1),
                _message(
                    frame_number=2,
                    call_id="call-ok",
                    is_request=False,
                    status_code=200,
                    cseq_number=1,
                    cseq_method="INVITE",
                ),
            ],
        ),
        SipDialog(
            call_id="call-fail",
            messages=[
                _message(frame_number=3, call_id="call-fail", method="INVITE", cseq_number=1),
                _message(
                    frame_number=4,
                    call_id="call-fail",
                    is_request=False,
                    status_code=503,
                    reason_phrase="Service Unavailable",
                    cseq_number=1,
                    cseq_method="INVITE",
                ),
            ],
        ),
        SipDialog(
            call_id="reg-ok",
            messages=[
                _message(frame_number=5, call_id="reg-ok", method="REGISTER", cseq_number=1),
                _message(
                    frame_number=6,
                    call_id="reg-ok",
                    is_request=False,
                    status_code=200,
                    cseq_number=1,
                    cseq_method="REGISTER",
                ),
            ],
        ),
        SipDialog(
            call_id="reg-fail",
            messages=[
                _message(frame_number=7, call_id="reg-fail", method="REGISTER", cseq_number=1),
                _message(
                    frame_number=8,
                    call_id="reg-fail",
                    is_request=False,
                    status_code=401,
                    reason_phrase="Unauthorized",
                    cseq_number=1,
                    cseq_method="REGISTER",
                ),
            ],
        ),
    ]
    all_messages = [m for dialog in dialogs for m in dialog.messages]

    report = build_kpi_report(dialogs, all_messages)

    assert report.invite.total_transactions == 2
    assert report.invite.successful == 1
    assert report.invite.success_rate_percent == 50.0

    assert report.registration.total_transactions == 2
    assert report.registration.successful == 1
    assert report.registration.success_rate_percent == 50.0

    error_codes = {(e.status_code, e.count) for e in report.error_codes}
    assert (503, 1) in error_codes
    assert (401, 1) in error_codes


def test_build_kpi_report_counts_negotiated_codecs():
    invite = _message(
        frame_number=1,
        call_id="call-codec",
        method="INVITE",
        sdp_media=[
            SdpMediaDescription(
                media_type="audio",
                port=40000,
                protocol="RTP/AVP",
                codecs=[
                    SdpCodec(payload_type=8, encoding_name="PCMA"),
                    SdpCodec(payload_type=18, encoding_name="G729"),
                ],
            )
        ],
    )
    dialog = SipDialog(call_id="call-codec", messages=[invite])

    report = build_kpi_report([dialog], [invite])

    codec_names = {c.encoding_name: c.occurrences for c in report.codecs}
    assert codec_names == {"PCMA": 1, "G729": 1}
