"""Indicateurs clés (KPI) d'un Trunk SIP.

Calcule, à partir des dialogues et messages déjà extraits par `core.parser` :
le taux de succès des transactions INVITE et REGISTER, la volumétrie des
codes de réponse d'erreur (4xx/5xx/6xx), et les codecs négociés dans les
corps SDP observés.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from ivsa.core.models import SipDialog, SipMessage


class MethodStats(BaseModel):
    method: str
    total_transactions: int
    successful: int
    failed: int
    success_rate_percent: float


class ErrorCodeCount(BaseModel):
    status_code: int
    reason_phrase: str | None = None
    count: int


class CodecStats(BaseModel):
    encoding_name: str
    occurrences: int


class KpiReport(BaseModel):
    invite: MethodStats
    registration: MethodStats
    error_codes: list[ErrorCodeCount] = Field(default_factory=list)
    codecs: list[CodecStats] = Field(default_factory=list)


def _method_stats(dialogs: list[SipDialog], method: str) -> MethodStats:
    total = 0
    successful = 0
    for dialog in dialogs:
        cseq_numbers = {
            m.cseq_number
            for m in dialog.messages
            if m.is_request and m.method == method and m.cseq_number is not None
        }
        for cseq_number in cseq_numbers:
            total += 1
            has_final_success = any(
                not m.is_request
                and m.cseq_number == cseq_number
                and m.cseq_method == method
                and m.status_code is not None
                and 200 <= m.status_code < 300
                for m in dialog.messages
            )
            if has_final_success:
                successful += 1

    failed = total - successful
    rate = round((successful / total) * 100, 2) if total else 0.0
    return MethodStats(
        method=method,
        total_transactions=total,
        successful=successful,
        failed=failed,
        success_rate_percent=rate,
    )


def _error_code_counts(messages: list[SipMessage]) -> list[ErrorCodeCount]:
    counts: dict[tuple[int, str], int] = {}
    for message in messages:
        if message.is_request or message.status_code is None or message.status_code < 300:
            continue
        key = (message.status_code, message.reason_phrase or "")
        counts[key] = counts.get(key, 0) + 1

    return sorted(
        (
            ErrorCodeCount(status_code=code, reason_phrase=reason or None, count=count)
            for (code, reason), count in counts.items()
        ),
        key=lambda entry: entry.count,
        reverse=True,
    )


def _codec_counts(messages: list[SipMessage]) -> list[CodecStats]:
    counts: dict[str, int] = {}
    for message in messages:
        for media in message.sdp_media:
            for codec in media.codecs:
                counts[codec.encoding_name] = counts.get(codec.encoding_name, 0) + 1

    return sorted(
        (CodecStats(encoding_name=name, occurrences=count) for name, count in counts.items()),
        key=lambda entry: entry.occurrences,
        reverse=True,
    )


def build_kpi_report(dialogs: list[SipDialog], messages: list[SipMessage]) -> KpiReport:
    return KpiReport(
        invite=_method_stats(dialogs, "INVITE"),
        registration=_method_stats(dialogs, "REGISTER"),
        error_codes=_error_code_counts(messages),
        codecs=_codec_counts(messages),
    )
