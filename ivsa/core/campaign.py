"""Moteur de campagne de tests d'interopérabilité Trunk SIP.

Charge le plan de tests générique (`config/test_plan.yaml`) puis applique
chaque cas de test aux structures normalisées extraites d'une capture réseau
par `core.parser` (`SipMessage`, `SipDialog`, `NetworkFlow`). Chaque cas
reçoit un verdict OK / NOK / NON_TESTE / OBSERVATION accompagné de preuves
(numéros de trame, extraits d'en-têtes), et la campagne se conclut par un
résultat global VALIDE / VALIDE AVEC RÉSERVES / NON VALIDE, en miroir de la
structure canonique des rapports de tests d'interopérabilité.

Le plan de tests est entièrement générique (aucune mention de constructeur,
d'opérateur ou de société) : les spécificités d'un environnement sont portées
par le `trunk_profile` du plan, surchargeable au lancement de la campagne.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable

import yaml
from pydantic import BaseModel, Field

from ivsa.core.exceptions import ConfigError
from ivsa.core.models import OptionsKeepAlive, SipDialog, SipMessage

DEFAULT_TEST_PLAN_PATH = Path(__file__).resolve().parent.parent / "config" / "test_plan.yaml"

# -----------------------------------------------------------------------------
# Modèles de configuration (miroir strict de config/test_plan.yaml)
# -----------------------------------------------------------------------------


class TestPlanMetadata(BaseModel):
    plan_name: str
    plan_version: str
    sources: list[str] = Field(default_factory=list)


class OptionsKeepAliveProfile(BaseModel):
    expected: bool = True
    period_seconds: float = 60.0
    tolerance_seconds: float = 5.0


class TrunkProfile(BaseModel):
    """Caractéristiques contractuelles attendues du trunk (STAS générique)."""

    transport: str = "UDP"
    options_keepalive: OptionsKeepAliveProfile = Field(default_factory=OptionsKeepAliveProfile)
    codec_order: list[str] = Field(default_factory=lambda: ["G729", "PCMA"])
    codec_aliases: dict[str, list[str]] = Field(default_factory=dict)
    ignored_codecs: list[str] = Field(default_factory=list)
    dtmf_mode: str = "rfc4733"
    dtmf_indicators: list[str] = Field(default_factory=lambda: ["telephone-event"])
    fax_transport: str = "g711a"
    allowed_methods: list[str] = Field(default_factory=list)
    privacy_accepted_values: list[str] = Field(default_factory=lambda: ["id"])
    anonymous_from_pattern: str = "anonymous"
    emergency_numbers: list[str] = Field(default_factory=list)
    registration: str = "optional"

    def canonicalize_codec(self, raw_encoding_name: str) -> str | None:
        needle = raw_encoding_name.strip().upper()
        for canonical, aliases in self.codec_aliases.items():
            if any(alias.strip().upper() == needle for alias in aliases):
                return canonical
        return None

    def is_ignored_codec(self, raw_encoding_name: str) -> bool:
        needle = raw_encoding_name.strip().upper()
        return any(ignored.strip().upper() == needle for ignored in self.ignored_codecs)


class TestCaseSpec(BaseModel):
    id: str
    title: str
    check: str
    blocking: bool = False
    rfc_refs: list[str] = Field(default_factory=list)
    recommendation: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)


class TestCategorySpec(BaseModel):
    id: str
    name: str
    scenario: str = ""
    cases: list[TestCaseSpec] = Field(default_factory=list)


class PlanReference(BaseModel):
    reference: str
    document: str


class TestPlan(BaseModel):
    __test__ = False  # évite la collecte par pytest (le nom commence par "Test")

    metadata: TestPlanMetadata
    trunk_profile: TrunkProfile = Field(default_factory=TrunkProfile)
    categories: list[TestCategorySpec] = Field(default_factory=list)
    references: list[PlanReference] = Field(default_factory=list)

    @classmethod
    def from_yaml(cls, path: str | Path = DEFAULT_TEST_PLAN_PATH) -> TestPlan:
        path = Path(path)
        if not path.is_file():
            raise ConfigError(f"Plan de tests introuvable : {path}")
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"Plan de tests illisible ({path}) : {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError(f"Plan de tests invalide ({path}) : racine YAML non conforme.")
        try:
            return cls.model_validate(raw)
        except Exception as exc:  # pydantic.ValidationError
            raise ConfigError(f"Plan de tests invalide ({path}) : {exc}") from exc

    def with_profile_overrides(self, overrides: dict[str, Any]) -> TestPlan:
        """Retourne une copie du plan avec le profil de trunk surchargé."""

        if not overrides:
            return self
        merged = self.trunk_profile.model_dump()
        for key, value in overrides.items():
            if value is None:
                continue
            if key not in merged:
                raise ConfigError(f"Paramètre de profil de trunk inconnu : {key}")
            if isinstance(merged[key], dict) and isinstance(value, dict):
                merged[key] = {**merged[key], **value}
            else:
                merged[key] = value
        return self.model_copy(update={"trunk_profile": TrunkProfile.model_validate(merged)})


# -----------------------------------------------------------------------------
# Modèles de résultats
# -----------------------------------------------------------------------------


class CaseStatus(str, Enum):
    OK = "OK"
    NOK = "NOK"
    NON_TESTE = "NON_TESTE"
    OBSERVATION = "OBSERVATION"


class CampaignVerdict(str, Enum):
    VALIDE = "VALIDE"
    VALIDE_AVEC_RESERVES = "VALIDE AVEC RESERVES"
    NON_VALIDE = "NON VALIDE"
    NON_EVALUABLE = "NON EVALUABLE"


class CaseResult(BaseModel):
    case_id: str
    title: str
    check: str
    status: CaseStatus
    blocking: bool
    summary: str
    evidence: list[str] = Field(default_factory=list)
    frame_numbers: list[int] = Field(default_factory=list)
    rfc_refs: list[str] = Field(default_factory=list)
    recommendation: str | None = None


class CategoryResult(BaseModel):
    category_id: str
    name: str
    scenario: str
    cases: list[CaseResult] = Field(default_factory=list)

    @property
    def status(self) -> CaseStatus:
        statuses = {case.status for case in self.cases}
        if CaseStatus.NOK in statuses:
            return CaseStatus.NOK
        if CaseStatus.OK in statuses:
            return CaseStatus.OK
        if CaseStatus.OBSERVATION in statuses:
            return CaseStatus.OBSERVATION
        return CaseStatus.NON_TESTE

    @property
    def problems(self) -> list[CaseResult]:
        return [c for c in self.cases if c.status == CaseStatus.NOK]

    @property
    def observations(self) -> list[CaseResult]:
        return [c for c in self.cases if c.status == CaseStatus.OBSERVATION]


class CampaignEnvironment(BaseModel):
    """Paramètres d'environnement injectés dans le rapport (jamais codés en dur)."""

    organization: str = "Organisation"
    tester: str = "IVSA"
    operator: str = "Opérateur"
    trunk_type: str = "Trunk SIP"
    ipbx_vendor: str = "IPBX"
    ipbx_version: str | None = None
    site: str | None = None


class CampaignStats(BaseModel):
    ok: int = 0
    nok: int = 0
    non_teste: int = 0
    observation: int = 0

    @property
    def total(self) -> int:
        return self.ok + self.nok + self.non_teste + self.observation


class CampaignReport(BaseModel):
    plan_name: str
    plan_version: str
    generated_at: datetime
    pcap_filenames: list[str] = Field(default_factory=list)
    environment: CampaignEnvironment
    trunk_profile: TrunkProfile
    categories: list[CategoryResult] = Field(default_factory=list)
    references: list[PlanReference] = Field(default_factory=list)

    @property
    def stats(self) -> CampaignStats:
        stats = CampaignStats()
        for category in self.categories:
            for case in category.cases:
                if case.status == CaseStatus.OK:
                    stats.ok += 1
                elif case.status == CaseStatus.NOK:
                    stats.nok += 1
                elif case.status == CaseStatus.OBSERVATION:
                    stats.observation += 1
                else:
                    stats.non_teste += 1
        return stats

    @property
    def verdict(self) -> CampaignVerdict:
        stats = self.stats
        if stats.ok == 0 and stats.nok == 0:
            return CampaignVerdict.NON_EVALUABLE
        blocking_nok = any(
            case.status == CaseStatus.NOK and case.blocking
            for category in self.categories
            for case in category.cases
        )
        if blocking_nok:
            return CampaignVerdict.NON_VALIDE
        if stats.nok > 0:
            return CampaignVerdict.VALIDE_AVEC_RESERVES
        return CampaignVerdict.VALIDE


# -----------------------------------------------------------------------------
# Utilitaires d'analyse SIP partagés par les contrôles
# -----------------------------------------------------------------------------

_SIP_USER_RE = re.compile(r"sip:(\+?[^@;>\s]+)", re.IGNORECASE)
_SESSION_EXPIRES_RE = re.compile(r"^\s*Session-Expires\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_MIN_SE_RE = re.compile(r"^\s*Min-SE\s*:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_RFC1918_RE = re.compile(r"\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")


def _uri_user(uri: str | None) -> str | None:
    if not uri:
        return None
    match = _SIP_USER_RE.search(uri)
    return match.group(1) if match else None


def _is_reinvite(message: SipMessage) -> bool:
    """Un INVITE porteur d'un to-tag est un RE-INVITE (INVITE en cours de dialogue)."""

    return bool(message.is_request and message.method == "INVITE" and message.to_tag)


def _final_responses(dialog: SipDialog, method: str) -> list[SipMessage]:
    return [
        m
        for m in dialog.messages
        if not m.is_request
        and m.cseq_method == method
        and m.status_code is not None
        and m.status_code >= 200
    ]


def _transaction_succeeded(dialog: SipDialog, method: str, cseq_number: int | None) -> bool:
    return any(
        not m.is_request
        and m.cseq_method == method
        and (cseq_number is None or m.cseq_number == cseq_number)
        and m.status_code is not None
        and 200 <= m.status_code < 300
        for m in dialog.messages
    )


def _audio_codec_order(message: SipMessage, profile: TrunkProfile) -> list[str]:
    """Ordre canonique des codecs audio d'un message SDP (hors codecs ignorés)."""

    order: list[str] = []
    for media in message.sdp_media:
        if media.media_type.lower() != "audio":
            continue
        for codec in media.codecs:
            if profile.is_ignored_codec(codec.encoding_name):
                continue
            canonical = profile.canonicalize_codec(codec.encoding_name)
            order.append(canonical or codec.encoding_name)
    return order


def _has_image_or_t38(message: SipMessage, profile: TrunkProfile) -> bool:
    for media in message.sdp_media:
        if media.media_type.lower() == "image":
            return True
        for codec in media.codecs:
            if profile.canonicalize_codec(codec.encoding_name) == "T38":
                return True
    return False


def _build_keepalives(messages: list[SipMessage]) -> list[OptionsKeepAlive]:
    """Regroupe les requêtes OPTIONS par couple (source, destination)."""

    grouped: dict[tuple[str, str], OptionsKeepAlive] = {}
    for message in messages:
        if not (message.is_request and message.method == "OPTIONS"):
            continue
        key = (str(message.source.ip), str(message.destination.ip))
        keepalive = grouped.get(key)
        if keepalive is None:
            keepalive = OptionsKeepAlive(source=message.source, destination=message.destination)
            grouped[key] = keepalive
        keepalive.timestamps.append(message.timestamp)
        keepalive.frame_numbers.append(message.frame_number)
    return list(grouped.values())


# -----------------------------------------------------------------------------
# Moteur de campagne
# -----------------------------------------------------------------------------


class CampaignEngine:
    """Applique le plan de tests aux structures extraites d'une capture."""

    def __init__(self, plan: TestPlan):
        self.plan = plan
        self.profile = plan.trunk_profile
        self._checks: dict[str, Callable[[TestCaseSpec], tuple[CaseStatus, str, list[str], list[int]]]] = {
            "invite_established": self._check_invite_established,
            "call_release": self._check_call_release,
            "codec_order": self._check_codec_order,
            "dtmf_mode": self._check_dtmf_mode,
            "allow_whitelist": self._check_allow_whitelist,
            "rejection_codes": self._check_rejection_codes,
            "session_timer": self._check_session_timer,
            "forward_reinvite": self._check_forward_reinvite,
            "forwarded_181": self._check_forwarded_181,
            "no_referred_by": self._check_no_referred_by,
            "clir_privacy": self._check_clir_privacy,
            "clir_pai": self._check_clir_pai,
            "fax_transport": self._check_fax_transport,
            "reinvite_codec_change": self._check_reinvite_codec_change,
            "options_keepalive": self._check_options_keepalive,
            "options_answered": self._check_options_answered,
            "cac_503": self._check_cac_503,
            "emergency_pai": self._check_emergency_pai,
            "register_success": self._check_register_success,
        }
        self._messages: list[SipMessage] = []
        self._dialogs: list[SipDialog] = []
        self._keepalives: list[OptionsKeepAlive] = []

    def run(
        self,
        *,
        messages: list[SipMessage],
        dialogs: list[SipDialog],
        keepalives: list[OptionsKeepAlive] | None = None,
        environment: CampaignEnvironment | None = None,
        pcap_filenames: list[str] | None = None,
    ) -> CampaignReport:
        self._messages = messages
        self._dialogs = dialogs
        self._keepalives = keepalives if keepalives is not None else _build_keepalives(messages)

        categories: list[CategoryResult] = []
        for category in self.plan.categories:
            case_results: list[CaseResult] = []
            for case in category.cases:
                check = self._checks.get(case.check)
                if check is None:
                    raise ConfigError(
                        f"Contrôle inconnu « {case.check} » (cas {case.id}). "
                        f"Contrôles disponibles : {sorted(self._checks)}"
                    )
                status, summary, evidence, frames = check(case)
                case_results.append(
                    CaseResult(
                        case_id=case.id,
                        title=case.title,
                        check=case.check,
                        status=status,
                        blocking=case.blocking,
                        summary=summary,
                        evidence=evidence,
                        frame_numbers=sorted(set(frames)),
                        rfc_refs=case.rfc_refs,
                        recommendation=case.recommendation if status == CaseStatus.NOK else None,
                    )
                )
            categories.append(
                CategoryResult(
                    category_id=category.id,
                    name=category.name,
                    scenario=category.scenario,
                    cases=case_results,
                )
            )

        return CampaignReport(
            plan_name=self.plan.metadata.plan_name,
            plan_version=self.plan.metadata.plan_version,
            generated_at=datetime.now(timezone.utc),
            pcap_filenames=pcap_filenames or [],
            environment=environment or CampaignEnvironment(),
            trunk_profile=self.profile,
            categories=categories,
            references=self.plan.references,
        )

    # ------------------------------------------------------------ Appel de base

    def _check_invite_established(self, case: TestCaseSpec):
        total, successes, failures, frames = 0, 0, [], []
        for dialog in self._dialogs:
            for cseq in dialog.invite_cseq_numbers():
                total += 1
                if _transaction_succeeded(dialog, "INVITE", cseq):
                    successes += 1
                else:
                    finals = [
                        m
                        for m in dialog.messages
                        if not m.is_request and m.cseq_method == "INVITE" and m.cseq_number == cseq
                        and m.status_code is not None and m.status_code >= 300
                    ]
                    for final in finals:
                        failures.append(f"Call-ID {dialog.call_id} : rejet {final.label} (trame {final.frame_number})")
                        frames.append(final.frame_number)
                    if not finals:
                        failures.append(f"Call-ID {dialog.call_id} : INVITE sans réponse finale observée")
        if total == 0:
            return CaseStatus.NON_TESTE, "Aucune transaction INVITE observée dans la capture.", [], []
        if successes == 0:
            return (
                CaseStatus.NOK,
                f"Aucun appel établi : 0/{total} transaction(s) INVITE aboutie(s).",
                failures,
                frames,
            )
        if successes < total:
            return (
                CaseStatus.OBSERVATION,
                f"{successes}/{total} transaction(s) INVITE aboutie(s) ; échecs à corréler avec le scénario de test.",
                failures,
                frames,
            )
        return CaseStatus.OK, f"{successes}/{total} transaction(s) INVITE aboutie(s) (200 OK).", [], []

    def _check_call_release(self, case: TestCaseSpec):
        total, acked, evidence, frames = 0, 0, [], []
        for dialog in self._dialogs:
            byes = [m for m in dialog.messages if m.is_request and m.method == "BYE"]
            for bye in byes:
                total += 1
                if _transaction_succeeded(dialog, "BYE", bye.cseq_number):
                    acked += 1
                else:
                    evidence.append(
                        f"Call-ID {dialog.call_id} : BYE (trame {bye.frame_number}) sans 200 OK observé"
                    )
                    frames.append(bye.frame_number)
        if total == 0:
            return CaseStatus.NON_TESTE, "Aucune libération d'appel (BYE) observée dans la capture.", [], []
        if acked < total:
            return (
                CaseStatus.NOK,
                f"{acked}/{total} BYE acquitté(s) par un 200 OK.",
                evidence,
                frames,
            )
        return CaseStatus.OK, f"{acked}/{total} BYE acquitté(s) par un 200 OK.", [], []

    def _check_codec_order(self, case: TestCaseSpec):
        expected = [codec.upper() for codec in self.profile.codec_order]
        inspected, violations, frames = 0, [], []
        for message in self._messages:
            if not message.sdp_media:
                continue
            if message.is_request and message.method != "INVITE":
                continue
            if not message.is_request and not (message.status_code and 200 <= message.status_code < 300):
                continue
            order = _audio_codec_order(message, self.profile)
            if not order:
                continue
            inspected += 1
            known = [codec for codec in order if codec.upper() in expected]
            expected_known = [codec for codec in expected if codec in {c.upper() for c in known}]
            if [c.upper() for c in known] != expected_known:
                violations.append(
                    f"{message.label} (trame {message.frame_number}, {message.source.ip}) : "
                    f"ordre observé {order}, ordre attendu {self.profile.codec_order}"
                )
                frames.append(message.frame_number)
        if inspected == 0:
            return CaseStatus.NON_TESTE, "Aucune offre/réponse SDP audio observée.", [], []
        if violations:
            return (
                CaseStatus.NOK,
                f"{len(violations)}/{inspected} offre(s) SDP non conforme(s) à l'ordre de codecs du profil "
                f"({', '.join(self.profile.codec_order)}).",
                violations,
                frames,
            )
        return (
            CaseStatus.OK,
            f"{inspected} offre(s)/réponse(s) SDP conforme(s) à l'ordre de codecs du profil "
            f"({', '.join(self.profile.codec_order)}).",
            [],
            [],
        )

    def _check_dtmf_mode(self, case: TestCaseSpec):
        indicators = {i.strip().upper() for i in self.profile.dtmf_indicators}
        sdp_seen, outband_frames = 0, []
        for message in self._messages:
            audio_codecs = [
                codec.encoding_name
                for media in message.sdp_media
                if media.media_type.lower() == "audio"
                for codec in media.codecs
            ]
            if not audio_codecs:
                continue
            sdp_seen += 1
            if any(name.strip().upper() in indicators for name in audio_codecs):
                outband_frames.append(message.frame_number)
        if sdp_seen == 0:
            return CaseStatus.NON_TESTE, "Aucune négociation SDP audio observée.", [], []
        mode = self.profile.dtmf_mode.lower()
        if outband_frames:
            summary = (
                f"DTMF hors-bande (telephone-event) négocié dans {len(outband_frames)}/{sdp_seen} SDP audio."
            )
            if mode in ("rfc4733", "both"):
                return CaseStatus.OK, summary, [], outband_frames
            return (
                CaseStatus.NOK,
                summary + " Le profil de trunk impose le mode inband.",
                [f"telephone-event présent (trames {outband_frames})"],
                outband_frames,
            )
        if mode == "inband":
            return (
                CaseStatus.OK,
                "Aucun telephone-event négocié : cohérent avec le mode DTMF inband du profil.",
                [],
                [],
            )
        if mode == "both":
            return (
                CaseStatus.OBSERVATION,
                "Aucun telephone-event négocié : DTMF vraisemblablement inband, à confirmer à l'écoute.",
                [],
                [],
            )
        return (
            CaseStatus.NOK,
            "Le profil impose le DTMF hors-bande (RFC 4733) mais aucun telephone-event n'est négocié dans les SDP.",
            [f"{sdp_seen} SDP audio sans telephone-event"],
            [],
        )

    def _check_allow_whitelist(self, case: TestCaseSpec):
        whitelist = {m.strip().upper() for m in self.profile.allowed_methods}
        if not whitelist:
            return CaseStatus.NON_TESTE, "Aucune whitelist de méthodes définie dans le profil de trunk.", [], []
        if self.profile.registration in ("required", "optional"):
            # L'enregistrement étant permis par le profil, l'annonce de REGISTER
            # dans Allow n'est pas un écart même hors whitelist STAS.
            whitelist.add("REGISTER")
        offenders: dict[str, set[str]] = {}
        frames: list[int] = []
        seen_allow = False
        for message in self._messages:
            if not message.allow_methods:
                continue
            seen_allow = True
            extras = {m.strip().upper() for m in message.allow_methods} - whitelist
            if extras:
                offenders.setdefault(str(message.source.ip), set()).update(extras)
                frames.append(message.frame_number)
        if not seen_allow:
            return CaseStatus.NON_TESTE, "Aucun en-tête Allow observé dans la capture.", [], []
        if offenders:
            evidence = [
                f"{ip} annonce des méthodes hors whitelist : {', '.join(sorted(methods))}"
                for ip, methods in sorted(offenders.items())
            ]
            return (
                CaseStatus.NOK,
                "Des méthodes SIP hors whitelist du profil sont annoncées sur le trunk.",
                evidence,
                frames,
            )
        return CaseStatus.OK, "Toutes les méthodes annoncées (Allow) appartiennent à la whitelist du profil.", [], []

    def _check_rejection_codes(self, case: TestCaseSpec):
        occurrences, frames = [], []
        for message in self._messages:
            if message.is_request or message.status_code not in (480, 486, 600, 603):
                continue
            occurrences.append(
                f"{message.label} (trame {message.frame_number}, Call-ID {message.call_id})"
            )
            frames.append(message.frame_number)
        if not occurrences:
            return (
                CaseStatus.NON_TESTE,
                "Aucun code de rejet 480/486/6xx observé dans la capture.",
                [],
                [],
            )
        return (
            CaseStatus.OBSERVATION,
            f"{len(occurrences)} rejet(s) 480/486/6xx observé(s) : vérifier que la cause SIP correspond bien "
            "à l'état réel du poste (480 = non-réponse/indisponible, 486 = occupé).",
            occurrences,
            frames,
        )

    def _check_session_timer(self, case: TestCaseSpec):
        observations, frames = [], []
        for message in self._messages:
            if not message.raw_header_block:
                continue
            session_expires = _SESSION_EXPIRES_RE.search(message.raw_header_block)
            if not session_expires:
                continue
            min_se = _MIN_SE_RE.search(message.raw_header_block)
            detail = f"Session-Expires: {session_expires.group(1)}"
            if min_se:
                detail += f" ; Min-SE: {min_se.group(1)}"
            observations.append(f"{message.label} (trame {message.frame_number}) : {detail}")
            frames.append(message.frame_number)
        if not observations:
            return CaseStatus.NON_TESTE, "Aucun en-tête Session-Expires observé (Session Timer inactif ou non capturé).", [], []
        return (
            CaseStatus.OBSERVATION,
            "Session Timer actif sur le trunk : vérifier la cohérence des valeurs avec le profil opérateur.",
            observations,
            frames,
        )

    # ------------------------------------------------------ Renvoi et transfert

    def _reinvites(self) -> list[SipMessage]:
        return [m for m in self._messages if _is_reinvite(m)]

    def _check_forward_reinvite(self, case: TestCaseSpec):
        reinvites = self._reinvites()
        if not reinvites:
            return (
                CaseStatus.NON_TESTE,
                "Aucun RE-INVITE observé : pas de renvoi/transfert dans la capture.",
                [],
                [],
            )
        evidence = [
            f"RE-INVITE {_uri_user(m.from_uri) or m.from_uri or '?'} -> {_uri_user(m.to_uri) or m.to_uri or '?'} "
            f"(trame {m.frame_number}, Call-ID {m.call_id})"
            for m in reinvites
        ]
        frames = [m.frame_number for m in reinvites]
        refers = [m for m in self._messages if m.is_request and m.method == "REFER"]
        if refers and "REFER" not in {m.strip().upper() for m in self.profile.allowed_methods}:
            evidence.extend(
                f"REFER émis sur le trunk (trame {m.frame_number}) alors que la méthode n'est pas autorisée"
                for m in refers
            )
            frames.extend(m.frame_number for m in refers)
            return (
                CaseStatus.NOK,
                "Des transferts sont émis en REFER alors que la méthode n'est pas autorisée sur le trunk.",
                evidence,
                frames,
            )
        return (
            CaseStatus.OK,
            f"{len(reinvites)} RE-INVITE de renvoi/transfert observé(s) sur le trunk.",
            evidence,
            frames,
        )

    def _check_forwarded_181(self, case: TestCaseSpec):
        responses = [m for m in self._messages if not m.is_request and m.status_code == 181]
        if not responses:
            if not self._reinvites():
                return CaseStatus.NON_TESTE, "Aucun renvoi observé dans la capture.", [], []
            return (
                CaseStatus.OBSERVATION,
                "Des RE-INVITE de renvoi sont observés mais aucune réponse provisoire 181 n'est émise.",
                [],
                [],
            )
        evidence = [f"181 (trame {m.frame_number}, Call-ID {m.call_id})" for m in responses]
        return (
            CaseStatus.OK,
            f"{len(responses)} réponse(s) « 181 Call Is Being Forwarded » observée(s) lors des renvois.",
            evidence,
            [m.frame_number for m in responses],
        )

    def _check_no_referred_by(self, case: TestCaseSpec):
        offenders = [m for m in self._messages if m.referred_by]
        if offenders:
            evidence = []
            for message in offenders:
                leak = _RFC1918_RE.search(message.referred_by or "")
                detail = f"Referred-By: {message.referred_by} ({message.label}, trame {message.frame_number})"
                if leak:
                    detail += " — fuite d'adressage LAN privé (RFC 1918) vers le réseau opérateur"
                evidence.append(detail)
            return (
                CaseStatus.NOK,
                f"{len(offenders)} message(s) porteur(s) de l'en-tête interdit Referred-By sur le trunk.",
                evidence,
                [m.frame_number for m in offenders],
            )
        if not self._reinvites():
            return (
                CaseStatus.NON_TESTE,
                "Aucun transfert observé : l'absence d'en-tête interdit ne peut être attestée.",
                [],
                [],
            )
        return CaseStatus.OK, "Aucun en-tête Referred-By observé sur les transferts capturés.", [], []

    # ------------------------------------------------------ Interaction Features

    def _anonymous_invites(self) -> list[SipMessage]:
        pattern = self.profile.anonymous_from_pattern.lower()
        result = []
        for message in self._messages:
            if not (message.is_request and message.method == "INVITE"):
                continue
            from_anonymous = bool(message.from_uri and pattern in message.from_uri.lower())
            if from_anonymous or message.privacy:
                result.append(message)
        return result

    def _check_clir_privacy(self, case: TestCaseSpec):
        anonymous = self._anonymous_invites()
        if not anonymous:
            return CaseStatus.NON_TESTE, "Aucun appel masqué (CLIR) observé dans la capture.", [], []
        accepted = {v.strip().lower() for v in self.profile.privacy_accepted_values}
        violations, frames = [], []
        for message in anonymous:
            privacy = (message.privacy or "").strip().lower()
            if not privacy:
                violations.append(
                    f"INVITE masqué sans en-tête Privacy (trame {message.frame_number}, Call-ID {message.call_id})"
                )
                frames.append(message.frame_number)
            elif privacy not in accepted:
                violations.append(
                    f"Privacy: {message.privacy} non conforme (trame {message.frame_number}) ; "
                    f"valeurs acceptées : {', '.join(sorted(accepted))}"
                )
                frames.append(message.frame_number)
        if violations:
            return (
                CaseStatus.NOK,
                f"{len(violations)}/{len(anonymous)} appel(s) masqué(s) avec en-tête Privacy absent ou non conforme.",
                violations,
                frames,
            )
        return (
            CaseStatus.OK,
            f"{len(anonymous)} appel(s) masqué(s) avec en-tête Privacy conforme.",
            [],
            [m.frame_number for m in anonymous],
        )

    def _check_clir_pai(self, case: TestCaseSpec):
        anonymous = self._anonymous_invites()
        if not anonymous:
            return CaseStatus.NON_TESTE, "Aucun appel masqué (CLIR) observé dans la capture.", [], []
        missing = [m for m in anonymous if not m.p_asserted_identity]
        if missing:
            evidence = [
                f"INVITE masqué sans P-Asserted-Identity (trame {m.frame_number}, Call-ID {m.call_id})"
                for m in missing
            ]
            return (
                CaseStatus.NOK,
                f"{len(missing)}/{len(anonymous)} appel(s) masqué(s) sans P-Asserted-Identity.",
                evidence,
                [m.frame_number for m in missing],
            )
        return (
            CaseStatus.OK,
            f"{len(anonymous)} appel(s) masqué(s) présentant l'identité réelle dans P-Asserted-Identity.",
            [],
            [m.frame_number for m in anonymous],
        )

    # ----------------------------------------------------------------- Fax

    def _check_fax_transport(self, case: TestCaseSpec):
        t38_messages = [m for m in self._messages if _has_image_or_t38(m, self.profile)]
        mode = self.profile.fax_transport.lower()
        if t38_messages:
            evidence = [
                f"Négociation T.38/image (trame {m.frame_number}, {m.label}, Call-ID {m.call_id})"
                for m in t38_messages
            ]
            frames = [m.frame_number for m in t38_messages]
            if mode in ("t38", "both"):
                return (
                    CaseStatus.OK,
                    f"{len(t38_messages)} négociation(s) T.38 observée(s), autorisées par le profil de trunk.",
                    evidence,
                    frames,
                )
            return (
                CaseStatus.NOK,
                "Une négociation T.38 est observée alors que le profil de trunk n'autorise que le fax G.711A.",
                evidence,
                frames,
            )
        return (
            CaseStatus.NON_TESTE,
            "Aucune négociation fax (T.38/image) observée ; un fax G.711A pass-through est indiscernable "
            "d'un appel voix sans analyse du média.",
            [],
            [],
        )

    def _check_reinvite_codec_change(self, case: TestCaseSpec):
        observations, frames = [], []
        for dialog in self._dialogs:
            initial_order: list[str] | None = None
            for message in dialog.messages:
                if not (message.is_request and message.method == "INVITE"):
                    continue
                order = _audio_codec_order(message, self.profile)
                if not order:
                    continue
                if not _is_reinvite(message):
                    if initial_order is None:
                        initial_order = order
                    continue
                if initial_order and order != initial_order:
                    observations.append(
                        f"Call-ID {dialog.call_id} : bascule de codecs {initial_order} -> {order} "
                        f"(RE-INVITE trame {message.frame_number})"
                    )
                    frames.append(message.frame_number)
        if not observations:
            return (
                CaseStatus.NON_TESTE,
                "Aucune bascule de codec par RE-INVITE observée dans la capture.",
                [],
                [],
            )
        return (
            CaseStatus.OBSERVATION,
            f"{len(observations)} bascule(s) de codec par RE-INVITE observée(s) (typique d'un passage fax G.711A).",
            observations,
            frames,
        )

    # ----------------------------------------------------------- SIP OPTIONS

    def _check_options_keepalive(self, case: TestCaseSpec):
        profile = self.profile.options_keepalive
        streams = [k for k in self._keepalives if len(k.timestamps) >= 2]
        if not streams:
            if not profile.expected:
                return CaseStatus.NON_TESTE, "Keep-alive OPTIONS non requis par le profil.", [], []
            return (
                CaseStatus.NON_TESTE,
                "Moins de deux OPTIONS par flux observés : périodicité non mesurable sur cette capture.",
                [],
                [],
            )
        violations, evidence, frames = [], [], []
        for keepalive in streams:
            intervals = keepalive.intervals_seconds()
            out_of_range = [
                interval
                for interval in intervals
                if abs(interval - profile.period_seconds) > profile.tolerance_seconds
            ]
            label = f"{keepalive.source.ip} -> {keepalive.destination.ip}"
            if out_of_range:
                violations.append(label)
                evidence.append(
                    f"{label} : intervalles hors plage {profile.period_seconds}s±{profile.tolerance_seconds}s : "
                    f"{', '.join(f'{i:.1f}s' for i in out_of_range)}"
                )
                frames.extend(keepalive.frame_numbers)
            else:
                evidence.append(
                    f"{label} : {len(intervals)} intervalle(s) conforme(s) "
                    f"(~{sum(intervals) / len(intervals):.1f}s)"
                )
        if violations:
            return (
                CaseStatus.NOK,
                f"Périodicité OPTIONS hors profil ({profile.period_seconds}s) sur {len(violations)} flux.",
                evidence,
                frames,
            )
        return (
            CaseStatus.OK,
            f"Supervision OPTIONS conforme ({profile.period_seconds}s±{profile.tolerance_seconds}s) "
            f"sur {len(streams)} flux.",
            evidence,
            [],
        )

    def _check_options_answered(self, case: TestCaseSpec):
        options = [m for m in self._messages if m.is_request and m.method == "OPTIONS"]
        if not options:
            return CaseStatus.NON_TESTE, "Aucun message OPTIONS observé dans la capture.", [], []
        responses_by_call = {
            m.call_id
            for m in self._messages
            if not m.is_request and m.cseq_method == "OPTIONS"
            and m.status_code is not None and 200 <= m.status_code < 300
        }
        unanswered = [m for m in options if m.call_id not in responses_by_call]
        if unanswered:
            evidence = [
                f"OPTIONS sans 200 OK ({m.source.ip} -> {m.destination.ip}, trame {m.frame_number})"
                for m in unanswered
            ]
            return (
                CaseStatus.NOK,
                f"{len(unanswered)}/{len(options)} OPTIONS sans acquittement 200 OK.",
                evidence,
                [m.frame_number for m in unanswered],
            )
        return CaseStatus.OK, f"{len(options)}/{len(options)} OPTIONS acquittés par un 200 OK.", [], []

    # ----------------------------------------------------- Redondance et CAC

    def _check_cac_503(self, case: TestCaseSpec):
        rejections = [m for m in self._messages if not m.is_request and m.status_code == 503]
        if not rejections:
            return CaseStatus.NON_TESTE, "Aucun rejet 503 observé dans la capture.", [], []
        evidence = [
            f"503 {m.reason_phrase or ''} (trame {m.frame_number}, Call-ID {m.call_id})".strip()
            for m in rejections
        ]
        return (
            CaseStatus.OBSERVATION,
            f"{len(rejections)} rejet(s) « 503 Service Unavailable » observé(s) : à corréler avec la limite "
            "d'appels simultanés (CAC) ou une indisponibilité de la plateforme opérateur.",
            evidence,
            [m.frame_number for m in rejections],
        )

    # -------------------------------------------------------- Appel d'urgence

    def _check_emergency_pai(self, case: TestCaseSpec):
        emergency = {n.strip() for n in self.profile.emergency_numbers}
        if not emergency:
            return CaseStatus.NON_TESTE, "Aucun numéro d'urgence défini dans le profil de trunk.", [], []
        invites = [
            m
            for m in self._messages
            if m.is_request and m.method == "INVITE" and not _is_reinvite(m)
            and (_uri_user(m.to_uri) or "") in emergency
        ]
        if not invites:
            return CaseStatus.NON_TESTE, "Aucun appel vers un numéro d'urgence observé dans la capture.", [], []
        violations, frames = [], []
        pattern = self.profile.anonymous_from_pattern.lower()
        for message in invites:
            called = _uri_user(message.to_uri)
            if not message.p_asserted_identity:
                violations.append(
                    f"INVITE vers {called} sans P-Asserted-Identity (trame {message.frame_number})"
                )
                frames.append(message.frame_number)
            elif message.from_uri and pattern in message.from_uri.lower():
                violations.append(
                    f"INVITE vers {called} avec From anonymisé (trame {message.frame_number}) : "
                    "le masquage d'identité ne doit pas s'appliquer aux appels d'urgence"
                )
                frames.append(message.frame_number)
        if violations:
            return (
                CaseStatus.NOK,
                f"{len(violations)}/{len(invites)} appel(s) d'urgence sans identité de site (NDI) exploitable.",
                violations,
                frames,
            )
        evidence = [
            f"INVITE vers {_uri_user(m.to_uri)} avec P-Asserted-Identity: {m.p_asserted_identity} "
            f"(trame {m.frame_number})"
            for m in invites
        ]
        return (
            CaseStatus.OK,
            f"{len(invites)} appel(s) d'urgence présentant le NDI dans P-Asserted-Identity.",
            evidence,
            [m.frame_number for m in invites],
        )

    # --------------------------------------------------------- Enregistrement

    def _check_register_success(self, case: TestCaseSpec):
        total, successes, evidence, frames = 0, 0, [], []
        for dialog in self._dialogs:
            registers = {
                m.cseq_number
                for m in dialog.messages
                if m.is_request and m.method == "REGISTER" and m.cseq_number is not None
            }
            for cseq in registers:
                total += 1
                if _transaction_succeeded(dialog, "REGISTER", cseq):
                    successes += 1
                else:
                    finals = [
                        m
                        for m in dialog.messages
                        if not m.is_request and m.cseq_method == "REGISTER" and m.cseq_number == cseq
                        and m.status_code is not None and m.status_code >= 300
                    ]
                    for final in finals:
                        # Un 401/407 intermédiaire suivi d'un REGISTER authentifié est
                        # normal ; il n'est compté en écart que sans 200 final.
                        evidence.append(
                            f"REGISTER rejeté {final.label} (trame {final.frame_number}, Call-ID {dialog.call_id})"
                        )
                        frames.append(final.frame_number)
        if total == 0:
            if self.profile.registration == "required":
                return (
                    CaseStatus.NOK,
                    "Le profil de trunk impose l'enregistrement SIP mais aucun REGISTER n'est observé.",
                    [],
                    [],
                )
            return CaseStatus.NON_TESTE, "Aucune transaction REGISTER observée (enregistrement facultatif).", [], []
        if successes == 0:
            return (
                CaseStatus.NOK,
                f"0/{total} enregistrement(s) SIP abouti(s).",
                evidence,
                frames,
            )
        if successes < total:
            return (
                CaseStatus.OBSERVATION,
                f"{successes}/{total} enregistrement(s) abouti(s) ; les échecs peuvent correspondre aux "
                "challenges d'authentification intermédiaires (401/407).",
                evidence,
                frames,
            )
        return CaseStatus.OK, f"{successes}/{total} enregistrement(s) SIP abouti(s) (200 OK).", [], []


def run_campaign(
    *,
    messages: list[SipMessage],
    dialogs: list[SipDialog],
    keepalives: list[OptionsKeepAlive] | None = None,
    plan: TestPlan | None = None,
    profile_overrides: dict[str, Any] | None = None,
    environment: CampaignEnvironment | None = None,
    pcap_filenames: list[str] | None = None,
) -> CampaignReport:
    """Point d'entrée fonctionnel : exécute le plan de tests sur des structures déjà extraites."""

    plan = plan or TestPlan.from_yaml()
    if profile_overrides:
        plan = plan.with_profile_overrides(profile_overrides)
    engine = CampaignEngine(plan)
    return engine.run(
        messages=messages,
        dialogs=dialogs,
        keepalives=keepalives,
        environment=environment,
        pcap_filenames=pcap_filenames,
    )
