# ---
# title: pdf_audit_models
# description: PDF 위협 감사 도메인의 핵심 불변 밸류 타입(LocalPdfAudit·PdfByteInspection·VtVerdict·VerdictStatus)과 ThreatIntelProvider 포트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] pdf_byte_inspector와 threat_intel_client 간의 순환참조를 제거하고,
#   3곳에 분산·불일치하던 위협 판정 조건을 VtVerdict.is_flagged 단일 도메인 술어로 통합하며,
#   위치 기반 3/5-튜플 반환을 frozen+slots 밸류 타입(PdfByteInspection·LocalPdfInspection)으로 치환한다.
#   참고: 『클린 소프트웨어』 ADP·DIP, 『오브젝트』 Ch.4·Ch.5(캡슐화·Tell, Don't Ask),
#   『리팩터링 2판』 Replace Primitive with Object, 『만들면서 배우는 클린아키텍처』 Ch.4(Ports & Adapters),
#   PEP 544 Protocols(https://peps.python.org/pep-0544/),
#   CWE-636(https://cwe.mitre.org/data/definitions/636.html),
#   OWASP ASVS v5.0(https://github.com/OWASP/ASVS),
#   NIST SP 800-218 SSDF PW.8(https://csrc.nist.gov/publications/detail/sp/800-218/final),
#   『굳코드 배드코드』 Ch.4(Fail Loudly), 『실용주의 프로그래머』 Ch.4.
# [동작] VerdictStatus, VtVerdict(is_flagged), PdfByteInspection, LocalPdfInspection, LocalPdfAudit 불변 데이터 모델과
#   ThreatIntelProvider 프로토콜을 제공한다.
# [확인] tests/pdf_threat_audit/test_pdf_audit_models.py 및 test_threat_intel_client.py 통과.
# [한계] 이 모듈은 순수 데이터 모델과 프로토콜만 보유하며 I/O·네트워크 구현은 상위 어댑터에 위임한다.
"""PDF 위협 감사 도메인 공유 모델(VerdictStatus·VtVerdict·PdfByteInspection·LocalPdfInspection·LocalPdfAudit) 및 ThreatIntelProvider 포트."""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "LocalPdfAudit",
    "LocalPdfInspection",
    "PdfByteInspection",
    "ThreatIntelProvider",
    "VerdictStatus",
    "VtVerdict",
]


class VerdictStatus(StrEnum):
    """해시 평판 조회 상태 (StrEnum이므로 문자열 비교와 100% 호환)."""

    CLEAN = "clean"
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    NOT_FOUND = "not_found"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class VtVerdict:
    """해시 기반 위협 인텔리전스 조회 결과."""

    sha256: str
    status: VerdictStatus | str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    detail: str = ""

    @property
    def is_flagged(self) -> bool:  # ---- 1
        """악성/의심 상태이거나 양성 탐지 건수가 1건 이상이면 True를 반환한다 (단일 판정 술어)."""
        return (
            self.status in (VerdictStatus.MALICIOUS, VerdictStatus.SUSPICIOUS)
            or self.malicious > 0
            or self.suspicious > 0
        )

    @property
    def is_error(self) -> bool:
        """평판 조회 중 오류(네트워크·인증·형식 실패)가 발생했으면 True를 반환한다 (Fail-Closed)."""
        return self.status == VerdictStatus.ERROR


@dataclass(frozen=True, slots=True, eq=False)
class PdfByteInspection:  # ---- 2
    """단일 로컬 PDF의 프레이밍(%PDF-/%%EOF) 및 위험 태그 검사 불변 결과."""

    valid_header: bool
    valid_eof: bool
    dangerous_tags: tuple[str, ...] = ()

    def as_tuple(self) -> tuple[bool, bool, tuple[str, ...]]:
        """검사 결과를 `(valid_header, valid_eof, dangerous_tags)` 3-튜플로 반환한다."""
        return (self.valid_header, self.valid_eof, self.dangerous_tags)

    def __iter__(self) -> Iterator[Any]:
        yield self.valid_header
        yield self.valid_eof
        yield self.dangerous_tags

    def __getitem__(self, index: int | slice) -> Any:
        return self.as_tuple()[index]

    def __len__(self) -> int:
        return 3

    def __eq__(self, other: object) -> bool:
        if isinstance(other, PdfByteInspection):
            return self.as_tuple() == other.as_tuple()
        if isinstance(other, tuple):
            return self.as_tuple() == other
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.as_tuple())


@dataclass(frozen=True, slots=True)
class LocalPdfInspection:
    """단일 로컬 PDF의 경로·SHA-256·정적 바이트 검사 결과를 묶는 불변 객체."""

    path: Path
    sha256: str
    inspection: PdfByteInspection


@runtime_checkable
class ThreatIntelProvider(Protocol):  # ---- 3
    """해시 기반 위협 인텔리전스 조회 프로바이더 구조적 서브타이핑 인터페이스 (PEP 544)."""

    __slots__ = ()

    def query_hash(self, sha256: str) -> VtVerdict:
        """64자리 SHA-256 해시에 대한 위협 평판(VtVerdict)을 반환한다."""
        ...


@dataclass(frozen=True, slots=True)
class LocalPdfAudit:  # ---- 4
    """로컬 PDF 파일 1개의 정적 보안 및 무결성 점검 결과."""

    path: str
    sha256: str
    valid_pdf_header: bool
    valid_pdf_eof: bool
    dangerous_tags: tuple[str, ...] = ()
    vt_verdict: VtVerdict | None = None

    @property
    def is_safe(self) -> bool:
        """헤더·EOF·위험 태그·평판 결과를 종합해 안전한 PDF인지 판정한다."""
        if not self.valid_pdf_header or not self.valid_pdf_eof:
            return False
        if self.dangerous_tags:
            return False
        if self.vt_verdict is None:
            return True
        return not self.vt_verdict.is_flagged and not self.vt_verdict.is_error


# ======== 노트 ========
# 1 단일 위협 판정 술어 (Tell, Don't Ask)
#   설명: LocalPdfAudit.is_safe, audit_drive_records, format_local_audit_reasons 모두 VtVerdict.is_flagged에 위임해 판정 규칙 분기를 방지한다.
# 2 위치 튜플 대체 불변 검사 결과
#   설명: 이름 기반 필드 접근(.valid_header/.valid_eof/.dangerous_tags)을 기본으로 제공하면서 기존 3-튜플 언패킹과 동등성 비교 호환을 유지한다.
# 3 프로바이더 포트 (PEP 544)
#   설명: query_hash 하나만 요구하는 구조적 서브타이핑 포트로 VirusTotal 외 구현과 테스트 대역을 교체 주입한다.
#   관련: PEP 544 (https://peps.python.org/pep-0544/), 『만들면서 배우는 클린아키텍처』 Ch.4
# 4 불변 감사 결과 밸류 타입
#   설명: 헤더·EOF·위험 태그·평판이 모두 정상이면 True를 반환하며 frozen+slots로 생성 후 변조를 막는다.
#   관련: 『도메인 주도 개발 시작하기』 Ch.1, 『Fluent Python』 Ch.5
