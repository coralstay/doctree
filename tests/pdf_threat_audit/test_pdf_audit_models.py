# ---
# title: test_pdf_audit_models
# description: pdf_audit_models 불변 값 객체(VerdictStatus·VtVerdict·LocalPdfAudit) 및 무순환 경계 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] pdf_byte_inspector와 threat_intel_client 간 순환 참조를 해소하기 위해 추출된 공용 모델의
#   불변성(frozen/slots), LocalPdfAudit.is_safe 전 진리표, 외부 의존성 0건을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 도메인 모델 순수 검증, 『소프트웨어 아키텍처 The Hard Parts』 순환 제거.
# [동작] 입력: VerdictStatus/VtVerdict/LocalPdfAudit 조합 → 처리: is_safe 판정·불변성·AST 내부 import 검사
#   → 출력: 모든 판정·제약 단언 통과.
# [확인] pytest tests/pdf_threat_audit/test_pdf_audit_models.py 통과.
# [한계] 실제 PDF 바이트 스캔 및 HTTP API 연동은 각각 test_pdf_byte_inspector/test_threat_intel_client에서 검증한다.
"""`pdf_audit_models.py` 공용 도메인 모델 불변성·판정 진리표·무순환 검증 테스트."""
from __future__ import annotations

import ast
import dataclasses
import inspect

import pytest

from doctree.pdf_threat_audit import pdf_audit_models
from doctree.pdf_threat_audit.pdf_audit_models import (
    LocalPdfAudit,
    ThreatIntelProvider,
    VerdictStatus,
    VtVerdict,
)


def test_local_pdf_audit_is_safe_truth_table() -> None:
    """헤더·EOF·위험 태그·VT 판정(clean/unknown/malicious/suspicious/카운트) 모든 조합의 is_safe 판정을 검증한다."""
    base_path = "/tmp/sample.pdf"
    clean_verdict = VtVerdict(sha256="a" * 64, status=VerdictStatus.CLEAN, harmless=50)
    unknown_verdict = VtVerdict(sha256="a" * 64, status=VerdictStatus.NOT_FOUND)
    malicious_verdict = VtVerdict(sha256="a" * 64, status=VerdictStatus.MALICIOUS, malicious=1)
    suspicious_verdict = VtVerdict(sha256="a" * 64, status=VerdictStatus.SUSPICIOUS, suspicious=2)
    count_only_malicious = VtVerdict(sha256="a" * 64, status=VerdictStatus.CLEAN, malicious=1)
    count_only_suspicious = VtVerdict(sha256="a" * 64, status=VerdictStatus.CLEAN, suspicious=1)
    error_verdict = VtVerdict(sha256="a" * 64, status=VerdictStatus.ERROR, detail="network unreachable")

    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), None).is_safe is True
    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), clean_verdict).is_safe is True
    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), unknown_verdict).is_safe is True

    assert LocalPdfAudit(base_path, "a" * 64, False, True, (), clean_verdict).is_safe is False
    assert LocalPdfAudit(base_path, "a" * 64, True, False, (), clean_verdict).is_safe is False
    assert LocalPdfAudit(base_path, "a" * 64, True, True, ("/JavaScript",), clean_verdict).is_safe is False
    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), malicious_verdict).is_safe is False
    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), suspicious_verdict).is_safe is False
    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), count_only_malicious).is_safe is False
    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), count_only_suspicious).is_safe is False
    assert LocalPdfAudit(base_path, "a" * 64, True, True, (), error_verdict).is_safe is False
    assert clean_verdict.is_flagged is False
    assert unknown_verdict.is_flagged is False
    assert error_verdict.is_flagged is False
    assert error_verdict.is_error is True
    assert clean_verdict.is_error is False
    assert malicious_verdict.is_flagged is True
    assert suspicious_verdict.is_flagged is True
    assert count_only_malicious.is_flagged is True
    assert count_only_suspicious.is_flagged is True

    from doctree.pdf_threat_audit.pdf_audit_models import PdfByteInspection

    insp = PdfByteInspection(True, True, ("/JS",))
    assert insp.valid_header is True and insp.valid_eof is True and insp.dangerous_tags == ("/JS",)
    assert insp == PdfByteInspection(True, True, ("/JS",))
    assert insp != PdfByteInspection(False, True, ("/JS",))
    assert insp == (True, True, ("/JS",))
    assert (insp == "not-a-tuple") is False
    assert hash(insp) == hash((True, True, ("/JS",)))
    assert insp[:2] == (True, True)
    assert len(insp) == 3
    h, e, t = insp
    assert (h, e, t) == (True, True, ("/JS",))


def test_models_are_frozen_slotted_and_zero_internal_dependencies() -> None:
    """값 객체 불변성(frozen)·기본값 0·Protocol 인터페이스·doctree 내부 import 0건을 검증한다."""
    verdict = VtVerdict(sha256="b" * 64, status=VerdictStatus.CLEAN)
    assert (verdict.malicious, verdict.suspicious, verdict.harmless, verdict.undetected, verdict.detail) == (
        0,
        0,
        0,
        0,
        "",
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        verdict.malicious = 9  # type: ignore[misc]

    class _DummyProvider:
        __slots__ = ()

        @property
        def name(self) -> str:
            return "dummy"

        def query_hash(self, sha256: str, api_key: str, *, timeout: float = 15.0) -> VtVerdict:
            del api_key, timeout
            return VtVerdict(sha256=sha256, status=VerdictStatus.NOT_FOUND)

    provider = _DummyProvider()
    assert isinstance(provider, ThreatIntelProvider)
    assert provider.query_hash("c" * 64, "k").status == VerdictStatus.NOT_FOUND

    source_tree = ast.parse(inspect.getsource(pdf_audit_models))
    internal_imports = [
        node.module
        for node in ast.walk(source_tree)
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("doctree")
    ]
    assert internal_imports == []
