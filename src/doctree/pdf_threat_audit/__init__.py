# ---
# title: pdf_threat_audit/__init__
# description: pdf_threat_audit 도메인의 공개 API를 PEP 562 지연 import로 노출하는 패키지 초기화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 파이프라인 파서(pdf_page_ingestor)를 pipeline 패키지로 이관해 위협 감사 도메인 응집도를 회복하고,
#   pdf_audit_models·pdf_byte_inspector·threat_intel_client 공개 심볼 전체를 PEP 562로 지연 노출한다.
#   참고: 『클린 소프트웨어』 ADP·CCP·CRP, PEP 562(https://peps.python.org/pep-0562/).
# [동작] _EXPORTS 사전을 lazy_loader.resolve_lazy_attribute에 위임해 최초 접근 시 하위 모듈을 로드한다.
# [확인] tests/runtime_env/test_workspace_settings.py Facade 완전성·순환참조 0건 테스트 통과.
# [한계] 신규 공개 심볼 추가 시 _EXPORTS 매핑을 함께 갱신해야 한다.
"""pdf_threat_audit 도메인: 공유 감사 모델, 로컬 PDF 바이트 검사기 및 위협 인텔리전스 감사 클라이언트."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any

from doctree.runtime_env.lazy_loader import resolve_lazy_attribute

_EXPORTS = MappingProxyType({  # ---- 1
    "LocalPdfAudit": "pdf_audit_models",
    "LocalPdfInspection": "pdf_audit_models",
    "PdfByteInspection": "pdf_audit_models",
    "ThreatIntelProvider": "pdf_audit_models",
    "VerdictStatus": "pdf_audit_models",
    "VtVerdict": "pdf_audit_models",
    "DANGEROUS_PDF_TAGS": "pdf_byte_inspector",
    "compute_sha256": "pdf_byte_inspector",
    "discover_local_pdfs": "pdf_byte_inspector",
    "inspect_pdf_bytes": "pdf_byte_inspector",
    "VT_API_URL": "threat_intel_client",
    "VirusTotalClient": "threat_intel_client",
    "audit_drive_records": "threat_intel_client",
    "audit_local_pdfs": "threat_intel_client",
    "check_hashes_with_vt": "threat_intel_client",
    "load_vt_cache": "threat_intel_client",
    "query_virustotal_hash": "threat_intel_client",
    "save_vt_cache": "threat_intel_client",
})

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    return resolve_lazy_attribute(__name__, globals(), _EXPORTS, name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


# ======== 노트 ========
# 1 지연 로딩 수출표
#   설명: 공유 모델(pdf_audit_models)을 최하위로 두어 pdf_byte_inspector와 threat_intel_client 간 순환참조를 제거하고 pdf_page_ingestor는 pipeline 패키지로 분리했다.
#   관련: PEP 562 (https://peps.python.org/pep-0562/)
