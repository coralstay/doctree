# ---
# title: threat_intel_client
# description: 해시 평판 조회 클라이언트(VirusTotal v3)와 배타 락 병합 로컬 캐시·로컬 PDF 감사 오케스트레이터
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 외부 VirusTotal API 호출 전 SHA-256 64자리 16진 형식을 강제해 경로 조작·SSRF(CWE-22/918)를 차단하고,
#   동시 실행 시 VT 캐시 Lost Update(CWE-367)와 감사 도중 파일 소실 TOCTOU 오류를 안전하게 처리한다.
#   참고: 『데이터 중심 어플리케이션 설계』 Ch.7(격리·Lost Update 방지), 『굳코드 배드코드』 Ch.2,
#   『클린 소프트웨어』 ADP/DIP, RFC 3986 §3.3 (https://datatracker.ietf.org/doc/html/rfc3986),
#   CWE-22 (https://cwe.mitre.org/data/definitions/22.html),
#   CWE-200 (https://cwe.mitre.org/data/definitions/200.html),
#   CWE-319 (https://cwe.mitre.org/data/definitions/319.html),
#   CWE-367 (https://cwe.mitre.org/data/definitions/367.html),
#   CWE-636 (https://cwe.mitre.org/data/definitions/636.html),
#   CWE-918 (https://cwe.mitre.org/data/definitions/918.html),
#   OWASP ASVS v5.0 (https://github.com/OWASP/ASVS),
#   NIST SP 800-218 SSDF PW.7/PW.8 (https://csrc.nist.gov/publications/detail/sp/800-218/final).
# [동작] pdf_audit_models와 pdf_byte_inspector를 단방향으로 참조해 SHA-256 검증 후 VirusTotal v3를 조회하고,
#   file_lock 아래에서 기존 캐시와 병합해 원자적으로 저장하며 로컬 PDF의 TOCTOU OSError를 안전 기록한다.
# [확인] tests/pdf_threat_audit/test_threat_intel_client.py 단위·TOCTOU·동시성·경계 테스트 통과.
# [한계] VT 무료 API 키는 분당 호출 수 제한이 있어 대량 미캐시 해시 조회 시 HTTP 429가 발생할 수 있다.
"""위협 인텔리전스 해시 평판 조회 클라이언트(ThreatIntelProvider Protocol · VirusTotal v3) 및 로컬 캐시."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from doctree.pdf_threat_audit.pdf_audit_models import (
    LocalPdfAudit,
    LocalPdfInspection,
    PdfByteInspection,
    ThreatIntelProvider,
    VerdictStatus,
    VtVerdict,
)
from doctree.pdf_threat_audit.pdf_byte_inspector import (
    compute_sha256,
    discover_local_pdfs,
    inspect_pdf_bytes,
)
from doctree.runtime_env.atomic_io import atomic_write_text, file_lock
from doctree.runtime_env.http_client import build_no_redirect_https_opener, execute_json_http_get
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc

__all__ = [
    "VT_API_URL",
    "ThreatIntelProvider",
    "VerdictStatus",
    "VirusTotalClient",
    "VtVerdict",
    "audit_drive_records",
    "audit_local_pdfs",
    "check_hashes_with_vt",
    "load_vt_cache",
    "query_virustotal_hash",
    "save_vt_cache",
]

VT_API_URL = "https://www.virustotal.com/api/v3/files/{sha256}"  # ---- 1
_VT_ALLOWED_HOST: Final[str] = "www.virustotal.com"
_VALID_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}\Z")
_VT_SAFE_OPENER: Final[urllib_request.OpenerDirector] = build_no_redirect_https_opener()


@dataclass(frozen=True, slots=True)
class VirusTotalClient:
    """VirusTotal API v3 기반 ThreatIntelProvider 구현체."""

    api_key: str = field(repr=False)
    timeout: float = 10.0
    opener: Any = field(default=None, repr=False)

    def query_hash(self, sha256: str) -> VtVerdict:
        """주입된 API 키와 타임아웃으로 단일 SHA-256 해시의 VirusTotal 평판을 조회한다."""
        return query_virustotal_hash(sha256, self.api_key, timeout=self.timeout, opener=self.opener)


_VALID_VERDICT_STATUSES: frozenset[str] = frozenset(item.value for item in VerdictStatus)
_COUNT_FIELDS: tuple[str, ...] = ("malicious", "suspicious", "harmless", "undetected")


def _parse_cached_verdict(sha256: Any, item: Any) -> VtVerdict | None:
    """캐시 JSON의 단일 항목이 유효한 VtVerdict 스키마를 충족할 때만 인스턴스를 반환한다."""
    if not isinstance(sha256, str) or not sha256.strip() or not isinstance(item, dict):
        return None
    normalized_sha256 = sha256.strip().lower()
    status = str(item.get("status", VerdictStatus.CLEAN))
    if status not in _VALID_VERDICT_STATUSES:
        return None
    counts: dict[str, int] = {}
    for field_name in _COUNT_FIELDS:
        raw_count = item.get(field_name, 0)
        if type(raw_count) is not int or raw_count < 0:
            return None
        counts[field_name] = raw_count
    raw_detail = item.get("detail")
    return VtVerdict(
        sha256=normalized_sha256,
        status=status,
        malicious=counts["malicious"],
        suspicious=counts["suspicious"],
        harmless=counts["harmless"],
        undetected=counts["undetected"],
        detail="" if raw_detail is None else str(raw_detail),
    )


def load_vt_cache(cache_path: PathLike) -> dict[str, VtVerdict]:  # ---- 2
    """로컬 VirusTotal SHA-256 캐시 JSON을 방어적으로 로드해 유효 항목만 반환한다."""
    cache_file = Path(cache_path)
    if not cache_file.is_file():
        return {}
    try:
        raw = json.loads(cache_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    loaded_cache: dict[str, VtVerdict] = {}
    for sha256, item in raw.items():
        if (verdict := _parse_cached_verdict(sha256, item)) is not None:
            loaded_cache[verdict.sha256] = verdict
    return loaded_cache


def save_vt_cache(cache_path: PathLike, cache: dict[str, VtVerdict]) -> None:  # ---- 3
    """배타 파일 락 아래에서 디스크 캐시와 병합해 원자적으로 VT 캐시를 기록한다."""
    cache_file = Path(cache_path)
    lock_file = cache_file.parent / f".{cache_file.name}.lock"
    with file_lock(lock_file):
        merged = load_vt_cache(cache_file)
        merged.update(cache)
        payload = {
            sha256: {
                "status": str(verdict.status),
                "malicious": verdict.malicious,
                "suspicious": verdict.suspicious,
                "harmless": verdict.harmless,
                "undetected": verdict.undetected,
                "detail": verdict.detail,
            }
            for sha256, verdict in sorted(merged.items())
        }
        atomic_write_text(cache_file, json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n")


def _extract_analysis_stats(body: dict[str, Any]) -> dict[str, int]:
    """VirusTotal 응답 JSON에서 중첩된 last_analysis_stats 사전을 방어적으로 추출한다."""
    data_section = body.get("data")
    attributes_section = data_section.get("attributes") if isinstance(data_section, dict) else None
    stats_section = attributes_section.get("last_analysis_stats") if isinstance(attributes_section, dict) else None
    raw_stats = stats_section if isinstance(stats_section, dict) else {}
    return {
        field_name: raw_count if (type(raw_count := raw_stats.get(field_name, 0)) is int and raw_count >= 0) else 0
        for field_name in _COUNT_FIELDS
    }


def _validate_vt_endpoint_url(url: str) -> str | None:
    parsed = urllib_parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != _VT_ALLOWED_HOST or parsed.port not in (None, 443):
        return f"허용되지 않은 VirusTotal API 엔드포인트입니다: {parsed.scheme}://{parsed.hostname or ''}"
    return None


def _resolve_vt_urlopen(opener: Any) -> Any:
    if opener is None:
        return _VT_SAFE_OPENER.open
    if isinstance(opener, urllib_request.OpenerDirector):
        return opener.open
    return opener


def query_virustotal_hash(
    sha256: str,
    api_key: str,
    timeout: float = 10.0,
    *,
    opener: Any = None,
) -> VtVerdict:  # ---- 4
    """VirusTotal API v3에서 SHA-256 해시 평판을 조회한다 (64자리 hex·호스트 고정·리다이렉트 차단)."""
    normalized_sha256 = sha256.strip().lower()
    if not _VALID_SHA256_RE.fullmatch(normalized_sha256):
        return VtVerdict(
            sha256=normalized_sha256,
            status=VerdictStatus.ERROR,
            detail=f"유효하지 않은 SHA-256 해시 형식입니다: {normalized_sha256!r}",
        )
    target_url = VT_API_URL.format(sha256=normalized_sha256)
    if opener is None and (endpoint_err := _validate_vt_endpoint_url(target_url)):
        return VtVerdict(sha256=normalized_sha256, status=VerdictStatus.ERROR, detail=endpoint_err)
    response = execute_json_http_get(
        target_url,
        headers={"x-apikey": api_key, "Accept": "application/json"},
        timeout=timeout,
        service_name="VirusTotal",
        urlopen=_resolve_vt_urlopen(opener),
        allow_insecure_http=opener is not None,
        allow_private_hosts=opener is not None,
    )
    if response.body is None:
        if response.status_code == 404:
            return VtVerdict(sha256=normalized_sha256, status=VerdictStatus.NOT_FOUND, detail="VirusTotal 미등록 해시")
        return VtVerdict(sha256=normalized_sha256, status=VerdictStatus.ERROR, detail=response.error_detail)

    stats = _extract_analysis_stats(response.body)
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    if malicious > 0:
        status = VerdictStatus.MALICIOUS
    elif suspicious > 0:
        status = VerdictStatus.SUSPICIOUS
    else:
        status = VerdictStatus.CLEAN

    return VtVerdict(
        sha256=normalized_sha256,
        status=status,
        malicious=malicious,
        suspicious=suspicious,
        harmless=stats["harmless"],
        undetected=stats["undetected"],
    )


def _resolve_single_hash_verdict(
    sha256: str,
    cache: dict[str, VtVerdict],
    active_provider: ThreatIntelProvider | None,
    new_entries: dict[str, VtVerdict],
) -> VtVerdict | None:
    cached = cache.get(sha256)
    if cached is not None and cached.status != VerdictStatus.ERROR:
        return cached
    if active_provider is None:
        return None
    verdict = active_provider.query_hash(sha256)
    if verdict.status != VerdictStatus.ERROR:
        cache[sha256] = verdict
        new_entries[sha256] = verdict
    return verdict


def _collect_normalized_hashes(sha256_list: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for raw_hash in sha256_list:
        if isinstance(raw_hash, str):
            normalized_sha256 = raw_hash.strip().lower()
            if normalized_sha256:
                seen[normalized_sha256] = None
    return list(seen)


def check_hashes_with_vt(  # ---- 5
    sha256_list: Iterable[str],
    api_key: str | None,
    cache_path: PathLike | None = None,
    *,
    provider: ThreatIntelProvider | None = None,
) -> dict[str, VtVerdict]:
    """SHA-256 목록을 캐시 우선으로 조회하고, 미캐시 항목만 위협 인텔리전스 프로바이더로 확인한다."""
    cache = load_vt_cache(cache_path) if cache_path else {}
    active_provider = provider if provider is not None else (VirusTotalClient(api_key) if api_key else None)
    results: dict[str, VtVerdict] = {}
    new_entries: dict[str, VtVerdict] = {}

    for sha256 in _collect_normalized_hashes(sha256_list):
        verdict = _resolve_single_hash_verdict(sha256, cache, active_provider, new_entries)
        if verdict is not None:
            results[sha256] = verdict

    if new_entries and cache_path:
        save_vt_cache(cache_path, new_entries)
    return results


def audit_drive_records(  # ---- 6
    records: Iterable[dict[str, Any]],
    api_key: str | None,
    cache_path: PathLike | None = None,
    *,
    provider: ThreatIntelProvider | None = None,
) -> tuple[int, list[tuple[dict[str, Any], VtVerdict]]]:
    """드라이브 스냅샷 레코드들의 SHA-256 해시를 위협 인텔리전스 프로바이더(또는 로컬 캐시)로 점검한다."""
    record_list = list(records)
    verdicts = check_hashes_with_vt(
        (str(record.get("sha256") or "") for record in record_list),
        api_key=api_key,
        cache_path=cache_path,
        provider=provider,
    )
    flagged: list[tuple[dict[str, Any], VtVerdict]] = []
    for record in record_list:
        sha256 = str(record.get("sha256") or "").strip().lower()
        verdict = verdicts.get(sha256)
        if verdict and (verdict.is_flagged or verdict.is_error):
            flagged.append((record, verdict))
    verified_count = sum(1 for verdict in verdicts.values() if not verdict.is_error)
    return verified_count, flagged


def _inspect_single_local_pdf_safe(pdf_file: Path) -> LocalPdfInspection:
    try:
        sha256 = compute_sha256(pdf_file)
        inspection = inspect_pdf_bytes(pdf_file)
        return LocalPdfInspection(path=pdf_file, sha256=sha256, inspection=inspection)
    except OSError:
        return LocalPdfInspection(path=pdf_file, sha256="", inspection=PdfByteInspection(False, False, ()))


def audit_local_pdfs(  # ---- 7
    roots: Iterable[PathLike],
    api_key: str | None = None,
    cache_path: PathLike | None = None,
    *,
    provider: ThreatIntelProvider | None = None,
) -> list[LocalPdfAudit]:
    """로컬 PDF 파일들의 SHA-256, 헤더/EOF 무결성, 위험 태그(/JS, /Launch 등), 위협 평판을 점검한다."""
    pdfs = discover_local_pdfs(roots)
    inspections = [_inspect_single_local_pdf_safe(pdf_file) for pdf_file in pdfs]
    verdicts = check_hashes_with_vt(
        (item.sha256 for item in inspections if item.sha256),
        api_key=api_key,
        cache_path=cache_path,
        provider=provider,
    )

    return [
        LocalPdfAudit(
            path=normalize_nfc(item.path),
            sha256=item.sha256,
            valid_pdf_header=item.inspection.valid_header,
            valid_pdf_eof=item.inspection.valid_eof,
            dangerous_tags=item.inspection.dangerous_tags,
            vt_verdict=verdicts.get(item.sha256) if item.sha256 else None,
        )
        for item in inspections
    ]


# ======== 노트 ========
# 1 VirusTotal 조회 URL
#   설명: 파일을 업로드하지 않고 SHA-256 해시로만 평판을 묻는 v3 엔드포인트다.
#   관련: https://docs.virustotal.com/reference/file-info
# 2 손상 캐시는 빈 캐시
#   설명: 캐시 파일이 없거나 JSON 손상이면 빈 사전으로 시작해 감사를 중단하지 않는다.
#   관련: 『Code Complete 2』 Ch.8(방어적 오류 처리)
# 3 배타 락 병합 저장
#   설명: 동시 실행 프로세스가 서로의 VT 캐시 엔트리를 덮어쓰지 않도록 file_lock 아래에서 병합 저장한다.
#   관련: 『데이터 중심 어플리케이션 설계』 Ch.7
# 4 SHA-256 64자리 hex 사전 검증
#   설명: '../users/me' 같은 경로 조작·쿼리 문자열을 HTTP 요청 전에 차단해 API 키 유출과 SSRF를 막는다.
#   관련: RFC 3986 §3.3 (https://datatracker.ietf.org/doc/html/rfc3986), CWE-22 (https://cwe.mitre.org/data/definitions/22.html), CWE-918 (https://cwe.mitre.org/data/definitions/918.html)
# 5 캐시 우선 조회
#   설명: ERROR 판정은 캐시에 저장하지 않아 일시적 장애가 다음 실행에서 재시도된다.
# 6 스냅샷 해시 감사
#   설명: VtVerdict.is_flagged 단일 판정 술어(status가 MALICIOUS/SUSPICIOUS이거나 malicious > 0 또는 suspicious > 0)에 해당하는 레코드만 flagged로 반환한다.
#   관련: src/doctree/pdf_threat_audit/pdf_audit_models.py (VtVerdict.is_flagged)
#   개념: 단일 판정 술어(Tell, Don't Ask)
# 7 로컬 PDF 감사 및 TOCTOU 방어
#   설명: 탐색 직후 파일이 삭제되거나 권한이 바뀐 경우 전체 감사를 중단하지 않고 불안전(valid_pdf_header=False)으로 기록한다.
#   관련: CWE-367 (https://cwe.mitre.org/data/definitions/367.html)
