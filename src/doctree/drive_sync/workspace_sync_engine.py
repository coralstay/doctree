# ---
# title: workspace_sync_engine
# description: 드라이브 스냅샷과 로컬 contents/ 를 SHA-256으로 3-Way 비교하고 도서를 가져오는(pull) 동기화 엔진
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 구글 드라이브 스냅샷과 로컬 워크스페이스 contents/ 간 SHA-256 3-Way 비교·스트리밍 다운로드를
#   고유 임시파일(build_temp_prefix+mkstemp+fsync+descriptor_closed)·배타적 캐시 락·읽기/쓰기 심링크 차단(CWE-59)·선택적 Google API 지연 로딩으로 안전하게 수행한다.
#   참고: 『데이터 중심 어플리케이션 설계』 Ch.3, 『굳코드 배드코드』 Ch.4, 『소프트웨어 아키텍처 The Hard Parts』 동기화 정합성,
#   『실용주의 프로그래머』 Ch.5(결합 분리), 『Code Complete 2』 Ch.5·Ch.8·Ch.19(중첩 <=3),
#   OWASP ASVS v5.0 V5.3.2, MITRE CWE-59, FIPS 180-4 SHA-256, POSIX.1-2024 NAME_MAX/fsync(2)/rename(2)/flock(2).
# [동작] 입력: 드라이브 스냅샷 레코드·로컬 워크스페이스 경로 → 처리: 캐시 기반 고속 SHA-256 스캔,
#   3-Way 비교, mkstemp 기반 스트리밍 다운로드·무결성 검증·원자 교체 → 출력: SyncComparisonResult 및 저장 경로.
# [확인] pytest tests/drive_sync/test_workspace_sync_engine.py (캐시 락·외부 심링크 차단·중단 정리·Hypothesis).
# [한계] 네트워크 전송 재시도는 googleapiclient의 단일 청크 재시도(num_retries=3)에 의존한다.
"""구글 드라이브 스냅샷(SHA-256) ⟷ 로컬 워크스페이스 contents/(SHA-256) 고속 스캔·3-Way 비교 및 도서 가져오기(pull) 엔진."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from doctree.runtime_env.atomic_io import (
    atomic_write_bytes,
    atomic_write_text,
    build_temp_prefix,
    compute_sha256,
    file_lock,
)
from doctree.runtime_env.boundary_errors import (
    ClassificationError,
    DriveListError,
    SnapshotStorageError,
)
from doctree.runtime_env.pdf_primitives import discover_local_pdfs
from doctree.runtime_env.workspace_settings import (
    PathLike,
    format_record_path,
    normalize_nfc,
)

HttpRequest: Any = None
MediaIoBaseDownload: Any = None

__all__ = [
    "LocalPdfEntry",
    "MatchedPdfGroup",
    "PullOptions",
    "SyncComparisonResult",
    "compare_drive_and_local",
    "discover_workspace_content_dirs",
    "format_sync_report",
    "load_local_contents_cache",
    "pull_drive_pdf_to_project",
    "resolve_drive_record_for_pull",
    "sanitize_pdf_filename",
    "save_local_contents_cache",
    "scan_workspace_contents",
    "scan_workspace_pdf_entries",
]

Record = Mapping[str, Any]
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")


@dataclass(frozen=True, slots=True)
class LocalPdfEntry:
    """로컬 워크스페이스 프로젝트의 contents/ 하위 PDF 메타데이터 및 SHA-256 레코드."""

    relative_path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class MatchedPdfGroup:
    """드라이브 스냅샷과 로컬 contents/ 양쪽 모두에 존재하는 동일 SHA-256 도서 묶음."""

    sha256: str
    drive_records: tuple[dict, ...]
    local_entries: tuple[LocalPdfEntry, ...]


@dataclass(frozen=True, slots=True)
class PullOptions:
    """도서 단일 다운로드(`pull_drive_pdf_to_project`)의 형식화된 선택 옵션 객체."""

    subdir: str | None = None
    output_name: str | None = None
    cache_path: PathLike | None = None


@dataclass(frozen=True, slots=True)
class SyncComparisonResult:
    """드라이브 ⟷ 로컬 contents/ 3-Way 정합성 비교 결과."""

    drive_only: tuple[dict, ...]
    local_only: tuple[LocalPdfEntry, ...]
    matched: tuple[MatchedPdfGroup, ...]
    cache_hits: int
    recomputed: int


def _parse_local_cache_entry(key: Any, raw_entry: Any) -> tuple[str, dict[str, Any]] | None:
    """로컬 해시 캐시의 단일 키-값 쌍이 유효하면 (NFC 정규화 키, 캐시 레코드)를 반환한다."""
    if not isinstance(key, str) or not key.strip() or not isinstance(raw_entry, dict):
        return None
    sha256 = str(raw_entry.get("sha256", "")).lower()
    size = raw_entry.get("size_bytes")
    mtime_ns = raw_entry.get("mtime_ns")
    if (
        not _SHA256_RE.match(sha256)
        or type(size) is not int
        or size < 0
        or type(mtime_ns) is not int
        or mtime_ns < 0
    ):
        return None
    return normalize_nfc(key), {
        "size_bytes": size,
        "mtime_ns": mtime_ns,
        "sha256": sha256,
    }


def load_local_contents_cache(cache_path: PathLike | None) -> dict[str, dict]:
    """로컬 contents/ 해시 캐시(snapshots/.local_contents_cache.json)를 로드한다."""
    if not cache_path:
        return {}
    cache_file = Path(cache_path)
    if not cache_file.is_file():
        return {}
    try:
        raw = json.loads(cache_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    loaded_cache: dict[str, dict] = {}
    for key, raw_entry in raw.items():
        if (parsed := _parse_local_cache_entry(key, raw_entry)) is not None:
            loaded_cache[parsed[0]] = parsed[1]
    return loaded_cache


def save_local_contents_cache(cache_path: PathLike, cache: Mapping[str, dict]) -> Path:
    """로컬 contents/ 해시 캐시를 배타적 파일 락과 원자적 쓰기로 저장한다."""
    target = Path(cache_path)
    payload = {normalize_nfc(cache_key): dict(cache_entry) for cache_key, cache_entry in sorted(cache.items())}
    text = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    try:
        with file_lock(target.with_name(f".{target.name}.lock")):
            return atomic_write_text(target, text)
    except OSError as exc:
        raise SnapshotStorageError(f"{target}: 로컬 해시 캐시 저장 실패: {exc}") from exc


def discover_workspace_content_dirs(workspace_dir: PathLike) -> list[Path]:
    """워크스페이스 하위 프로젝트들의 contents/ 디렉터리 목록을 정렬해 반환한다."""
    workspace_root = Path(workspace_dir).resolve()
    if not workspace_root.is_dir():
        return []
    return sorted(
        entry / "contents"
        for entry in workspace_root.iterdir()
        if entry.is_dir() and not entry.name.startswith(".") and (entry / "contents").is_dir()
    )


def _resolve_confined_relative_path(workspace_root: Path, pdf_path: Path) -> str:
    resolved_pdf = pdf_path.resolve()
    if not resolved_pdf.is_relative_to(workspace_root):
        raise ClassificationError(f"워크스페이스 외부 심볼릭 링크는 허용되지 않습니다: {pdf_path}")
    return normalize_nfc(resolved_pdf.relative_to(workspace_root).as_posix())


def _compute_sha256_safe(pdf_path: Path) -> str:
    try:
        return compute_sha256(pdf_path)
    except OSError:
        return ""


def _discover_scan_pdf_paths(workspace_root: Path, *, exclude_hidden: bool) -> list[Path]:
    content_roots = discover_workspace_content_dirs(workspace_root)
    if not content_roots:
        return []
    pdf_paths = discover_local_pdfs(content_roots)
    if not exclude_hidden:
        return pdf_paths
    return [
        entry
        for entry in pdf_paths
        if not any(part.startswith(".") for part in entry.relative_to(workspace_root).parts)
    ]


def scan_workspace_pdf_entries(  # ---- 1
    workspace_dir: PathLike,
    *,
    cache_path: PathLike | None = None,
    persist_cache: bool = True,
    exclude_hidden: bool = False,
) -> tuple[list[tuple[Path, LocalPdfEntry]], int, int]:
    """워크스페이스 contents/를 단일 순회해 ((원본 Path, LocalPdfEntry) 목록, 캐시 적중 수, 재계산 수)를 반환한다."""
    workspace_root = Path(workspace_dir).resolve()
    pdf_paths = _discover_scan_pdf_paths(workspace_root, exclude_hidden=exclude_hidden)
    if not pdf_paths:
        return [], 0, 0

    prior_cache = load_local_contents_cache(cache_path)
    next_cache: dict[str, dict] = {}
    pairs: list[tuple[Path, LocalPdfEntry]] = []
    cache_hits = 0
    recomputed = 0

    for pdf_path in pdf_paths:
        stat = pdf_path.stat()
        rel_path = _resolve_confined_relative_path(workspace_root, pdf_path)
        size_bytes = int(stat.st_size)
        mtime_ns = int(stat.st_mtime_ns)

        cached = prior_cache.get(rel_path)
        if cached is not None and cached["size_bytes"] == size_bytes and cached["mtime_ns"] == mtime_ns:
            sha256 = cached["sha256"]
            cache_hits += 1
        else:
            sha256 = _compute_sha256_safe(pdf_path)
            recomputed += 1

        pairs.append((pdf_path, LocalPdfEntry(relative_path=rel_path, sha256=sha256)))
        if sha256:
            next_cache[rel_path] = {"size_bytes": size_bytes, "mtime_ns": mtime_ns, "sha256": sha256}

    pairs.sort(key=lambda pair: pair[1].relative_path)
    if cache_path and persist_cache:
        save_local_contents_cache(cache_path, next_cache)
    return pairs, cache_hits, recomputed


def scan_workspace_contents(
    workspace_dir: PathLike,
    *,
    cache_path: PathLike | None = None,
    persist_cache: bool = True,
    exclude_hidden: bool = False,
) -> tuple[list[LocalPdfEntry], int, int]:
    """워크스페이스 하위 프로젝트들의 contents/ 폴더를 고속 스캔하여 (LocalPdfEntry 목록, 캐시 적중 수, 재계산 수)를 반환한다."""
    pairs, cache_hits, recomputed = scan_workspace_pdf_entries(
        workspace_dir,
        cache_path=cache_path,
        persist_cache=persist_cache,
        exclude_hidden=exclude_hidden,
    )
    return [entry for _, entry in pairs], cache_hits, recomputed


def _normalize_drive_record(raw: Record) -> dict[str, Any]:
    """드라이브 스냅샷 레코드의 파일명과 폴더 경로를 NFC로 정규화한 사본을 반환한다."""
    return {
        **dict(raw),
        "name": normalize_nfc(raw.get("name")),
        "folder_path": normalize_nfc(raw.get("folder_path")),
    }


def _drive_record_sort_key(record: Record) -> tuple[str, str, str]:
    """드라이브 레코드를 (폴더 경로, 파일명, 파일 ID) 순으로 정렬하는 키."""
    return (record["folder_path"], record["name"], str(record.get("id", "")))


def _group_drive_by_sha(drive_records: Iterable[Record]) -> tuple[dict[str, list[dict]], list[dict]]:
    drive_by_sha: dict[str, list[dict]] = {}
    drive_without_sha: list[dict] = []
    for raw in drive_records:
        normalized_record = _normalize_drive_record(raw)
        sha256 = str(normalized_record.get("sha256") or "").strip().lower()
        (drive_by_sha.setdefault(sha256, []) if sha256 else drive_without_sha).append(normalized_record)
    return drive_by_sha, drive_without_sha


def _group_local_by_sha(
    local_entries: Iterable[LocalPdfEntry],
) -> tuple[dict[str, list[LocalPdfEntry]], list[LocalPdfEntry]]:
    local_by_sha: dict[str, list[LocalPdfEntry]] = {}
    local_without_sha: list[LocalPdfEntry] = []
    for entry in local_entries:
        norm_entry = LocalPdfEntry(
            relative_path=normalize_nfc(entry.relative_path),
            sha256=entry.sha256.strip().lower(),
        )
        target = local_by_sha.setdefault(norm_entry.sha256, []) if norm_entry.sha256 else local_without_sha
        target.append(norm_entry)
    return local_by_sha, local_without_sha


def compare_drive_and_local(  # ---- 2
    drive_records: Iterable[Record],
    local_entries: Iterable[LocalPdfEntry],
    *,
    cache_hits: int = 0,
    recomputed: int = 0,
) -> SyncComparisonResult:
    """드라이브 스냅샷 레코드와 로컬 PDF 엔트리를 SHA-256 해시 기준으로 3-Way 대조한다."""
    drive_by_sha, drive_without_sha = _group_drive_by_sha(drive_records)
    local_by_sha, local_without_sha = _group_local_by_sha(local_entries)

    drive_shas = set(drive_by_sha.keys())
    local_shas = set(local_by_sha.keys())

    drive_only: list[dict] = list(drive_without_sha)
    for sha in drive_shas - local_shas:
        drive_only.extend(drive_by_sha[sha])
    drive_only.sort(key=_drive_record_sort_key)

    local_only: list[LocalPdfEntry] = list(local_without_sha)
    for sha in local_shas - drive_shas:
        local_only.extend(local_by_sha[sha])
    local_only.sort(key=lambda entry: (entry.relative_path, entry.sha256))

    matched: list[MatchedPdfGroup] = []
    for sha in drive_shas & local_shas:
        sorted_drive_records = sorted(drive_by_sha[sha], key=_drive_record_sort_key)
        sorted_local_entries = sorted(local_by_sha[sha], key=lambda entry: entry.relative_path)
        matched.append(
            MatchedPdfGroup(
                sha256=sha,
                drive_records=tuple(sorted_drive_records),
                local_entries=tuple(sorted_local_entries),
            )
        )
    matched.sort(key=lambda group: (group.drive_records[0]["name"], group.sha256))

    return SyncComparisonResult(
        drive_only=tuple(drive_only),
        local_only=tuple(local_only),
        matched=tuple(matched),
        cache_hits=cache_hits,
        recomputed=recomputed,
    )


def _format_matched_group(group: MatchedPdfGroup) -> str:
    drive_name = group.drive_records[0]["name"]
    local_locations = ", ".join(entry.relative_path for entry in group.local_entries)
    return f"- {drive_name} ⟷ {local_locations} (sha256={group.sha256[:12]}...)"


def format_sync_report(result: SyncComparisonResult, total_drive: int, total_local: int) -> str:
    """3-Way 동기화 비교 결과를 터미널 출력용 문자열로 포맷한다."""
    lines = [
        (
            f"🔄 3-Way 동기화 현황: 드라이브 스냅샷 {total_drive}권 · "
            f"로컬 {total_local}개 (캐시 적중 {result.cache_hits} · 재계산 {result.recomputed}) ➔ "
            f"양쪽 일치 {len(result.matched)}권 · 드라이브 전용 {len(result.drive_only)}권 · 로컬 전용 {len(result.local_only)}개"
        ),
        "",
        f"[양쪽 일치 (Matched: {len(result.matched)}권)]",
    ]
    if result.matched:
        lines.extend(_format_matched_group(group) for group in result.matched)
    else:
        lines.append("양쪽 일치하는 도서가 없습니다.")

    lines.extend(["", f"[드라이브에만 있는 것 (Drive Only: {len(result.drive_only)}권)]"])
    if result.drive_only:
        lines.extend(
            f"- {record['name']} (id={record.get('id', '')}, path={format_record_path(record)})"
            for record in result.drive_only
        )
    else:
        lines.append("드라이브 전용 도서가 없습니다.")

    lines.extend(["", f"[로컬에만 있는 것 (Local Only: {len(result.local_only)}개)]"])
    if result.local_only:
        lines.extend(
            f"- {entry.relative_path} (sha256={entry.sha256[:12]}...)"
            for entry in result.local_only
        )
    else:
        lines.append("로컬 전용 도서가 없습니다.")

    return "\n".join(lines) + "\n"


def _raise_if_ambiguous_or_return_single(
    matches: list[dict],
    ambiguous_message: str,
) -> dict | None:
    """매칭된 레코드가 1건이면 반환하고, 2건 이상이면 ClassificationError를 발생시킨다."""
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ClassificationError(ambiguous_message)
    return None


def _match_record_by_sha(normalized_records: list[dict[str, Any]], lowered_query: str) -> dict[str, Any] | None:
    sha_matches = [
        record for record in normalized_records if str(record.get("sha256") or "").strip().lower() == lowered_query
    ]
    ids = ", ".join(str(record.get("id", "")) for record in sha_matches)
    return _raise_if_ambiguous_or_return_single(
        sha_matches,
        f"동일한 SHA-256 해시의 도서가 {len(sha_matches)}권 있습니다. 파일 ID로 지정하세요: {ids}",
    )


def _match_record_by_exact_name(
    normalized_records: list[dict[str, Any]],
    lowered_query: str,
) -> dict[str, Any] | None:
    pdf_filename_query = lowered_query if lowered_query.endswith(".pdf") else f"{lowered_query}.pdf"
    exact_matches = [
        record for record in normalized_records if record["name"].lower() in (lowered_query, pdf_filename_query)
    ]
    ids = ", ".join(str(record.get("id", "")) for record in exact_matches)
    return _raise_if_ambiguous_or_return_single(
        exact_matches,
        f"동일한 이름의 도서가 {len(exact_matches)}권 있습니다. 파일 ID로 지정하세요: {ids}",
    )


def _match_record_by_substring(
    normalized_records: list[dict[str, Any]],
    normalized_query: str,
    lowered_query: str,
) -> dict[str, Any] | None:
    sub_matches = [record for record in normalized_records if lowered_query in record["name"].lower()]
    candidates = ", ".join(f"{record['name']}({record.get('id', '')})" for record in sub_matches[:5])
    return _raise_if_ambiguous_or_return_single(
        sub_matches,
        f"검색어 {normalized_query!r}와 일치하는 도서가 {len(sub_matches)}권 있습니다. 더 구체적으로 지정하세요: {candidates}",
    )


def resolve_drive_record_for_pull(records: Iterable[Record], query: str) -> dict:  # ---- 3
    """사용자 질의(file_id, sha256, 파일명 또는 제목 키워드)로 스냅샷에서 단일 도서 레코드를 찾는다."""
    normalized_query = normalize_nfc(query).strip()
    if not normalized_query:
        raise ClassificationError("가져올 도서 식별자(파일 ID, SHA-256 또는 도서명)를 지정하세요.")

    normalized_records = [_normalize_drive_record(record) for record in records]
    for record in normalized_records:
        if str(record.get("id", "")) == normalized_query:
            return record

    lowered_query = normalized_query.lower()
    for candidate in (
        _match_record_by_sha(normalized_records, lowered_query),
        _match_record_by_exact_name(normalized_records, lowered_query),
        _match_record_by_substring(normalized_records, normalized_query, lowered_query),
    ):
        if candidate is not None:
            return candidate

    raise ClassificationError(f"스냅샷에서 {normalized_query!r} 도서를 찾을 수 없습니다.")


_UNSAFE_FILENAME_CHARS_TABLE: Mapping[int, str] = MappingProxyType(
    str.maketrans(
        {
            **dict.fromkeys((*range(32), *range(127, 160), 0x2028, 0x2029), " "),
            "/": "-",
            "\\": "-",
        }
    )
)
_LEADING_DOT_OR_SPACE_RE = re.compile(r"^[\s.]+")
_TRIVIAL_STEM_CHARS_RE = re.compile(r"[\s.\-]+")


def _clean_filename_candidate(raw: str | None) -> str:
    if raw is None:
        return ""
    translated = normalize_nfc(raw).translate(_UNSAFE_FILENAME_CHARS_TABLE)
    return "".join(ch if ch.isprintable() else " " for ch in translated).strip()


def _sanitize_pdf_filename(output_name: str | None, fallback_name: str) -> str:  # ---- 4
    """출력 파일명에서 경로 구분자와 위험 문자를 제거하고 .pdf 확장자를 보장한다."""
    raw_filename = _clean_filename_candidate(output_name) or _clean_filename_candidate(fallback_name)
    safe_stem = normalize_nfc(_LEADING_DOT_OR_SPACE_RE.sub("", raw_filename))
    stem_body = safe_stem[:-4] if safe_stem.lower().endswith(".pdf") else safe_stem
    if not _TRIVIAL_STEM_CHARS_RE.sub("", stem_body) or safe_stem.lower() == "pdf":
        raise ClassificationError(f"유효하지 않은 출력 파일명입니다: {output_name or fallback_name!r}")
    return safe_stem if safe_stem.lower().endswith(".pdf") else f"{safe_stem}.pdf"


def sanitize_pdf_filename(output_name: str | None, fallback_name: str) -> str:
    """외부 모듈에서 재사용하는 정규화 PDF 파일명 생성 공개 진입점."""
    return _sanitize_pdf_filename(output_name, fallback_name)


def _parse_safe_path_segments(raw_path: str, error_label: str) -> tuple[str, ...]:  # ---- 5
    """슬래시(/)로 구분된 상대 경로 문자열의 모든 세그먼트가 안전한지 검증해 튜플로 반환한다."""
    normalized_path = normalize_nfc(raw_path).strip().strip("/")
    if not normalized_path or not normalized_path.isprintable() or "\\" in normalized_path:
        raise ClassificationError(f"유효하지 않은 {error_label}입니다: {raw_path!r}")
    parts = tuple(normalized_path.split("/"))
    if any(not part or not part.strip() or part in (".", "..") for part in parts):
        raise ClassificationError(f"유효하지 않은 {error_label}입니다: {raw_path!r}")
    return parts


def _resolve_pull_target_dir(  # ---- 6
    workspace_root: Path,
    project: str,
    subdir: str | None = None,
    *,
    book_dir_name: str | None = None,
) -> Path:
    """대상 프로젝트 경로와 --subdir로부터 contents/ 하위 대상 폴더를 결정한다.

    하위 경로(<project>/<경로> 또는 --subdir)를 지정하지 않으면 도서 파일명(확장자 제외)과
    같은 이름의 디렉토리(contents/<도서명>/)를 대상 폴더로 사용한다.
    """
    proj_parts = _parse_safe_path_segments(project, "대상 프로젝트 이름")
    project_root = proj_parts[0]
    inline_sub = proj_parts[2:] if len(proj_parts) > 1 and proj_parts[1] == "contents" else proj_parts[1:]
    extra_sub: tuple[str, ...] = ()
    if subdir is not None:
        sub_parts = _parse_safe_path_segments(subdir, "하위 경로(subdir)")
        extra_sub = sub_parts[1:] if sub_parts[0] == "contents" else sub_parts
    if not inline_sub and not extra_sub and book_dir_name:
        extra_sub = (book_dir_name,)
    return workspace_root.joinpath(project_root, "contents", *inline_sub, *extra_sub)


_DOWNLOAD_CHUNK_BYTES = 32 * 1024 * 1024


def _verify_sha256_or_raise(actual_sha: str, expected_sha256: str) -> None:
    if expected_sha256 and actual_sha != expected_sha256:  # ---- 7
        raise DriveListError(
            f"다운로드한 파일의 SHA-256 해시가 스냅샷과 일치하지 않습니다 ({actual_sha} != {expected_sha256})."
        )


def _get_media_downloader() -> Any:
    if MediaIoBaseDownload is not None:
        return MediaIoBaseDownload
    try:
        from googleapiclient.http import MediaIoBaseDownload as GoogleMediaIoBaseDownload
    except ImportError as exc:
        raise DriveListError("google-api-python-client 패키지가 설치되어 있지 않습니다.") from exc
    return GoogleMediaIoBaseDownload


def _is_google_http_request(request: Any) -> bool:
    request_class = HttpRequest
    if request_class is None:
        try:
            from googleapiclient.http import HttpRequest as GoogleHttpRequest
        except ImportError:
            return False
        request_class = GoogleHttpRequest
    return isinstance(request, request_class)


def _download_request_to_stream(request: Any, output_stream: Any, file_id: str) -> None:
    downloader_class = _get_media_downloader()
    try:
        downloader = downloader_class(output_stream, request, chunksize=_DOWNLOAD_CHUNK_BYTES)
        done = False
        while not done:
            _, done = downloader.next_chunk(num_retries=3)
        output_stream.flush()
        os.fsync(output_stream.fileno())
    except Exception as exc:
        raise DriveListError(f"구글 드라이브 파일 다운로드 실패 ({file_id}): {exc}") from exc


def _stream_http_request_to_dest(
    request: Any,
    file_id: str,
    dest_path: Path,
    expected_sha256: str,
) -> None:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    temp_file_descriptor, raw_temp_path = tempfile.mkstemp(
        prefix=build_temp_prefix(dest_path.name),
        suffix=".dl_tmp",
        dir=dest_path.parent,
    )
    temp_file = Path(raw_temp_path)
    descriptor_closed = False
    try:
        with os.fdopen(temp_file_descriptor, "wb") as output_stream:
            descriptor_closed = True
            _download_request_to_stream(request, output_stream, file_id)
        _verify_sha256_or_raise(compute_sha256(temp_file), expected_sha256)
        temp_file.replace(dest_path)
    except BaseException:
        if not descriptor_closed:
            os.close(temp_file_descriptor)
        temp_file.unlink(missing_ok=True)
        raise


def _assert_no_symlink_dest_chain(workspace_root: Path, dest_path: Path) -> None:
    current = workspace_root
    for part in dest_path.relative_to(workspace_root).parts:
        current = current / part
        if current.is_symlink():
            raise ClassificationError(f"심볼릭 링크 대상 경로에는 저장할 수 없습니다: {current}")


def pull_drive_pdf_to_project(  # ---- 8
    drive: Any,
    records: Iterable[Record],
    query: str,
    project: str,
    *,
    workspace_dir: PathLike,
    options: PullOptions | None = None,
) -> tuple[dict, Path]:
    """스냅샷에서 도서를 찾아 로컬 프로젝트의 contents/<도서명>/(또는 지정한 하위 경로) 폴더로 내려받고 해시 캐시를 갱신한다."""
    pull_opts = options or PullOptions()
    record = resolve_drive_record_for_pull(records, query)
    workspace_root = Path(workspace_dir).resolve()
    safe_filename = _sanitize_pdf_filename(pull_opts.output_name, record["name"])
    target_contents_dir = _resolve_pull_target_dir(
        workspace_root,
        project,
        subdir=pull_opts.subdir,
        book_dir_name=safe_filename[:-4],
    )

    dest_path = target_contents_dir / safe_filename
    _assert_no_symlink_dest_chain(workspace_root, dest_path)
    file_id = str(record["id"])
    expected_sha256 = str(record.get("sha256") or "").strip().lower()

    if not getattr(drive, "service", None):
        raise DriveListError("구글 드라이브 서비스가 활성화되지 않았습니다 (자격 증명 파일 확인 필요).")
    request = drive.service.files().get_media(fileId=file_id)
    if _is_google_http_request(request):
        _stream_http_request_to_dest(request, file_id, dest_path, expected_sha256)
    else:
        try:
            data = bytes(request.execute())
        except Exception as exc:
            raise DriveListError(f"구글 드라이브 파일 다운로드 실패 ({file_id}): {exc}") from exc
        _verify_sha256_or_raise(hashlib.sha256(data).hexdigest(), expected_sha256)
        atomic_write_bytes(dest_path, data)

    if pull_opts.cache_path:
        scan_workspace_contents(workspace_root, cache_path=pull_opts.cache_path)

    return record, dest_path


# ======== 노트 ========
# 1 해시 캐시 고속 스캔
#   설명: 상대 경로 + size + mtime_ns가 같으면 저장된 SHA-256을 재사용하고 아니면 다시 계산한다. 워크스페이스 외부 심볼릭 링크는 차단하며 캐시 저장은 배타적 파일 락과 원자 교체로 보호한다.
#   관련: snapshots/.local_contents_cache.json (git 제외)
#   개념: 캐시 무효화(size+mtime)
# 2 SHA-256 3-Way 대조
#   설명: 파일명이 아니라 해시로 드라이브 전용 / 로컬 전용 / 양쪽 일치를 가른다. 해시가 없는 항목은 항상 한쪽 전용으로 분류해 오탐 일치를 만들지 않는다.
#   개념: 3-Way 비교
# 3 도서 식별 우선순위
#   설명: 파일 ID -> SHA-256 -> 정확한 파일명 -> 키워드 순으로 찾고, 단계마다 2건 이상이면 ClassificationError로 파일 ID 지정을 요구한다. 모호한 질의로 엉뚱한 책을 받지 않기 위함이다.
# 4 출력 파일명 정화
#   설명: 경로 구분자와 위험 문자를 제거하고, 앞의 점·공백과 의미 없는 이름('.pdf', '-')을 거부한다. 그 결과로만 .pdf 확장자를 보장한다.
# 5 안전한 상대 경로 세그먼트
#   설명: 빈 세그먼트, '.', '..', 역슬래시, 비출력 문자를 거부해 --subdir로 워크스페이스 밖에 쓰지 못하게 한다.
#   개념: path traversal
# 6 pull 대상 폴더 결정
#   설명: 하위 경로를 따로 주지 않으면 도서 파일명과 같은 contents/<도서명>/ 디렉터리를 쓴다.
# 7 무결성 대조
#   설명: 다운로드 바이트의 SHA-256이 스냅샷 값과 다르면 파일을 쓰지 않고 중단한다(손상·변조 방지). 스트리밍 경로는 mkstemp+fsync 후 중단(SIGINT 포함) 시 임시파일을 삭제한다.
# 8 pull 진입점
#   설명: 스냅샷에서 레코드를 찾아 내려받은 뒤 스냅샷의 SHA-256과 대조하고, 일치할 때만 원자적으로 저장한 다음 해시 캐시를 갱신한다.
