# ---
# title: snippet_registry
# description: 실습 코드의 snippet 표식을 추출하고 SHA-256 검증 레지스트리와 마크다운·블로그 내보내기를 제공한다
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 실습 코드(.py/.cpp/.c/.java/.sql/.ts/.tsx/.js/.sh)의 스니펫을 SHA-256 인간 검증 생애주기
#   (PENDING_REVIEW/VERIFIED/OUTDATED)로 관리하고, 미검증 스니펫의 무음 블로그 발행·혼합 상태 누락·
#   동일 파일 중복 심볼 덮어쓰기·YAML 프런트매터 인젝션·date_prefix 경로 탈출·tips/ 심링크 쓰기 탈출·동시 RMW 갱신 손실을 차단한다.
#   참고: 『굳코드 배드코드』 Ch.3(기본 안전 실패 Fail-Closed), 『소프트웨어 아키텍처 The Hard Parts』 Connascence of Value·원자성,
#   『리팩터링 2판』 Replace Magic Literal, 『Code Complete 2』 Ch.8·Ch.15, YAML 1.2,
#   OWASP ASVS v5.0 V5.3.2, NIST SP 800-218 SSDF PW.5, MITRE CWE-22/CWE-59.
# [동작] 입력: 프로젝트 디렉터리 → 처리: 경계 내 소스 스니펫 추출·SHA-256 대조·인간 승인 기록·
#   안전 이스케이프 프런트매터 및 충돌 회피 슬러그 블로그 내보내기 → 출력: SnippetRecord 및 마크다운 경로.
# [확인] pytest tests/content_taxonomy/test_snippet_registry.py (미검증 차단·프런트매터 인젝션·동명 심볼·Stateful·Hypothesis).
# [한계] 원격 블로그 배포 API 호출은 수행하지 않으며 로컬 tips/posts/ 마크다운 파일 생성까지만 담당한다.
"""실습 코드(practice/) 내 [[snippet]] / @snippet 추출, SHA-256 인간 검증 레지스트리 및 마크다운·블로그 내보내기 엔진."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from doctree.runtime_env.atomic_io import atomic_write_text, file_lock
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import KST, PathLike, normalize_nfc

__all__ = [
    "SNIPPET_EXT_LANG_MAP",
    "SnippetRecord",
    "SnippetStatus",
    "export_snippets_blog_posts",
    "export_snippets_markdown",
    "format_snippets_report",
    "load_snippet_registry",
    "save_snippet_registry",
    "scan_project_snippets",
    "sync_snippet_registry",
    "verify_snippet",
]


class SnippetStatus(StrEnum):
    """스니펫의 인간 검증(Human-in-the-Loop) 및 해시 정합성 상태."""

    VERIFIED = "VERIFIED"
    PENDING_REVIEW = "PENDING_REVIEW"
    OUTDATED = "OUTDATED"


SNIPPET_EXT_LANG_MAP: Final[Mapping[str, str]] = MappingProxyType(
    {
        ".py": "python",
        ".cpp": "cpp",
        ".cc": "cpp",
        ".c": "c",
        ".h": "cpp",
        ".hpp": "cpp",
        ".java": "java",
        ".sql": "sql",
        ".ts": "typescript",
        ".tsx": "tsx",
        ".js": "javascript",
        ".sh": "bash",
    }
)

_SNIPPET_MARKER_RE: Final[re.Pattern[str]] = re.compile(  # ---- 1
    r"(?:\[\[\s*snippet(?:\s*\(\s*[\"']([^\"']*)[\"']\s*\))?\s*\]\]"
    r"|@snippet(?:\s*\(\s*[\"']([^\"']*)[\"']\s*\)|\s+([^\r\n]+))?)"
)
_INLINE_ATTR_RE: Final[re.Pattern[str]] = re.compile(
    r"\[\[\s*snippet(?:\s*\(\s*[\"'][^\"']*[\"']\s*\))?\s*\]\]\s*"
)
_DECL_SYMBOL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:def|class|struct|interface|enum|function)\s+([A-Za-z_][A-Za-z0-9_]*)"
    r"|([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:const\s*)?(?:noexcept\s*)?(?:(?:->|:)\s*[^\s{]+\s*)?\{"
    r"|(?:TABLE|VIEW|INDEX|FUNCTION|PROCEDURE|INTO|FROM|AS)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_RESERVED_KEYWORDS: Final[frozenset[str]] = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "sizeof", "main"}
)
_SLUG_UNSAFE_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9가-힣_\-]+")
_DATE_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")


@dataclass(frozen=True, slots=True)
class SnippetRecord:
    """practice/ 소스 파일에서 추출된 단일 [[snippet]] / @snippet 코드 블록 및 검증 메타데이터."""

    symbol: str
    description: str
    file_path: str
    line_number: int
    language: str
    code: str
    code_sha256: str
    status: SnippetStatus = SnippetStatus.PENDING_REVIEW
    verified_at: str = ""
    reviewer: str = ""
    occurrence: int = 1

    @property
    def registry_key(self) -> str:
        """레지스트리 내 고유 식별 키(file_path::symbol, 동일 파일 중복 시 #N 접미어 부여)."""
        base = f"{self.file_path}::{self.symbol}"
        return base if self.occurrence <= 1 else f"{base}#{self.occurrence}"


def _parse_marker_description(line: str) -> str | None:
    """한 줄에서 [[snippet(...)]] 또는 @snippet(...) 마커를 찾아 설명 문자열(없으면 빈 문자열)을 반환한다."""
    match = _SNIPPET_MARKER_RE.search(line)
    if match is None:
        return None
    raw_desc = next(filter(None, match.groups()), "")
    return normalize_nfc(raw_desc).removesuffix("*/").strip()


def _extract_symbol_name(code: str, fallback: str) -> str:
    """코드 블록에서 대표 심볼(함수·클래스·구조체·SQL 대상) 이름을 추출한다."""
    for match in _DECL_SYMBOL_RE.finditer(code):
        candidate = next(filter(None, match.groups()), "")
        if candidate.lower() not in _RESERVED_KEYWORDS:
            return normalize_nfc(candidate)
    cleaned = _SLUG_UNSAFE_RE.sub("_", normalize_nfc(fallback).strip()).strip("_-")
    return cleaned or "snippet"


def _slice_snippet_code(lines: Sequence[str], start_index: int, end_index: int) -> str:
    """마커 위치(start_index)부터 다음 마커 직전(end_index)까지의 유효 코드 블록을 추출한다."""
    first_line = _INLINE_ATTR_RE.sub("", lines[start_index]).strip()
    inline_code = (
        [first_line]
        if first_line and not first_line.startswith(("#", "//", "--", "/*", "*", "@"))
        else []
    )
    body_lines = [
        line
        for line in lines[start_index + 1 : end_index]
        if not line.strip().startswith(("# content=", "// content=", "-- content="))
    ]
    joined = "\n".join([*inline_code, *body_lines]).strip()
    return joined or lines[start_index].strip()


def _extract_snippets_from_file(file_path: Path, project_root: Path) -> list[SnippetRecord]:  # ---- 2
    """단일 소스 파일에서 모든 [[snippet]] / @snippet 블록을 추출한다."""
    lang = SNIPPET_EXT_LANG_MAP.get(file_path.suffix.lower())
    if lang is None:
        return []
    text = normalize_nfc(file_path.read_text(encoding="utf-8", errors="replace")).replace("\x00", "")
    lines = text.splitlines()
    markers = [
        (line_number, desc)
        for line_number, line in enumerate(lines)
        if (desc := _parse_marker_description(line)) is not None
    ]
    if not markers:
        return []

    rel_posix = normalize_nfc(file_path.resolve().relative_to(project_root.resolve()).as_posix())
    records: list[SnippetRecord] = []
    symbol_counts: dict[str, int] = {}
    for marker_position, (line_index, desc) in enumerate(markers):
        next_index = markers[marker_position + 1][0] if marker_position + 1 < len(markers) else len(lines)
        code = _slice_snippet_code(lines, line_index, next_index)
        fallback_sym = desc or f"{file_path.stem}_L{line_index + 1}"
        symbol = _extract_symbol_name(code, fallback_sym)
        occurrence = symbol_counts.get(symbol, 0) + 1
        symbol_counts[symbol] = occurrence
        code_sha = hashlib.sha256(code.encode("utf-8")).hexdigest()
        records.append(
            SnippetRecord(
                symbol=symbol,
                description=desc or symbol,
                file_path=rel_posix,
                line_number=line_index + 1,
                language=lang,
                code=code,
                code_sha256=code_sha,
                occurrence=occurrence,
            )
        )
    return records


def load_snippet_registry(registry_path: PathLike) -> dict[str, dict[str, Any]]:
    """tips/snippets_registry.json에서 기존 검증 레코드 사전을 로드한다."""
    registry_file = Path(registry_path)
    if not registry_file.is_file():
        return {}
    try:
        raw = json.loads(registry_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(raw, dict) or not isinstance(raw.get("snippets"), dict):
        return {}
    return {
        normalize_nfc(k): dict(v)
        for k, v in raw["snippets"].items()
        if isinstance(v, dict)
    }


def _lookup_registry_entry(
    record: SnippetRecord,
    registry: Mapping[str, Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    if record.registry_key in registry:
        return registry[record.registry_key]
    if record.occurrence <= 1:
        return registry.get(record.symbol)
    return None


def _reconcile_record_with_registry(  # ---- 3
    record: SnippetRecord,
    registry: Mapping[str, Mapping[str, Any]],
) -> SnippetRecord:
    """추출된 스니펫의 현재 코드 해시와 레지스트리의 인간 검증 해시를 대조해 상태를 결정한다."""
    entry = _lookup_registry_entry(record, registry)
    if not entry:
        return record
    verified_sha = str(entry.get("verified_sha256") or "").strip().lower()
    if not verified_sha:
        return record
    status = (
        SnippetStatus.VERIFIED
        if verified_sha == record.code_sha256
        else SnippetStatus.OUTDATED
    )
    return SnippetRecord(
        symbol=record.symbol,
        description=record.description,
        file_path=record.file_path,
        line_number=record.line_number,
        language=record.language,
        code=record.code,
        code_sha256=record.code_sha256,
        status=status,
        verified_at=normalize_nfc(entry.get("verified_at")),
        reviewer=normalize_nfc(entry.get("reviewer")),
        occurrence=record.occurrence,
    )


def save_snippet_registry(
    registry_path: PathLike,
    records: Sequence[SnippetRecord],
    prior_registry: Mapping[str, Mapping[str, Any]] | None = None,
) -> Path:
    """스니펫 검증 레지스트리(tips/snippets_registry.json)를 원자적으로 저장한다."""
    prior = prior_registry or {}
    snippets_map: dict[str, dict[str, Any]] = {}
    for record in records:
        prev_entry = _lookup_registry_entry(record, prior) or {}
        prev_verified_sha = str(prev_entry.get("verified_sha256") or "").strip().lower()
        verified_sha = (
            record.code_sha256
            if record.status == SnippetStatus.VERIFIED
            else (prev_verified_sha if record.status == SnippetStatus.OUTDATED else "")
        )
        snippets_map[record.registry_key] = {
            "symbol": record.symbol,
            "description": record.description,
            "file_path": record.file_path,
            "line_number": record.line_number,
            "language": record.language,
            "code_sha256": record.code_sha256,
            "verified_sha256": verified_sha,
            "status": str(record.status),
            "verified_at": record.verified_at,
            "reviewer": record.reviewer,
        }
    payload = {"schema_version": 1, "snippets": snippets_map}
    return atomic_write_text(
        Path(registry_path),
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )


def _resolve_project_and_search_root(project_dir: PathLike) -> tuple[Path, Path]:
    """입력 경로로부터 (프로젝트 루트, 스니펫 탐색 루트)를 결정한다."""
    resolved = Path(project_dir).resolve()
    if resolved.name == "practice":
        return resolved.parent, resolved
    if (resolved / "practice").is_dir():
        return resolved, resolved / "practice"
    return resolved, resolved


def _today_kst_iso() -> str:
    """한국 표준시(KST, UTC+09:00) 기준 오늘 날짜를 YYYY-MM-DD 형식으로 반환한다."""
    return datetime.now(KST).strftime("%Y-%m-%d")


def _registry_lock_path(registry_path: Path) -> Path:
    return registry_path.with_name(f".{registry_path.name}.lock")


def _resolve_confined_tips_path(proj_root: Path, *relative_parts: str) -> Path:
    current = proj_root
    for part in relative_parts:
        current = current / part
        if current.is_symlink():
            raise ClassificationError(f"심볼릭 링크 출력 경로는 허용되지 않습니다: {current}")
    return current


def _resolve_output_target(
    proj_root: Path,
    custom_path: PathLike | None,
    default_parts: tuple[str, ...],
) -> Path:
    if custom_path is None:
        return _resolve_confined_tips_path(proj_root, *default_parts)
    candidate = Path(custom_path)
    if candidate.is_symlink():
        raise ClassificationError(f"심볼릭 링크 출력 경로는 허용되지 않습니다: {candidate}")
    return candidate.resolve()


def _validate_date_prefix(date_prefix: str | None) -> str:
    normalized = normalize_nfc(date_prefix).strip() if date_prefix is not None else ""
    if not normalized:
        return _today_kst_iso()
    if not _DATE_PREFIX_RE.fullmatch(normalized):
        raise ClassificationError(f"유효하지 않은 블로그 날짜 접두사입니다(YYYY-MM-DD 형식 필요): {date_prefix!r}")
    return normalized


def _scan_with_registry(
    proj_root: Path,
    search_root: Path,
    registry: Mapping[str, Mapping[str, Any]],
) -> tuple[SnippetRecord, ...]:
    if not search_root.is_dir():
        return ()
    discovered: list[SnippetRecord] = []
    for candidate in sorted(search_root.rglob("*")):
        if not candidate.is_file() or candidate.suffix.lower() not in SNIPPET_EXT_LANG_MAP:
            continue
        if any(part.startswith(".") for part in candidate.relative_to(search_root).parts):
            continue
        if not candidate.resolve().is_relative_to(proj_root):
            continue
        discovered.extend(
            _reconcile_record_with_registry(raw_rec, registry)
            for raw_rec in _extract_snippets_from_file(candidate, proj_root)
        )
    return tuple(discovered)


def scan_project_snippets(project_dir: PathLike) -> tuple[SnippetRecord, ...]:
    """프로젝트의 practice/ 하위 소스 파일을 스캔하고 tips/snippets_registry.json과 상태를 대조한다."""
    proj_root, search_root = _resolve_project_and_search_root(project_dir)
    if not search_root.is_dir():
        return ()
    registry = load_snippet_registry(_resolve_confined_tips_path(proj_root, "tips", "snippets_registry.json"))
    return _scan_with_registry(proj_root, search_root, registry)


def sync_snippet_registry(project_dir: PathLike) -> tuple[SnippetRecord, ...]:
    """프로젝트 내 스니펫을 스캔하여 tips/snippets_registry.json을 파일 잠금 하에 최신 상태로 갱신한다."""
    proj_root, search_root = _resolve_project_and_search_root(project_dir)
    registry_path = _resolve_confined_tips_path(proj_root, "tips", "snippets_registry.json")
    with file_lock(_registry_lock_path(registry_path)):
        prior = load_snippet_registry(registry_path)
        records = _scan_with_registry(proj_root, search_root, prior)
        if records or registry_path.is_file():
            save_snippet_registry(registry_path, records, prior_registry=prior)
        return records


def verify_snippet(  # ---- 4
    project_dir: PathLike,
    target_symbol: str,
    *,
    reviewer: str = "human",
    verified_at: str | None = None,
) -> tuple[SnippetRecord, ...]:
    """특정 심볼(또는 설명/키)의 스니펫을 VERIFIED 상태로 인간 검증 승인하고 레지스트리에 기록한다."""
    norm_target = normalize_nfc(target_symbol).strip()
    if not norm_target:
        raise ClassificationError("검증할 스니펫 심볼 또는 설명을 지정하세요.")

    proj_root, search_root = _resolve_project_and_search_root(project_dir)
    registry_path = _resolve_confined_tips_path(proj_root, "tips", "snippets_registry.json")
    norm_reviewer = normalize_nfc(reviewer).strip() or "human"
    norm_date = normalize_nfc(verified_at).strip() if verified_at is not None else ""
    effective_date = norm_date or _today_kst_iso()

    with file_lock(_registry_lock_path(registry_path)):
        prior = load_snippet_registry(registry_path)
        records = _scan_with_registry(proj_root, search_root, prior)
        updated_all, verified_matches = _mark_verified_records(
            records, norm_target, norm_reviewer, effective_date
        )
        if not verified_matches:
            raise ClassificationError(f"검증할 스니펫을 찾을 수 없습니다: {norm_target!r}")
        save_snippet_registry(registry_path, updated_all, prior_registry=prior)
        return tuple(verified_matches)


def _mark_verified_records(
    records: Sequence[SnippetRecord],
    norm_target: str,
    norm_reviewer: str,
    effective_date: str,
) -> tuple[list[SnippetRecord], list[SnippetRecord]]:
    updated_all: list[SnippetRecord] = []
    verified_matches: list[SnippetRecord] = []
    for record in records:
        if norm_target in (record.symbol, record.description, record.registry_key, record.file_path):
            verified_record = SnippetRecord(
                symbol=record.symbol,
                description=record.description,
                file_path=record.file_path,
                line_number=record.line_number,
                language=record.language,
                code=record.code,
                code_sha256=record.code_sha256,
                status=SnippetStatus.VERIFIED,
                verified_at=effective_date,
                reviewer=norm_reviewer,
                occurrence=record.occurrence,
            )
            updated_all.append(verified_record)
            verified_matches.append(verified_record)
        else:
            updated_all.append(record)
    return updated_all, verified_matches


def _count_by_status(records: Sequence[SnippetRecord]) -> tuple[int, int, int]:
    """(VERIFIED 수, PENDING_REVIEW 수, OUTDATED 수) 튜플을 반환한다."""
    return (
        sum(r.status == SnippetStatus.VERIFIED for r in records),
        sum(r.status == SnippetStatus.PENDING_REVIEW for r in records),
        sum(r.status == SnippetStatus.OUTDATED for r in records),
    )


def format_snippets_report(
    records: Sequence[SnippetRecord],
    *,
    query: str | None = None,
) -> str:
    """스니펫 목록 및 검증 상태 집계를 터미널 출력용 문자열로 포맷한다."""
    normalized_query = normalize_nfc(query).strip().lower() if query else ""
    filtered = [
        record
        for record in records
        if not normalized_query
        or normalized_query in f"{record.symbol}\n{record.description}\n{record.file_path}\n{record.code}".lower()
    ]
    verified_count, pending_count, outdated_count = _count_by_status(filtered)

    lines = [
        (
            f"🧩 스니펫 현황: 총 {len(filtered)}개 "
            f"(VERIFIED {verified_count} · PENDING_REVIEW {pending_count} · OUTDATED {outdated_count})"
        )
    ]
    for record in filtered:
        meta = f" · reviewer={record.reviewer} ({record.verified_at})" if record.reviewer else ""
        lines.append(
            f"- [{record.status}] {record.symbol} — {record.description} "
            f"({record.file_path}:{record.line_number}, sha256={record.code_sha256[:12]}...{meta})"
        )
    return "\n".join(lines) + "\n"


def export_snippets_markdown(
    project_dir: PathLike,
    out_path: PathLike | None = None,
) -> Path:
    """프로젝트 스니펫 전체를 마크다운 대시보드(tips/snippets.md)로 내보낸다."""
    proj_root, _ = _resolve_project_and_search_root(project_dir)
    records = sync_snippet_registry(proj_root)
    target = _resolve_output_target(proj_root, out_path, ("tips", "snippets.md"))
    verified_count, pending_count, outdated_count = _count_by_status(records)

    lines = [
        f"# 🧩 {normalize_nfc(proj_root.name)} 코드 스니펫 레지스트리",
        "",
        f"- 전체: {len(records)}개 (`VERIFIED` {verified_count} · `PENDING_REVIEW` {pending_count} · `OUTDATED` {outdated_count})",
        "",
    ]
    for record in records:
        lines.extend(
            [
                f"## [{record.status}] `{record.symbol}` — {record.description}",
                "",
                f"- 파일 위치: `{record.file_path}:{record.line_number}`",
                f"- 코드 SHA-256: `{record.code_sha256}`",
                f"- 검증 정보: `{record.reviewer or '미검증'}` ({record.verified_at or '-'})",
                "",
                f"```{record.language}",
                record.code,
                "```",
                "",
            ]
        )
    return atomic_write_text(target, "\n".join(lines))


def _yaml_quoted(value: str) -> str:
    """YAML 1.2 호환 JSON 이중 따옴표 문자열로 이스케이프해 프런트매터 인젝션을 차단한다."""
    return json.dumps(value, ensure_ascii=False)


def _select_blog_slug(record: SnippetRecord, used_slugs: set[str]) -> str:
    base_slug = _SLUG_UNSAFE_RE.sub("-", record.symbol).strip("-_").lower() or "snippet"
    if base_slug not in used_slugs:
        used_slugs.add(base_slug)
        return base_slug
    key_seed = f"{record.registry_key}:{record.line_number}"
    disambiguator = hashlib.sha256(key_seed.encode("utf-8")).hexdigest()[:8]
    unique_slug = f"{base_slug}-{disambiguator}"
    suffix = 2
    while unique_slug in used_slugs:
        unique_slug = f"{base_slug}-{disambiguator}-{suffix}"
        suffix += 1
    used_slugs.add(unique_slug)
    return unique_slug


def export_snippets_blog_posts(  # ---- 5
    project_dir: PathLike,
    posts_dir: PathLike | None = None,
    *,
    date_prefix: str | None = None,
    include_unverified: bool = False,
) -> tuple[Path, ...]:
    """검증된(VERIFIED) 스니펫들을 기술 블로그 포스트용 마크다운(tips/posts/YYYY-MM-DD-<slug>.md)으로 내보낸다."""
    proj_root, _ = _resolve_project_and_search_root(project_dir)
    records = sync_snippet_registry(proj_root)
    if not records:
        raise ClassificationError(f"블로그 포스트로 내보낼 스니펫이 없습니다: {proj_root}")

    target_dir = _resolve_output_target(proj_root, posts_dir, ("tips", "posts"))
    verified = [record for record in records if record.status == SnippetStatus.VERIFIED]
    if not verified and not include_unverified:
        raise ClassificationError(
            f"검증 완료(VERIFIED)된 스니펫이 없습니다 (미검증 포함 시 include_unverified=True): {proj_root}"
        )
    selected: Sequence[SnippetRecord] = records if include_unverified else verified
    norm_date = _validate_date_prefix(date_prefix)

    written: list[Path] = []
    used_slugs: set[str] = set()
    for record in selected:
        slug = _select_blog_slug(record, used_slugs)
        post_path = target_dir / f"{norm_date}-{slug}.md"
        if post_path.is_symlink():
            raise ClassificationError(f"심볼릭 링크 포스트 경로는 허용되지 않습니다: {post_path}")
        post_text = (
            "---\n"
            f"title: {_yaml_quoted(f'{record.symbol} — {record.description}')}\n"
            f"date: {_yaml_quoted(norm_date)}\n"
            f"symbol: {_yaml_quoted(record.symbol)}\n"
            f"status: {_yaml_quoted(str(record.status))}\n"
            f"source: {_yaml_quoted(f'{record.file_path}:{record.line_number}')}\n"
            f"sha256: {_yaml_quoted(record.code_sha256)}\n"
            f"reviewer: {_yaml_quoted(record.reviewer or 'pending')}\n"
            "---\n\n"
            f"# {record.symbol} — {record.description}\n\n"
            f"- 원본 실습 파일: `{record.file_path}:{record.line_number}`\n"
            f"- 검증 상태: `{record.status}` (SHA-256: `{record.code_sha256[:16]}...`)\n\n"
            f"```{record.language}\n{record.code}\n```\n"
        )
        written.append(atomic_write_text(post_path, post_text))
    return tuple(written)


# ======== 노트 ========
# 1 snippet 표식 문법
#   설명: `[[snippet]]`, `[[snippet("설명")]]`, `@snippet 설명` 세 형태를 한 정규식이 받는다.
#   관련: src/doctree/runtime_env/project_scaffolder.py (scripts/snippets.sh 템플릿)
# 2 파일별 스니펫 추출
#   설명: 표식 위치부터 다음 표식 직전(없으면 파일 끝)까지를 한 스니펫의 코드로 잘라 SHA-256을 계산해 SnippetRecord로 만든다. 읽기 오류는 errors=replace, NUL 제거로 견딘다.
# 3 검증 상태 결정
#   설명: 레지스트리의 인간 검증 해시와 현재 코드 해시가 같으면 VERIFIED, 다르면 OUTDATED(코드가 검증 뒤 바뀜), 기록이 없으면 그대로다.
#   개념: 해시 기반 변경 감지
# 4 인간 검증 승인
#   설명: 파일 잠금(file_lock) 하에 대상 스니펫을 VERIFIED로 올리고 tips/snippets_registry.json에 해시를 기록한다. verified_at 미지정 시 KST 오늘 날짜를 동적으로 기록한다.
# 5 블로그 내보내기
#   설명: VERIFIED 스니펫만 tips/posts/YYYY-MM-DD-<slug>.md로 내보낸다. date_prefix 미지정 시 KST 오늘 날짜를 사용한다.
#   관련: backlog/decisions/decision-1 - 실습(practice) 흐름과 함께 쓰이므로 폐기된 파이프라인과 함께 제거될 수 있다.
