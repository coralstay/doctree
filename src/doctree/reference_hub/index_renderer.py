# ---
# title: index_renderer
# description: doctree 라이브 SSOT 포인터 기반 공개 마크다운(OFFICIAL_DOCS_AND_SOURCES.md)·JSON 인덱스 2파일 원자적 생성기 및 검색기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-14'
# ---
# [왜] 사람과 AI 에이전트가 doctree SSOT 전체 도서·로컬 코퍼스와 공식문서·표준·소스를 1초 안에 조회하게 하고,
#   렌더당 단일 스냅샷(HubIndexSnapshot)으로 이중 심링크 스캔·MD/JSON Split-Brain·다중 세그먼트 store_root 경로 이탈,
#   위치 기반 5-튜플 결합, release_manager 불필요 import 전이를 근본 제거한다.
#   참고: 『리팩터링 2판』 Duplicated Code·Introduce Parameter Object·Data Clumps,
#   『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-03),
#   『Fundamentals of Software Architecture』 Ch.3(Connascence of Position),
#   『데이터 중심 어플리케이션 설계』 Ch.7(격리), 『엔터프라이즈 애플리케이션 아키텍처 패턴』(Unit of Work),
#   ISO/IEC 25010:2023 Maintainability (https://www.iso.org/standard/78176.html), CLIG.dev (https://clig.dev/),
#   CWE-79 (https://cwe.mitre.org/data/definitions/79.html), CWE-116 (https://cwe.mitre.org/data/definitions/116.html),
#   OWASP ASVS v5.0 V1.2 (https://github.com/OWASP/ASVS), RFC 3986 (https://datatracker.ietf.org/doc/html/rfc3986),
#   『굳코드 배드코드』 Ch.2(출력 인젝션 방어).
# [동작] check=True에서는 락 파일을 생성하지 않고 순수 읽기 전용 드리프트 비교만 수행하며, 쓰기 경로에서만
#   file_lock 아래 단일 HubIndexSnapshot에서 MD와 JSON을 동일 generated_at으로 바이트 멱등 기록하고 2차 실패 시 롤백한다.
# [확인] tests/reference_hub/test_index_renderer.py (단일 스캔 스파이·다중 세그먼트 store_root·변성 MR-3·장애 롤백·오프라인 무네트워크 import).
# [한계] 로컬 코퍼스 개별 수백 건은 마크다운 가독성(400KB 미만)을 위해 트랙·분류 요약만 싣고 전수 목록은 index.json과 find CLI로 제공한다.
"""doctree 라이브 SSOT 포인터 기반 공개 마크다운·JSON 인덱스 생성기 및 즉시 검색기."""
from __future__ import annotations

import json
import urllib.parse
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any

from doctree.reference_hub.registry_models import (
    CatalogItem,
    CategoryNode,
    ItemBinding,
    ReferenceRegistry,
    SourceEntry,
    StandardEntry,
    find_track_path_mismatches,
    inspect_installed_version,
    load_doctree_catalog,
    load_registry,
    resolve_item_bindings,
    safe_version_dirname,
)
from doctree.runtime_env.atomic_io import atomic_write_bytes, atomic_write_text, file_lock, normalize_nfc

__all__ = [
    "HubIndexSnapshot",
    "IndexCounts",
    "IndexWriteSummary",
    "build_hub_index_snapshot",
    "build_json_index",
    "render_markdown_index",
    "search_reference_hub",
    "write_reference_indexes",
]


@dataclass(frozen=True, slots=True)
class IndexCounts:
    """단일 스냅샷에서 한 번만 집계되는 공개 인덱스 통계 객체."""

    total_items: int
    drive_items: int
    local_corpus_items: int
    categories: int
    sources: int
    installed_sources: int
    external_sources: int
    installed_external_sources: int
    book_local_sources: int
    installed_book_local_sources: int
    standards: int

    def to_dict(self) -> dict[str, int]:
        """집계 통계를 JSON 직렬화 가능한 딕셔너리로 변환한다."""
        return {
            "total_items": self.total_items,
            "drive_items": self.drive_items,
            "local_corpus_items": self.local_corpus_items,
            "categories": self.categories,
            "sources": self.sources,
            "installed_sources": self.installed_sources,
            "external_sources": self.external_sources,
            "installed_external_sources": self.installed_external_sources,
            "book_local_sources": self.book_local_sources,
            "installed_book_local_sources": self.installed_book_local_sources,
            "standards": self.standards,
        }


@dataclass(frozen=True, slots=True)
class HubIndexSnapshot:
    """렌더 1회당 단일 심링크 스캔으로 구축되는 불변 허브 인덱스 스냅샷."""

    registry: ReferenceRegistry
    categories: tuple[CategoryNode, ...]
    bindings: tuple[ItemBinding, ...]
    source_rows: tuple[dict[str, Any], ...]
    external_rows: tuple[dict[str, Any], ...]
    book_local_rows: tuple[dict[str, Any], ...]
    counts: IndexCounts
    snapshot_name: str
    generated_at: str


@dataclass(frozen=True, slots=True)
class _IndexDriftEvaluation:
    """단일 타임스탬프 기준 MD/JSON 렌더 산출물과 드리프트 판정 묶음."""

    md_text: str
    json_obj: dict[str, Any]
    json_text: str
    effective_timestamp: str
    drifted: tuple[str, ...]
    snapshot: HubIndexSnapshot


@dataclass(frozen=True, slots=True)
class _IndexSyncOutcome:
    """MD/JSON 동기화 또는 --check 판정 결과."""

    json_obj: dict[str, Any]
    effective_timestamp: str
    changed: bool
    drifted: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class IndexWriteSummary:
    """write_reference_indexes의 형식화된 반환 요약 객체."""

    md_path: str
    json_path: str
    snapshot_pointer: str
    generated_at: str
    checked: bool
    changed: bool
    drifted_files: tuple[str, ...]
    total_categories: int
    total_items: int
    mapped_items: int
    drive_items: int
    local_corpus_items: int
    unmapped_categories: tuple[str, ...]
    unmapped_items: tuple[str, ...]
    broken_symlinks: tuple[str, ...]
    track_mismatches: tuple[str, ...]
    total_sources: int
    external_sources: int
    book_local_sources: int
    total_standards: int

    def to_dict(self) -> dict[str, Any]:
        """인덱스 기록·드리프트 검사 요약을 JSON 직렬화 가능한 딕셔너리로 변환한다."""
        return {
            "md_path": self.md_path,
            "json_path": self.json_path,
            "snapshot_pointer": self.snapshot_pointer,
            "generated_at": self.generated_at,
            "checked": self.checked,
            "changed": self.changed,
            "drifted_files": list(self.drifted_files),
            "total_categories": self.total_categories,
            "total_items": self.total_items,
            "mapped_items": self.mapped_items,
            "drive_items": self.drive_items,
            "local_corpus_items": self.local_corpus_items,
            "unmapped_categories": list(self.unmapped_categories),
            "unmapped_items": list(self.unmapped_items),
            "broken_symlinks": list(self.broken_symlinks),
            "track_mismatches": list(self.track_mismatches),
            "total_sources": self.total_sources,
            "external_sources": self.external_sources,
            "book_local_sources": self.book_local_sources,
            "total_standards": self.total_standards,
        }


_MD_URL_ESCAPE_TABLE = MappingProxyType(
    str.maketrans(
        {
            "(": "%28",
            ")": "%29",
            "<": "%3C",
            ">": "%3E",
            "`": "%60",
            "|": "%7C",
        }
    )
)


def _escape_markdown_cell(text: str) -> str:  # ---- 1
    """마크다운 표 셀 내부의 파이프('|'), 개행 및 비출력 제어문자를 안전하게 이스케이프한다."""
    single_line = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    printable = "".join(ch if ch.isprintable() else " " for ch in single_line)
    return printable.replace("|", "\\|")


def _escape_markdown_code(text: str) -> str:
    """인라인 코드 스팬(`...`) 내부 백틱·파이프·개행·링크/괄호 탈출을 방지한다."""
    return (
        _escape_markdown_cell(text)
        .replace("`", "'")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def _escape_markdown_link_label(text: str) -> str:
    return _escape_markdown_cell(text).replace("[", "\\[").replace("]", "\\]")


def _sanitize_markdown_url(raw_url: str) -> str | None:
    url = raw_url.strip()
    if not url or not url.isprintable() or any(ch.isspace() for ch in url):
        return None
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("https", "http") or not parsed.hostname or port == 0:
        return None
    return url.translate(_MD_URL_ESCAPE_TABLE)


def _format_markdown_link(label: str, raw_url: str, *, code_label: bool = False) -> str:
    rendered_label = f"`{_escape_markdown_code(label)}`" if code_label else _escape_markdown_link_label(label)
    safe_url = _sanitize_markdown_url(raw_url)
    if safe_url is None:
        return rendered_label
    return f"[{rendered_label}]({safe_url})"


def _source_status(source_entry: SourceEntry, installed: str | None, symlink_ok: bool) -> str:
    if not symlink_ok:
        return "BROKEN_LINK"
    if installed is None:
        return "LINK_ONLY"
    if source_entry.ingestion_track == "book_local":
        return "LOCAL_IMMUTABLE"
    if source_entry.latest_version and installed not in {
        source_entry.latest_version,
        safe_version_dirname(source_entry.latest_version),
    }:
        return "UPDATE_AVAILABLE"
    return "PINNED_LOCAL"


def _source_row_dict(source_entry: SourceEntry, store_root: Path) -> dict[str, Any]:
    installed, symlink_ok = inspect_installed_version(store_root, source_entry.slug)
    return {
        "slug": source_entry.slug,
        "name": source_entry.name,
        "category": source_entry.category,
        "ingestion_track": source_entry.ingestion_track,
        "upstream_url": source_entry.upstream_url,
        "release_strategy": source_entry.release_strategy,
        "pinned_version": source_entry.current_version,
        "installed_version": installed,
        "latest_version": source_entry.latest_version,
        "latest_checked_at": source_entry.latest_checked_at,
        "status": _source_status(source_entry, installed, symlink_ok),
        "symlink_ok": symlink_ok,
        "local_path": source_entry.local_path,
        "doc_paths": list(source_entry.doc_paths),
        "official_docs": [
            {"title": official_doc.title, "url": official_doc.url}
            for official_doc in source_entry.official_docs
        ],
        "standards": list(source_entry.standards),
        "tracks": list(source_entry.tracks),
    }


def _infer_workspace_root_from_store(registry: ReferenceRegistry, store_root: Path) -> Path:  # ---- 2
    """store_root의 상대 깊이(예: vendor/oss -> 2단계)만큼 거슬러 올라가 워크스페이스 루트를 복원한다."""
    depth = len(PurePosixPath(registry.store_root).parts)
    candidate = store_root.resolve()
    for _ in range(depth):
        candidate = candidate.parent
    return candidate


def _resolve_source_store_root(
    registry: ReferenceRegistry,
    source_entry: SourceEntry,
    store_root: Path,
    book_store_root: Path | None = None,
) -> Path:
    if source_entry.ingestion_track != "book_local":
        return store_root
    if book_store_root is not None:
        return book_store_root
    inferred_workspace_root = _infer_workspace_root_from_store(registry, store_root)
    return registry.store_root_for(inferred_workspace_root, source_entry)


def _compute_index_counts(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    bindings: tuple[ItemBinding, ...],
    external_rows: tuple[dict[str, Any], ...],
    book_local_rows: tuple[dict[str, Any], ...],
) -> IndexCounts:
    drive_count = sum(1 for binding in bindings if binding.item.origin == "drive_snapshot")
    local_count = sum(1 for binding in bindings if binding.item.origin == "local_corpus")
    installed_external_count = sum(1 for row in external_rows if row["installed_version"])
    installed_book_local_count = sum(1 for row in book_local_rows if row["installed_version"])
    return IndexCounts(
        total_items=len(bindings),
        drive_items=drive_count,
        local_corpus_items=local_count,
        categories=len(categories),
        sources=len(external_rows) + len(book_local_rows),
        installed_sources=installed_external_count + installed_book_local_count,
        external_sources=len(external_rows),
        installed_external_sources=installed_external_count,
        book_local_sources=len(book_local_rows),
        installed_book_local_sources=installed_book_local_count,
        standards=len(registry.standards),
    )


def build_hub_index_snapshot(  # ---- 3
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    bindings: list[ItemBinding] | tuple[ItemBinding, ...],
    store_root: Path,
    *,
    snapshot_name: str = "-",
    generated_at: str = "",
    book_store_root: Path | None = None,
) -> HubIndexSnapshot:
    """소스 심링크 상태를 1회만 스캔해 MD/JSON 양쪽 렌더러가 공유할 불변 스냅샷을 생성한다."""
    source_rows = tuple(
        _source_row_dict(
            source_entry,
            _resolve_source_store_root(registry, source_entry, store_root, book_store_root),
        )
        for source_entry in registry.sources
    )
    external_rows = tuple(row for row in source_rows if row["ingestion_track"] == "external_ref")
    book_local_rows = tuple(row for row in source_rows if row["ingestion_track"] == "book_local")
    frozen_bindings = tuple(bindings)
    counts = _compute_index_counts(registry, categories, frozen_bindings, external_rows, book_local_rows)
    return HubIndexSnapshot(
        registry=registry,
        categories=categories,
        bindings=frozen_bindings,
        source_rows=source_rows,
        external_rows=external_rows,
        book_local_rows=book_local_rows,
        counts=counts,
        snapshot_name=snapshot_name,
        generated_at=generated_at,
    )


def _matches_query(haystack: str, needle: str) -> bool:
    return needle in normalize_nfc(haystack).lower()


def _source_haystack(source_entry: SourceEntry) -> str:
    doc_titles = " ".join(f"{official_doc.title} {official_doc.url}" for official_doc in source_entry.official_docs)
    return (
        f"{source_entry.slug} {source_entry.name} {source_entry.category} "
        f"{source_entry.upstream_url} {doc_titles} {' '.join(source_entry.standards)}"
    )


def _standard_haystack(standard_entry: StandardEntry) -> str:
    return (
        f"{standard_entry.id} {standard_entry.title} {standard_entry.issuer} "
        f"{standard_entry.domain} {standard_entry.summary} {standard_entry.url}"
    )


def _item_haystack(item: CatalogItem) -> str:
    return (
        f"{item.item_id} {item.origin} {item.category_id} {item.category_name} "
        f"{item.subcategory_name} {item.title} {item.track} {item.identifier}"
    )


def _serialize_standard(standard_entry: StandardEntry) -> dict[str, str]:
    return {
        "id": standard_entry.id,
        "title": standard_entry.title,
        "issuer": standard_entry.issuer,
        "domain": standard_entry.domain,
        "url": standard_entry.url,
        "summary": standard_entry.summary,
    }


def search_reference_hub(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    items: list[CatalogItem],
    store_root: Path,
    query: str,
    *,
    book_store_root: Path | None = None,
    track: str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """키워드로 외부 참조 소스·로컬 도서 부록 소스·표준·doctree 전체 서지/코퍼스를 통합 검색한다."""
    needle = normalize_nfc(query).strip().lower()
    bindings, _, _ = resolve_item_bindings(registry, categories, items)
    matched_sources = [
        _source_row_dict(
            source_entry,
            _resolve_source_store_root(registry, source_entry, store_root, book_store_root),
        )
        for source_entry in registry.sources_for_track(track)
        if _matches_query(_source_haystack(source_entry), needle)
    ]
    matched_standards = [
        _serialize_standard(standard_entry)
        for standard_entry in registry.standards
        if _matches_query(_standard_haystack(standard_entry), needle)
    ]
    matched_items = [
        _serialize_item_binding(binding)
        for binding in bindings
        if _matches_query(_item_haystack(binding.item), needle)
    ]
    return {
        "sources": matched_sources,
        "standards": matched_standards,
        "items": matched_items,
    }


def _render_sources_section(rows: tuple[dict[str, Any], ...], *, heading: str) -> list[str]:
    lines = [
        heading,
        "",
        "| 슬러그 | 분야 | 로컬 고정 버전 | 최신 릴리즈 | 상태 | 업스트림 소스 & 공식문서 | 로컬 경로 |",
        "| :--- | :--- | :--- | :--- | :---: | :--- | :--- |",
    ]
    for row in rows:
        docs_links = " · ".join(
            _format_markdown_link(official_doc["title"], official_doc["url"])
            for official_doc in row["official_docs"]
        )
        source_link = _format_markdown_link("Source", row["upstream_url"])
        source_cell = source_link + (f" · {docs_links}" if docs_links else "")
        installed_badge = f"`{_escape_markdown_code(row['installed_version'])}`" if row["installed_version"] else "`-`"
        latest_badge = f"`{_escape_markdown_code(row['latest_version'])}`" if row["latest_version"] else "`-`"
        lines.append(
            f"| `{_escape_markdown_code(row['slug'])}` | `{_escape_markdown_code(row['category'])}` | "
            f"{installed_badge} | {latest_badge} | `{_escape_markdown_code(row['status'])}` | "
            f"{source_cell} | `{_escape_markdown_code(row['local_path'])}` |"
        )
    lines.append("")
    return lines


def _render_standards_section(standards: tuple[StandardEntry, ...]) -> list[str]:
    lines = [
        "## 2. 국제 · 산업 · 국가 표준 문서 마스터 표",
        "",
        "| 표준 ID | 분야 | 표준명 (공식 링크) | 발행 기관 | 핵심 범위 |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    lines.extend(
        f"| `{_escape_markdown_code(standard_entry.id)}` | `{_escape_markdown_code(standard_entry.domain)}` | "
        f"{_format_markdown_link(standard_entry.title, standard_entry.url)} | "
        f"{_escape_markdown_cell(standard_entry.issuer)} | {_escape_markdown_cell(standard_entry.summary)} |"
        for standard_entry in standards
    )
    lines.append("")
    return lines


def _render_category_ontology_section(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    bindings: tuple[ItemBinding, ...],
) -> list[str]:
    drive_counts = Counter(binding.item.category_id for binding in bindings if binding.item.origin == "drive_snapshot")
    local_counts = Counter(binding.item.category_id for binding in bindings if binding.item.origin == "local_corpus")
    sources_by_slug = registry.source_map()
    standards_by_id = registry.standard_map()
    lines = [
        f"## 3. doctree 정준 분류 트리 전수 매핑 (`{len(categories)}`개 `category_id`)",
        "",
        "| 정준 `category_id` | 대분야 / 세부분야 | Drive | 로컬 코퍼스 | 연계 업스트림 소스 | 연계 표준 문서 |",
        "| :--- | :--- | ---: | ---: | :--- | :--- |",
    ]
    for node in categories:
        source_slugs, standard_ids = registry.category_rules.get(node.category_id, ((), ()))
        source_links = (
            " · ".join(
                _format_markdown_link(source_slug, sources_by_slug[source_slug].upstream_url, code_label=True)
                for source_slug in source_slugs
                if source_slug in sources_by_slug
            )
            or "`-`"
        )
        standard_links = (
            " · ".join(
                _format_markdown_link(standard_id, standards_by_id[standard_id].url)
                for standard_id in standard_ids
                if standard_id in standards_by_id
            )
            or "`-`"
        )
        lines.append(
            f"| `{_escape_markdown_code(node.category_id)}` | {_escape_markdown_cell(node.group_name)} / {_escape_markdown_cell(node.name)} | "
            f"{drive_counts[node.category_id]} | {local_counts[node.category_id]} | {source_links} | {standard_links} |"
        )
    lines.append("")
    return lines


def _render_drive_items_section(bindings: tuple[ItemBinding, ...]) -> list[str]:
    drive_items = [binding for binding in bindings if binding.item.origin == "drive_snapshot"]
    lines = [
        f"## 4. Drive 스냅샷 도서·논문 개별 매핑 (`{len(drive_items):,}`건)",
        "",
    ]
    grouped: dict[str, list[ItemBinding]] = {}
    for binding in drive_items:
        grouped.setdefault(binding.item.category_name, []).append(binding)
    for category_name, items in grouped.items():
        lines.extend([
            f"### {_escape_markdown_cell(category_name)} ({len(items)}건)",
            "",
            "| ID | 정준 `category_id` | 도서·논문 | 식별자 (보강) | 연계 소스 | 연계 표준 |",
            "| :---: | :--- | :--- | :--- | :--- | :--- |",
        ])
        for binding in items:
            source_links = (
                " · ".join(
                    _format_markdown_link(source_entry.slug, source_entry.upstream_url, code_label=True)
                    for source_entry in binding.sources
                )
                if binding.sources
                else "`-`"
            )
            standard_links = (
                " · ".join(
                    _format_markdown_link(standard_entry.id, standard_entry.url)
                    for standard_entry in binding.standards
                )
                if binding.standards
                else "`-`"
            )
            identifier_cell = f"`{_escape_markdown_code(binding.item.identifier)}`" if binding.item.identifier else "`-`"
            escaped_title = _escape_markdown_cell(binding.item.title)
            lines.append(
                f"| `{_escape_markdown_code(binding.item.item_id)}` | `{_escape_markdown_code(binding.item.category_id)}` | "
                f"**{escaped_title}** | {identifier_cell} | {source_links} | {standard_links} |"
            )
        lines.append("")
    return lines


def _render_local_corpus_summary(bindings: tuple[ItemBinding, ...]) -> list[str]:
    local_items = [binding for binding in bindings if binding.item.origin == "local_corpus"]
    by_track = Counter(
        (binding.item.track, binding.item.category_id, binding.item.subcategory_name)
        for binding in local_items
    )
    lines = [
        f"## 5. 로컬 코퍼스 트랙별 집계 (`{len(local_items):,}`건 — 전수 항목은 [`index.json`](./index.json) 및 `doctree oss find`로 조회)",
        "",
        "| 트랙 | 정준 `category_id` | 세부분야 | 수록 건수 |",
        "| :--- | :--- | :--- | ---: |",
    ]
    for (track, category_id, subcategory_name), item_count in sorted(by_track.items()):
        lines.append(
            f"| `{_escape_markdown_code(track)}` | `{_escape_markdown_code(category_id)}` | "
            f"{_escape_markdown_cell(subcategory_name)} | **{item_count:,}건** |"
        )
    lines.append("")
    return lines


def _render_markdown_header(snapshot: HubIndexSnapshot) -> list[str]:
    registry = snapshot.registry
    counts = snapshot.counts
    link_only_external_count = counts.external_sources - counts.installed_external_sources
    return [
        "# doctree 2트랙 지식·참조 마스터 허브 (외부 OSS·공식문서·표준 / 로컬 도서 부록 소스)",
        "",
        "> **SSOT**: [`registry.yaml`](./registry.yaml) · **기계 조회용 JSON**: [`index.json`](./index.json) · "
        f"**doctree 정준 분류**: [`{registry.pointers.category_tree}`](../{registry.pointers.category_tree})",
        "",
        f"- **최종 생성**: `{snapshot.generated_at}` (doctree 최신 스냅샷 포인터: `{snapshot.snapshot_name}`)",
        f"- **연계 서지·코퍼스 (doctree 동적 집계)**: **총 {counts.total_items:,}건** "
        f"(Drive 스냅샷 `{counts.drive_items:,}건` + 로컬 코퍼스 `{counts.local_corpus_items:,}건` · 정준 `{counts.categories}`개 `category_id` 전수 매핑)",
        f"- **트랙 2 · 외부 참조 인제스천 (업스트림 OSS · 공식문서)**: **{counts.external_sources}종** "
        f"(로컬 `{registry.store_root}/` 설치 `{counts.installed_external_sources}종` · 링크 우선 `{link_only_external_count}종` — 릴리즈 추적 · SHA-256 동기화 대상)",
        f"- **트랙 1 · 로컬 도서 부록 소스 (판본 고정 · 불변 격리)**: **{counts.book_local_sources}종** "
        f"(로컬 `{registry.book_store_root}/` 고정 설치 `{counts.installed_book_local_sources}종` — 업스트림 자동 갱신 제외)",
        f"- **국제·산업·국가 표준 문서**: **{counts.standards}종** (RFC · ISO/IEC/IEEE · POSIX · JLS/JVMS · ECMA · KCS/KDS · 법제처 등)",
        "",
        "## 에이전트 · 사람 즉시 조회 CLI (`doctree oss`)",
        "",
        "```bash",
        "# 키워드로 공식문서 URL · 표준 URL · 로컬 미러/도서 부록 경로 · 서지/코퍼스 1초 검색",
        "doctree oss find postgres",
        "doctree oss find spring --track book_local",
        "doctree oss find KCS --json",
        "",
        "# doctree 라이브 포인터 기준 공개 인덱스 재생성 및 전수 매핑·2트랙 경계 무결성 검증",
        "doctree oss render --strict",
        "",
        "# 트랙 2(외부 참조) 업스트림 GitHub/kernel.org 최신 안정 릴리즈 확인 (--write 시 registry.yaml·인덱스 반영)",
        'GH_TOKEN="$(gh auth token)" doctree oss check --slug postgres --write',
        "",
        "# 트랙 2(외부 참조) 최신 안정 릴리즈 로컬 동기화 (기본 dry-run, 실제 다운로드·SHA-256 검증·current 교체는 --apply)",
        "doctree oss sync --slug postgres --apply",
        "```",
        "",
        "---",
        "",
    ]


def _render_markdown_from_snapshot(snapshot: HubIndexSnapshot) -> str:
    registry = snapshot.registry
    lines = _render_markdown_header(snapshot)
    lines.extend(
        _render_sources_section(
            snapshot.external_rows,
            heading=f"## 1. 트랙 2 — 외부 참조 인제스천: 업스트림 OSS · 공식문서 마스터 표 (`{len(snapshot.external_rows)}종`, `{registry.store_root}/`)",
        )
    )
    if snapshot.book_local_rows:
        lines.extend(["---", ""])
        lines.extend(
            _render_sources_section(
                snapshot.book_local_rows,
                heading=f"## 1-B. 트랙 1 — 로컬 도서 부록 소스: 판본 고정 코드 마스터 표 (`{len(snapshot.book_local_rows)}종`, `{registry.book_store_root}/`)",
            )
        )
    lines.extend(["---", ""])
    lines.extend(_render_standards_section(registry.standards))
    lines.extend(["---", ""])
    lines.extend(_render_category_ontology_section(registry, snapshot.categories, snapshot.bindings))
    lines.extend(["---", ""])
    lines.extend(_render_drive_items_section(snapshot.bindings))
    lines.extend(["---", ""])
    lines.extend(_render_local_corpus_summary(snapshot.bindings))
    return "\n".join(lines)


def render_markdown_index(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    bindings: list[ItemBinding],
    store_root: Path,
    *,
    snapshot_name: str,
    generated_at: str,
    book_store_root: Path | None = None,
) -> str:
    """doctree 라이브 포인터를 기반으로 2트랙 분리 공개 OFFICIAL_DOCS_AND_SOURCES.md를 생성한다."""
    snapshot = build_hub_index_snapshot(
        registry,
        categories,
        bindings,
        store_root=store_root,
        book_store_root=book_store_root,
        snapshot_name=snapshot_name,
        generated_at=generated_at,
    )
    return _render_markdown_from_snapshot(snapshot)


def _serialize_item_binding(binding: ItemBinding) -> dict[str, Any]:
    return {
        "item_id": binding.item.item_id,
        "origin": binding.item.origin,
        "category_id": binding.item.category_id,
        "category": binding.item.category_name,
        "subcategory": binding.item.subcategory_name,
        "title": binding.item.title,
        "track": binding.item.track,
        "identifier": binding.item.identifier,
        "sources": [source_entry.slug for source_entry in binding.sources],
        "standards": [standard_entry.id for standard_entry in binding.standards],
    }


def _serialize_category_node(registry: ReferenceRegistry, node: CategoryNode) -> dict[str, Any]:
    source_slugs, standard_ids = registry.category_rules.get(node.category_id, ((), ()))
    return {
        "category_id": node.category_id,
        "group_id": node.group_id,
        "group_name": node.group_name,
        "name": node.name,
        "sources": list(source_slugs),
        "standards": list(standard_ids),
    }


def _build_json_from_snapshot(snapshot: HubIndexSnapshot) -> dict[str, Any]:
    registry = snapshot.registry
    return {
        "schema_version": registry.schema_version,
        "generated_at": snapshot.generated_at,
        "store_root": registry.store_root,
        "book_store_root": registry.book_store_root,
        "snapshot_pointer": snapshot.snapshot_name,
        "doctree_pointers": {
            "category_tree": registry.pointers.category_tree,
            "content_category_map": registry.pointers.content_category_map,
            "local_corpus_map": registry.pointers.local_corpus_map,
            "snapshots_dir": registry.pointers.snapshots_dir,
            "verified_catalog_overlay": registry.pointers.verified_catalog_overlay,
        },
        "counts": snapshot.counts.to_dict(),
        "sources": list(snapshot.source_rows),
        "standards": [_serialize_standard(standard_entry) for standard_entry in registry.standards],
        "categories": [_serialize_category_node(registry, node) for node in snapshot.categories],
        "items": [_serialize_item_binding(binding) for binding in snapshot.bindings],
    }


def build_json_index(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    bindings: list[ItemBinding],
    store_root: Path,
    *,
    snapshot_name: str,
    generated_at: str,
    book_store_root: Path | None = None,
) -> dict[str, Any]:
    """AI 에이전트와 도구가 파싱 없이 1회 로드로 조회할 2트랙 JSON 인덱스를 생성한다."""
    snapshot = build_hub_index_snapshot(
        registry,
        categories,
        bindings,
        store_root=store_root,
        book_store_root=book_store_root,
        snapshot_name=snapshot_name,
        generated_at=generated_at,
    )
    return _build_json_from_snapshot(snapshot)


def _dump_json_index(json_obj: dict[str, Any]) -> str:
    return json.dumps(json_obj, ensure_ascii=False, indent=2) + "\n"


def _read_existing_generated_at(json_path: Path) -> str | None:
    if not json_path.is_file():
        return None
    try:
        payload = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    timestamp = payload.get("generated_at") if isinstance(payload, dict) else None
    return timestamp if isinstance(timestamp, str) and timestamp else None


def _file_matches_text(path: Path, expected: str) -> bool:
    if not path.is_file():
        return False
    try:
        return path.read_text(encoding="utf-8") == expected
    except (OSError, UnicodeError):
        return False


def _find_drifted_files(
    md_path: Path,
    md_text: str,
    json_path: Path,
    json_text: str,
) -> tuple[str, ...]:
    drifted: list[str] = []
    if not _file_matches_text(md_path, md_text):
        drifted.append(str(md_path))
    if not _file_matches_text(json_path, json_text):
        drifted.append(str(json_path))
    return tuple(drifted)


def _write_index_pair_atomic_with_rollback(  # ---- 4
    md_path: Path,
    md_text: str,
    json_path: Path,
    json_text: str,
) -> None:
    """MD와 JSON 2파일을 순차 원자 기록하고 2차 기록 실패 시 1차 MD를 직전 상태로 롤백한다."""
    prior_md_bytes = md_path.read_bytes() if md_path.is_file() else None
    atomic_write_text(md_path, md_text)
    try:
        atomic_write_text(json_path, json_text)
    except BaseException:
        if prior_md_bytes is None:
            md_path.unlink(missing_ok=True)
        else:
            atomic_write_bytes(md_path, prior_md_bytes)
        raise


def _evaluate_index_drift(
    md_path: Path,
    json_path: Path,
    build_snapshot: Callable[[str], HubIndexSnapshot],
    *,
    generated_at: str,
) -> _IndexDriftEvaluation:
    existing_timestamp = _read_existing_generated_at(json_path)
    effective_timestamp = existing_timestamp or generated_at
    snapshot = build_snapshot(effective_timestamp)
    md_text = _render_markdown_from_snapshot(snapshot)
    json_obj = _build_json_from_snapshot(snapshot)
    json_text = _dump_json_index(json_obj)
    drifted = _find_drifted_files(md_path, md_text, json_path, json_text)
    return _IndexDriftEvaluation(
        md_text=md_text,
        json_obj=json_obj,
        json_text=json_text,
        effective_timestamp=effective_timestamp,
        drifted=drifted,
        snapshot=snapshot,
    )


def _sync_index_files(
    md_path: Path,
    json_path: Path,
    build_snapshot: Callable[[str], HubIndexSnapshot],
    *,
    generated_at: str,
    check: bool,
) -> _IndexSyncOutcome:
    if check:
        evaluation = _evaluate_index_drift(md_path, json_path, build_snapshot, generated_at=generated_at)
        return _IndexSyncOutcome(
            json_obj=evaluation.json_obj,
            effective_timestamp=evaluation.effective_timestamp,
            changed=False,
            drifted=evaluation.drifted,
        )
    with file_lock(json_path.parent / ".oss_render.lock"):
        evaluation = _evaluate_index_drift(md_path, json_path, build_snapshot, generated_at=generated_at)
        if not evaluation.drifted:
            return _IndexSyncOutcome(
                json_obj=evaluation.json_obj,
                effective_timestamp=evaluation.effective_timestamp,
                changed=False,
                drifted=evaluation.drifted,
            )
        md_text, json_obj, json_text = evaluation.md_text, evaluation.json_obj, evaluation.json_text
        effective_timestamp = evaluation.effective_timestamp
        if effective_timestamp != generated_at:
            effective_timestamp = generated_at
            refreshed_snapshot = replace(evaluation.snapshot, generated_at=effective_timestamp)
            md_text = _render_markdown_from_snapshot(refreshed_snapshot)
            json_obj = _build_json_from_snapshot(refreshed_snapshot)
            json_text = _dump_json_index(json_obj)
        _write_index_pair_atomic_with_rollback(md_path, md_text, json_path, json_text)
        return _IndexSyncOutcome(
            json_obj=json_obj,
            effective_timestamp=effective_timestamp,
            changed=True,
            drifted=evaluation.drifted,
        )


def write_reference_indexes(
    registry_path: Path,
    *,
    generated_at: str,
    check: bool = False,
) -> dict[str, Any]:
    """doctree 라이브 포인터를 읽어 OFFICIAL_DOCS_AND_SOURCES.md와 index.json을 멱등 기록하거나 드리프트를 검사한다."""
    resolved_registry = registry_path.resolve()
    registry = load_registry(resolved_registry)
    workspace_root = resolved_registry.parent.parent
    categories, items, snapshot_name = load_doctree_catalog(workspace_root, registry.pointers)
    bindings, unmapped_categories, unmapped_items = resolve_item_bindings(registry, categories, items)
    output_dir = resolved_registry.parent
    md_path = output_dir / "OFFICIAL_DOCS_AND_SOURCES.md"
    json_path = output_dir / "index.json"
    store_root = registry.resolve_store_root(workspace_root, book_local=False)
    book_store_root = registry.resolve_store_root(workspace_root, book_local=True)
    outcome = _sync_index_files(
        md_path,
        json_path,
        lambda timestamp: build_hub_index_snapshot(
            registry,
            categories,
            bindings,
            store_root,
            snapshot_name=snapshot_name,
            generated_at=timestamp,
            book_store_root=book_store_root,
        ),
        generated_at=generated_at,
        check=check,
    )
    broken = tuple(row["slug"] for row in outcome.json_obj["sources"] if not row["symlink_ok"])
    counts = outcome.json_obj["counts"]
    summary = IndexWriteSummary(
        md_path=str(md_path),
        json_path=str(json_path),
        snapshot_pointer=snapshot_name,
        generated_at=outcome.effective_timestamp,
        checked=check,
        changed=outcome.changed,
        drifted_files=outcome.drifted,
        total_categories=len(categories),
        total_items=len(items),
        mapped_items=len(bindings),
        drive_items=counts["drive_items"],
        local_corpus_items=counts["local_corpus_items"],
        unmapped_categories=tuple(unmapped_categories),
        unmapped_items=tuple(f"{item.item_id}:{item.title}" for item in unmapped_items),
        broken_symlinks=broken,
        track_mismatches=tuple(find_track_path_mismatches(registry)),
        total_sources=len(registry.sources),
        external_sources=counts["external_sources"],
        book_local_sources=counts["book_local_sources"],
        total_standards=len(registry.standards),
    )
    return summary.to_dict()


# ======== 노트 ========
# 1 마크다운 표 셀 이스케이프
#   설명: 도서명·공식문서 제목의 파이프('|')와 개행이 마크다운 표 열 구조를 깨지 않도록 이스케이프한다.
#   관련: 『읽기 쉬운 코드』 Ch.10
# 2 다중 세그먼트 store_root 역산 및 경계 격리
#   설명: store_root='vendor/oss'처럼 깊이가 2 이상인 저장소에서도 store_root.parent 오산을 피하고 registry.store_root_for 경계 검증을 통과한다.
#   관련: src/doctree/reference_hub/registry_models.py (resolve_store_root), CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
# 3 단일 스냅샷 스캔
#   설명: build_hub_index_snapshot이 inspect_installed_version을 소스당 1회만 호출해 MD와 JSON 간 Split-Brain과 중복 I/O를 차단한다.
#   관련: 『리팩터링 2판』 Duplicated Code
# 4 2파일 원자적 동기화 및 롤백
#   설명: 배타 락 아래에서 MD와 JSON을 기록하며 JSON 기록 실패 시 MD를 이전 상태로 복구해 Split-Brain을 막는다.
#   관련: 『데이터 중심 어플리케이션 설계』 Ch.7, 『엔터프라이즈 애플리케이션 아키텍처 패턴』 Unit of Work
