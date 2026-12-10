# ---
# title: index_renderer
# description: 234권 공식문서·표준·최신 릴리즈 소스 공개 마크다운(OFFICIAL_DOCS_AND_SOURCES.md)·JSON 인덱스 생성기 및 즉시 검색기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 사람과 AI 에이전트가 234권 도서와 연결된 공식문서 URL·표준 URL·업스트림 최신 릴리즈 소스 및 로컬 미러 경로를
#   GitHub 웹이나 CLI(doctree oss find)에서 1초 안에 찾아볼 수 있게 단일 공개 인덱스를 생성한다.
# [동작] ReferenceRegistry와 234권 BookBinding을 바탕으로 OFFICIAL_DOCS_AND_SOURCES.md와 index.json을 원자적으로 기록하고,
#   키워드 통합 검색(search_reference_hub) 결과를 반환한다.
# [확인] tests/reference_hub/test_reference_hub.py, 100% 분기 커버리지 통과.
# [한계] 외부 URL의 실시간 HTTP 생존 여부는 오프라인 렌더링 시 검사하지 않고 레지스트리 선언값을 그대로 출력한다.
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from doctree.reference_hub.registry_models import (
    BookBinding,
    BookRecord,
    ReferenceRegistry,
    SourceEntry,
    StandardEntry,
    inspect_installed_version,
    load_registry,
    parse_verified_catalog,
    resolve_book_bindings,
)
from doctree.runtime_env.workspace_settings import atomic_write_text, normalize_nfc

__all__ = [
    "build_json_index",
    "render_markdown_index",
    "search_reference_hub",
    "write_reference_indexes",
]


def _source_status(source: SourceEntry, installed: str | None, symlink_ok: bool) -> str:
    if not symlink_ok:
        return "BROKEN_LINK"
    if installed is None:
        return "LINK_ONLY"
    if source.latest_version and source.latest_version != installed:
        return "UPDATE_AVAILABLE"
    return "PINNED_LOCAL"


def _source_row_dict(source: SourceEntry, store_root: Path) -> dict[str, Any]:
    installed, symlink_ok = inspect_installed_version(store_root, source.slug)
    return {
        "slug": source.slug,
        "name": source.name,
        "category": source.category,
        "upstream_url": source.upstream_url,
        "release_strategy": source.release_strategy,
        "pinned_version": source.current_version,
        "installed_version": installed,
        "latest_version": source.latest_version,
        "latest_checked_at": source.latest_checked_at,
        "status": _source_status(source, installed, symlink_ok),
        "symlink_ok": symlink_ok,
        "local_path": source.local_path,
        "doc_paths": list(source.doc_paths),
        "official_docs": [{"title": d.title, "url": d.url} for d in source.official_docs],
        "standards": list(source.standards),
        "tracks": list(source.tracks),
    }


def _matches_query(haystack: str, needle: str) -> bool:
    return needle in normalize_nfc(haystack).lower()


def _source_haystack(src: SourceEntry) -> str:
    doc_titles = " ".join(f"{d.title} {d.url}" for d in src.official_docs)
    return f"{src.slug} {src.name} {src.category} {src.upstream_url} {doc_titles} {' '.join(src.standards)}"


def _standard_haystack(std: StandardEntry) -> str:
    return f"{std.id} {std.title} {std.issuer} {std.domain} {std.summary} {std.url}"


def _book_haystack(book: BookRecord) -> str:
    return f"{book.number} {book.category} {book.subcategory} {book.short_title} {book.full_title} {book.identifier}"


def search_reference_hub(
    registry: ReferenceRegistry,
    books: list[BookRecord],
    store_root: Path,
    query: str,
) -> dict[str, list[dict[str, Any]]]:
    """키워드로 업스트림 소스·공식문서·표준·234권 도서를 통합 검색한다."""
    needle = normalize_nfc(query).strip().lower()
    bindings, _ = resolve_book_bindings(registry, books)
    matched_sources = [
        _source_row_dict(src, store_root)
        for src in registry.sources
        if _matches_query(_source_haystack(src), needle)
    ]
    matched_standards = [
        {
            "id": std.id,
            "title": std.title,
            "issuer": std.issuer,
            "domain": std.domain,
            "url": std.url,
            "summary": std.summary,
        }
        for std in registry.standards
        if _matches_query(_standard_haystack(std), needle)
    ]
    matched_books = [
        {
            "number": b.book.number,
            "category": b.book.category,
            "subcategory": b.book.subcategory,
            "title": b.book.short_title,
            "identifier": b.book.identifier,
            "sources": [s.slug for s in b.sources],
            "standards": [st.id for st in b.standards],
        }
        for b in bindings
        if _matches_query(_book_haystack(b.book), needle)
    ]
    return {
        "sources": matched_sources,
        "standards": matched_standards,
        "books": matched_books,
    }


def _render_sources_section(rows: list[dict[str, Any]]) -> list[str]:
    lines = [
        "## 1. 기술별 업스트림 소스코드 · 최신 릴리즈 · 공식문서 마스터 표",
        "",
        "| 슬러그 | 분야 | 로컬 고정 버전 | 최신 릴리즈 | 상태 | 업스트림 소스 & 공식문서 | 로컬 미러 경로 |",
        "| :--- | :--- | :--- | :--- | :---: | :--- | :--- |",
    ]
    for row in rows:
        docs_links = " · ".join(f"[{d['title']}]({d['url']})" for d in row["official_docs"])
        src_cell = f"[Source]({row['upstream_url']})" + (f" · {docs_links}" if docs_links else "")
        inst = f"`{row['installed_version']}`" if row["installed_version"] else "`-`"
        latest = f"`{row['latest_version']}`" if row["latest_version"] else "`-`"
        lines.append(
            f"| `{row['slug']}` | `{row['category']}` | {inst} | {latest} | `{row['status']}` | "
            f"{src_cell} | `{row['local_path']}` |"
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
        f"| `{std.id}` | `{std.domain}` | [{std.title}]({std.url}) | {std.issuer} | {std.summary} |"
        for std in standards
    )
    lines.append("")
    return lines


def _render_books_section(bindings: list[BookBinding]) -> list[str]:
    lines = [
        "## 3. 234권 보유 도서·논문 전수 매핑 (공식문서 · 표준 · 업스트림 소스)",
        "",
    ]
    grouped: dict[str, list[BookBinding]] = {}
    for binding in bindings:
        grouped.setdefault(binding.book.category, []).append(binding)
    for cat, items in grouped.items():
        lines.extend([
            f"### {cat} ({len(items)}건)",
            "",
            "| # | 세부분야 | 도서·논문 | 연계 소스 (로컬/업스트림) | 연계 공식문서 · 표준 |",
            "| :-: | :--- | :--- | :--- | :--- |",
        ])
        for b in items:
            src_txt = (
                " · ".join(f"[`{s.slug}`]({s.upstream_url})" for s in b.sources)
                if b.sources
                else "`-`"
            )
            std_txt = " · ".join(f"[{st.id}]({st.url})" for st in b.standards) if b.standards else "`-`"
            lines.append(
                f"| {b.book.number} | {b.book.subcategory} | **{b.book.short_title}** | {src_txt} | {std_txt} |"
            )
        lines.append("")
    return lines


def render_markdown_index(
    registry: ReferenceRegistry,
    bindings: list[BookBinding],
    store_root: Path,
    *,
    generated_at: str,
) -> str:
    """사람과 에이전트가 GitHub 웹에서 즉시 열람하는 OFFICIAL_DOCS_AND_SOURCES.md를 생성한다."""
    source_rows = [_source_row_dict(src, store_root) for src in registry.sources]
    installed_cnt = sum(1 for r in source_rows if r["installed_version"])
    lines = [
        "# 234권 도서 연계 공식문서 · 표준 · 최신 릴리즈 소스코드 마스터 허브",
        "",
        "> **SSOT**: [`registry.yaml`](./registry.yaml) · **기계 조회용 JSON**: [`index.json`](./index.json) · "
        "**234권 서지 대장**: [`VERIFIED_LIBRARY_CATALOG.md`](../doctree/docs/VERIFIED_LIBRARY_CATALOG.md)",
        "",
        f"- **최종 생성**: `{generated_at}`",
        f"- **연계 도서·논문**: **{len(bindings):,}건** (16대 분야 전수 매핑)",
        f"- **업스트림 소스·공식문서 패키지**: **{len(source_rows)}종** (로컬 `.opensource/` 고정 설치 `{installed_cnt}종` · 링크 우선 `{len(source_rows) - installed_cnt}종`)",
        f"- **국제·산업·국가 표준 문서**: **{len(registry.standards)}종** (RFC · ISO/IEC/IEEE · POSIX · JLS/JVMS · ECMA · KCS/KDS · 법제처 등)",
        "",
        "## 에이전트 · 사람 즉시 조회 CLI (`doctree oss`)",
        "",
        "```bash",
        "# 키워드로 공식문서 URL · 표준 URL · 로컬 .opensource/<slug>/current 경로 1초 검색",
        "doctree oss find postgres",
        "doctree oss find rfc --json",
        "",
        "# 업스트림 GitHub/kernel.org 최신 안정 릴리즈 확인 (레지스트리·인덱스 반영 시 --write)",
        "doctree oss check --slug postgres --slug pytorch",
        "",
        "# 최신 릴리즈 로컬 동기화 (기본 dry-run, 실제 다운로드·전개·current 교체는 --apply)",
        "doctree oss sync --slug postgres",
        "doctree oss sync --slug postgres --apply",
        "```",
        "",
        "---",
        "",
    ]
    lines.extend(_render_sources_section(source_rows))
    lines.extend(["---", ""])
    lines.extend(_render_standards_section(registry.standards))
    lines.extend(["---", ""])
    lines.extend(_render_books_section(bindings))
    return "\n".join(lines)


def build_json_index(
    registry: ReferenceRegistry,
    bindings: list[BookBinding],
    store_root: Path,
    *,
    generated_at: str,
) -> dict[str, Any]:
    """AI 에이전트와 도구가 파싱 없이 1회 로드로 조회할 JSON 인덱스를 생성한다."""
    source_rows = [_source_row_dict(src, store_root) for src in registry.sources]
    return {
        "schema_version": registry.schema_version,
        "generated_at": generated_at,
        "store_root": registry.store_root,
        "catalog_source": registry.catalog_source,
        "counts": {
            "books": len(bindings),
            "sources": len(source_rows),
            "installed_sources": sum(1 for r in source_rows if r["installed_version"]),
            "standards": len(registry.standards),
        },
        "sources": source_rows,
        "standards": [
            {
                "id": st.id,
                "title": st.title,
                "issuer": st.issuer,
                "domain": st.domain,
                "url": st.url,
                "summary": st.summary,
            }
            for st in registry.standards
        ],
        "books": [
            {
                "number": b.book.number,
                "category": b.book.category,
                "subcategory": b.book.subcategory,
                "title": b.book.short_title,
                "identifier": b.book.identifier,
                "sources": [s.slug for s in b.sources],
                "standards": [st.id for st in b.standards],
            }
            for b in bindings
        ],
    }


def write_reference_indexes(
    registry_path: Path,
    catalog_path: Path,
    *,
    generated_at: str,
) -> dict[str, Any]:
    """OFFICIAL_DOCS_AND_SOURCES.md와 index.json을 기록하고 검증 요약을 반환한다."""
    registry = load_registry(registry_path)
    books = parse_verified_catalog(catalog_path)
    bindings, unmapped = resolve_book_bindings(registry, books)
    workspace_root = registry_path.parent.parent
    store_root = workspace_root / registry.store_root

    md_text = render_markdown_index(registry, bindings, store_root, generated_at=generated_at)
    json_obj = build_json_index(registry, bindings, store_root, generated_at=generated_at)

    out_dir = registry_path.parent
    md_path = out_dir / "OFFICIAL_DOCS_AND_SOURCES.md"
    json_path = out_dir / "index.json"
    atomic_write_text(md_path, md_text)
    atomic_write_text(json_path, json.dumps(json_obj, ensure_ascii=False, indent=2) + "\n")

    broken = [r["slug"] for r in json_obj["sources"] if not r["symlink_ok"]]
    return {
        "md_path": str(md_path),
        "json_path": str(json_path),
        "total_books": len(books),
        "mapped_books": len(bindings),
        "unmapped_books": [f"{b.number}:{b.short_title}" for b in unmapped],
        "broken_symlinks": broken,
        "total_sources": len(registry.sources),
        "total_standards": len(registry.standards),
    }
