# ---
# title: index_renderer
# description: doctree 라이브 SSOT 포인터 기반 공개 마크다운(OFFICIAL_DOCS_AND_SOURCES.md)·JSON 인덱스 생성기 및 즉시 검색기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-11'
# ---
# [왜] 사람과 AI 에이전트가 doctree SSOT에 등록된 전체 도서·로컬 코퍼스와 연결된 공식문서·표준·최신 릴리즈 소스를
#   권수 하드코딩 없이 GitHub 웹이나 CLI(doctree oss find)에서 1초 안에 찾아볼 수 있게 공개 인덱스를 생성한다.
# [동작] doctree 포인터에서 동적 로드한 정준 분류·서지·코퍼스 항목을 바탕으로 OFFICIAL_DOCS_AND_SOURCES.md와
#   index.json을 바이트 멱등하게 기록(동일 본문이면 기존 generated_at 유지·무기록)하고 --check 드리프트 검증 및 통합 검색을 제공한다.
# [확인] tests/reference_hub/test_index_renderer.py, 100% 분기 커버리지 통과.
# [한계] 로컬 코퍼스 개별 수백 건은 마크다운 가독성(400KB 미만)을 위해 트랙·분류 요약만 싣고 전수 목록은 index.json과 find CLI로 제공한다.
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from pathlib import Path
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
    if source.ingestion_track == "book_local":
        return "LOCAL_IMMUTABLE"
    if source.latest_version and source.latest_version != installed:
        return "UPDATE_AVAILABLE"
    return "PINNED_LOCAL"


def _source_row_dict(source: SourceEntry, store_root: Path) -> dict[str, Any]:
    installed, symlink_ok = inspect_installed_version(store_root, source.slug)
    return {
        "slug": source.slug,
        "name": source.name,
        "category": source.category,
        "ingestion_track": source.ingestion_track,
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


def _store_for_source(
    registry: ReferenceRegistry,
    source: SourceEntry,
    store_root: Path,
    book_store_root: Path | None = None,
) -> Path:
    if source.ingestion_track == "book_local":
        return book_store_root or (store_root.parent / registry.book_store_root)
    return store_root


def _matches_query(haystack: str, needle: str) -> bool:
    return needle in normalize_nfc(haystack).lower()


def _source_haystack(src: SourceEntry) -> str:
    doc_titles = " ".join(f"{d.title} {d.url}" for d in src.official_docs)
    return f"{src.slug} {src.name} {src.category} {src.upstream_url} {doc_titles} {' '.join(src.standards)}"


def _standard_haystack(std: StandardEntry) -> str:
    return f"{std.id} {std.title} {std.issuer} {std.domain} {std.summary} {std.url}"


def _item_haystack(item: CatalogItem) -> str:
    return (
        f"{item.item_id} {item.origin} {item.category_id} {item.category_name} "
        f"{item.subcategory_name} {item.title} {item.track} {item.identifier}"
    )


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
        _source_row_dict(src, _store_for_source(registry, src, store_root, book_store_root))
        for src in registry.sources_for_track(track)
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
    matched_items = [
        {
            "item_id": b.item.item_id,
            "origin": b.item.origin,
            "category_id": b.item.category_id,
            "category": b.item.category_name,
            "subcategory": b.item.subcategory_name,
            "title": b.item.title,
            "track": b.item.track,
            "identifier": b.item.identifier,
            "sources": [s.slug for s in b.sources],
            "standards": [st.id for st in b.standards],
        }
        for b in bindings
        if _matches_query(_item_haystack(b.item), needle)
    ]
    return {
        "sources": matched_sources,
        "standards": matched_standards,
        "items": matched_items,
    }


def _render_sources_section(rows: list[dict[str, Any]], *, heading: str) -> list[str]:
    lines = [
        heading,
        "",
        "| 슬러그 | 분야 | 로컬 고정 버전 | 최신 릴리즈 | 상태 | 업스트림 소스 & 공식문서 | 로컬 경로 |",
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


def _render_category_ontology_section(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    bindings: list[ItemBinding],
) -> list[str]:
    drive_counts = Counter(b.item.category_id for b in bindings if b.item.origin == "drive_snapshot")
    local_counts = Counter(b.item.category_id for b in bindings if b.item.origin == "local_corpus")
    src_map = registry.source_map()
    std_map = registry.standard_map()
    lines = [
        f"## 3. doctree 정준 분류 트리 전수 매핑 (`{len(categories)}`개 `category_id`)",
        "",
        "| 정준 `category_id` | 대분야 / 세부분야 | Drive | 로컬 코퍼스 | 연계 업스트림 소스 | 연계 표준 문서 |",
        "| :--- | :--- | ---: | ---: | :--- | :--- |",
    ]
    for node in categories:
        src_slugs, std_ids = registry.category_rules.get(node.category_id, ((), ()))
        src_txt = " · ".join(f"[`{s}`]({src_map[s].upstream_url})" for s in src_slugs if s in src_map) or "`-`"
        std_txt = " · ".join(f"[{i}]({std_map[i].url})" for i in std_ids if i in std_map) or "`-`"
        lines.append(
            f"| `{node.category_id}` | {node.group_name} / {node.name} | "
            f"{drive_counts[node.category_id]} | {local_counts[node.category_id]} | {src_txt} | {std_txt} |"
        )
    lines.append("")
    return lines


def _render_drive_items_section(bindings: list[ItemBinding]) -> list[str]:
    drive_items = [b for b in bindings if b.item.origin == "drive_snapshot"]
    lines = [
        f"## 4. Drive 스냅샷 도서·논문 개별 매핑 (`{len(drive_items):,}`건)",
        "",
    ]
    grouped: dict[str, list[ItemBinding]] = {}
    for b in drive_items:
        grouped.setdefault(b.item.category_name, []).append(b)
    for cat, items in grouped.items():
        lines.extend([
            f"### {cat} ({len(items)}건)",
            "",
            "| ID | 정준 `category_id` | 도서·논문 | 식별자 (보강) | 연계 소스 | 연계 표준 |",
            "| :---: | :--- | :--- | :--- | :--- | :--- |",
        ])
        for b in items:
            src_txt = " · ".join(f"[`{s.slug}`]({s.upstream_url})" for s in b.sources) if b.sources else "`-`"
            std_txt = " · ".join(f"[{st.id}]({st.url})" for st in b.standards) if b.standards else "`-`"
            ident = f"`{b.item.identifier}`" if b.item.identifier else "`-`"
            lines.append(
                f"| `{b.item.item_id}` | `{b.item.category_id}` | **{b.item.title}** | {ident} | {src_txt} | {std_txt} |"
            )
        lines.append("")
    return lines


def _render_local_corpus_summary(bindings: list[ItemBinding]) -> list[str]:
    local_items = [b for b in bindings if b.item.origin == "local_corpus"]
    by_track = Counter((b.item.track, b.item.category_id, b.item.subcategory_name) for b in local_items)
    lines = [
        f"## 5. 로컬 코퍼스 트랙별 집계 (`{len(local_items):,}`건 — 전수 항목은 [`index.json`](./index.json) 및 `doctree oss find`로 조회)",
        "",
        "| 트랙 | 정준 `category_id` | 세부분야 | 수록 건수 |",
        "| :--- | :--- | :--- | ---: |",
    ]
    for (track, cid, subname), cnt in sorted(by_track.items()):
        lines.append(f"| `{track}` | `{cid}` | {subname} | **{cnt:,}건** |")
    lines.append("")
    return lines


def _render_markdown_header(
    registry: ReferenceRegistry,
    counts: dict[str, int],
    *,
    snapshot_name: str,
    generated_at: str,
) -> list[str]:
    return [
        "# doctree 2트랙 지식·참조 마스터 허브 (외부 OSS·공식문서·표준 / 로컬 도서 부록 소스)",
        "",
        "> **SSOT**: [`registry.yaml`](./registry.yaml) · **기계 조회용 JSON**: [`index.json`](./index.json) · "
        f"**doctree 정준 분류**: [`{registry.pointers.category_tree}`](../{registry.pointers.category_tree})",
        "",
        f"- **최종 생성**: `{generated_at}` (doctree 최신 스냅샷 포인터: `{snapshot_name}`)",
        f"- **연계 서지·코퍼스 (doctree 동적 집계)**: **총 {counts['total_items']:,}건** "
        f"(Drive 스냅샷 `{counts['drive']:,}건` + 로컬 코퍼스 `{counts['local']:,}건` · 정준 `{counts['categories']}`개 `category_id` 전수 매핑)",
        f"- **트랙 2 · 외부 참조 인제스천 (업스트림 OSS · 공식문서)**: **{counts['ext']}종** "
        f"(로컬 `{registry.store_root}/` 설치 `{counts['ext_inst']}종` · 링크 우선 `{counts['ext'] - counts['ext_inst']}종` — 릴리즈 추적 · SHA-256 동기화 대상)",
        f"- **트랙 1 · 로컬 도서 부록 소스 (판본 고정 · 불변 격리)**: **{counts['book']}종** "
        f"(로컬 `{registry.book_store_root}/` 고정 설치 `{counts['book_inst']}종` — 업스트림 자동 갱신 제외)",
        f"- **국제·산업·국가 표준 문서**: **{counts['standards']}종** (RFC · ISO/IEC/IEEE · POSIX · JLS/JVMS · ECMA · KCS/KDS · 법제처 등)",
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
        "GH_TOKEN=\"$(gh auth token)\" doctree oss check --slug postgres --write",
        "",
        "# 트랙 2(외부 참조) 최신 안정 릴리즈 로컬 동기화 (기본 dry-run, 실제 다운로드·SHA-256 검증·current 교체는 --apply)",
        "doctree oss sync --slug postgres --apply",
        "```",
        "",
        "---",
        "",
    ]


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
    source_rows = [
        _source_row_dict(src, _store_for_source(registry, src, store_root, book_store_root))
        for src in registry.sources
    ]
    ext_rows = [r for r in source_rows if r["ingestion_track"] == "external_ref"]
    book_rows = [r for r in source_rows if r["ingestion_track"] == "book_local"]
    counts = {
        "total_items": len(bindings),
        "drive": sum(1 for b in bindings if b.item.origin == "drive_snapshot"),
        "local": sum(1 for b in bindings if b.item.origin == "local_corpus"),
        "categories": len(categories),
        "ext": len(ext_rows),
        "ext_inst": sum(1 for r in ext_rows if r["installed_version"]),
        "book": len(book_rows),
        "book_inst": sum(1 for r in book_rows if r["installed_version"]),
        "standards": len(registry.standards),
    }
    lines = _render_markdown_header(registry, counts, snapshot_name=snapshot_name, generated_at=generated_at)
    lines.extend(
        _render_sources_section(
            ext_rows,
            heading=f"## 1. 트랙 2 — 외부 참조 인제스천: 업스트림 OSS · 공식문서 마스터 표 (`{len(ext_rows)}종`, `{registry.store_root}/`)",
        )
    )
    if book_rows:
        lines.extend(["---", ""])
        lines.extend(
            _render_sources_section(
                book_rows,
                heading=f"## 1-B. 트랙 1 — 로컬 도서 부록 소스: 판본 고정 코드 마스터 표 (`{len(book_rows)}종`, `{registry.book_store_root}/`)",
            )
        )
    lines.extend(["---", ""])
    lines.extend(_render_standards_section(registry.standards))
    lines.extend(["---", ""])
    lines.extend(_render_category_ontology_section(registry, categories, bindings))
    lines.extend(["---", ""])
    lines.extend(_render_drive_items_section(bindings))
    lines.extend(["---", ""])
    lines.extend(_render_local_corpus_summary(bindings))
    return "\n".join(lines)


def _serialize_item_binding(b: ItemBinding) -> dict[str, Any]:
    return {
        "item_id": b.item.item_id,
        "origin": b.item.origin,
        "category_id": b.item.category_id,
        "category": b.item.category_name,
        "subcategory": b.item.subcategory_name,
        "title": b.item.title,
        "track": b.item.track,
        "identifier": b.item.identifier,
        "sources": [s.slug for s in b.sources],
        "standards": [st.id for st in b.standards],
    }


def _serialize_category_node(registry: ReferenceRegistry, node: CategoryNode) -> dict[str, Any]:
    srcs, stds = registry.category_rules.get(node.category_id, ((), ()))
    return {
        "category_id": node.category_id,
        "group_id": node.group_id,
        "group_name": node.group_name,
        "name": node.name,
        "sources": list(srcs),
        "standards": list(stds),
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
    source_rows = [
        _source_row_dict(src, _store_for_source(registry, src, store_root, book_store_root))
        for src in registry.sources
    ]
    ext_rows = [r for r in source_rows if r["ingestion_track"] == "external_ref"]
    book_rows = [r for r in source_rows if r["ingestion_track"] == "book_local"]
    drive_cnt = sum(1 for b in bindings if b.item.origin == "drive_snapshot")
    local_cnt = sum(1 for b in bindings if b.item.origin == "local_corpus")
    return {
        "schema_version": registry.schema_version,
        "generated_at": generated_at,
        "store_root": registry.store_root,
        "book_store_root": registry.book_store_root,
        "snapshot_pointer": snapshot_name,
        "doctree_pointers": {
            "category_tree": registry.pointers.category_tree,
            "content_category_map": registry.pointers.content_category_map,
            "local_corpus_map": registry.pointers.local_corpus_map,
            "snapshots_dir": registry.pointers.snapshots_dir,
            "verified_catalog_overlay": registry.pointers.verified_catalog_overlay,
        },
        "counts": {
            "total_items": len(bindings),
            "drive_items": drive_cnt,
            "local_corpus_items": local_cnt,
            "categories": len(categories),
            "sources": len(source_rows),
            "installed_sources": sum(1 for r in source_rows if r["installed_version"]),
            "external_sources": len(ext_rows),
            "installed_external_sources": sum(1 for r in ext_rows if r["installed_version"]),
            "book_local_sources": len(book_rows),
            "installed_book_local_sources": sum(1 for r in book_rows if r["installed_version"]),
            "standards": len(registry.standards),
        },
        "sources": source_rows,
        "standards": [
            {"id": st.id, "title": st.title, "issuer": st.issuer, "domain": st.domain, "url": st.url, "summary": st.summary}
            for st in registry.standards
        ],
        "categories": [_serialize_category_node(registry, node) for node in categories],
        "items": [_serialize_item_binding(b) for b in bindings],
    }


def _dump_json_index(json_obj: dict[str, Any]) -> str:
    return json.dumps(json_obj, ensure_ascii=False, indent=2) + "\n"


def _read_existing_generated_at(json_path: Path) -> str | None:
    if not json_path.is_file():
        return None
    try:
        payload = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    ts = payload.get("generated_at") if isinstance(payload, dict) else None
    return ts if isinstance(ts, str) and ts else None


def _file_matches_text(path: Path, expected: str) -> bool:
    if not path.is_file():
        return False
    try:
        return path.read_text(encoding="utf-8") == expected
    except (OSError, UnicodeDecodeError):
        return False


def _find_drifted_files(
    md_path: Path,
    md_text: str,
    json_path: Path,
    json_text: str,
) -> list[str]:
    drifted: list[str] = []
    if not _file_matches_text(md_path, md_text):
        drifted.append(str(md_path))
    if not _file_matches_text(json_path, json_text):
        drifted.append(str(json_path))
    return drifted


def _sync_index_files(
    md_path: Path,
    json_path: Path,
    render_pair: Callable[[str], tuple[str, dict[str, Any]]],
    *,
    generated_at: str,
    check: bool,
) -> tuple[dict[str, Any], str, bool, list[str]]:
    existing_ts = _read_existing_generated_at(json_path)
    effective_ts = existing_ts or generated_at
    md_text, json_obj = render_pair(effective_ts)
    json_text = _dump_json_index(json_obj)
    drifted = _find_drifted_files(md_path, md_text, json_path, json_text)
    if check or not drifted:
        return json_obj, effective_ts, False, drifted
    if effective_ts != generated_at:
        effective_ts = generated_at
        md_text, json_obj = render_pair(effective_ts)
        json_text = _dump_json_index(json_obj)
    atomic_write_text(md_path, md_text)
    atomic_write_text(json_path, json_text)
    return json_obj, effective_ts, True, drifted


def _render_index_pair(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    bindings: list[ItemBinding],
    workspace_root: Path,
    snapshot_name: str,
    generated_at: str,
) -> tuple[str, dict[str, Any]]:
    store_root = workspace_root / registry.store_root
    book_store_root = workspace_root / registry.book_store_root
    md_text = render_markdown_index(
        registry,
        categories,
        bindings,
        store_root,
        snapshot_name=snapshot_name,
        generated_at=generated_at,
        book_store_root=book_store_root,
    )
    json_obj = build_json_index(
        registry,
        categories,
        bindings,
        store_root,
        snapshot_name=snapshot_name,
        generated_at=generated_at,
        book_store_root=book_store_root,
    )
    return md_text, json_obj


def write_reference_indexes(
    registry_path: Path,
    *,
    generated_at: str,
    check: bool = False,
) -> dict[str, Any]:
    """doctree 라이브 포인터를 읽어 OFFICIAL_DOCS_AND_SOURCES.md와 index.json을 멱등 기록하거나 드리프트를 검사한다."""
    registry = load_registry(registry_path)
    workspace_root = registry_path.parent.parent
    categories, items, snapshot_name = load_doctree_catalog(workspace_root, registry.pointers)
    bindings, unmapped_cats, unmapped_items = resolve_item_bindings(registry, categories, items)
    out_dir = registry_path.parent
    md_path = out_dir / "OFFICIAL_DOCS_AND_SOURCES.md"
    json_path = out_dir / "index.json"
    json_obj, effective_ts, changed, drifted = _sync_index_files(
        md_path,
        json_path,
        lambda ts: _render_index_pair(registry, categories, bindings, workspace_root, snapshot_name, ts),
        generated_at=generated_at,
        check=check,
    )
    broken = [r["slug"] for r in json_obj["sources"] if not r["symlink_ok"]]
    counts = json_obj["counts"]
    return {
        "md_path": str(md_path),
        "json_path": str(json_path),
        "snapshot_pointer": snapshot_name,
        "generated_at": effective_ts,
        "checked": check,
        "changed": changed,
        "drifted_files": drifted,
        "total_categories": len(categories),
        "total_items": len(items),
        "mapped_items": len(bindings),
        "drive_items": counts["drive_items"],
        "local_corpus_items": counts["local_corpus_items"],
        "unmapped_categories": unmapped_cats,
        "unmapped_items": [f"{it.item_id}:{it.title}" for it in unmapped_items],
        "broken_symlinks": broken,
        "track_mismatches": find_track_path_mismatches(registry),
        "total_sources": len(registry.sources),
        "external_sources": counts["external_sources"],
        "book_local_sources": counts["book_local_sources"],
        "total_standards": len(registry.standards),
    }
