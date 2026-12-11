# ---
# title: registry_models
# description: doctree 라이브 SSOT 포인터(category_tree·content_category_map·local_corpus_map·snapshots) 로더 및 정준 ID 결합기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 고정된 권수 하드코딩이나 정적 마크다운 파싱 대신 doctree의 라이브 SSOT 포인터를 직접 읽어
#   도서·로컬 코퍼스 증감에 따라 공식문서·표준·소스 매핑이 항상 자동으로 일치하게 보장한다.
# [동작] registry.yaml의 doctree_pointers를 따라 category_tree(정준 ID), content_category_map + 최신 스냅샷,
#   local_corpus_map을 동적 로드하고 선택적으로 VERIFIED_LIBRARY_CATALOG.md에서 ISBN/DOI를 보강해 결합한다.
# [확인] tests/reference_hub/test_registry_models.py, 100% 분기 커버리지 통과.
# [한계] 비공개 Drive file_id와 공유 URL은 공개 산출물로 내보내지 않으며, 로컬 코퍼스는 kind=='contents'만 서지 대상으로 집계한다.
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from doctree.runtime_env.workspace_settings import WORKSPACE_DIR, normalize_nfc

__all__ = [
    "VALID_INGESTION_TRACKS",
    "CatalogItem",
    "CategoryNode",
    "DoctreePointers",
    "ItemBinding",
    "OfficialDoc",
    "ReferenceRegistry",
    "SourceEntry",
    "StandardEntry",
    "default_registry_path",
    "find_track_path_mismatches",
    "inspect_installed_version",
    "load_doctree_catalog",
    "load_registry",
    "resolve_item_bindings",
]

VALID_INGESTION_TRACKS: tuple[str, ...] = ("external_ref", "book_local")

_OVERLAY_ROW_RE = re.compile(
    r"^\|\s*\d{3}\s*\|\s*[^|]+?\s*\|\s*\*\*([^*]+?)\*\*<br>↳\s*.+?\s*\|\s*([^|]+?)\s*\|\s*[^|]+?\s*\|\s*`([0-9a-f]{12})`"
)


@dataclass(frozen=True, slots=True)
class OfficialDoc:
    """공식문서 제목·URL 쌍."""

    title: str
    url: str


@dataclass(frozen=True, slots=True)
class StandardEntry:
    """국제·산업·국가 표준 문서 항목."""

    id: str
    title: str
    issuer: str
    domain: str
    url: str
    summary: str


@dataclass(frozen=True, slots=True)
class SourceEntry:
    """업스트림 외부 참조 또는 로컬 도서 부록 소스 명세."""

    slug: str
    name: str
    category: str
    release_strategy: str
    upstream_repo: str | None
    tag_prefix: str | None
    upstream_url: str
    official_docs: tuple[OfficialDoc, ...]
    standards: tuple[str, ...]
    tracks: tuple[str, ...]
    current_version: str | None
    latest_version: str | None
    latest_checked_at: str | None
    local_path: str
    doc_paths: tuple[str, ...]
    ingestion_track: str = "external_ref"


@dataclass(frozen=True, slots=True)
class DoctreePointers:
    """doctree 컨트롤러 내부 SSOT 파일 포인터 묶음 (freeride 루트 기준 상대 경로)."""

    category_tree: str
    content_category_map: str
    local_corpus_map: str
    snapshots_dir: str
    verified_catalog_overlay: str


@dataclass(frozen=True, slots=True)
class CategoryNode:
    """doctree/config/category_tree.yaml의 정준 세부분야 노드."""

    category_id: str
    group_id: str
    group_name: str
    name: str


@dataclass(frozen=True, slots=True)
class CatalogItem:
    """doctree 라이브 포인터에서 동적 수집된 단일 도서·논문·로컬 코퍼스 항목."""

    item_id: str
    origin: str
    category_id: str
    category_name: str
    subcategory_name: str
    title: str
    track: str
    identifier: str


@dataclass(frozen=True, slots=True)
class ItemBinding:
    """서지·코퍼스 1건과 연동된 소스·표준 묶음."""

    item: CatalogItem
    sources: tuple[SourceEntry, ...]
    standards: tuple[StandardEntry, ...]


@dataclass(frozen=True, slots=True)
class ReferenceRegistry:
    """freeride/references/registry.yaml 전체 SSOT 모델."""

    schema_version: int
    store_root: str
    pointers: DoctreePointers
    description: str
    sources: tuple[SourceEntry, ...]
    standards: tuple[StandardEntry, ...]
    category_rules: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]]
    book_store_root: str = ".book-sources"

    def source_map(self) -> dict[str, SourceEntry]:
        """slug -> SourceEntry 조회 사전을 반환한다."""
        return {src.slug: src for src in self.sources}

    def standard_map(self) -> dict[str, StandardEntry]:
        """id -> StandardEntry 조회 사전을 반환한다."""
        return {std.id: std for std in self.standards}

    def store_root_for(self, workspace_root: Path, source: SourceEntry) -> Path:
        """인제스천 트랙에 맞는 물리 저장소 루트(.opensource 또는 .book-sources)를 반환한다."""
        rel = self.book_store_root if source.ingestion_track == "book_local" else self.store_root
        return workspace_root / rel

    def sources_for_track(self, track: str | None = None) -> tuple[SourceEntry, ...]:
        """트랙(external_ref | book_local | None/all)에 속한 소스 목록을 반환한다."""
        if not track or track == "all":
            return self.sources
        return tuple(src for src in self.sources if src.ingestion_track == track)


def default_registry_path(workspace_dir: Path | None = None) -> Path:
    """기본 SSOT 레지스트리 경로(freeride/references/registry.yaml)를 반환한다."""
    root = workspace_dir or WORKSPACE_DIR
    return root / "references" / "registry.yaml"


def _parse_source(raw: Mapping[str, Any]) -> SourceEntry:
    docs = tuple(
        OfficialDoc(title=normalize_nfc(item["title"]), url=str(item["url"]))
        for item in raw.get("official_docs", [])
    )
    track = str(raw.get("ingestion_track", "external_ref"))
    if track not in VALID_INGESTION_TRACKS:
        raise ValueError(f"알 수 없는 ingestion_track: {track} (slug={raw.get('slug')})")
    return SourceEntry(
        slug=normalize_nfc(raw["slug"]),
        name=normalize_nfc(raw["name"]),
        category=normalize_nfc(raw["category"]),
        release_strategy=str(raw["release_strategy"]),
        upstream_repo=str(raw["upstream_repo"]) if raw.get("upstream_repo") else None,
        tag_prefix=str(raw["tag_prefix"]) if raw.get("tag_prefix") is not None else None,
        upstream_url=str(raw["upstream_url"]),
        official_docs=docs,
        standards=tuple(str(s) for s in raw.get("standards", [])),
        tracks=tuple(normalize_nfc(t) for t in raw.get("tracks", [])),
        current_version=str(raw["current_version"]) if raw.get("current_version") else None,
        latest_version=str(raw["latest_version"]) if raw.get("latest_version") else None,
        latest_checked_at=str(raw["latest_checked_at"]) if raw.get("latest_checked_at") else None,
        local_path=normalize_nfc(raw["local_path"]),
        doc_paths=tuple(normalize_nfc(p) for p in raw.get("doc_paths", [])),
        ingestion_track=track,
    )


def _parse_standard(raw: Mapping[str, Any]) -> StandardEntry:
    return StandardEntry(
        id=str(raw["id"]),
        title=normalize_nfc(raw["title"]),
        issuer=normalize_nfc(raw["issuer"]),
        domain=normalize_nfc(raw["domain"]),
        url=str(raw["url"]),
        summary=normalize_nfc(raw["summary"]),
    )


def _parse_pointers(raw: Mapping[str, Any]) -> DoctreePointers:
    return DoctreePointers(
        category_tree=normalize_nfc(raw.get("category_tree", "doctree/config/category_tree.yaml")),
        content_category_map=normalize_nfc(
            raw.get("content_category_map", "doctree/config/content_category_map.yaml")
        ),
        local_corpus_map=normalize_nfc(raw.get("local_corpus_map", "doctree/config/local_corpus_map.yaml")),
        snapshots_dir=normalize_nfc(raw.get("snapshots_dir", "doctree/snapshots")),
        verified_catalog_overlay=normalize_nfc(
            raw.get("verified_catalog_overlay", "doctree/docs/VERIFIED_LIBRARY_CATALOG.md")
        ),
    )


def load_registry(registry_path: Path) -> ReferenceRegistry:
    """registry.yaml 파일을 읽어 ReferenceRegistry로 역직렬화한다."""
    data = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ValueError(f"레지스트리 형식이 올바르지 않습니다: {registry_path}")

    sources = tuple(_parse_source(item) for item in data.get("sources", []))
    standards = tuple(_parse_standard(item) for item in data.get("standards", []))
    rules: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for rule in data.get("category_rules", []):
        cid = str(rule["category_id"])
        rules[cid] = (
            tuple(str(s) for s in rule.get("sources", [])),
            tuple(str(s) for s in rule.get("standards", [])),
        )
    return ReferenceRegistry(
        schema_version=int(data.get("schema_version", 2)),
        store_root=normalize_nfc(data.get("store_root", ".opensource")),
        book_store_root=normalize_nfc(data.get("book_store_root", ".book-sources")),
        pointers=_parse_pointers(data.get("doctree_pointers", {})),
        description=normalize_nfc(data.get("description", "")),
        sources=sources,
        standards=standards,
        category_rules=rules,
    )


def _load_category_nodes(category_tree_path: Path) -> tuple[CategoryNode, ...]:
    raw = yaml.safe_load(category_tree_path.read_text(encoding="utf-8"))
    nodes: list[CategoryNode] = []
    for cat in raw.get("categories", []):
        gid = str(cat["id"])
        gname = normalize_nfc(cat["name"])
        nodes.extend(
            CategoryNode(
                category_id=str(sub["id"]),
                group_id=gid,
                group_name=gname,
                name=normalize_nfc(sub["name"]),
            )
            for sub in cat.get("subcategories", [])
        )
    return tuple(nodes)


def _load_latest_snapshot_hashes(snapshots_dir: Path) -> tuple[dict[str, str], str]:
    if not snapshots_dir.is_dir():
        return {}, "-"
    snaps = sorted(snapshots_dir.glob("20*.json"))
    if not snaps:
        return {}, "-"
    latest = snaps[-1]
    payload = json.loads(latest.read_text(encoding="utf-8"))
    hash_map = {
        str(rec["id"]): str(rec.get("sha256", ""))[:12]
        for rec in payload.get("records", [])
        if rec.get("id") and rec.get("sha256")
    }
    return hash_map, latest.name


def _load_isbn_overlay(overlay_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    if not overlay_path.is_file():
        return {}, {}
    by_hash: dict[str, str] = {}
    by_title: dict[str, str] = {}
    for line in overlay_path.read_text(encoding="utf-8").splitlines():
        m = _OVERLAY_ROW_RE.match(line)
        if not m:
            continue
        title, raw_ident, sha12 = m.groups()
        clean_ident = normalize_nfc(raw_ident.replace("<br>", " ").replace("`", "").strip())
        by_hash[sha12] = clean_ident
        by_title[normalize_nfc(title.strip()).lower()] = clean_ident
    return by_hash, by_title


def _load_drive_items(
    cmap_path: Path,
    node_map: Mapping[str, CategoryNode],
    snap_hashes: Mapping[str, str],
    overlay_by_hash: Mapping[str, str],
    overlay_by_title: Mapping[str, str],
) -> list[CatalogItem]:
    raw = yaml.safe_load(cmap_path.read_text(encoding="utf-8"))
    items: list[CatalogItem] = []
    for idx, entry in enumerate(raw.get("contents", []), start=1):
        cid = str(entry["category_id"])
        node = node_map.get(cid)
        title = normalize_nfc(entry.get("title", ""))
        sha12 = snap_hashes.get(str(entry.get("file_id", "")), "")
        ident = overlay_by_hash.get(sha12) or overlay_by_title.get(title.lower(), "")
        items.append(
            CatalogItem(
                item_id=f"drive:{idx:03d}",
                origin="drive_snapshot",
                category_id=cid,
                category_name=node.group_name if node else cid,
                subcategory_name=node.name if node else cid,
                title=title,
                track="",
                identifier=ident,
            )
        )
    return items


def _load_local_corpus_items(
    lmap_path: Path,
    node_map: Mapping[str, CategoryNode],
) -> list[CatalogItem]:
    if not lmap_path.is_file():
        return []
    raw = yaml.safe_load(lmap_path.read_text(encoding="utf-8"))
    items: list[CatalogItem] = []
    for entry in raw.get("corpora", []):
        if entry.get("kind") != "contents":
            continue
        cid = str(entry["category_id"])
        node = node_map.get(cid)
        items.append(
            CatalogItem(
                item_id=normalize_nfc(entry["id"]),
                origin="local_corpus",
                category_id=cid,
                category_name=node.group_name if node else cid,
                subcategory_name=node.name if node else cid,
                title=normalize_nfc(entry.get("slug", "")),
                track=normalize_nfc(entry.get("track", "")),
                identifier="",
            )
        )
    return items


def load_doctree_catalog(
    workspace_root: Path,
    pointers: DoctreePointers,
) -> tuple[tuple[CategoryNode, ...], list[CatalogItem], str]:
    """doctree 라이브 SSOT 포인터에서 정준 분류 노드·Drive 항목·로컬 코퍼스 항목을 동적 로드한다."""
    categories = _load_category_nodes(workspace_root / pointers.category_tree)
    node_map = {n.category_id: n for n in categories}
    snap_hashes, snap_name = _load_latest_snapshot_hashes(workspace_root / pointers.snapshots_dir)
    by_hash, by_title = _load_isbn_overlay(workspace_root / pointers.verified_catalog_overlay)
    drive_items = _load_drive_items(
        workspace_root / pointers.content_category_map,
        node_map,
        snap_hashes,
        by_hash,
        by_title,
    )
    local_items = _load_local_corpus_items(workspace_root / pointers.local_corpus_map, node_map)
    return categories, drive_items + local_items, snap_name


def resolve_item_bindings(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    items: list[CatalogItem],
) -> tuple[list[ItemBinding], list[str], list[CatalogItem]]:
    """정준 category_id 규칙으로 모든 항목을 결합하고 미매핑 분류 ID·항목 목록을 반환한다."""
    src_map = registry.source_map()
    std_map = registry.standard_map()
    unmapped_cats = [n.category_id for n in categories if n.category_id not in registry.category_rules]
    bindings: list[ItemBinding] = []
    unmapped_items: list[CatalogItem] = []
    for item in items:
        rule = registry.category_rules.get(item.category_id)
        if rule is None:
            unmapped_items.append(item)
            continue
        src_slugs, std_ids = rule
        bindings.append(
            ItemBinding(
                item=item,
                sources=tuple(src_map[s] for s in src_slugs if s in src_map),
                standards=tuple(std_map[i] for i in std_ids if i in std_map),
            )
        )
    return bindings, unmapped_cats, unmapped_items


def inspect_installed_version(store_root: Path, slug: str) -> tuple[str | None, bool]:
    """store_root/<slug>/current 심볼릭 링크를 검사해 (설치 버전, 정상 여부)를 반환한다."""
    link = store_root / slug / "current"
    if not link.is_symlink():
        return None, True
    target = link.readlink()
    return target.name, link.exists()


def find_track_path_mismatches(registry: ReferenceRegistry) -> list[str]:
    """각 소스의 ingestion_track 과 local_path 저장소 루트가 어긋난 항목 목록을 반환한다."""
    mismatches: list[str] = []
    for src in registry.sources:
        expected_root = registry.book_store_root if src.ingestion_track == "book_local" else registry.store_root
        if not src.local_path.startswith(f"{expected_root}/"):
            mismatches.append(f"{src.slug}:{src.ingestion_track}!={src.local_path}")
    return mismatches
