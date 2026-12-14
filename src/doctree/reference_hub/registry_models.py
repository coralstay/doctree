# ---
# title: registry_models
# description: doctree 라이브 SSOT 포인터(category_tree·content_category_map·local_corpus_map·snapshots) 로더 및 정준 ID 결합기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-14'
# ---
# [왜] 고정 권수 하드코딩 대신 doctree 라이브 SSOT 포인터·저장소 루트·슬러그·버전명·YAML 시퀀스를
#   엄격 YAML 로더, 불변 MappingProxyType, CWE-22 경로 탈출 가드로 안전하게 읽어 2트랙 경계 정합성을 유지한다.
#   참고: 『Code Complete 2』 Ch.8(방어적 프로그래밍), 『실용주의 프로그래머』 Ch.4,
#   『오브젝트』 Ch.6(캡슐화·불변식), 『리팩터링 2판』 Extract Module·Duplicated Code,
#   CWE-22(https://cwe.mitre.org/data/definitions/22.html),
#   CWE-59(https://cwe.mitre.org/data/definitions/59.html),
#   CWE-79(https://cwe.mitre.org/data/definitions/79.html),
#   OWASP ASVS v5.0 V5.2.5/V5.3.2(https://github.com/OWASP/ASVS),
#   RFC 3986(https://datatracker.ietf.org/doc/html/rfc3986),
#   Unicode UAX #15(https://unicode.org/reports/tr15/),
#   『굳코드 배드코드』 Ch.2(방어적 계약 검증).
# [동작] read_strict_yaml로 registry.yaml과 doctree 포인터 파일을 로드하고, store_root/book_store_root/slug 탈출·
#   null 시퀀스·중복 슬러그·중복 표준 ID·비심링크 current 충돌을 감지해 ReferenceRegistry 및 CatalogItem으로 결합한다.
# [확인] tests/reference_hub/test_registry_models.py, 100% 분기 커버리지 통과.
# [한계] 비공개 Drive file_id와 공유 URL은 공개 산출물로 내보내지 않으며, 로컬 코퍼스는 kind=='contents'만 서지 대상으로 집계한다.
"""doctree 라이브 SSOT 포인터 로더, 불변 도메인 모델 및 정준 ID 결합기."""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Final

from doctree.runtime_env.atomic_io import normalize_nfc
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.yaml_schema import read_strict_yaml, validate_unique_item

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
    "resolve_confined_package_dir",
    "resolve_item_bindings",
    "safe_version_dirname",
]

VALID_INGESTION_TRACKS: tuple[str, ...] = ("external_ref", "book_local")
_VALID_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_VALID_UPSTREAM_REPO_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_UNSAFE_VERSION_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9._+-]+")
_DISALLOWED_URL_CHARS: Final[frozenset[str]] = frozenset("()<>`|")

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

    def __post_init__(self) -> None:
        if not isinstance(self.category_rules, MappingProxyType):
            object.__setattr__(self, "category_rules", MappingProxyType(dict(self.category_rules)))

    def source_map(self) -> dict[str, SourceEntry]:
        """slug -> SourceEntry 조회 사전을 반환한다."""
        return {source_entry.slug: source_entry for source_entry in self.sources}

    def standard_map(self) -> dict[str, StandardEntry]:
        """id -> StandardEntry 조회 사전을 반환한다."""
        return {standard_entry.id: standard_entry for standard_entry in self.standards}

    def resolve_store_root(self, workspace_root: Path, *, book_local: bool = False) -> Path:
        """워크스페이스 내부로 격리된 물리 저장소 루트(.opensource 또는 .book-sources)를 반환한다."""
        relative_store_root = self.book_store_root if book_local else self.store_root
        label = "book_store_root" if book_local else "store_root"
        return _resolve_confined_pointer(workspace_root, relative_store_root, label)

    def store_root_for(self, workspace_root: Path, source: SourceEntry) -> Path:
        """인제스천 트랙에 맞는 물리 저장소 루트(.opensource 또는 .book-sources)를 반환한다."""
        return self.resolve_store_root(workspace_root, book_local=(source.ingestion_track == "book_local"))

    def sources_for_track(self, track: str | None = None) -> tuple[SourceEntry, ...]:
        """트랙(external_ref | book_local | None/all)에 속한 소스 목록을 반환한다."""
        if not track or track == "all":
            return self.sources
        return tuple(source_entry for source_entry in self.sources if source_entry.ingestion_track == track)


def default_registry_path(workspace_dir: Path | None = None) -> Path:
    """기본 SSOT 레지스트리 경로(freeride/references/registry.yaml)를 반환한다."""
    if workspace_dir is None:
        from doctree.runtime_env.workspace_settings import WORKSPACE_DIR

        root = WORKSPACE_DIR
    else:
        root = workspace_dir
    return root / "references" / "registry.yaml"


def _require_sequence(data: Mapping[str, Any], key: str, label: str) -> Sequence[Any]:
    if key not in data:
        return ()
    value = data[key]
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ClassificationError(f"{label}의 '{key}' 항목은 목록(sequence)이어야 합니다.")
    return value


def _require_mapping(data: Mapping[str, Any], key: str, label: str) -> Mapping[str, Any]:
    if key not in data:
        return {}
    value = data[key]
    if not isinstance(value, Mapping):
        raise ClassificationError(f"{label}의 '{key}' 항목은 매핑(mapping)이어야 합니다.")
    return value


def _validate_slug(raw_slug: Any) -> str:
    if not isinstance(raw_slug, str):
        raise ClassificationError(f"유효하지 않은 소스 슬러그입니다: {raw_slug!r}")
    slug = normalize_nfc(raw_slug)
    if not _VALID_SLUG_RE.match(slug):
        raise ClassificationError(f"유효하지 않은 소스 슬러그입니다: {raw_slug!r}")
    return slug


def _validate_relative_store_root(raw_root: Any, label: str) -> str:
    if not isinstance(raw_root, str):
        raise ClassificationError(f"{label} 경로는 문자열이어야 합니다: {raw_root!r}")
    root = normalize_nfc(raw_root).strip()
    parts = PurePosixPath(root).parts
    if (
        not root
        or "\\" in root
        or not root.isprintable()
        or root.startswith("/")
        or Path(root).is_absolute()
        or any(part in ("..", ".", "/") for part in parts)
    ):
        raise ClassificationError(f"{label} 경로는 워크스페이스 내부 상대 경로여야 합니다: {raw_root!r}")
    return root


def _validate_upstream_repo(raw_repo: Any, slug: str) -> str | None:
    if not raw_repo:
        return None
    repo = normalize_nfc(raw_repo).strip()
    if not _VALID_UPSTREAM_REPO_RE.fullmatch(repo) or any(part in (".", "..") for part in repo.split("/")):
        raise ClassificationError(f"유효하지 않은 upstream_repo 형식입니다 ({slug}): {raw_repo!r}")
    return repo


def _validate_registry_url(raw_url: Any, label: str) -> str:
    url = normalize_nfc(raw_url).strip()
    if (
        not url
        or not url.isprintable()
        or any(ch.isspace() or ch in _DISALLOWED_URL_CHARS for ch in url)
    ):
        raise ClassificationError(f"허용되지 않은 URL 형식입니다 ({label}): {raw_url!r}")
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ClassificationError(f"허용되지 않은 URL 형식입니다 ({label}): {raw_url!r}") from exc
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or port == 0:
        raise ClassificationError(f"HTTPS 외 URL 또는 자격증명 포함 URL은 허용되지 않습니다 ({label}): {raw_url!r}")
    return url


def _parse_source(raw: Mapping[str, Any]) -> SourceEntry:
    slug = _validate_slug(raw["slug"])
    docs = tuple(
        OfficialDoc(
            title=normalize_nfc(item["title"]),
            url=_validate_registry_url(item["url"], f"소스({slug}).official_docs"),
        )
        for item in _require_sequence(raw, "official_docs", f"소스({slug})")
    )
    track = str(raw.get("ingestion_track", "external_ref"))
    if track not in VALID_INGESTION_TRACKS:
        raise ClassificationError(f"알 수 없는 ingestion_track: {track} (slug={slug})")
    return SourceEntry(
        slug=slug,
        name=normalize_nfc(raw["name"]),
        category=normalize_nfc(raw["category"]),
        release_strategy=str(raw["release_strategy"]),
        upstream_repo=_validate_upstream_repo(raw.get("upstream_repo"), slug),
        tag_prefix=str(raw["tag_prefix"]) if raw.get("tag_prefix") is not None else None,
        upstream_url=_validate_registry_url(raw["upstream_url"], f"소스({slug}).upstream_url"),
        official_docs=docs,
        standards=tuple(str(standard_id) for standard_id in _require_sequence(raw, "standards", f"소스({slug})")),
        tracks=tuple(normalize_nfc(track_name) for track_name in _require_sequence(raw, "tracks", f"소스({slug})")),
        current_version=str(raw["current_version"]) if raw.get("current_version") else None,
        latest_version=str(raw["latest_version"]) if raw.get("latest_version") else None,
        latest_checked_at=str(raw["latest_checked_at"]) if raw.get("latest_checked_at") else None,
        local_path=normalize_nfc(raw["local_path"]),
        doc_paths=tuple(normalize_nfc(doc_path) for doc_path in _require_sequence(raw, "doc_paths", f"소스({slug})")),
        ingestion_track=track,
    )


def _parse_standard(raw: Mapping[str, Any]) -> StandardEntry:
    standard_id = str(raw["id"])
    return StandardEntry(
        id=standard_id,
        title=normalize_nfc(raw["title"]),
        issuer=normalize_nfc(raw["issuer"]),
        domain=normalize_nfc(raw["domain"]),
        url=_validate_registry_url(raw["url"], f"표준({standard_id}).url"),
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


def _has_quarantined_bak_segment(parts: Sequence[str]) -> bool:
    return any(part.lower().endswith(".bak") for part in parts)


def _resolve_confined_pointer(workspace_root: Path, relative_pointer: str, label: str) -> Path:  # ---- 1
    raw_parts = PurePosixPath(relative_pointer.replace("\\", "/")).parts
    if _has_quarantined_bak_segment(raw_parts):
        raise ClassificationError(f"격리된 백업(*.bak) 포인터는 참조할 수 없습니다 ({label}): {relative_pointer!r}")
    root_resolved = workspace_root.resolve()
    candidate = (root_resolved / relative_pointer).resolve()
    if not candidate.is_relative_to(root_resolved):
        raise ClassificationError(f"포인터 경로가 워크스페이스 외부로 이탈합니다 ({label}): {relative_pointer!r}")
    if _has_quarantined_bak_segment(candidate.relative_to(root_resolved).parts):
        raise ClassificationError(f"격리된 백업(*.bak) 포인터는 참조할 수 없습니다 ({label}): {relative_pointer!r}")
    return candidate


def _read_mapping_yaml(path: Path, label: str) -> Mapping[str, Any]:
    data = read_strict_yaml(path)
    if not isinstance(data, Mapping):
        raise ClassificationError(f"{label} 형식이 올바르지 않습니다: {path}")
    return data


def _parse_sources_list(data: Mapping[str, Any], registry_path: Path) -> tuple[SourceEntry, ...]:
    sources: list[SourceEntry] = []
    seen_slugs: set[str] = set()
    for item in _require_sequence(data, "sources", "레지스트리"):
        source_entry = _parse_source(item)
        validate_unique_item(source_entry.slug, seen_slugs, str(registry_path), duplicate_label="중복 소스 슬러그")
        sources.append(source_entry)
    return tuple(sources)


def _parse_standards_list(data: Mapping[str, Any], registry_path: Path) -> tuple[StandardEntry, ...]:
    standards: list[StandardEntry] = []
    seen_standard_ids: set[str] = set()
    for item in _require_sequence(data, "standards", "레지스트리"):
        standard_entry = _parse_standard(item)
        validate_unique_item(
            standard_entry.id, seen_standard_ids, str(registry_path), duplicate_label="중복 표준 ID"
        )
        standards.append(standard_entry)
    return tuple(standards)


def _parse_category_rules(data: Mapping[str, Any]) -> Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    rules: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for rule in _require_sequence(data, "category_rules", "레지스트리"):
        category_id = str(rule["category_id"])
        rules[category_id] = (
            tuple(str(source_slug) for source_slug in _require_sequence(rule, "sources", f"분류 규칙({category_id})")),
            tuple(str(standard_id) for standard_id in _require_sequence(rule, "standards", f"분류 규칙({category_id})")),
        )
    return MappingProxyType(rules)


def load_registry(registry_path: Path) -> ReferenceRegistry:  # ---- 2
    """registry.yaml 파일을 엄격 검증해 ReferenceRegistry로 역직렬화한다."""
    data = _read_mapping_yaml(registry_path, "레지스트리")
    store_root = _validate_relative_store_root(data.get("store_root", ".opensource"), "store_root")
    book_store_root = _validate_relative_store_root(data.get("book_store_root", ".book-sources"), "book_store_root")
    return ReferenceRegistry(
        schema_version=int(data.get("schema_version", 2)),
        store_root=store_root,
        book_store_root=book_store_root,
        pointers=_parse_pointers(_require_mapping(data, "doctree_pointers", "레지스트리")),
        description=normalize_nfc(data.get("description", "")),
        sources=_parse_sources_list(data, registry_path),
        standards=_parse_standards_list(data, registry_path),
        category_rules=_parse_category_rules(data),
    )


def _load_category_nodes(category_tree_path: Path) -> tuple[CategoryNode, ...]:
    raw = _read_mapping_yaml(category_tree_path, "분류 트리")
    nodes: list[CategoryNode] = []
    for category in raw.get("categories", []):
        group_id = str(category["id"])
        group_name = normalize_nfc(category["name"])
        nodes.extend(
            CategoryNode(
                category_id=str(subcategory["id"]),
                group_id=group_id,
                group_name=group_name,
                name=normalize_nfc(subcategory["name"]),
            )
            for subcategory in category.get("subcategories", [])
        )
    return tuple(nodes)


def _collect_confined_snapshot_files(snapshots_dir: Path) -> list[Path]:
    snapshot_files: list[Path] = []
    for candidate in sorted(snapshots_dir.glob("20*.json")):
        if candidate.is_symlink():
            raise ClassificationError(f"스냅샷 심볼릭 링크는 허용되지 않습니다: {candidate}")
        if candidate.is_file():
            snapshot_files.append(candidate)
    return snapshot_files


def _load_latest_snapshot_hashes(snapshots_dir: Path) -> tuple[dict[str, str], str]:
    if not snapshots_dir.is_dir():
        return {}, "-"
    snapshot_files = _collect_confined_snapshot_files(snapshots_dir)
    if not snapshot_files:
        return {}, "-"
    latest = snapshot_files[-1]
    try:
        payload = json.loads(latest.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ClassificationError(f"스냅샷 JSON을 읽을 수 없습니다 ({latest}): {exc}") from exc
    if not isinstance(payload, Mapping):
        raise ClassificationError(f"스냅샷 형식이 올바르지 않습니다: {latest}")
    hash_map = {
        str(record["id"]): str(record.get("sha256", ""))[:12]
        for record in payload.get("records", [])
        if record.get("id") and record.get("sha256")
    }
    return hash_map, latest.name


def _load_isbn_overlay(overlay_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    if not overlay_path.is_file():
        return {}, {}
    by_hash: dict[str, str] = {}
    by_title: dict[str, str] = {}
    for line in overlay_path.read_text(encoding="utf-8").splitlines():
        overlay_match = _OVERLAY_ROW_RE.match(line)
        if not overlay_match:
            continue
        title, raw_identifier, sha256_prefix = overlay_match.groups()
        clean_identifier = normalize_nfc(raw_identifier.replace("<br>", " ").replace("`", "").strip())
        by_hash[sha256_prefix] = clean_identifier
        by_title[normalize_nfc(title.strip()).lower()] = clean_identifier
    return by_hash, by_title


def _load_drive_items(
    content_category_map_path: Path,
    node_map: Mapping[str, CategoryNode],
    snapshot_hashes: Mapping[str, str],
    overlay_by_hash: Mapping[str, str],
    overlay_by_title: Mapping[str, str],
) -> list[CatalogItem]:
    raw = _read_mapping_yaml(content_category_map_path, "콘텐츠 분류 배정표")
    items: list[CatalogItem] = []
    for item_index, entry in enumerate(raw.get("contents", []), start=1):
        category_id = str(entry["category_id"])
        node = node_map.get(category_id)
        title = normalize_nfc(entry.get("title", ""))
        sha256_prefix = snapshot_hashes.get(str(entry.get("file_id", "")), "")
        identifier = overlay_by_hash.get(sha256_prefix) or overlay_by_title.get(title.lower(), "")
        items.append(
            CatalogItem(
                item_id=f"drive:{item_index:03d}",
                origin="drive_snapshot",
                category_id=category_id,
                category_name=node.group_name if node else category_id,
                subcategory_name=node.name if node else category_id,
                title=title,
                track="",
                identifier=identifier,
            )
        )
    return items


def _load_local_corpus_items(
    local_corpus_map_path: Path,
    node_map: Mapping[str, CategoryNode],
) -> list[CatalogItem]:
    if not local_corpus_map_path.is_file():
        return []
    raw = _read_mapping_yaml(local_corpus_map_path, "로컬 코퍼스 매핑표")
    items: list[CatalogItem] = []
    for entry in raw.get("corpora", []):
        if entry.get("kind") != "contents":
            continue
        category_id = str(entry["category_id"])
        node = node_map.get(category_id)
        items.append(
            CatalogItem(
                item_id=normalize_nfc(entry["id"]),
                origin="local_corpus",
                category_id=category_id,
                category_name=node.group_name if node else category_id,
                subcategory_name=node.name if node else category_id,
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
    category_tree_path = _resolve_confined_pointer(workspace_root, pointers.category_tree, "category_tree")
    snapshots_dir = _resolve_confined_pointer(workspace_root, pointers.snapshots_dir, "snapshots_dir")
    overlay_path = _resolve_confined_pointer(
        workspace_root, pointers.verified_catalog_overlay, "verified_catalog_overlay"
    )
    content_map_path = _resolve_confined_pointer(
        workspace_root, pointers.content_category_map, "content_category_map"
    )
    local_map_path = _resolve_confined_pointer(
        workspace_root, pointers.local_corpus_map, "local_corpus_map"
    )

    categories = _load_category_nodes(category_tree_path)
    node_map = {node.category_id: node for node in categories}
    snapshot_hashes, snapshot_name = _load_latest_snapshot_hashes(snapshots_dir)
    by_hash, by_title = _load_isbn_overlay(overlay_path)
    drive_items = _load_drive_items(content_map_path, node_map, snapshot_hashes, by_hash, by_title)
    local_items = _load_local_corpus_items(local_map_path, node_map)
    return categories, drive_items + local_items, snapshot_name


def resolve_item_bindings(
    registry: ReferenceRegistry,
    categories: tuple[CategoryNode, ...],
    items: list[CatalogItem],
) -> tuple[list[ItemBinding], list[str], list[CatalogItem]]:
    """정준 category_id 규칙으로 모든 항목을 결합하고 미매핑 분류 ID·항목 목록을 반환한다."""
    sources_by_slug = registry.source_map()
    standards_by_id = registry.standard_map()
    unmapped_categories = [node.category_id for node in categories if node.category_id not in registry.category_rules]
    bindings: list[ItemBinding] = []
    unmapped_items: list[CatalogItem] = []
    for item in items:
        rule = registry.category_rules.get(item.category_id)
        if rule is None:
            unmapped_items.append(item)
            continue
        source_slugs, standard_ids = rule
        bindings.append(
            ItemBinding(
                item=item,
                sources=tuple(sources_by_slug[slug] for slug in source_slugs if slug in sources_by_slug),
                standards=tuple(standards_by_id[standard_id] for standard_id in standard_ids if standard_id in standards_by_id),
            )
        )
    return bindings, unmapped_categories, unmapped_items


def safe_version_dirname(version: str) -> str:  # ---- 3
    """버전 태그를 '.'/'..'/'current'/경로 탈출이 불가능한 멱등 디렉터리 이름으로 정제한다."""
    sanitized = _UNSAFE_VERSION_CHARS_RE.sub("_", version).replace("..", "_").lstrip(".")[:128]
    if not sanitized or sanitized.lower() == "current":
        if sanitized.lower() == "current":
            return "v-current"
        digest = hashlib.sha256(version.encode("utf-8", errors="replace")).hexdigest()[:12]
        return f"v-{digest}"
    return sanitized


def resolve_confined_package_dir(store_root: Path, slug: str) -> Path:  # ---- 4
    """NFC 검증된 슬러그의 패키지 디렉터리가 store_root 내부에 격리되어 있음을 보장한다."""
    valid_slug = _validate_slug(slug)
    store_resolved = store_root.resolve()
    package_dir = (store_resolved / valid_slug).resolve()
    if package_dir == store_resolved or not package_dir.is_relative_to(store_resolved):
        raise ClassificationError(f"소스 디렉터리가 저장소 루트 외부로 이탈합니다: {slug!r}")
    return package_dir


def _is_single_relative_symlink_target(raw_target: Path) -> bool:
    raw_str = str(raw_target)
    return (
        not raw_target.is_absolute()
        and len(raw_target.parts) == 1
        and raw_target.name not in ("", ".", "..", "current")
        and "/" not in raw_str
        and "\\" not in raw_str
    )


def inspect_installed_version(store_root: Path, slug: str) -> tuple[str | None, bool]:  # ---- 5
    """store_root/<slug>/current 심볼릭 링크를 검사해 (설치 버전, 정상 여부)를 반환한다."""
    package_dir = resolve_confined_package_dir(store_root, slug)
    link = package_dir / "current"
    if link.is_symlink():
        raw_target = link.readlink()
        if not _is_single_relative_symlink_target(raw_target):
            return None, False
        target_entry = package_dir / raw_target.name
        if target_entry.is_symlink():
            return None, False
        return raw_target.name, link.resolve().is_dir()
    if link.exists():
        return None, False
    return None, True


def _is_confined_track_local_path(local_path: str, expected_root: str) -> bool:
    if (
        not local_path
        or not local_path.isprintable()
        or "\\" in local_path
        or local_path.startswith("/")
        or Path(local_path).is_absolute()
    ):
        return False
    local_posix = PurePosixPath(local_path)
    if any(part in ("", ".", "..", "/") for part in local_posix.parts):
        return False
    expected_posix = PurePosixPath(expected_root)
    return local_posix.is_relative_to(expected_posix) and local_posix != expected_posix


def find_track_path_mismatches(registry: ReferenceRegistry) -> list[str]:
    """각 소스의 ingestion_track 과 local_path 저장소 루트가 어긋난 항목 목록을 반환한다."""
    mismatches: list[str] = []
    for source_entry in registry.sources:
        expected_root = (
            registry.book_store_root if source_entry.ingestion_track == "book_local" else registry.store_root
        )
        if not _is_confined_track_local_path(source_entry.local_path, expected_root):
            mismatches.append(f"{source_entry.slug}:{source_entry.ingestion_track}!={source_entry.local_path}")
    return mismatches


# ======== 노트 ========
# 1 포인터 경로 경계 검증
#   설명: registry.yaml의 doctree_pointers가 '../../'로 워크스페이스 외부 파일을 읽지 못하도록 차단한다.
#   관련: CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
# 2 엄격 레지스트리 로드
#   설명: read_strict_yaml로 중복 키·별칭 폭탄을 차단하고 중복 슬러그·표준 ID를 즉시 거부한다.
# 3 버전 디렉터리명 정제 (무 I/O 순수 헬퍼)
#   설명: index_renderer와 release_manager가 네트워크·tar 모듈 없이 공유하도록 registry_models에 배치한다.
# 4 단일 진실 원천 슬러그·경로 격리
#   설명: NFC 검증과 store_root 경계 검사를 단일 함수로 통합해 inspect와 sync 간 예외 유형 분기를 제거한다.
# 5 심볼릭 링크 상태 판별
#   설명: current 위치에 일반 파일·디렉터리가 충돌해 있으면 LINK_ONLY로 오판하지 않고 symlink_ok=False로 보고한다.
