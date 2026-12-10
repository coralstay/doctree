# ---
# title: registry_models
# description: freeride/references/registry.yaml SSOT 모델, 234권 서지 대장 파서 및 도서-표준-소스 결합기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 234권 도서 대장(VERIFIED_LIBRARY_CATALOG.md)과 70개 업스트림 소스·54개 표준 레지스트리(registry.yaml)를
#   타입 안전한 불변 모델로 결합해 누락 없는 매핑과 로컬 심볼릭 링크 상태 진단을 보장한다.
# [동작] YAML 레지스트리를 읽어 ReferenceRegistry로 역직렬화하고, 서지 대장 마크다운에서 234권 행을 파싱해
#   (대분야, 세부분야) 규칙으로 각 도서에 공식문서·표준·소스를 연결한다.
# [확인] tests/reference_hub/test_reference_hub.py, 100% 분기 커버리지 통과.
# [한계] 서지 대장의 마크다운 표 형식이 바뀌면 _CATALOG_ROW_RE 정규식을 함께 갱신해야 한다.
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from doctree.runtime_env.workspace_settings import BASE_DIR, WORKSPACE_DIR, normalize_nfc

__all__ = [
    "BookBinding",
    "BookRecord",
    "OfficialDoc",
    "ReferenceRegistry",
    "SourceEntry",
    "StandardEntry",
    "default_catalog_path",
    "default_registry_path",
    "inspect_installed_version",
    "load_registry",
    "parse_verified_catalog",
    "resolve_book_bindings",
]

_CATEGORY_HEADER_RE = re.compile(r"^###\s*📂\s*(.+?)\s*\(\d+건\)")
_CATALOG_ROW_RE = re.compile(
    r"^\|\s*(\d{3})\s*\|\s*([^|]+?)\s*\|\s*\*\*([^*]+?)\*\*<br>↳\s*(.+?)\s*\|\s*([^|]+?)\s*\|"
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
    """업스트림 오픈소스 저장소 및 로컬 미러 명세."""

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


@dataclass(frozen=True, slots=True)
class BookRecord:
    """VERIFIED_LIBRARY_CATALOG.md에서 파싱된 단일 도서·논문 서지 행."""

    number: str
    category: str
    subcategory: str
    short_title: str
    full_title: str
    identifier: str


@dataclass(frozen=True, slots=True)
class BookBinding:
    """도서 1건과 연동된 소스·표준 묶음."""

    book: BookRecord
    sources: tuple[SourceEntry, ...]
    standards: tuple[StandardEntry, ...]


@dataclass(frozen=True, slots=True)
class ReferenceRegistry:
    """freeride/references/registry.yaml 전체 SSOT 모델."""

    schema_version: int
    store_root: str
    catalog_source: str
    description: str
    sources: tuple[SourceEntry, ...]
    standards: tuple[StandardEntry, ...]
    domain_rules: Mapping[tuple[str, str], tuple[tuple[str, ...], tuple[str, ...]]]

    def source_map(self) -> dict[str, SourceEntry]:
        """slug -> SourceEntry 조회 사전을 반환한다."""
        return {src.slug: src for src in self.sources}

    def standard_map(self) -> dict[str, StandardEntry]:
        """id -> StandardEntry 조회 사전을 반환한다."""
        return {std.id: std for std in self.standards}


def default_registry_path(workspace_dir: Path | None = None) -> Path:
    """기본 SSOT 레지스트리 경로(freeride/references/registry.yaml)를 반환한다."""
    root = workspace_dir or WORKSPACE_DIR
    return root / "references" / "registry.yaml"


def default_catalog_path(base_dir: Path | None = None) -> Path:
    """기본 234권 서지 대장 경로(doctree/docs/VERIFIED_LIBRARY_CATALOG.md)를 반환한다."""
    root = base_dir or BASE_DIR
    return root / "docs" / "VERIFIED_LIBRARY_CATALOG.md"


def _parse_source(raw: Mapping[str, Any]) -> SourceEntry:
    docs = tuple(
        OfficialDoc(title=normalize_nfc(item["title"]), url=str(item["url"]))
        for item in raw.get("official_docs", [])
    )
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


def load_registry(registry_path: Path) -> ReferenceRegistry:
    """registry.yaml 파일을 읽어 ReferenceRegistry로 역직렬화한다."""
    data = yaml.safe_load(registry_path.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ValueError(f"레지스트리 형식이 올바르지 않습니다: {registry_path}")

    sources = tuple(_parse_source(item) for item in data.get("sources", []))
    standards = tuple(_parse_standard(item) for item in data.get("standards", []))
    rules: dict[tuple[str, str], tuple[tuple[str, ...], tuple[str, ...]]] = {}
    for rule in data.get("domain_rules", []):
        key = (normalize_nfc(rule["category"]), normalize_nfc(rule["subcategory"]))
        rules[key] = (
            tuple(str(s) for s in rule.get("sources", [])),
            tuple(str(s) for s in rule.get("standards", [])),
        )
    return ReferenceRegistry(
        schema_version=int(data.get("schema_version", 1)),
        store_root=normalize_nfc(data.get("store_root", ".opensource")),
        catalog_source=normalize_nfc(data.get("catalog_source", "")),
        description=normalize_nfc(data.get("description", "")),
        sources=sources,
        standards=standards,
        domain_rules=rules,
    )


def _clean_ident_cell(raw_ident: str) -> str:
    return raw_ident.replace("<br>", " ").replace("`", "").strip()


def parse_verified_catalog(catalog_path: Path) -> list[BookRecord]:
    """VERIFIED_LIBRARY_CATALOG.md에서 모든 도서·논문 행을 파싱한다."""
    books: list[BookRecord] = []
    current_cat = ""
    for line in catalog_path.read_text(encoding="utf-8").splitlines():
        m_cat = _CATEGORY_HEADER_RE.match(line)
        if m_cat:
            current_cat = normalize_nfc(m_cat.group(1).strip())
            continue
        m_row = _CATALOG_ROW_RE.match(line)
        if m_row:
            num, subcat, short_title, full_title, ident = m_row.groups()
            books.append(
                BookRecord(
                    number=num,
                    category=current_cat,
                    subcategory=normalize_nfc(subcat.strip()),
                    short_title=normalize_nfc(short_title.strip()),
                    full_title=normalize_nfc(full_title.strip()),
                    identifier=normalize_nfc(_clean_ident_cell(ident)),
                )
            )
    return books


def resolve_book_bindings(
    registry: ReferenceRegistry,
    books: list[BookRecord],
) -> tuple[list[BookBinding], list[BookRecord]]:
    """각 도서를 (대분야, 세부분야) 규칙으로 소스·표준과 결합하고 미매핑 목록을 함께 반환한다."""
    src_map = registry.source_map()
    std_map = registry.standard_map()
    bindings: list[BookBinding] = []
    unmapped: list[BookRecord] = []
    for book in books:
        rule = registry.domain_rules.get((book.category, book.subcategory))
        if rule is None:
            unmapped.append(book)
            continue
        src_slugs, std_ids = rule
        bindings.append(
            BookBinding(
                book=book,
                sources=tuple(src_map[s] for s in src_slugs if s in src_map),
                standards=tuple(std_map[i] for i in std_ids if i in std_map),
            )
        )
    return bindings, unmapped


def inspect_installed_version(store_root: Path, slug: str) -> tuple[str | None, bool]:
    """store_root/<slug>/current 심볼릭 링크를 검사해 (설치 버전, 정상 여부)를 반환한다."""
    link = store_root / slug / "current"
    if not link.is_symlink():
        return None, True
    target = link.readlink()
    return target.name, link.exists()
