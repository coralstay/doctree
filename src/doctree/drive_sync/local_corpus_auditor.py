# ---
# title: local_corpus_auditor
# description: 비-드라이브 로컬 코퍼스(contents)·로컬 도서 부록(.book-sources)·외부 오픈소스(.opensource)의 category_tree.yaml 일치 검증기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-08'
# updated_date: '2026-12-11'
# ---
# [왜] Drive 외 로컬 코퍼스(contents/), 불변 도서 부록(.book-sources/), 외부 오픈소스(.opensource/)가
#   category_tree.yaml 분류 그래프와 실제 디스크 심볼릭 링크에서 어긋나는 드리프트를 방지한다.
# [동작] 입력: local_corpus_map.yaml · category_tree.yaml · 워크스페이스 디스크 → 처리: contents/book_source/opensource
#   3종 양방향 정합성 및 트랙 심볼릭 링크 검사 → 출력: LocalCorpusFinding 튜플
# [확인] pytest tests/ (349/349 통과) 및 doctree audit --tree --fast --strict(위반 0건) · --self-check(9/9)로 검증한다.
# [한계] .book-sources/ 와 .opensource/ 내부 개별 파일 내용 해시는 검사하지 않으며 버전 디렉터리 존재와 심볼릭 링크 일치만 검증한다.
"""로컬 수집 코퍼스(`contents/`), 도서 부록(`.book-sources/`), 외부 오픈소스(`.opensource/`) 매핑표 로드·동기화·양방향 정합성 검증."""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import yaml

from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.layout_profile_store import (
    read_strict_yaml,
    validate_list,
    validate_mapping_keys,
    validate_nonempty_str,
    validate_schema_version_one,
    validate_unique_item,
)
from doctree.runtime_env.workspace_settings import PathLike, atomic_write_text, normalize_nfc

__all__ = [
    "PACK_PREFIX_TO_LAW_CATEGORY",
    "TRACK_TO_OSS_CATEGORY",
    "VALID_CORPUS_KINDS",
    "LocalCorpusAuditContext",
    "LocalCorpusEntry",
    "LocalCorpusFinding",
    "audit_local_corpora",
    "discover_and_sync_local_corpus_map",
    "load_local_corpus_map",
    "save_local_corpus_map",
]

VALID_CORPUS_KINDS: Final[frozenset[str]] = frozenset({"contents", "opensource", "book_source"})
_VERSIONED_KINDS: Final[frozenset[str]] = frozenset({"opensource", "book_source"})
_KIND_STORE_DIR: Final[Mapping[str, str]] = MappingProxyType({
    "opensource": ".opensource",
    "book_source": ".book-sources",
})

TRACK_TO_OSS_CATEGORY: Final[Mapping[str, str]] = MappingProxyType({
    "handcrafted-cpp": "opensource.cpp-linux",
    "handcrafted-java": "opensource.java-spring",
    "handcrafted-python": "opensource.python-ai",
    "handcrafted-ts": "opensource.typescript-web",
    "databases": "opensource.databases",
    "coding-style-refactoring-principles": "opensource.software-testing",
    "cloud-devops": "opensource.devops-cloud",
    "it-certifications": "opensource.security-crypto",
    "math": "opensource.math-scientific",
    "research": "opensource.research-code",
})

PACK_PREFIX_TO_LAW_CATEGORY: Final[Mapping[str, str]] = MappingProxyType({
    "01_": "law.architecture-fire-safety",
    "02_": "law.administrative-public",
    "03_": "law.administrative-public",
    "04_": "law.appraisal-land",
    "05_": "law.tax-accounting",
    "08_": "law.tax-accounting",
    "09_": "law.actuarial-insurance",
    "10_": "law.tax-accounting",
    "11_": "law.tax-accounting",
    "12_": "law.actuarial-insurance",
    "13_": "law.intellectual-property",
    "14_": "law.customs-trade",
    "15_": "law.appraisal-land",
    "16_": "law.labor-social",
    "17_": "law.civil-commercial-registry",
    "18_": "law.administrative-public",
    "19_": "law.architecture-fire-safety",
    "20_": "law.tourism-hospitality-facility",
    "21_": "law.hotel-commerce-product",
})

_TRACK_DEFAULT_CONTENTS_CATEGORY: Final[Mapping[str, str]] = MappingProxyType({
    "architecture": "architecture.standards-codes",
    "business": "business.economics-glossary",
    "cloud-devops": "infrastructure.containers-cloud",
    "coding-style-refactoring-principles": "software.clean-code",
    "databases": "databases.sql",
    "english": "languages-human.english-vocabulary",
    "handcrafted-cpp": "cs.operating-systems",
    "handcrafted-java": "languages.java",
    "handcrafted-python": "languages.python",
    "handcrafted-ts": "languages.javascript-typescript",
    "it-certifications": "it-certifications.information-security",
    "law": "law.tax-accounting",
    "learning": "learning.knowledge-management",
    "math": "mathematics.linear-algebra",
    "networking": "cs.networks",
    "research": "papers.ai-ml",
    "software-architecture": "software.architecture",
})


@dataclass(frozen=True, slots=True)
class LocalCorpusEntry:
    """`config/local_corpus_map.yaml` 단일 코퍼스·오픈소스 배정 레코드."""

    id: str
    kind: str
    track: str
    slug: str
    category_id: str
    version: str = ""
    linked_tracks: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LocalCorpusFinding:
    """로컬 코퍼스·오픈소스 검증 위반 단일 항목."""

    code: str
    target: str
    detail: str


@dataclass(frozen=True, slots=True)
class LocalCorpusAuditContext:
    """로컬 코퍼스 양방향 검증 컨텍스트."""

    workspace_dir: PathLike
    subcategory_ids: frozenset[str]
    subcategory_to_track: Mapping[str, str]
    drive_matched_dirs: frozenset[str]
    all_tracks: frozenset[str]


def _parse_linked_tracks(raw_links: Any, primary_track: str, loc: str) -> tuple[str, ...]:
    if raw_links is None:
        return (primary_track,)
    items = validate_list(raw_links, f"{loc}.linked_tracks", nonempty=True)
    seen: set[str] = set()
    parsed: list[str] = []
    for idx, val in enumerate(items):
        tr = validate_nonempty_str(val, f"{loc}.linked_tracks[{idx}]")
        validate_unique_item(tr, seen, f"{loc}.linked_tracks[{idx}]")
        parsed.append(tr)
    return tuple(parsed)


def _parse_single_corpus_entry(raw_item: Any, loc: str, seen_ids: set[str]) -> LocalCorpusEntry:
    required_keys = {"id", "kind", "track", "slug", "category_id"}
    allowed_keys = required_keys | {"version", "linked_tracks"}
    mapping = validate_mapping_keys(raw_item, required_keys, loc, allowed_keys=allowed_keys)
    cid = validate_nonempty_str(mapping["id"], f"{loc}.id")
    validate_unique_item(cid, seen_ids, f"{loc}.id")
    kind = validate_nonempty_str(mapping["kind"], f"{loc}.kind")
    if kind not in VALID_CORPUS_KINDS:
        raise ClassificationError(f"{loc}.kind는 {sorted(VALID_CORPUS_KINDS)} 중 하나여야 합니다: {kind!r}")
    track = validate_nonempty_str(mapping["track"], f"{loc}.track")
    slug = validate_nonempty_str(mapping["slug"], f"{loc}.slug")
    cat_id = validate_nonempty_str(mapping["category_id"], f"{loc}.category_id")
    ver_raw = mapping.get("version")
    version = (
        validate_nonempty_str(ver_raw, f"{loc}.version")
        if kind in _VERSIONED_KINDS
        else normalize_nfc(ver_raw or "").strip()
    )
    linked = _parse_linked_tracks(mapping.get("linked_tracks"), track, loc) if kind in _VERSIONED_KINDS else ()
    return LocalCorpusEntry(id=cid, kind=kind, track=track, slug=slug, category_id=cat_id, version=version, linked_tracks=linked)


def load_local_corpus_map(path: PathLike) -> tuple[LocalCorpusEntry, ...]:
    """`config/local_corpus_map.yaml` 스키마를 엄격 검증하여 로드한다."""
    loc = str(path)
    doc = validate_mapping_keys(read_strict_yaml(path), {"schema_version", "corpora"}, loc)
    validate_schema_version_one(doc, loc)
    raw_list = validate_list(doc["corpora"], f"{loc}.corpora", nonempty=False)
    seen_ids: set[str] = set()
    return tuple(_parse_single_corpus_entry(item, f"{loc}.corpora[{i}]", seen_ids) for i, item in enumerate(raw_list))


def _entry_to_dict(entry: LocalCorpusEntry) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": entry.id,
        "kind": entry.kind,
        "track": entry.track,
        "slug": entry.slug,
        "category_id": entry.category_id,
    }
    if entry.kind in _VERSIONED_KINDS:
        row["version"] = entry.version
        row["linked_tracks"] = list(entry.linked_tracks)
    return row


def save_local_corpus_map(path: PathLike, entries: Iterable[LocalCorpusEntry]) -> Path:
    """정렬된 `LocalCorpusEntry` 목록을 원자적으로 YAML 파일에 저장한다."""
    ordered = sorted(entries, key=lambda e: (e.kind, e.track, e.slug, e.id))
    payload = {"schema_version": 1, "corpora": [_entry_to_dict(e) for e in ordered]}
    rendered = yaml.safe_dump(payload, allow_unicode=True, sort_keys=False)
    return atomic_write_text(path, rendered)


def _read_json_if_valid(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return raw if isinstance(raw, dict) else {}


def _infer_law_category(meta: Mapping[str, Any]) -> str:
    packs = meta.get("packs")
    first_pack = str(packs[0].get("pack") or "") if isinstance(packs, list) and packs and isinstance(packs[0], dict) else str(meta.get("pack") or "")
    prefix = first_pack[:3]
    return PACK_PREFIX_TO_LAW_CATEGORY.get(prefix, "law.tax-accounting")


def _infer_business_category(slug: str, meta: Mapping[str, Any]) -> str:
    hint = str(meta.get("category_id") or meta.get("category_hint") or "").strip()
    if hint in {
        "business.economics-glossary",
        "business.actuarial-standards",
        "business.hotel-standards",
        "business.hotel-commerce",
    }:
        return hint
    lower = slug.lower()
    if any(k in lower for k in ("usali", "호텔", "hotel", "haccp", "codex", "레지오넬라", "위생")):
        return "business.hotel-standards"
    if any(k in lower for k in ("k-ics", "계리", "지급여력", "ifrs17")):
        return "business.actuarial-standards"
    return "business.economics-glossary"


def _infer_contents_category(track: str, slug: str, item_dir: Path) -> str:
    meta = _read_json_if_valid(item_dir / "metadata.json")
    explicit = str(meta.get("category_id") or "").strip()
    if explicit:
        return explicit
    if track == "law":
        return _infer_law_category(meta)
    if track == "business":
        return _infer_business_category(slug, meta)
    if track == "handcrafted-cpp" and slug in {"cpp-reference", "googletest"}:
        return "languages.c-cpp"
    return _TRACK_DEFAULT_CONTENTS_CATEGORY.get(track, "learning.knowledge-management")


def _collect_contents_entries(ws: Path, drive_matched_dirs: frozenset[str], all_tracks: frozenset[str]) -> list[LocalCorpusEntry]:
    entries: list[LocalCorpusEntry] = []
    for track in sorted(all_tracks):
        cdir = ws / track / "contents"
        if not cdir.is_dir():
            continue
        for sub in sorted(cdir.iterdir(), key=lambda p: normalize_nfc(p.name)):
            if not sub.is_dir() or sub.name.startswith("."):
                continue
            slug = normalize_nfc(sub.name)
            key = f"{track}/{slug}"
            if key in drive_matched_dirs:
                continue
            cat_id = _infer_contents_category(track, slug, sub)
            entries.append(LocalCorpusEntry(id=f"contents:{key}", kind="contents", track=track, slug=slug, category_id=cat_id))
    return entries


def _primary_oss_track(tracks: list[str]) -> str:
    for tr in tracks:
        if tr in TRACK_TO_OSS_CATEGORY:
            return tr
    return "research"


def _collect_versioned_entries(ws: Path, *, kind: str, store_name: str, id_prefix: str) -> list[LocalCorpusEntry]:
    index_data = _read_json_if_valid(ws / store_name / "index.json")
    pkgs = index_data.get("packages")
    if not isinstance(pkgs, list):
        return []
    entries: list[LocalCorpusEntry] = []
    for pkg in pkgs:
        if not isinstance(pkg, dict):
            continue
        slug = normalize_nfc(pkg.get("slug") or "").strip()
        version = normalize_nfc(pkg.get("version") or "").strip()
        raw_tracks = [normalize_nfc(t).strip() for t in (pkg.get("tracks") or []) if normalize_nfc(t).strip()]
        if not slug or not version or not raw_tracks:
            continue
        primary = _primary_oss_track(raw_tracks)
        cat_id = TRACK_TO_OSS_CATEGORY[primary]
        entries.append(
            LocalCorpusEntry(
                id=f"{id_prefix}:{slug}@{version}",
                kind=kind,
                track=primary,
                slug=slug,
                category_id=cat_id,
                version=version,
                linked_tracks=tuple(dict.fromkeys(raw_tracks)),
            )
        )
    return entries


def discover_and_sync_local_corpus_map(
    workspace_dir: PathLike,
    drive_matched_dirs: frozenset[str],
    all_tracks: frozenset[str],
    output_path: PathLike,
) -> tuple[LocalCorpusEntry, ...]:
    """워크스페이스 내 비-드라이브 로컬 코퍼스·`.book-sources`·`.opensource` 패키지를 스캔해 매핑표를 원자적으로 갱신한다."""
    ws = Path(workspace_dir).resolve()
    combined = (
        _collect_contents_entries(ws, drive_matched_dirs, all_tracks)
        + _collect_versioned_entries(ws, kind="opensource", store_name=".opensource", id_prefix="oss")
        + _collect_versioned_entries(ws, kind="book_source", store_name=".book-sources", id_prefix="book")
    )
    ordered = tuple(sorted(combined, key=lambda e: (e.kind, e.track, e.slug, e.id)))
    save_local_corpus_map(output_path, ordered)
    return ordered


def _check_contents_on_disk(ws: Path, entry: LocalCorpusEntry) -> list[LocalCorpusFinding]:
    cdir = ws / entry.track / "contents"
    target_rel = f"{entry.track}/contents/{entry.slug}"
    if not cdir.is_dir():
        return [LocalCorpusFinding("missing_local_corpus", target_rel, "트랙 contents/ 디렉터리 없음")]
    raw_names = {p.name for p in cdir.iterdir() if p.is_dir()}
    target_dir = cdir / entry.slug
    if entry.slug not in raw_names or not any(not c.name.startswith(".") for c in target_dir.iterdir()):
        return [LocalCorpusFinding("missing_local_corpus", target_rel, "NFC 폴더 미존재 또는 내부 원문 비어 있음")]
    return []


def _check_versioned_on_disk(ws: Path, entry: LocalCorpusEntry) -> list[LocalCorpusFinding]:
    store_name = _KIND_STORE_DIR[entry.kind]
    ver_dir = (ws / store_name / entry.slug / entry.version).resolve()
    target_id = f"{store_name}/{entry.slug}/{entry.version}"
    if not ver_dir.is_dir() or not any(ver_dir.iterdir()):
        return [LocalCorpusFinding("missing_local_corpus", target_id, "배포 버전 소스 디렉터리 미존재 또는 비어 있음")]
    findings: list[LocalCorpusFinding] = []
    for ltr in entry.linked_tracks:
        link_path = ws / ltr / store_name / entry.slug
        if not link_path.exists() or link_path.resolve() != ver_dir:
            findings.append(
                LocalCorpusFinding(
                    "missing_local_corpus",
                    f"{ltr}/{store_name}/{entry.slug}",
                    f"심볼릭 링크 누락 또는 버전 불일치 (기대: {entry.version})",
                )
            )
    return findings


def _check_single_entry(ws: Path, entry: LocalCorpusEntry, ctx: LocalCorpusAuditContext) -> list[LocalCorpusFinding]:
    findings: list[LocalCorpusFinding] = []
    if entry.category_id not in ctx.subcategory_ids or entry.category_id not in ctx.subcategory_to_track:
        findings.append(LocalCorpusFinding("unmapped_category", entry.id, f"미등록 세부분야 ({entry.category_id!r})"))
    elif ctx.subcategory_to_track[entry.category_id] != entry.track:
        expected_tr = ctx.subcategory_to_track[entry.category_id]
        findings.append(LocalCorpusFinding("wrong_track", entry.id, f"트랙 불일치 (기대: {expected_tr}, 실제: {entry.track})"))
    disk_checker = _check_versioned_on_disk if entry.kind in _VERSIONED_KINDS else _check_contents_on_disk
    findings.extend(disk_checker(ws, entry))
    return findings


def _check_unregistered_store_dirs(
    ws: Path,
    store_name: str,
    registered_slugs: set[str],
    detail: str,
) -> list[LocalCorpusFinding]:
    store_root = ws / store_name
    if not store_root.is_dir():
        return []
    unreg = [
        normalize_nfc(d.name)
        for d in sorted(store_root.iterdir())
        if d.is_dir() and not d.name.startswith(".") and normalize_nfc(d.name) not in registered_slugs
    ]
    return [LocalCorpusFinding("unregistered_local_corpus", f"{store_name}/{s}", detail) for s in unreg]


def _check_unregistered_disk_items(
    ws: Path,
    entries: tuple[LocalCorpusEntry, ...],
    ctx: LocalCorpusAuditContext,
) -> list[LocalCorpusFinding]:
    reg_contents = {f"{e.track}/{e.slug}" for e in entries if e.kind == "contents"}
    reg_oss = {e.slug for e in entries if e.kind == "opensource"}
    reg_book = {e.slug for e in entries if e.kind == "book_source"}
    findings: list[LocalCorpusFinding] = []
    for track in sorted(ctx.all_tracks):
        cdir = ws / track / "contents"
        if not cdir.is_dir():
            continue
        unreg = [
            normalize_nfc(d.name)
            for d in sorted(cdir.iterdir())
            if d.is_dir()
            and not d.name.startswith(".")
            and f"{track}/{normalize_nfc(d.name)}" not in ctx.drive_matched_dirs
            and f"{track}/{normalize_nfc(d.name)}" not in reg_contents
        ]
        findings.extend(
            LocalCorpusFinding("unregistered_local_corpus", f"{track}/contents/{s}", "local_corpus_map.yaml 미등록 로컬 코퍼스")
            for s in unreg
        )
    findings.extend(_check_unregistered_store_dirs(ws, ".opensource", reg_oss, "local_corpus_map.yaml 미등록 오픈소스 패키지"))
    findings.extend(_check_unregistered_store_dirs(ws, ".book-sources", reg_book, "local_corpus_map.yaml 미등록 로컬 도서 부록 소스"))
    return findings


def audit_local_corpora(
    entries: tuple[LocalCorpusEntry, ...],
    ctx: LocalCorpusAuditContext,
) -> tuple[LocalCorpusFinding, ...]:
    """로컬 코퍼스·오픈소스 배정표와 `category_tree.yaml` 및 실제 디스크 간 양방향 정합성을 전수 검사한다."""
    ws = Path(ctx.workspace_dir).resolve()
    findings: list[LocalCorpusFinding] = []
    for entry in entries:
        findings.extend(_check_single_entry(ws, entry, ctx))
    findings.extend(_check_unregistered_disk_items(ws, entries, ctx))
    return tuple(findings)
