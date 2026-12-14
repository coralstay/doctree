# ---
# title: local_corpus_auditor
# description: 비-드라이브 로컬 코퍼스(contents)·로컬 도서 부록(.book-sources)·외부 오픈소스(.opensource)의 category_tree.yaml 일치 검증기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-08'
# updated_date: '2026-12-12'
# ---
# [왜] Drive 외 로컬 코퍼스(contents/), 불변 도서 부록(.book-sources/), 외부 오픈소스(.opensource/)가
#   category_tree.yaml 분류 그래프·17개 트랙 목록·실제 디스크 심볼릭 링크에서 어긋나는
#   드리프트와 손상 index.json 무음 스킵·경로 탈출(CWE-22)을 차단하고 공용 ViolationCode로 의미 결합을 제거한다.
#   참고: 『소프트웨어 아키텍처 The Hard Parts』 Connascence of Meaning·SSOT, 『리팩터링 2판』 Replace Primitive with Object,
#   『Code Complete 2』 입력 경계 검증, Unicode UAX #15 NFC, CWE-22 (https://cwe.mitre.org/data/definitions/22.html).
# [동작] 입력: local_corpus_map.yaml · category_tree.yaml · 워크스페이스 디스크 → 처리: 세그먼트 탈출 검증,
#   손상된 저장소 index.json 엄격 거부, contents/book_source/opensource 3종 양방향 정합성 검사 → 출력: LocalCorpusFinding 튜플.
# [확인] pytest tests/drive_sync/test_local_corpus_auditor.py (17개 트랙 SSOT·손상 index.json 거부·경로 탈출·Hypothesis).
# [한계] .book-sources/ 와 .opensource/ 내부 개별 파일 내용 해시는 검사하지 않으며 버전 디렉터리 존재와 심볼릭 링크 일치만 검증한다.
"""로컬 수집 코퍼스(`contents/`), 도서 부록(`.book-sources/`), 외부 오픈소스(`.opensource/`) 매핑표 로드·동기화·양방향 정합성 검증."""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import yaml

from doctree.runtime_env.atomic_io import atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc
from doctree.runtime_env.yaml_schema import (
    read_strict_yaml,
    validate_list,
    validate_mapping_keys,
    validate_nonempty_str,
    validate_schema_version_one,
    validate_unique_item,
)

__all__ = [
    "PACK_PREFIX_TO_LAW_CATEGORY",
    "TRACK_TO_OSS_CATEGORY",
    "VALID_CORPUS_KINDS",
    "LocalCorpusAuditContext",
    "LocalCorpusEntry",
    "LocalCorpusFinding",
    "ViolationCode",
    "audit_local_corpora",
    "discover_and_sync_local_corpus_map",
    "load_local_corpus_map",
    "save_local_corpus_map",
]


class ViolationCode(StrEnum):
    """`category_tree.yaml` 분류 그래프·로컬 코퍼스·오픈소스 정합성 8대 위반 유형 (공용 SSOT)."""

    UNMAPPED_CATEGORY = "unmapped_category"
    MISSING_DRIVE_BOOK = "missing_drive_book"
    WRONG_TRACK = "wrong_track"
    NON_FLAT_PDF_PATH = "non_flat_pdf_path"
    CORRUPT_LOCAL_PDF = "corrupt_local_pdf"
    ORPHAN_MIRROR_DIR = "orphan_mirror_dir"
    MISSING_LOCAL_CORPUS = "missing_local_corpus"
    UNREGISTERED_LOCAL_CORPUS = "unregistered_local_corpus"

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

_TRACK_DEFAULT_CONTENTS_CATEGORY: Final[Mapping[str, str]] = MappingProxyType({  # ---- 1
    "architecture": "architecture.standards-codes",
    "business": "business.economics-glossary",
    "cloud-devops": "infrastructure.containers-cloud",
    "coding-style-refactoring-principles": "software.clean-code",
    "databases": "databases.sql",
    "handcrafted-cpp": "cs.operating-systems",
    "handcrafted-java": "languages.java",
    "handcrafted-python": "languages.python",
    "handcrafted-ts": "languages.javascript-typescript",
    "it-certifications": "it-certifications.information-security",
    "law": "law.tax-accounting",
    "learning": "learning.knowledge-management",
    "math": "mathematics.linear-algebra",
    "networking": "cs.networks",
    "real-estate": "real-estate.appraisal",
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

    code: ViolationCode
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


def _validate_safe_single_segment(value: str, field_location: str) -> str:  # ---- 2
    if value in (".", "..") or "/" in value or "\\" in value or not value.isprintable():
        raise ClassificationError(f"{field_location}에 허용되지 않는 경로 세그먼트가 포함되었습니다: {value!r}")
    return value


def _parse_linked_tracks(raw_links: Any, primary_track: str, location: str) -> tuple[str, ...]:
    if raw_links is None:
        return (primary_track,)
    items = validate_list(raw_links, f"{location}.linked_tracks", nonempty=True)
    seen: set[str] = set()
    parsed: list[str] = []
    for item_index, raw_track in enumerate(items):
        field_loc = f"{location}.linked_tracks[{item_index}]"
        track_name = _validate_safe_single_segment(validate_nonempty_str(raw_track, field_loc), field_loc)
        validate_unique_item(track_name, seen, field_loc)
        parsed.append(track_name)
    return tuple(parsed)


def _parse_single_corpus_entry(raw_item: Any, location: str, seen_ids: set[str]) -> LocalCorpusEntry:
    required_keys = {"id", "kind", "track", "slug", "category_id"}
    allowed_keys = required_keys | {"version", "linked_tracks"}
    mapping = validate_mapping_keys(raw_item, required_keys, location, allowed_keys=allowed_keys)
    corpus_id = validate_nonempty_str(mapping["id"], f"{location}.id")
    validate_unique_item(corpus_id, seen_ids, f"{location}.id")
    kind = validate_nonempty_str(mapping["kind"], f"{location}.kind")
    if kind not in VALID_CORPUS_KINDS:
        raise ClassificationError(f"{location}.kind는 {sorted(VALID_CORPUS_KINDS)} 중 하나여야 합니다: {kind!r}")
    track = _validate_safe_single_segment(validate_nonempty_str(mapping["track"], f"{location}.track"), f"{location}.track")
    slug = _validate_safe_single_segment(validate_nonempty_str(mapping["slug"], f"{location}.slug"), f"{location}.slug")
    category_id = validate_nonempty_str(mapping["category_id"], f"{location}.category_id")
    raw_version = mapping.get("version")
    version = (
        _validate_safe_single_segment(validate_nonempty_str(raw_version, f"{location}.version"), f"{location}.version")
        if kind in _VERSIONED_KINDS
        else normalize_nfc(raw_version or "").strip()
    )
    linked = _parse_linked_tracks(mapping.get("linked_tracks"), track, location) if kind in _VERSIONED_KINDS else ()
    return LocalCorpusEntry(
        id=corpus_id,
        kind=kind,
        track=track,
        slug=slug,
        category_id=category_id,
        version=version,
        linked_tracks=linked,
    )


def load_local_corpus_map(path: PathLike) -> tuple[LocalCorpusEntry, ...]:
    """`config/local_corpus_map.yaml` 스키마를 엄격 검증하여 로드한다."""
    location = str(path)
    doc = validate_mapping_keys(read_strict_yaml(path), {"schema_version", "corpora"}, location)
    validate_schema_version_one(doc, location)
    raw_list = validate_list(doc["corpora"], f"{location}.corpora", nonempty=False)
    seen_ids: set[str] = set()
    return tuple(
        _parse_single_corpus_entry(item, f"{location}.corpora[{i}]", seen_ids)
        for i, item in enumerate(raw_list)
    )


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
    ordered = sorted(entries, key=lambda entry: (entry.kind, entry.track, entry.slug, entry.id))
    payload = {"schema_version": 1, "corpora": [_entry_to_dict(entry) for entry in ordered]}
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


def _read_strict_store_index(index_path: Path) -> dict[str, Any]:  # ---- 3
    if not index_path.is_file():
        return {}
    try:
        raw = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ClassificationError(f"{index_path}: 저장소 인덱스 JSON을 읽을 수 없습니다: {exc}") from exc
    if not isinstance(raw, dict):
        raise ClassificationError(f"{index_path}: 저장소 인덱스 최상위는 JSON 객체여야 합니다.")
    return raw


def _infer_law_category(meta: Mapping[str, Any]) -> str:
    packs = meta.get("packs")
    first_pack = (
        str(packs[0].get("pack") or "")
        if isinstance(packs, list) and packs and isinstance(packs[0], dict)
        else str(meta.get("pack") or "")
    )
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
    if any(keyword in lower for keyword in ("usali", "호텔", "hotel", "haccp", "codex", "레지오넬라", "위생")):
        return "business.hotel-standards"
    if any(keyword in lower for keyword in ("k-ics", "계리", "지급여력", "ifrs17")):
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


def _collect_contents_entries(
    workspace_root: Path,
    drive_matched_dirs: frozenset[str],
    all_tracks: frozenset[str],
) -> list[LocalCorpusEntry]:
    entries: list[LocalCorpusEntry] = []
    for track in sorted(all_tracks):
        contents_dir = workspace_root / track / "contents"
        if not contents_dir.is_dir():
            continue
        for sub in sorted(contents_dir.iterdir(), key=lambda entry: normalize_nfc(entry.name)):
            if not sub.is_dir() or sub.name.startswith("."):
                continue
            slug = normalize_nfc(sub.name)
            key = f"{track}/{slug}"
            if key in drive_matched_dirs:
                continue
            category_id = _infer_contents_category(track, slug, sub)
            entries.append(LocalCorpusEntry(id=f"contents:{key}", kind="contents", track=track, slug=slug, category_id=category_id))
    return entries


def _primary_oss_track(tracks: list[str]) -> str:
    for track_name in tracks:
        if track_name in TRACK_TO_OSS_CATEGORY:
            return track_name
    return "research"


def _collect_versioned_entries(
    workspace_root: Path,
    *,
    kind: str,
    store_name: str,
    id_prefix: str,
) -> list[LocalCorpusEntry]:
    index_data = _read_strict_store_index(workspace_root / store_name / "index.json")
    pkgs = index_data.get("packages")
    if not isinstance(pkgs, list):
        return []
    entries: list[LocalCorpusEntry] = []
    for pkg in pkgs:
        if not isinstance(pkg, dict):
            continue
        slug = normalize_nfc(pkg.get("slug") or "").strip()
        version = normalize_nfc(pkg.get("version") or "").strip()
        raw_tracks = [normalize_nfc(track).strip() for track in (pkg.get("tracks") or []) if normalize_nfc(track).strip()]
        if not slug or not version or not raw_tracks:
            continue
        primary = _primary_oss_track(raw_tracks)
        category_id = TRACK_TO_OSS_CATEGORY[primary]
        entries.append(
            LocalCorpusEntry(
                id=f"{id_prefix}:{slug}@{version}",
                kind=kind,
                track=primary,
                slug=slug,
                category_id=category_id,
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
    workspace_root = Path(workspace_dir).resolve()
    combined = (
        _collect_contents_entries(workspace_root, drive_matched_dirs, all_tracks)
        + _collect_versioned_entries(workspace_root, kind="opensource", store_name=".opensource", id_prefix="oss")
        + _collect_versioned_entries(workspace_root, kind="book_source", store_name=".book-sources", id_prefix="book")
    )
    ordered = tuple(sorted(combined, key=lambda entry: (entry.kind, entry.track, entry.slug, entry.id)))
    save_local_corpus_map(output_path, ordered)
    return ordered


def _check_contents_on_disk(workspace_root: Path, entry: LocalCorpusEntry) -> list[LocalCorpusFinding]:
    contents_dir = workspace_root / entry.track / "contents"
    target_rel = f"{entry.track}/contents/{entry.slug}"
    if not contents_dir.is_dir():
        return [LocalCorpusFinding(ViolationCode.MISSING_LOCAL_CORPUS, target_rel, "트랙 contents/ 디렉터리 없음")]
    raw_names = {child.name for child in contents_dir.iterdir() if child.is_dir()}
    target_dir = contents_dir / entry.slug
    if entry.slug not in raw_names or not any(not child.name.startswith(".") for child in target_dir.iterdir()):
        return [LocalCorpusFinding(ViolationCode.MISSING_LOCAL_CORPUS, target_rel, "NFC 폴더 미존재 또는 내부 원문 비어 있음")]
    return []


def _check_versioned_on_disk(workspace_root: Path, entry: LocalCorpusEntry) -> list[LocalCorpusFinding]:
    store_name = _KIND_STORE_DIR[entry.kind]
    store_root = (workspace_root / store_name).resolve()
    ver_dir = (store_root / entry.slug / entry.version).resolve()
    target_id = f"{store_name}/{entry.slug}/{entry.version}"
    if not ver_dir.is_relative_to(store_root) or not ver_dir.is_dir() or not any(ver_dir.iterdir()):
        return [LocalCorpusFinding(ViolationCode.MISSING_LOCAL_CORPUS, target_id, "배포 버전 소스 디렉터리 미존재 또는 비어 있음")]
    findings: list[LocalCorpusFinding] = []
    for linked_track in entry.linked_tracks:
        link_path = workspace_root / linked_track / store_name / entry.slug
        if not link_path.exists() or link_path.resolve() != ver_dir:
            findings.append(
                LocalCorpusFinding(
                    ViolationCode.MISSING_LOCAL_CORPUS,
                    f"{linked_track}/{store_name}/{entry.slug}",
                    f"심볼릭 링크 누락 또는 버전 불일치 (기대: {entry.version})",
                )
            )
    return findings


def _check_single_entry(
    workspace_root: Path,
    entry: LocalCorpusEntry,
    audit_context: LocalCorpusAuditContext,
) -> list[LocalCorpusFinding]:
    findings: list[LocalCorpusFinding] = []
    if entry.category_id not in audit_context.subcategory_ids or entry.category_id not in audit_context.subcategory_to_track:
        findings.append(LocalCorpusFinding(ViolationCode.UNMAPPED_CATEGORY, entry.id, f"미등록 세부분야 ({entry.category_id!r})"))
    elif audit_context.subcategory_to_track[entry.category_id] != entry.track:
        expected_track = audit_context.subcategory_to_track[entry.category_id]
        findings.append(LocalCorpusFinding(ViolationCode.WRONG_TRACK, entry.id, f"트랙 불일치 (기대: {expected_track}, 실제: {entry.track})"))
    disk_checker = _check_versioned_on_disk if entry.kind in _VERSIONED_KINDS else _check_contents_on_disk
    findings.extend(disk_checker(workspace_root, entry))
    return findings


def _check_unregistered_store_dirs(
    workspace_root: Path,
    store_name: str,
    registered_slugs: set[str],
    detail: str,
) -> list[LocalCorpusFinding]:
    store_root = workspace_root / store_name
    if not store_root.is_dir():
        return []
    unregistered_slugs = [
        normalize_nfc(entry.name)
        for entry in sorted(store_root.iterdir())
        if entry.is_dir() and not entry.name.startswith(".") and normalize_nfc(entry.name) not in registered_slugs
    ]
    return [LocalCorpusFinding(ViolationCode.UNREGISTERED_LOCAL_CORPUS, f"{store_name}/{slug}", detail) for slug in unregistered_slugs]


def _find_unregistered_contents_in_track(
    workspace_root: Path,
    track: str,
    registered_contents: set[str],
    drive_matched_dirs: frozenset[str],
) -> list[LocalCorpusFinding]:
    contents_dir = workspace_root / track / "contents"
    if not contents_dir.is_dir():
        return []
    findings: list[LocalCorpusFinding] = []
    for entry in sorted(contents_dir.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        slug = normalize_nfc(entry.name)
        key = f"{track}/{slug}"
        if key not in drive_matched_dirs and key not in registered_contents:
            findings.append(
                LocalCorpusFinding(
                    ViolationCode.UNREGISTERED_LOCAL_CORPUS,
                    f"{track}/contents/{slug}",
                    "local_corpus_map.yaml 미등록 로컬 코퍼스",
                )
            )
    return findings


def _check_unregistered_disk_items(
    workspace_root: Path,
    entries: tuple[LocalCorpusEntry, ...],
    audit_context: LocalCorpusAuditContext,
) -> list[LocalCorpusFinding]:
    registered_contents = {f"{entry.track}/{entry.slug}" for entry in entries if entry.kind == "contents"}
    registered_oss_slugs = {entry.slug for entry in entries if entry.kind == "opensource"}
    registered_book_slugs = {entry.slug for entry in entries if entry.kind == "book_source"}
    findings: list[LocalCorpusFinding] = []
    for track in sorted(audit_context.all_tracks):
        findings.extend(
            _find_unregistered_contents_in_track(
                workspace_root, track, registered_contents, audit_context.drive_matched_dirs
            )
        )
    findings.extend(_check_unregistered_store_dirs(workspace_root, ".opensource", registered_oss_slugs, "local_corpus_map.yaml 미등록 오픈소스 패키지"))
    findings.extend(_check_unregistered_store_dirs(workspace_root, ".book-sources", registered_book_slugs, "local_corpus_map.yaml 미등록 로컬 도서 부록 소스"))
    return findings


def audit_local_corpora(
    entries: tuple[LocalCorpusEntry, ...],
    audit_context: LocalCorpusAuditContext,
) -> tuple[LocalCorpusFinding, ...]:
    """로컬 코퍼스·오픈소스 배정표와 `category_tree.yaml` 및 실제 디스크 간 양방향 정합성을 전수 검사한다."""
    workspace_root = Path(audit_context.workspace_dir).resolve()
    findings: list[LocalCorpusFinding] = []
    for entry in entries:
        findings.extend(_check_single_entry(workspace_root, entry, audit_context))
    findings.extend(_check_unregistered_disk_items(workspace_root, entries, audit_context))
    return tuple(findings)


# ======== 노트 ========
# 1 트랙 기본 카테고리 매핑 SSOT
#   설명: 비존재 트랙(english)을 제거하고 실재 트랙 real-estate -> real-estate.appraisal을 포함해 17개 트랙 전체와 1:1 일치시켰다.
# 2 경로 세그먼트 탈출 차단
#   설명: track/slug/version/linked_tracks 필드에 '..', '/', '\\' 등 경로 탈출 문자가 유입되면 즉시 ClassificationError를 발생시킨다 (CWE-22).
# 3 저장소 인덱스 엄격 JSON 검증
#   설명: .opensource/index.json·.book-sources/index.json이 존재하지만 파손되었을 때 빈 목록으로 무음 스킵하지 않고 오류를 드러낸다.
