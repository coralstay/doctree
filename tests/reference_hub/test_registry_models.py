# ---
# title: test_registry_models
# description: reference_hub.registry_models 단위·통합 테스트 (doctree 라이브 SSOT 포인터 동적 로드·81개 정준 ID 결합·심볼릭 링크 진단)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] 권수 하드코딩 없이 doctree SSOT 포인터(category_tree·content_category_map·local_corpus_map·snapshots)가
#   동적으로 로드·결합되고 임의 유니코드 입력에서도 결정성·보존 법칙·트랙 경계 정합성·변이 내성을 유지함을 보장한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC/IEEE 29119-4:2021, Papadakis et al. (2019).
# [동작] 격리 픽스처, 실제 freeride/references/registry.yaml 검증 및 Hypothesis 유니코드 프로퍼티 테스트를 실행한다.
# [확인] pytest tests/reference_hub/test_registry_models.py --cov=doctree.reference_hub.registry_models --cov-branch 100% 통과.
# [한계] 비공개 Drive file_id와 web_view_link는 공개 모델에 노출하지 않는다.
from __future__ import annotations

import json
import tempfile
import unicodedata
from pathlib import Path

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from doctree.reference_hub import (
    CatalogItem,
    CategoryNode,
    default_registry_path,
    find_track_path_mismatches,
    inspect_installed_version,
    load_doctree_catalog,
    load_registry,
    resolve_item_bindings,
)
from doctree.runtime_env.boundary_errors import ClassificationError

_OVERLAY = """# Verified
| 001 | SQL 활용 | **SQL Cookbook**<br>↳ SQL Cookbook | `9791162245125` | 2022 | `abcdef012345` |
"""


def _write_doctree_fixture(ws: Path, *, with_snapshot: bool = True, with_local: bool = True, with_overlay: bool = True) -> Path:
    ref_dir = ws / "references"
    cfg_dir = ws / "doctree" / "config"
    snaps_dir = ws / "doctree" / "snapshots"
    docs_dir = ws / "doctree" / "docs"
    store = ws / ".opensource"
    ref_dir.mkdir(parents=True)
    cfg_dir.mkdir(parents=True)
    (store / "postgres" / "REL_17_2").mkdir(parents=True)
    (store / "postgres" / "current").symlink_to("REL_17_2")
    (store / "broken").mkdir(parents=True)
    (store / "broken" / "current").symlink_to("missing")

    (cfg_dir / "category_tree.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "categories": [
                    {
                        "id": "databases",
                        "name": "데이터베이스",
                        "subcategories": [
                            {"id": "databases.sql", "name": "SQL 활용"},
                            {"id": "databases.unmapped", "name": "미매핑"},
                        ],
                    }
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    (cfg_dir / "content_category_map.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "contents": [
                    {"file_id": "fid-1", "title": "SQL Cookbook", "category_id": "databases.sql"},
                    {"file_id": "fid-2", "title": "Unmapped Book", "category_id": "databases.unmapped"},
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    if with_local:
        (cfg_dir / "local_corpus_map.yaml").write_text(
            yaml.safe_dump(
                {
                    "schema_version": 1,
                    "corpora": [
                        {"id": "contents:databases/pg-note", "kind": "contents", "track": "databases", "slug": "pg-note", "category_id": "databases.sql"},
                        {"id": "opensource:postgres", "kind": "opensource", "track": "databases", "slug": "postgres", "category_id": "databases.sql"},
                    ],
                },
                allow_unicode=True,
            ),
            encoding="utf-8",
        )
    if with_snapshot:
        snaps_dir.mkdir(parents=True)
        (snaps_dir / "2026-10-28.json").write_text(
            json.dumps({"records": [{"id": "fid-1", "sha256": "abcdef0123459999"}]}, ensure_ascii=False),
            encoding="utf-8",
        )
    if with_overlay:
        docs_dir.mkdir(parents=True)
        (docs_dir / "VERIFIED_LIBRARY_CATALOG.md").write_text(_OVERLAY, encoding="utf-8")

    reg_path = ref_dir / "registry.yaml"
    reg_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 2,
                "store_root": ".opensource",
                "doctree_pointers": {
                    "category_tree": "doctree/config/category_tree.yaml",
                    "content_category_map": "doctree/config/content_category_map.yaml",
                    "local_corpus_map": "doctree/config/local_corpus_map.yaml",
                    "snapshots_dir": "doctree/snapshots",
                    "verified_catalog_overlay": "doctree/docs/VERIFIED_LIBRARY_CATALOG.md",
                },
                "description": "test",
                "sources": [
                    {
                        "slug": "postgres",
                        "name": "PostgreSQL",
                        "category": "databases",
                        "release_strategy": "github_tag",
                        "upstream_repo": "postgres/postgres",
                        "tag_prefix": "REL_",
                        "upstream_url": "https://github.com/postgres/postgres",
                        "official_docs": [{"title": "PG Docs", "url": "https://www.postgresql.org/docs/"}],
                        "standards": ["iso-sql"],
                        "tracks": ["databases"],
                        "current_version": "REL_17_2",
                        "latest_version": None,
                        "latest_checked_at": None,
                        "local_path": ".opensource/postgres/current",
                        "doc_paths": ["doc"],
                    }
                ],
                "standards": [
                    {
                        "id": "iso-sql",
                        "title": "ISO SQL",
                        "issuer": "ISO",
                        "domain": "데이터베이스",
                        "url": "https://www.iso.org/standard/76583.html",
                        "summary": "SQL 표준",
                    }
                ],
                "category_rules": [
                    {"category_id": "databases.sql", "sources": ["postgres"], "standards": ["iso-sql"]}
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    return reg_path


@pytest.mark.unit
def test_registry_models_dynamic_pointers_and_edge_cases(tmp_path: Path) -> None:
    ws = tmp_path / "freeride"
    reg_path = _write_doctree_fixture(ws)
    assert default_registry_path(ws) == reg_path

    bad = tmp_path / "bad.yaml"
    bad.write_text("- invalid\n", encoding="utf-8")
    with pytest.raises(ValueError, match="올바르지 않습니다"):
        load_registry(bad)

    registry = load_registry(reg_path)
    cats, items, snap_name = load_doctree_catalog(ws, registry.pointers)
    assert snap_name == "2026-10-28.json"
    assert len(cats) == 2
    assert len(items) == 3  # 2 drive + 1 local contents (opensource kind skipped)
    assert items[0].identifier == "9791162245125"
    assert (items[0].category_name, items[0].subcategory_name) == ("데이터베이스", "SQL 활용")
    assert (items[2].category_name, items[2].subcategory_name) == ("데이터베이스", "SQL 활용")

    bindings, unmapped_cats, unmapped_items = resolve_item_bindings(registry, cats, items)
    assert len(bindings) == 2
    assert all(
        [s.slug for s in b.sources] == ["postgres"] and [std.id for std in b.standards] == ["iso-sql"]
        for b in bindings
    )
    assert unmapped_cats == ["databases.unmapped"]
    assert len(unmapped_items) == 1

    store = ws / ".opensource"
    assert inspect_installed_version(store, "postgres") == ("REL_17_2", True)
    assert inspect_installed_version(store, "missing") == (None, True)
    assert inspect_installed_version(store, "broken") == ("missing", False)

    # Missing snapshots dir / empty snapshots dir / missing local_corpus_map / missing overlay
    ws_min = tmp_path / "minimal"
    reg_min = _write_doctree_fixture(ws_min, with_snapshot=False, with_local=False, with_overlay=False)
    reg_min_obj = load_registry(reg_min)
    _, min_items, snap_none = load_doctree_catalog(ws_min, reg_min_obj.pointers)
    assert snap_none == "-"
    assert len(min_items) == 2
    (ws_min / "doctree" / "snapshots").mkdir(parents=True)
    _, _, snap_empty = load_doctree_catalog(ws_min, reg_min_obj.pointers)
    assert snap_empty == "-"

    bad_track = tmp_path / "bad_track.yaml"
    bad_track.write_text(
        yaml.safe_dump(
            {
                "schema_version": 2,
                "sources": [
                    {
                        "slug": "x",
                        "name": "X",
                        "category": "ai-ml",
                        "ingestion_track": "unknown_track",
                        "release_strategy": "manual_url",
                        "upstream_url": "https://example.com",
                        "local_path": ".opensource/x/current",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="알 수 없는 ingestion_track"):
        load_registry(bad_track)

    mismatch_reg = tmp_path / "mismatch.yaml"
    mismatch_reg.write_text(
        yaml.safe_dump(
            {
                "schema_version": 2,
                "store_root": ".opensource",
                "book_store_root": ".book-sources",
                "sources": [
                    {
                        "slug": "book-wrong",
                        "name": "BookWrong",
                        "category": "ai-ml",
                        "ingestion_track": "book_local",
                        "release_strategy": "git_branch",
                        "upstream_url": "https://example.com/b",
                        "local_path": ".opensource/book-wrong/current",
                    },
                    {
                        "slug": "ext-ok",
                        "name": "ExtOk",
                        "category": "ai-ml",
                        "ingestion_track": "external_ref",
                        "release_strategy": "github_release",
                        "upstream_url": "https://example.com/e",
                        "local_path": ".opensource/ext-ok/current",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    m_obj = load_registry(mismatch_reg)
    assert find_track_path_mismatches(m_obj) == ["book-wrong:book_local!=.opensource/book-wrong/current"]
    assert m_obj.store_root_for(ws, m_obj.sources[0]) == ws / ".book-sources"
    assert m_obj.store_root_for(ws, m_obj.sources[1]) == ws / ".opensource"
    assert len(m_obj.sources_for_track("all")) == 2
    assert [s.slug for s in m_obj.sources_for_track("book_local")] == ["book-wrong"]
    assert [s.slug for s in m_obj.sources_for_track("external_ref")] == ["ext-ok"]


@pytest.mark.integration
def test_real_doctree_live_pointers_zero_unmapped() -> None:
    """실제 doctree 라이브 포인터 기준 정준 분류(81개)·2트랙 경계·전체 서지·코퍼스가 100% 정합한지 검증한다."""
    reg_path = default_registry_path()
    workspace_root = reg_path.parent.parent
    registry = load_registry(reg_path)
    cats, items, snap_name = load_doctree_catalog(workspace_root, registry.pointers)
    assert len(cats) >= 81
    assert len(items) > 0
    assert snap_name != "-"
    bindings, unmapped_cats, unmapped_items = resolve_item_bindings(registry, cats, items)
    assert unmapped_cats == []
    assert unmapped_items == []
    assert len(bindings) == len(items)
    assert len(registry.sources_for_track("book_local")) == 7
    assert len(registry.sources_for_track("external_ref")) == 63
    assert find_track_path_mismatches(registry) == []
    for src in registry.sources:
        installed, ok = inspect_installed_version(registry.store_root_for(workspace_root, src), src.slug)
        assert ok, f"broken symlink for {src.slug}"
        if src.ingestion_track == "book_local":
            assert installed is not None, f"book_local {src.slug} must be installed in {registry.book_store_root}"


_YAML_SAFE_TEXT = st.text(
    alphabet=st.characters(blacklist_categories=("Cs", "Cc")),
    min_size=1,
    max_size=24,
).filter(lambda s: bool(s.strip()))


@pytest.mark.unit
@settings(max_examples=50, deadline=None)
@given(
    slugs=st.lists(
        st.from_regex(r"[A-Za-z0-9][A-Za-z0-9_-]{0,12}", fullmatch=True),
        min_size=1,
        max_size=5,
        unique=True,
    ),
    tracks=st.lists(st.sampled_from(["external_ref", "book_local"]), min_size=5, max_size=5),
    misaligned=st.lists(st.booleans(), min_size=5, max_size=5),
    title=_YAML_SAFE_TEXT,
)
def test_property_registry_models_unicode_conservation_and_track_partition(
    slugs: list[str],
    tracks: list[str],
    misaligned: list[bool],
    title: str,
) -> None:
    """임의 유니코드 제목·트랙 조합에서 load_registry·resolve_item_bindings·find_track_path_mismatches의 결정성과 보존 법칙을 검증한다."""
    nfd_title = unicodedata.normalize("NFD", title)
    sources = []
    expected_mismatches: list[str] = []
    for slug, track, bad_path in zip(slugs, tracks, misaligned, strict=False):
        root_ok = ".book-sources" if track == "book_local" else ".opensource"
        root_bad = ".opensource" if track == "book_local" else ".book-sources"
        local_path = f"{root_bad if bad_path else root_ok}/{slug}/current"
        if bad_path:
            expected_mismatches.append(f"{slug}:{track}!={local_path}")
        sources.append(
            {
                "slug": slug,
                "name": nfd_title,
                "category": "cat",
                "ingestion_track": track,
                "release_strategy": "manual_url",
                "upstream_url": f"https://example.com/{slug}",
                "local_path": local_path,
            }
        )

    with tempfile.TemporaryDirectory() as tmp:
        reg_path = Path(tmp) / "registry.yaml"
        reg_path.write_text(
            yaml.safe_dump(
                {
                    "schema_version": 2,
                    "store_root": ".opensource",
                    "book_store_root": ".book-sources",
                    "sources": sources,
                    "standards": [],
                    "category_rules": [{"category_id": "cat.mapped", "sources": [slugs[0]], "standards": []}],
                },
                allow_unicode=True,
            ),
            encoding="utf-8",
        )
        reg1 = load_registry(reg_path)
        reg2 = load_registry(reg_path)
        assert reg1 == reg2
        assert all(unicodedata.is_normalized("NFC", s.name) for s in reg1.sources)
        assert find_track_path_mismatches(reg1) == expected_mismatches
        ext_cnt = len(reg1.sources_for_track("external_ref"))
        book_cnt = len(reg1.sources_for_track("book_local"))
        assert ext_cnt + book_cnt == len(reg1.sources_for_track("all"))

        cats = (
            CategoryNode("cat.mapped", "cat", "Cat", "Mapped"),
            CategoryNode("cat.unmapped", "cat", "Cat", "Unmapped"),
        )
        items = [
            CatalogItem("drive:001", "drive_snapshot", "cat.mapped", "Cat", "Mapped", nfd_title, "", ""),
            CatalogItem("drive:002", "drive_snapshot", "cat.unmapped", "Cat", "Unmapped", nfd_title, "", ""),
        ]
        bindings, unmapped_cats, unmapped_items = resolve_item_bindings(reg1, cats, items)
        assert len(bindings) + len(unmapped_items) == len(items)
        assert unmapped_cats == ["cat.unmapped"]
        assert resolve_item_bindings(reg1, cats, items) == (bindings, unmapped_cats, unmapped_items)


@pytest.mark.unit
def test_registry_security_guards_duplicate_ids_and_differential_oracle(tmp_path: Path) -> None:
    """포인터 탈출 차단, 중복 slug/standard ID 거부, 비-심링크 current 충돌, 손상 스냅샷 및 차분(DT-3) 검증."""
    import doctree.reference_hub as ref_hub

    assert "load_registry" in dir(ref_hub)
    with pytest.raises(AttributeError):
        _ = ref_hub.__getattr__("no_such_exported_symbol")

    ws = tmp_path / "freeride"
    reg_path = _write_doctree_fixture(ws)

    # 1) 워크스페이스 외부 포인터 탈출 차단
    escape_reg = ws / "references" / "escape.yaml"
    raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    raw["doctree_pointers"]["category_tree"] = "../../etc/passwd"
    escape_reg.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    escape_obj = load_registry(escape_reg)
    with pytest.raises(ValueError, match="외부로 이탈"):
        load_doctree_catalog(ws, escape_obj.pointers)

    # 2) 중복 slug 및 중복 standard.id 거부
    dup_slug_reg = tmp_path / "dup_slug.yaml"
    dup_raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    dup_raw["sources"].append(dict(dup_raw["sources"][0]))
    dup_slug_reg.write_text(yaml.safe_dump(dup_raw, allow_unicode=True), encoding="utf-8")
    with pytest.raises(ValueError, match="중복 소스 슬러그"):
        load_registry(dup_slug_reg)

    dup_std_reg = tmp_path / "dup_std.yaml"
    dup_std_raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    dup_std_raw["standards"].append(dict(dup_std_raw["standards"][0]))
    dup_std_reg.write_text(yaml.safe_dump(dup_std_raw, allow_unicode=True), encoding="utf-8")
    with pytest.raises(ValueError, match="중복 표준 ID"):
        load_registry(dup_std_reg)

    # 3) 비-심볼릭링크 디렉터리 current 충돌 -> (None, False)
    store = ws / ".opensource"
    (store / "real_dir" / "current").mkdir(parents=True)
    assert inspect_installed_version(store, "real_dir") == (None, False)

    # 4) 손상 스냅샷 JSON·비객체 스냅샷 fail-closed 차단 + DT-3 순수 YAML 참조 오라클 차분 검증
    snaps = ws / "doctree" / "snapshots"
    (snaps / "2026-12-30.json").mkdir()  # 디렉터리는 무시
    (snaps / "2026-12-31.json").write_text("{corrupt", encoding="utf-8")
    reg_obj = load_registry(reg_path)
    with pytest.raises(ClassificationError, match="스냅샷 JSON"):
        load_doctree_catalog(ws, reg_obj.pointers)

    (snaps / "2026-12-31.json").write_text(json.dumps([1, 2, 3]), encoding="utf-8")
    with pytest.raises(ClassificationError, match="스냅샷 형식"):
        load_doctree_catalog(ws, reg_obj.pointers)

    (snaps / "2026-12-31.json").write_text(json.dumps({"records": []}), encoding="utf-8")
    cats, items, snap_name = load_doctree_catalog(ws, reg_obj.pointers)
    assert snap_name == "2026-12-31.json"
    assert len(cats) >= 1

    # DT-3: 순수 YAML 파싱 참조 오라클과 아이템 ID·카테고리 집합이 100% 일치
    raw_content = yaml.safe_load((ws / "doctree" / "config" / "content_category_map.yaml").read_text(encoding="utf-8"))
    raw_local = yaml.safe_load((ws / "doctree" / "config" / "local_corpus_map.yaml").read_text(encoding="utf-8"))
    expected_titles = {
        *(entry["title"] for entry in raw_content["contents"]),
        *(entry["slug"] for entry in raw_local["corpora"] if entry["kind"] == "contents"),
    }
    assert {item.title for item in items} == expected_titles


@pytest.mark.unit
def test_registry_models_cwe22_confinement_and_null_yaml_guards(tmp_path: Path) -> None:
    """[CWE-22 + null YAML 회귀] 탈출 store_root/book_store_root/slug, 외부 심링크, null 목록/매핑을 모두 차단한다."""
    ws = tmp_path / "freeride"
    reg_path = _write_doctree_fixture(ws)
    base_raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))

    # 1) store_root / book_store_root 탈출·절대경로·역슬래시·제어문자·비문자열 차단
    for field, bad_val in (
        ("store_root", "../../outside_store"),
        ("store_root", "/tmp/abs_store"),
        ("store_root", "dir\\sub"),
        ("store_root", "dir\x00sub"),
        ("store_root", 123),
        ("book_store_root", "../outside_books"),
    ):
        raw = {**base_raw, field: bad_val}
        p = tmp_path / f"bad_{field}_{abs(hash(str(bad_val)))}.yaml"
        p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        with pytest.raises(ClassificationError, match="경로"):
            load_registry(p)

    # 2) slug 경로 탈출('..', 'a/b', 비문자열) 차단
    for bad_slug in ("..", ".", "a/b", "a\\b", 123):
        raw = {**base_raw, "sources": [{**base_raw["sources"][0], "slug": bad_slug}]}
        p = tmp_path / f"bad_slug_{abs(hash(str(bad_slug)))}.yaml"
        p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        with pytest.raises(ClassificationError, match="슬러그"):
            load_registry(p)

    # 3) null 시퀀스·비매핑 섹션 차단 (TypeError 방지)
    for bad_patch in (
        {"sources": None},
        {"standards": None},
        {"category_rules": None},
        {"sources": "not-a-list"},
        {"doctree_pointers": None},
    ):
        raw = {**base_raw, **bad_patch}
        p = tmp_path / f"bad_null_{next(iter(bad_patch))}_{type(next(iter(bad_patch.values()))).__name__}.yaml"
        p.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        with pytest.raises(ClassificationError):
            load_registry(p)

    # 4) 심볼릭 링크를 통한 store_root 및 slug 탈출 차단
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    ws_sym = tmp_path / "ws_sym"
    ws_sym.mkdir()
    (ws_sym / ".opensource").symlink_to(outside)
    reg_obj = load_registry(reg_path)
    with pytest.raises(ClassificationError, match="외부로 이탈"):
        reg_obj.store_root_for(ws_sym, reg_obj.sources[0])

    store_sym = tmp_path / "store_sym"
    store_sym.mkdir()
    (store_sym / "escaped").symlink_to(outside)
    with pytest.raises(ClassificationError, match="이탈"):
        inspect_installed_version(store_sym, "escaped")

    # 5) ReferenceRegistry.category_rules는 불변 MappingProxyType이며 직접 변이가 차단된다
    with pytest.raises(TypeError):
        reg_obj.category_rules["MUTATED"] = ((), ())  # type: ignore[index]

    # 6) safe_version_dirname 및 resolve_confined_package_dir 단일 원천 동작 검증
    from doctree.reference_hub.registry_models import resolve_confined_package_dir, safe_version_dirname

    assert safe_version_dirname("current") == "v-current"
    assert safe_version_dirname("v1.2.3") == "v1.2.3"
    for bad_slug in ("../evil", "slug/sub", ""):
        with pytest.raises(ClassificationError):
            resolve_confined_package_dir(store_sym, bad_slug)


@pytest.mark.unit
def test_registry_models_direct_dict_freezing_and_empty_version_fallback() -> None:
    """ReferenceRegistry 직접 dict 입력 동결(__post_init__) 및 빈 정제 버전명의 SHA-256 폴백 분기를 검증한다."""
    from types import MappingProxyType

    from doctree.reference_hub.registry_models import DoctreePointers, ReferenceRegistry, safe_version_dirname

    empty_fallback = safe_version_dirname("")
    dot_fallback = safe_version_dirname(".")
    assert empty_fallback.startswith("v-") and len(empty_fallback) == 14
    assert dot_fallback.startswith("v-") and len(dot_fallback) == 14
    assert safe_version_dirname(".") == dot_fallback and empty_fallback != dot_fallback

    mutable_rules = {"databases.sql": (("postgres",), ("iso-sql",))}
    direct_registry = ReferenceRegistry(
        schema_version=2,
        store_root=".opensource",
        pointers=DoctreePointers(
            category_tree="doctree/config/category_tree.yaml",
            content_category_map="doctree/config/content_category_map.yaml",
            local_corpus_map="doctree/config/local_corpus_map.yaml",
            snapshots_dir="doctree/snapshots",
            verified_catalog_overlay="doctree/docs/VERIFIED_LIBRARY_CATALOG.md",
        ),
        description="direct",
        sources=(),
        standards=(),
        category_rules=mutable_rules,
    )
    mutable_rules["mutated"] = ((), ())
    assert isinstance(direct_registry.category_rules, MappingProxyType)
    assert "mutated" not in direct_registry.category_rules
    with pytest.raises(TypeError):
        direct_registry.category_rules["x"] = ((), ())  # type: ignore[index]


@pytest.mark.unit
def test_registry_models_hash_only_overlay_missing_node_fallback_and_version_cap(tmp_path: Path) -> None:
    """[ISO 29119-4 결함 마스킹·GD-17 회귀] 제목 불일치 해시 전용 오버레이 조회, 미등록 노드 폴백 및 128자 버전 상한을 검증한다."""
    from doctree.reference_hub.registry_models import safe_version_dirname

    # 1) GD-17: 128자 초과 버전 문자열은 정확히 128자로 절단된다 ([:128] vs [:127]/[:129] 변이 킬)
    long_version = "v" + ("9" * 150)
    capped = safe_version_dirname(long_version)
    assert len(capped) == 128
    assert capped == "v" + ("9" * 127)

    # 2) 해시 전용 오버레이 매칭(제목 의도적 불일치 -> sha256[:12] vs [:11]/[:13] 변이 킬) + 미등록 노드 category_id 폴백
    ws = tmp_path / "hash_only_ws"
    reg_path = _write_doctree_fixture(ws)
    (ws / "doctree" / "docs" / "VERIFIED_LIBRARY_CATALOG.md").write_text(
        "| 001 | SQL 활용 | **Completely Different Overlay Title**<br>↳ Other | `9791162245125` | 2022 | `abcdef012345` |\n",
        encoding="utf-8",
    )
    (ws / "doctree" / "config" / "content_category_map.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "contents": [
                    {"file_id": "fid-1", "title": "SQL Cookbook", "category_id": "databases.sql"},
                    {"file_id": "fid-ghost", "title": "Orphan Drive Book", "category_id": "ghost.cat"},
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    (ws / "doctree" / "config" / "local_corpus_map.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "corpora": [
                    {
                        "id": "contents:ghost/orphan-note",
                        "kind": "contents",
                        "track": "ghost",
                        "slug": "orphan-note",
                        "category_id": "ghost.cat",
                    }
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    reg = load_registry(reg_path)
    _, items, _ = load_doctree_catalog(ws, reg.pointers)
    by_title = {item.title: item for item in items}
    assert by_title["SQL Cookbook"].identifier == "9791162245125"
    assert by_title["Orphan Drive Book"].category_name == "ghost.cat"
    assert by_title["Orphan Drive Book"].subcategory_name == "ghost.cat"
    assert by_title["orphan-note"].category_name == "ghost.cat"
    assert by_title["orphan-note"].subcategory_name == "ghost.cat"


@pytest.mark.unit
def test_registry_models_round5_symlink_escape_bak_quarantine_and_url_guards(tmp_path: Path) -> None:
    """[Round 5 CWE-22/59/79 회귀] current 외부 심링크, 스냅샷 심링크, local_path 순회, *.bak 격리, URL/upstream_repo 검증을 확인한다."""
    ws = tmp_path / "r5_ws"
    reg_path = _write_doctree_fixture(ws)
    store = ws / ".opensource"

    # 1) current -> 외부 절대경로 / .. / 중첩 / 심링크 버전 디렉터리 모두 (None, False)
    outside_dir = tmp_path / "outside_host_dir"
    outside_dir.mkdir()
    for slug, target in (
        ("abs-escape", str(outside_dir)),
        ("dotdot-escape", ".."),
        ("nested-escape", "sub/v1"),
    ):
        (store / slug).mkdir(parents=True)
        (store / slug / "current").symlink_to(target)
        assert inspect_installed_version(store, slug) == (None, False)

    (store / "symver").mkdir(parents=True)
    (store / "symver" / "v1").symlink_to(".")
    (store / "symver" / "current").symlink_to("v1")
    assert inspect_installed_version(store, "symver") == (None, False)

    # 2) find_track_path_mismatches: .opensource/../.book-sources/... 접두사 우회 차단
    raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    raw["sources"][0]["local_path"] = ".opensource/../.book-sources/evil/current"
    trav_reg_path = tmp_path / "trav_local_path.yaml"
    trav_reg_path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    assert find_track_path_mismatches(load_registry(trav_reg_path)) == [
        "postgres:external_ref!=.opensource/../.book-sources/evil/current"
    ]

    # 3) 스냅샷 심링크 탈출 차단
    outside_snap = tmp_path / "outside_snapshot.json"
    outside_snap.write_text(json.dumps({"records": []}), encoding="utf-8")
    (ws / "doctree" / "snapshots" / "2099-01-01.json").symlink_to(outside_snap)
    reg_obj = load_registry(reg_path)
    with pytest.raises(ClassificationError, match="스냅샷 심볼릭 링크"):
        load_doctree_catalog(ws, reg_obj.pointers)
    (ws / "doctree" / "snapshots" / "2099-01-01.json").unlink()

    # 4) *.bak 격리 포인터 차단 (직접 경로 및 심링크 해소 경로)
    bak_raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    bak_raw["doctree_pointers"]["category_tree"] = "doctree/config/category_tree.yaml.bak"
    bak_reg = tmp_path / "bak_ptr.yaml"
    bak_reg.write_text(yaml.safe_dump(bak_raw, allow_unicode=True), encoding="utf-8")
    with pytest.raises(ClassificationError, match=r"\*\.bak"):
        load_doctree_catalog(ws, load_registry(bak_reg).pointers)

    (ws / "doctree" / "config" / "secret.bak").write_text("categories: []\n", encoding="utf-8")
    (ws / "doctree" / "config" / "alias_to_bak.yaml").symlink_to("secret.bak")
    sym_bak_raw = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
    sym_bak_raw["doctree_pointers"]["category_tree"] = "doctree/config/alias_to_bak.yaml"
    sym_bak_reg = tmp_path / "sym_bak_ptr.yaml"
    sym_bak_reg.write_text(yaml.safe_dump(sym_bak_raw, allow_unicode=True), encoding="utf-8")
    with pytest.raises(ClassificationError, match=r"\*\.bak"):
        load_doctree_catalog(ws, load_registry(sym_bak_reg).pointers)


@pytest.mark.unit
def test_registry_models_round5_upstream_repo_and_url_validation(tmp_path: Path) -> None:
    """[Round 5 CWE-22/79 회귀] upstream_repo 경로 순회 및 비-HTTPS/javascript:/괄호 포함 URL 거부를 검증한다."""
    ws = tmp_path / "r5_url_ws"
    reg_path = _write_doctree_fixture(ws)
    for bad_repo in ("../../user?", "org/..", "singleonly"):
        bad_r = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
        bad_r["sources"][0]["upstream_repo"] = bad_repo
        p = tmp_path / f"bad_repo_{abs(hash(bad_repo))}.yaml"
        p.write_text(yaml.safe_dump(bad_r, allow_unicode=True), encoding="utf-8")
        with pytest.raises(ClassificationError, match="upstream_repo"):
            load_registry(p)

    for bad_url in (
        "javascript:alert(1)",
        "http://example.com/insecure",
        "https://example.com/a(b)",
        "https://example.com:99999/bad",
        "https://user:pass@example.com/cred",
    ):
        bad_u = yaml.safe_load(reg_path.read_text(encoding="utf-8"))
        bad_u["sources"][0]["upstream_url"] = bad_url
        p = tmp_path / f"bad_url_{abs(hash(bad_url))}.yaml"
        p.write_text(yaml.safe_dump(bad_u, allow_unicode=True), encoding="utf-8")
        with pytest.raises(ClassificationError, match="URL"):
            load_registry(p)

    # Round 5b 변이 회귀: 포트 0 차단 vs 포트 1 허용, _validate_upstream_repo, _is_confined_track_local_path
    from doctree.reference_hub import registry_models as rm

    assert rm._validate_upstream_repo(None, "demo") is None  # noqa: SLF001
    assert rm._validate_upstream_repo("org/repo", "demo") == "org/repo"  # noqa: SLF001
    assert rm._validate_registry_url("https://example.com:1/ok", "u") == "https://example.com:1/ok"  # noqa: SLF001
    with pytest.raises(ClassificationError, match="URL"):
        rm._validate_registry_url("https://example.com:0/bad", "u")  # noqa: SLF001
    for bad_local in ("", ".opensource/\x07bad", ".opensource\\evil", "/etc/passwd"):
        assert rm._is_confined_track_local_path(bad_local, ".opensource") is False  # noqa: SLF001
    assert rm._is_confined_track_local_path(".opensource/pg/current", ".opensource") is True  # noqa: SLF001




