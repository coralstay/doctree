# ---
# title: test_registry_models
# description: reference_hub.registry_models 단위·통합 테스트 (doctree 라이브 SSOT 포인터 동적 로드·81개 정준 ID 결합·심볼릭 링크 진단)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 권수 하드코딩 없이 doctree SSOT 포인터(category_tree·content_category_map·local_corpus_map·snapshots)가
#   동적으로 로드·결합되고 미매핑 정준 ID와 깨진 심볼릭 링크를 정확히 탐지함을 보장한다.
# [동작] 격리 픽스처(누락 스냅샷·오버레이·로컬 코퍼스 경계 포함)와 실제 freeride/references/registry.yaml을 검증한다.
# [확인] pytest tests/reference_hub/test_registry_models.py --cov=doctree.reference_hub.registry_models 100% 통과.
# [한계] 비공개 Drive file_id와 web_view_link는 공개 모델에 노출하지 않는다.
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from doctree.reference_hub import (
    default_registry_path,
    find_track_path_mismatches,
    inspect_installed_version,
    load_doctree_catalog,
    load_registry,
    resolve_item_bindings,
)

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

    bindings, unmapped_cats, unmapped_items = resolve_item_bindings(registry, cats, items)
    assert len(bindings) == 2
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
