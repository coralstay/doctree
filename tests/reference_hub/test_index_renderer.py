# ---
# title: test_index_renderer
# description: reference_hub.index_renderer 단위 테스트 (doctree 라이브 포인터 기반 MD·JSON 생성·상태 분류·키워드 검색)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] doctree 포인터로 동적 로드한 Drive·로컬 코퍼스의 공개 MD·JSON 인덱스 생성과 4가지 소스 상태·검색 정확성을 검증한다.
# [동작] 4가지 소스 상태와 Drive·로컬 코퍼스·빈 규칙을 갖춘 격리 워크스페이스에서 렌더·검색 결과를 단언한다.
# [확인] pytest tests/reference_hub/test_index_renderer.py --cov=doctree.reference_hub.index_renderer 100% 통과.
# [한계] 외부 URL의 실시간 HTTP 생존 코드는 검사하지 않는다.
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from doctree.reference_hub import (
    load_doctree_catalog,
    load_registry,
    search_reference_hub,
    write_reference_indexes,
)


@pytest.mark.unit
def test_render_and_search_all_source_statuses(tmp_path: Path) -> None:
    ws = tmp_path / "freeride"
    ref_dir = ws / "references"
    cfg_dir = ws / "doctree" / "config"
    store = ws / ".opensource"
    ref_dir.mkdir(parents=True)
    cfg_dir.mkdir(parents=True)
    (store / "pg" / "REL_17_2").mkdir(parents=True)
    (store / "pg" / "current").symlink_to("REL_17_2")
    (store / "pinned" / "v1").mkdir(parents=True)
    (store / "pinned" / "current").symlink_to("v1")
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
                            {"id": "databases.empty", "name": "빈 규칙"},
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
                    {"file_id": "f1", "title": "SQL Cookbook", "category_id": "databases.sql"},
                    {"file_id": "f2", "title": "No Source Book", "category_id": "databases.empty"},
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    (cfg_dir / "local_corpus_map.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "corpora": [
                    {"id": "contents:databases/pg-tuning", "kind": "contents", "track": "databases", "slug": "pg-tuning", "category_id": "databases.sql"}
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    docs_dir = ws / "doctree" / "docs"
    docs_dir.mkdir(parents=True)
    (docs_dir / "VERIFIED_LIBRARY_CATALOG.md").write_text(
        "| 001 | SQL 활용 | **SQL Cookbook**<br>↳ SQL Cookbook | `9791162245125` | 2022 | `001122334455` |\n",
        encoding="utf-8",
    )

    book_store = ws / ".book-sources"
    (book_store / "book-ex" / "v1.0").mkdir(parents=True)
    (book_store / "book-ex" / "current").symlink_to("v1.0")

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
                        "slug": "pg",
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
                        "latest_version": "REL_17_4",
                        "latest_checked_at": "2026-12-10",
                        "local_path": ".opensource/pg/current",
                        "doc_paths": ["doc"],
                    },
                    {
                        "slug": "pinned",
                        "name": "Pinned",
                        "category": "databases",
                        "release_strategy": "manual_url",
                        "upstream_repo": None,
                        "tag_prefix": None,
                        "upstream_url": "https://example.com/p",
                        "official_docs": [],
                        "standards": [],
                        "tracks": [],
                        "current_version": "v1",
                        "latest_version": None,
                        "latest_checked_at": None,
                        "local_path": ".opensource/pinned/current",
                        "doc_paths": [],
                    },
                    {
                        "slug": "linkonly",
                        "name": "LinkOnly",
                        "category": "databases",
                        "release_strategy": "github_release",
                        "upstream_repo": "a/b",
                        "tag_prefix": None,
                        "upstream_url": "https://github.com/a/b",
                        "official_docs": [],
                        "standards": [],
                        "tracks": [],
                        "current_version": None,
                        "latest_version": None,
                        "latest_checked_at": None,
                        "local_path": ".opensource/linkonly/current",
                        "doc_paths": [],
                    },
                    {
                        "slug": "broken",
                        "name": "Broken",
                        "category": "databases",
                        "release_strategy": "manual_url",
                        "upstream_repo": None,
                        "tag_prefix": None,
                        "upstream_url": "https://example.com/b",
                        "official_docs": [],
                        "standards": [],
                        "tracks": [],
                        "current_version": None,
                        "latest_version": None,
                        "latest_checked_at": None,
                        "local_path": ".opensource/broken/current",
                        "doc_paths": [],
                    },
                    {
                        "slug": "book-ex",
                        "name": "Book SQL Examples",
                        "category": "databases",
                        "ingestion_track": "book_local",
                        "release_strategy": "git_branch",
                        "upstream_repo": "org/book-ex",
                        "tag_prefix": None,
                        "upstream_url": "https://github.com/org/book-ex",
                        "official_docs": [],
                        "standards": [],
                        "tracks": ["databases"],
                        "current_version": "v1.0",
                        "latest_version": None,
                        "latest_checked_at": None,
                        "local_path": ".book-sources/book-ex/current",
                        "doc_paths": [],
                    },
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
                    {"category_id": "databases.sql", "sources": ["pg"], "standards": ["iso-sql"]},
                    {"category_id": "databases.empty", "sources": [], "standards": []},
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )

    summary = write_reference_indexes(reg_path, generated_at="2026-12-10 16:00")
    assert summary["mapped_items"] == 3
    assert summary["drive_items"] == 2
    assert summary["local_corpus_items"] == 1
    assert summary["broken_symlinks"] == ["broken"]

    idx_json = json.loads((ref_dir / "index.json").read_text(encoding="utf-8"))
    statuses = {s["slug"]: s["status"] for s in idx_json["sources"]}
    assert statuses == {
        "pg": "UPDATE_AVAILABLE",
        "pinned": "PINNED_LOCAL",
        "linkonly": "LINK_ONLY",
        "broken": "BROKEN_LINK",
        "book-ex": "LOCAL_IMMUTABLE",
    }
    assert idx_json["counts"]["external_sources"] == 4
    assert idx_json["counts"]["book_local_sources"] == 1
    assert summary["track_mismatches"] == []
    md_text = (ref_dir / "OFFICIAL_DOCS_AND_SOURCES.md").read_text(encoding="utf-8")
    assert "PG Docs" in md_text
    assert "트랙 1 — 로컬 도서 부록 소스" in md_text
    assert "ISO SQL" in md_text
    assert "9791162245125" in md_text

    reg_obj = load_registry(reg_path)
    cats, items, _ = load_doctree_catalog(ws, reg_obj.pointers)
    found = search_reference_hub(reg_obj, cats, items, store, "sql")
    assert len(found["sources"]) == 2
    assert len(found["standards"]) == 1
    assert len(found["items"]) == 2
    found_book = search_reference_hub(reg_obj, cats, items, store, "sql", track="book_local")
    assert [s["slug"] for s in found_book["sources"]] == ["book-ex"]
    found_ext = search_reference_hub(reg_obj, cats, items, store, "sql", track="external_ref")
    assert [s["slug"] for s in found_ext["sources"]] == ["pg"]
