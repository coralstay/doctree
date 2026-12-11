# ---
# title: test_index_renderer
# description: reference_hub.index_renderer 단위 테스트 (doctree 라이브 포인터 기반 MD·JSON 생성·상태 분류·키워드 검색)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-11'
# ---
# [왜] doctree 포인터로 동적 로드한 Drive·로컬 코퍼스의 공개 MD·JSON 인덱스 생성, 바이트·mtime 멱등성, --check 드리프트 검증 및 검색 정확성을 검증한다.
# [동작] 4가지 소스 상태 픽스처, 변조·손상 파일 드리프트 회귀 및 Hypothesis 무작위 유니코드 멱등성 프로퍼티를 단언한다.
# [확인] pytest tests/reference_hub/test_index_renderer.py --cov=doctree.reference_hub.index_renderer --cov-branch 100% 통과.
# [한계] 외부 URL의 실시간 HTTP 생존 코드는 검사하지 않는다.
from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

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


def _write_minimal_hub(ws: Path, *, book_title: str = "SQL Cookbook", src_name: str = "PostgreSQL") -> Path:
    ref_dir = ws / "references"
    cfg_dir = ws / "doctree" / "config"
    store = ws / ".opensource"
    ref_dir.mkdir(parents=True, exist_ok=True)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (store / "pg" / "v1").mkdir(parents=True, exist_ok=True)
    link = store / "pg" / "current"
    if not link.is_symlink():
        link.symlink_to("v1")
    (cfg_dir / "category_tree.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "categories": [
                    {"id": "db", "name": "DB", "subcategories": [{"id": "db.sql", "name": "SQL"}]}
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
                "contents": [{"file_id": "f1", "title": book_title, "category_id": "db.sql"}],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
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
                "description": "idempotency test",
                "sources": [
                    {
                        "slug": "pg",
                        "name": src_name,
                        "category": "db",
                        "release_strategy": "github_tag",
                        "upstream_repo": "postgres/postgres",
                        "tag_prefix": "v",
                        "upstream_url": "https://github.com/postgres/postgres",
                        "official_docs": [],
                        "standards": [],
                        "tracks": ["databases"],
                        "current_version": "v1",
                        "latest_version": None,
                        "latest_checked_at": None,
                        "local_path": ".opensource/pg/current",
                        "doc_paths": [],
                    }
                ],
                "standards": [],
                "category_rules": [{"category_id": "db.sql", "sources": ["pg"], "standards": []}],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    return reg_path


@pytest.mark.unit
def test_write_reference_indexes_idempotency_and_check_drift(tmp_path: Path) -> None:
    ws = tmp_path / "freeride"
    reg_path = _write_minimal_hub(ws)
    md_path = ws / "references" / "OFFICIAL_DOCS_AND_SOURCES.md"
    json_path = ws / "references" / "index.json"

    # 1) 파일 미존재 상태에서 check=True는 디스크에 쓰지 않고 드리프트를 보고한다.
    chk_missing = write_reference_indexes(reg_path, generated_at="2026-12-11 09:00:00 UTC", check=True)
    assert chk_missing["checked"] is True
    assert chk_missing["changed"] is False
    assert set(chk_missing["drifted_files"]) == {str(md_path), str(json_path)}
    assert not md_path.exists() and not json_path.exists()

    # 2) 최초 생성 후 다른 generated_at으로 재실행해도 기존 generated_at·바이트·mtime을 유지한다.
    first = write_reference_indexes(reg_path, generated_at="2026-12-11 09:00:00 UTC")
    assert first["changed"] is True
    assert first["generated_at"] == "2026-12-11 09:00:00 UTC"
    md_bytes_1 = md_path.read_bytes()
    json_bytes_1 = json_path.read_bytes()
    md_mtime_1 = md_path.stat().st_mtime_ns
    json_mtime_1 = json_path.stat().st_mtime_ns

    second = write_reference_indexes(reg_path, generated_at="2026-12-11 23:59:59 UTC")
    assert second["changed"] is False
    assert second["drifted_files"] == []
    assert second["generated_at"] == "2026-12-11 09:00:00 UTC"
    assert md_path.read_bytes() == md_bytes_1
    assert json_path.read_bytes() == json_bytes_1
    assert md_path.stat().st_mtime_ns == md_mtime_1
    assert json_path.stat().st_mtime_ns == json_mtime_1

    # 3) check=True는 최신 상태에서 드리프트 0건·무기록을 반환한다.
    chk_clean = write_reference_indexes(reg_path, generated_at="2026-12-11 23:59:59 UTC", check=True)
    assert chk_clean["drifted_files"] == []
    assert md_path.stat().st_mtime_ns == md_mtime_1

    # 4) 손상된 UTF-8 / 비객체 JSON / 빈 generated_at / 본문 변조를 모두 드리프트로 감지한다.
    md_path.write_bytes(b"\xff\xfeinvalid")
    chk_bad_md = write_reference_indexes(reg_path, generated_at="2026-12-11 10:00:00 UTC", check=True)
    assert chk_bad_md["drifted_files"] == [str(md_path)]

    json_path.write_text("{corrupt", encoding="utf-8")
    chk_bad_json = write_reference_indexes(reg_path, generated_at="2026-12-11 10:00:00 UTC", check=True)
    assert str(json_path) in chk_bad_json["drifted_files"]

    json_path.write_text("[]\n", encoding="utf-8")
    chk_list_json = write_reference_indexes(reg_path, generated_at="2026-12-11 10:00:00 UTC", check=True)
    assert str(json_path) in chk_list_json["drifted_files"]

    json_path.write_text('{"generated_at": ""}\n', encoding="utf-8")
    chk_empty_ts = write_reference_indexes(reg_path, generated_at="2026-12-11 10:00:00 UTC", check=True)
    assert str(json_path) in chk_empty_ts["drifted_files"]

    # 5) 정상 이전 generated_at 상태에서 실제 데이터 변경 후 check=False 실행 시 새 generated_at으로 갱신된다.
    write_reference_indexes(reg_path, generated_at="2026-12-11 11:00:00 UTC")
    _write_minimal_hub(ws, book_title="SQL Cookbook 2e")
    updated = write_reference_indexes(reg_path, generated_at="2026-12-11 12:34:56 UTC")
    assert updated["changed"] is True
    assert updated["generated_at"] == "2026-12-11 12:34:56 UTC"
    assert "SQL Cookbook 2e" in md_path.read_text(encoding="utf-8")
    assert json.loads(json_path.read_text(encoding="utf-8"))["generated_at"] == "2026-12-11 12:34:56 UTC"
    assert write_reference_indexes(reg_path, generated_at="2026-12-11 13:00:00 UTC", check=True)["drifted_files"] == []


_SAFE_TEXT = st.text(
    alphabet=st.characters(blacklist_categories=("Cs", "Cc"), blacklist_characters="\n\r|`"),
    min_size=1,
    max_size=24,
).filter(lambda s: bool(s.strip()))


@pytest.mark.unit
@settings(max_examples=40, deadline=None)
@given(
    book_title=_SAFE_TEXT,
    src_name=_SAFE_TEXT,
    ts1=st.from_regex(r"2026-12-[0-2][0-9] [0-1][0-9]:[0-5][0-9]:[0-5][0-9] UTC", fullmatch=True),
    ts2=st.from_regex(r"2026-12-[0-2][0-9] [0-1][0-9]:[0-5][0-9]:[0-5][0-9] UTC", fullmatch=True),
)
def test_property_write_reference_indexes_byte_and_mtime_idempotency(
    book_title: str,
    src_name: str,
    ts1: str,
    ts2: str,
) -> None:
    """임의 유니코드 서지·소스명과 서로 다른 시각에 대해 write_reference_indexes 2회 실행은 바이트·mtime 완전 멱등이다."""
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp) / "freeride"
        reg_path = _write_minimal_hub(ws, book_title=book_title, src_name=src_name)
        md_path = ws / "references" / "OFFICIAL_DOCS_AND_SOURCES.md"
        json_path = ws / "references" / "index.json"

        res1 = write_reference_indexes(reg_path, generated_at=ts1)
        assert res1["changed"] is True
        md_b1, json_b1 = md_path.read_bytes(), json_path.read_bytes()
        md_m1, json_m1 = md_path.stat().st_mtime_ns, json_path.stat().st_mtime_ns

        res2 = write_reference_indexes(reg_path, generated_at=ts2)
        assert res2["changed"] is False
        assert res2["drifted_files"] == []
        assert res2["generated_at"] == ts1
        assert md_path.read_bytes() == md_b1
        assert json_path.read_bytes() == json_b1
        assert md_path.stat().st_mtime_ns == md_m1
        assert json_path.stat().st_mtime_ns == json_m1

        chk = write_reference_indexes(reg_path, generated_at=ts2, check=True)
        assert chk["drifted_files"] == []
        assert chk["changed"] is False
