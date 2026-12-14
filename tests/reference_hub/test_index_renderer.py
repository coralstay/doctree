# ---
# title: test_index_renderer
# description: reference_hub.index_renderer 단위 테스트 (doctree 라이브 포인터 기반 MD·JSON 생성·상태 분류·키워드 검색)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] doctree 포인터로 동적 로드한 Drive·로컬 코퍼스의 공개 MD·JSON 인덱스 생성, 섹션별 표·링크 정합성,
#   바이트·mtime 멱등성, --check 드리프트 검증 및 검색 정확성을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4-5, ISTQB CTFL v4.0.1 §4.3, Papadakis et al. (2019).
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
    assert idx_json["counts"] == {
        "total_items": 3,
        "drive_items": 2,
        "local_corpus_items": 1,
        "categories": 2,
        "sources": 5,
        "installed_sources": 4,
        "external_sources": 4,
        "installed_external_sources": 3,
        "book_local_sources": 1,
        "installed_book_local_sources": 1,
        "standards": 1,
    }
    assert idx_json["categories"] == [
        {
            "category_id": "databases.sql",
            "group_id": "databases",
            "group_name": "데이터베이스",
            "name": "SQL 활용",
            "sources": ["pg"],
            "standards": ["iso-sql"],
        },
        {
            "category_id": "databases.empty",
            "group_id": "databases",
            "group_name": "데이터베이스",
            "name": "빈 규칙",
            "sources": [],
            "standards": [],
        },
    ]
    assert summary["track_mismatches"] == []
    md_text = (ref_dir / "OFFICIAL_DOCS_AND_SOURCES.md").read_text(encoding="utf-8")
    expected_md_snippets = (
        "| `pg` | `databases` | `REL_17_2` | `REL_17_4` | `UPDATE_AVAILABLE` | "
        "[Source](https://github.com/postgres/postgres) · [PG Docs](https://www.postgresql.org/docs/) | "
        "`.opensource/pg/current` |",
        "| `linkonly` | `databases` | `-` | `-` | `LINK_ONLY` | "
        "[Source](https://github.com/a/b) | `.opensource/linkonly/current` |",
        "트랙 1 — 로컬 도서 부록 소스",
        "| `databases.sql` | 데이터베이스 / SQL 활용 | 1 | 1 | "
        "[`pg`](https://github.com/postgres/postgres) | [iso-sql](https://www.iso.org/standard/76583.html) |",
        "| `databases.empty` | 데이터베이스 / 빈 규칙 | 1 | 0 | `-` | `-` |",
        "| `drive:001` | `databases.sql` | **SQL Cookbook** | `9791162245125` | "
        "[`pg`](https://github.com/postgres/postgres) | [iso-sql](https://www.iso.org/standard/76583.html) |",
        "| `drive:002` | `databases.empty` | **No Source Book** | `-` | `-` | `-` |",
        "## 5. 로컬 코퍼스 트랙별 집계 (`1`건",
        "| `databases` | `databases.sql` | SQL 활용 | **1건** |",
        "ISO SQL",
    )
    assert all(snippet in md_text for snippet in expected_md_snippets)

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

    # 비문자열 truthy generated_at(예: 정수 123)도 유효 타임스탬프로 수용하지 않고 드리프트로 감지한다
    json_path.write_text('{"generated_at": 123}\n', encoding="utf-8")
    chk_int_ts = write_reference_indexes(reg_path, generated_at="2026-12-11 10:00:00 UTC", check=True)
    assert str(json_path) in chk_int_ts["drifted_files"] and chk_int_ts["generated_at"] == "2026-12-11 10:00:00 UTC"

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


@pytest.mark.unit
def test_index_renderer_markdown_escape_and_metamorphic_mr3(tmp_path: Path) -> None:
    """[Metamorphic MR-3] 파이프/개행 이스케이프와 YAML 주석·키/소스 순서 순열 불변성을 검증한다."""
    ws1 = tmp_path / "perm1"
    reg1 = _write_minimal_hub(ws1, book_title="SQL | Tuning\nGuide", src_name="PG | Engine")
    write_reference_indexes(reg1, generated_at="2026-12-12 00:00:00 UTC")
    md1 = (ws1 / "references" / "OFFICIAL_DOCS_AND_SOURCES.md").read_text(encoding="utf-8")
    assert r"SQL \| Tuning Guide" in md1

    ws2 = tmp_path / "perm2"
    reg2 = _write_minimal_hub(ws2, book_title="SQL | Tuning\nGuide", src_name="PG | Engine")
    raw_reg = yaml.safe_load(reg2.read_text(encoding="utf-8"))
    raw_reg["sources"].append(
        {
            "slug": "alpha_lib",
            "name": "Alpha | Lib",
            "category": "databases",
            "release_strategy": "github_release",
            "upstream_repo": "org/alpha",
            "tag_prefix": None,
            "upstream_url": "https://example.com/alpha",
            "official_docs": [{"title": "Alpha | Docs", "url": "https://example.com/alpha/docs"}],
            "standards": [],
            "tracks": ["databases"],
            "current_version": None,
            "latest_version": None,
            "latest_checked_at": None,
            "local_path": None,
            "doc_paths": [],
        }
    )
    reg_a = ws2 / "references" / "registry_a.yaml"
    reg_a.write_text(yaml.safe_dump(raw_reg, allow_unicode=True, sort_keys=False), encoding="utf-8")
    res_a = write_reference_indexes(reg_a, generated_at="2026-12-12 00:00:00 UTC")
    md_a = (ws2 / "references" / "OFFICIAL_DOCS_AND_SOURCES.md").read_text(encoding="utf-8")
    json_a = (ws2 / "references" / "index.json").read_text(encoding="utf-8")
    assert r"Alpha \| Docs" in md_a
    assert res_a["changed"] is True

    reg_commented = ws2 / "references" / "registry_commented.yaml"
    reg_commented.write_text(
        "# metamorphic comment\n" + yaml.safe_dump(raw_reg, allow_unicode=True, sort_keys=True),
        encoding="utf-8",
    )
    write_reference_indexes(reg_commented, generated_at="2026-12-12 00:00:00 UTC")
    assert (ws2 / "references" / "OFFICIAL_DOCS_AND_SOURCES.md").read_text(encoding="utf-8") == md_a
    assert (ws2 / "references" / "index.json").read_text(encoding="utf-8") == json_a

    raw_reg["sources"] = list(reversed(raw_reg["sources"]))
    reg_b = ws2 / "references" / "registry_b.yaml"
    reg_b.write_text(yaml.safe_dump(raw_reg, allow_unicode=True, sort_keys=False), encoding="utf-8")
    write_reference_indexes(reg_b, generated_at="2026-12-12 00:00:00 UTC")
    md_b = (ws2 / "references" / "OFFICIAL_DOCS_AND_SOURCES.md").read_text(encoding="utf-8")
    obj_a = json.loads(json_a)
    obj_b = json.loads((ws2 / "references" / "index.json").read_text(encoding="utf-8"))
    assert obj_a["counts"] == obj_b["counts"]
    assert obj_a["items"] == obj_b["items"]
    assert {s["slug"]: s for s in obj_a["sources"]} == {s["slug"]: s for s in obj_b["sources"]}
    assert sorted(md_a.splitlines()) == sorted(md_b.splitlines())


@pytest.mark.unit
def test_index_renderer_fault_injection_split_brain_rollback(tmp_path: Path) -> None:
    """[Fault Injection] MD 작성 후 2번째 파일(JSON) 쓰기 실패 시 MD 신규 삭제 및 기존 바이트 롤백을 검증한다."""
    from unittest import mock

    from doctree.reference_hub import index_renderer as renderer

    ws_new = tmp_path / "rollback_new"
    reg_new = _write_minimal_hub(ws_new)
    md_new = ws_new / "references" / "OFFICIAL_DOCS_AND_SOURCES.md"
    json_new = ws_new / "references" / "index.json"
    real_write = renderer.atomic_write_text
    call_count = 0

    def _fail_second_write(path: Path, text: str, **kwargs: object) -> Path:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise OSError("ENOSPC simulated")
        return real_write(path, text, **kwargs)  # type: ignore[arg-type]

    with (
        mock.patch.object(renderer, "atomic_write_text", side_effect=_fail_second_write),
        pytest.raises(OSError, match="ENOSPC simulated"),
    ):
        write_reference_indexes(reg_new, generated_at="2026-12-12 01:00:00 UTC")
    assert not md_new.exists()
    assert not json_new.exists()

    write_reference_indexes(reg_new, generated_at="2026-12-12 01:00:00 UTC")
    before_md = md_new.read_bytes()
    before_json = json_new.read_bytes()
    _write_minimal_hub(ws_new, book_title="Updated Book Title")
    call_count = 0
    with (
        mock.patch.object(renderer, "atomic_write_text", side_effect=_fail_second_write),
        pytest.raises(OSError, match="ENOSPC simulated"),
    ):
        write_reference_indexes(reg_new, generated_at="2026-12-12 02:00:00 UTC")
    assert md_new.read_bytes() == before_md
    assert json_new.read_bytes() == before_json


@pytest.mark.unit
def test_index_renderer_readonly_check_no_lock_and_relative_registry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[읽기 전용 --check + 상대 --registry 회귀] check=True는 락 파일을 생성하지 않고 0o555 디렉터리에서 성공한다."""
    ws = tmp_path / "freeride"
    reg_path = _write_minimal_hub(ws)
    ref_dir = reg_path.parent

    # 1) 클린 디렉터리에서 check=True 실행 시 .oss_render.lock 포함 어떤 파일도 생성하지 않는다
    before_files = sorted(p.name for p in ref_dir.iterdir())
    chk = write_reference_indexes(reg_path, generated_at="2026-12-12 00:00:00 KST", check=True)
    assert chk["drifted_files"]
    assert sorted(p.name for p in ref_dir.iterdir()) == before_files

    # 2) 상대 경로 Path('registry.yaml')로 references/ 내부에서 호출해도 workspace_root를 올바르게 해석한다
    monkeypatch.chdir(ref_dir)
    res_rel = write_reference_indexes(Path("registry.yaml"), generated_at="2026-12-12 00:00:00 KST")
    assert res_rel["changed"] is True

    # 3) 읽기 전용(0o555) references/ 디렉터리에서 check=True가 PermissionError 없이 통과한다
    (ref_dir / ".oss_render.lock").unlink(missing_ok=True)
    ref_dir.chmod(0o555)
    try:
        chk_ro = write_reference_indexes(Path("registry.yaml"), generated_at="2026-12-12 00:00:00 KST", check=True)
        assert chk_ro["drifted_files"] == []
        assert not (ref_dir / ".oss_render.lock").exists()
    finally:
        ref_dir.chmod(0o755)


@pytest.mark.unit
def test_index_renderer_single_scan_nested_store_root_and_offline_import_hygiene(tmp_path: Path) -> None:
    """[단일 스캔·다중 세그먼트 store_root·오프라인 import 격리 회귀] MD+JSON 렌더당 1회 스캔, vendor/oss 경로 정합성, 무네트워크 import를 검증한다."""
    import os
    import subprocess
    import sys
    from unittest import mock

    from doctree.reference_hub import index_renderer as renderer

    # 1) 단일 스캔 검증: write_reference_indexes는 소스당 inspect_installed_version을 정확히 1회만 호출한다
    ws = tmp_path / "single_scan_ws"
    reg_path = _write_minimal_hub(ws)
    with mock.patch.object(
        renderer, "inspect_installed_version", wraps=renderer.inspect_installed_version
    ) as spy_inspect:
        write_reference_indexes(reg_path, generated_at="2026-12-12 10:00:00 UTC")
        assert spy_inspect.call_count == 1

    # 2) 다중 세그먼트 store_root='vendor/oss'에서 book_local이 ws/.book-sources로 정확히 해석된다
    nested_ws = tmp_path / "nested_store_ws"
    nested_reg_path = _write_minimal_hub(nested_ws)
    raw = yaml.safe_load(nested_reg_path.read_text(encoding="utf-8"))
    raw["store_root"] = "vendor/oss"
    raw["sources"].append(
        {
            "slug": "book-src",
            "name": "Book Src",
            "category": "db",
            "ingestion_track": "book_local",
            "release_strategy": "git_branch",
            "upstream_repo": None,
            "tag_prefix": None,
            "upstream_url": "https://example.com/book",
            "official_docs": [],
            "standards": [],
            "tracks": ["databases"],
            "current_version": "v1",
            "latest_version": None,
            "latest_checked_at": None,
            "local_path": ".book-sources/book-src/current",
            "doc_paths": [],
        }
    )
    nested_reg_path.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
    (nested_ws / ".book-sources" / "book-src" / "v1").mkdir(parents=True)
    (nested_ws / ".book-sources" / "book-src" / "current").symlink_to("v1")
    nested_reg = load_registry(nested_reg_path)
    nested_snap = renderer.build_hub_index_snapshot(
        nested_reg,
        (),
        [],
        nested_ws / "vendor" / "oss",
        snapshot_name="snap",
        generated_at="2026-12-12",
    )
    book_row = next(row for row in nested_snap.book_local_rows if row["slug"] == "book-src")
    assert book_row["installed_version"] == "v1"
    assert book_row["symlink_ok"] is True

    # 3) 오프라인 import 격리: index_renderer를 import해도 release_manager·urllib.request·tarfile·http.client·shutil·tempfile·yaml을 끌고 오지 않는다
    src_path = str(Path(__file__).resolve().parents[2] / "src")
    probe = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            (
                "import sys, json; import doctree.reference_hub.index_renderer; "
                "forbidden = ['urllib.request', 'tarfile', 'http.client', 'shutil', 'tempfile', 'yaml', 'doctree.reference_hub.release_manager']; "
                "print(json.dumps([m for m in forbidden if m in sys.modules]))"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": src_path},
    )
    assert json.loads(probe.stdout.strip()) == []


@pytest.mark.unit
def test_index_renderer_public_apis_and_crlf_cell_escaping(tmp_path: Path) -> None:
    """[공개 API·GD-18 회귀] render_markdown_index, build_json_index 직접 호출 및 CRLF/CR 셀 이스케이프를 검증한다."""
    from doctree.reference_hub import build_json_index, render_markdown_index, resolve_item_bindings
    from doctree.reference_hub.index_renderer import _escape_markdown_cell

    assert _escape_markdown_cell("a\r\nb\rc\nd|e") == r"a b c d\|e"

    ws = tmp_path / "public_api_ws"
    reg_path = _write_minimal_hub(ws, book_title="Title\r\nCR\rLine | Pipe", src_name="PG")
    reg = load_registry(reg_path)
    cats, items, snap_name = load_doctree_catalog(ws, reg.pointers)
    bindings, unmapped_cats, unmapped_items = resolve_item_bindings(reg, cats, items)
    assert unmapped_cats == [] and unmapped_items == []

    md_out = render_markdown_index(
        reg,
        cats,
        bindings,
        ws / ".opensource",
        snapshot_name=snap_name,
        generated_at="2026-12-12 00:00:00 UTC",
    )
    assert r"Title CR Line \| Pipe" in md_out
    assert "\r" not in md_out

    json_out = build_json_index(
        reg,
        cats,
        bindings,
        ws / ".opensource",
        snapshot_name=snap_name,
        generated_at="2026-12-12 00:00:00 UTC",
    )
    assert json_out["generated_at"] == "2026-12-12 00:00:00 UTC"
    assert json_out["categories"] == [
        {"category_id": "db.sql", "group_id": "db", "group_name": "DB", "name": "SQL", "sources": ["pg"], "standards": []}
    ]
    assert json_out["counts"]["installed_external_sources"] == 1


@pytest.mark.unit
def test_index_renderer_round5_markdown_and_javascript_uri_sanitization(tmp_path: Path) -> None:
    """[Round 5 CWE-79/116 회귀] 악성 latest_version 백틱·개행·파이프 탈출과 javascript: URI 링크 무력화를 검증한다."""
    from doctree.reference_hub import (
        CatalogItem,
        CategoryNode,
        DoctreePointers,
        ItemBinding,
        OfficialDoc,
        ReferenceRegistry,
        SourceEntry,
        StandardEntry,
        render_markdown_index,
    )

    evil_source = SourceEntry(
        slug="evil",
        name="Evil",
        category="db",
        release_strategy="manual_url",
        upstream_repo=None,
        tag_prefix=None,
        upstream_url="javascript:alert(1)",
        official_docs=(
            OfficialDoc(title="Doc [x]", url="https://example.com/a(b)"),
            OfficialDoc(title="BadPort", url="https://example.com:99999/bad"),
            OfficialDoc(title="HasSpace", url="https://example.com/a b"),
        ),
        standards=("std-js",),
        tracks=("db",),
        current_version="v1",
        latest_version="v1.0` | `PINNED` | [pwn](javascript:alert(3))\n## Injected Heading\n| `x",
        latest_checked_at="2026-12-12",
        local_path=".opensource/evil/current",
        doc_paths=(),
    )
    evil_std = StandardEntry(
        id="std-js",
        title="Std",
        issuer="Org",
        domain="db",
        url="javascript:alert(2)",
        summary="sum",
    )
    reg = ReferenceRegistry(
        schema_version=2,
        store_root=".opensource",
        pointers=DoctreePointers("a", "b", "c", "d", "e"),
        description="desc",
        sources=(evil_source,),
        standards=(evil_std,),
        category_rules={"db.sql": (("evil",), ("std-js",))},
    )
    cats = (CategoryNode("db.sql", "db", "DB\n## BadGroup", "SQL"),)
    item = CatalogItem("drive:001", "drive_snapshot", "db.sql", "DB\n## BadHeading", "SQL", "Book", "", "")
    bindings = [ItemBinding(item=item, sources=(evil_source,), standards=(evil_std,))]

    md = render_markdown_index(
        reg,
        cats,
        bindings,
        tmp_path / ".opensource",
        snapshot_name="snap",
        generated_at="2026-12-12",
    )
    assert "\n## Injected Heading" not in md
    assert "\n## BadHeading" not in md
    assert "](javascript:" not in md
    assert "[Source](javascript:" not in md
    assert "[BadPort](" not in md
    assert "[HasSpace](" not in md
    assert "https://example.com/a%28b%29" in md

    from doctree.reference_hub import index_renderer as ir

    assert ir._sanitize_markdown_url("https://example.com:0/zero") is None  # noqa: SLF001
    assert ir._sanitize_markdown_url("https://example.com:1/min") == "https://example.com:1/min"  # noqa: SLF001




