# ---
# title: test_index_renderer
# description: reference_hub.index_renderer 단위 테스트 (공개 MD·JSON 인덱스 생성·상태 분류·키워드 검색)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 공개 OFFICIAL_DOCS_AND_SOURCES.md 및 index.json 생성, 상태 분류(BROKEN_LINK/LINK_ONLY/UPDATE_AVAILABLE/PINNED_LOCAL)와 검색을 검증한다.
# [동작] 4가지 상태의 소스와 표준·도서를 포함한 임시 워크스페이스에서 렌더링·검색 결과를 단언한다.
# [확인] pytest tests/reference_hub/test_index_renderer.py --cov=doctree.reference_hub.index_renderer 100% 통과.
# [한계] 외부 링크의 실제 HTTP 응답 코드는 검증하지 않는다.
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from doctree.reference_hub import (
    load_registry,
    parse_verified_catalog,
    search_reference_hub,
    write_reference_indexes,
)

_CAT = """# Cat
### 📂 데이터베이스 (2건)
| # | 세부분야 | 카탈로그명 ➔ 정식 서명 | 식별자 | 출간 | 무결성 |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 001 | SQL 활용 | **SQL 쿡북**<br>↳ SQL Cookbook | `9791162245125` | 2022 | ok |
| 002 | 어학 | **WORD**<br>↳ Word | `9791166836343` | 2023 | ok |
"""


@pytest.mark.unit
def test_render_and_search_all_source_statuses(tmp_path: Path) -> None:
    ws = tmp_path / "freeride"
    ref_dir = ws / "references"
    store = ws / ".opensource"
    ref_dir.mkdir(parents=True)
    (store / "pg" / "REL_17_2").mkdir(parents=True)
    (store / "pg" / "current").symlink_to("REL_17_2")
    (store / "pinned" / "v1").mkdir(parents=True)
    (store / "pinned" / "current").symlink_to("v1")
    (store / "broken").mkdir(parents=True)
    (store / "broken" / "current").symlink_to("missing")

    reg_path = ref_dir / "registry.yaml"
    reg_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "store_root": ".opensource",
                "catalog_source": "cat.md",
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
                "domain_rules": [
                    {"category": "데이터베이스", "subcategory": "SQL 활용", "sources": ["pg"], "standards": ["iso-sql"]},
                    {"category": "데이터베이스", "subcategory": "어학", "sources": [], "standards": []},
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    cat_path = ws / "cat.md"
    cat_path.write_text(_CAT, encoding="utf-8")

    summary = write_reference_indexes(reg_path, cat_path, generated_at="2026-12-10 16:00")
    assert summary["mapped_books"] == 2
    assert summary["broken_symlinks"] == ["broken"]
    idx_json = json.loads((ref_dir / "index.json").read_text(encoding="utf-8"))
    statuses = {s["slug"]: s["status"] for s in idx_json["sources"]}
    assert statuses == {
        "pg": "UPDATE_AVAILABLE",
        "pinned": "PINNED_LOCAL",
        "linkonly": "LINK_ONLY",
        "broken": "BROKEN_LINK",
    }
    md_text = (ref_dir / "OFFICIAL_DOCS_AND_SOURCES.md").read_text(encoding="utf-8")
    assert "PG Docs" in md_text
    assert "ISO SQL" in md_text

    found = search_reference_hub(load_registry(reg_path), parse_verified_catalog(cat_path), store, "sql")
    assert len(found["sources"]) == 1
    assert len(found["standards"]) == 1
    assert len(found["books"]) == 1
