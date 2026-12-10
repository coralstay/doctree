# ---
# title: test_registry_models
# description: reference_hub.registry_models 단위·통합 테스트 (YAML 로드·234권 파싱·결합·심볼릭 링크 진단)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] 234권 도서 대장 파싱·(대분야, 세부분야) 결합·미매핑 탐지·로컬 심볼릭 링크 진단의 정확성을 보장한다.
# [동작] 격리 픽스처와 실제 freeride/references/registry.yaml을 로드·파싱·결합해 기대 결과를 단언한다.
# [확인] pytest tests/reference_hub/test_registry_models.py --cov=doctree.reference_hub.registry_models 100% 통과.
# [한계] 서지 대장 포맷 외의 비정형 마크다운은 파싱 대상이 아니다.
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
import yaml

from doctree.reference_hub import (
    default_catalog_path,
    default_registry_path,
    inspect_installed_version,
    load_registry,
    parse_verified_catalog,
    resolve_book_bindings,
)

_SAMPLE_CATALOG = """# Catalog
### 📂 데이터베이스 (2건)
| # | 세부분야 | 카탈로그명 ➔ 정식 서명 | 식별자 | 출간 | 무결성 |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 001 | SQL 활용 | **SQL 쿡북**<br>↳ SQL Cookbook | `9791162245125` | 2022 | ok |
| 002 | 미등록 분야 | **미매핑 도서**<br>↳ Unmapped Book | `9780000000000` | 2022 | ok |
"""


@pytest.mark.unit
def test_registry_models_load_parse_and_symlinks(tmp_path: Path) -> None:
    ws = tmp_path / "freeride"
    ref_dir = ws / "references"
    store = ws / ".opensource"
    ref_dir.mkdir(parents=True)
    (store / "postgres" / "REL_17_2").mkdir(parents=True)
    (store / "postgres" / "current").symlink_to("REL_17_2")
    (store / "broken").mkdir(parents=True)
    (store / "broken" / "current").symlink_to("missing")

    reg_path = ref_dir / "registry.yaml"
    assert default_registry_path(ws) == reg_path
    assert default_catalog_path(ws) == ws / "docs" / "VERIFIED_LIBRARY_CATALOG.md"

    bad = tmp_path / "bad.yaml"
    bad.write_text("- invalid\n", encoding="utf-8")
    with pytest.raises(ValueError, match="올바르지 않습니다"):
        load_registry(bad)

    reg_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "store_root": ".opensource",
                "catalog_source": "catalog.md",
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
                "domain_rules": [
                    {"category": "데이터베이스", "subcategory": "SQL 활용", "sources": ["postgres"], "standards": ["iso-sql"]}
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    cat_path = ws / "catalog.md"
    cat_path.write_text(_SAMPLE_CATALOG, encoding="utf-8")

    registry = load_registry(reg_path)
    books = parse_verified_catalog(cat_path)
    bindings, unmapped = resolve_book_bindings(registry, books)
    assert len(bindings) == 1
    assert len(unmapped) == 1
    assert inspect_installed_version(store, "postgres") == ("REL_17_2", True)
    assert inspect_installed_version(store, "missing") == (None, True)
    assert inspect_installed_version(store, "broken") == ("missing", False)


@pytest.mark.integration
def test_real_freeride_234_books_full_coverage() -> None:
    registry = load_registry(default_registry_path())
    books = parse_verified_catalog(default_catalog_path())
    assert len(books) == 234
    bindings, unmapped = resolve_book_bindings(registry, books)
    assert unmapped == []
    assert len(bindings) == 234
    assert datetime.now().year >= 2026
