# ---
# title: test_oss_cli_handlers
# description: doctree_cli.oss_cli_handlers 통합 테스트 (doctree oss find·render·check·sync 사람/JSON/strict/dry-run/apply)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] doctree oss 4개 하위 명령이 doctree 라이브 포인터 기준으로 사람용 표·JSON·strict·outdated·apply 흐름을 처리하는지 검증한다.
# [동작] command_dispatcher.main에 인자를 전달해 각 하위 명령의 종료 코드와 stdout·생성 파일을 단언한다.
# [확인] pytest tests/doctree_cli/test_oss_cli_handlers.py --cov=doctree.doctree_cli.oss_cli_handlers 100% 통과.
# [한계] 네트워크 조회·다운로드만 모킹하고 파일시스템과 CLI 파서는 실제 실행한다.
from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path
from unittest import mock

import pytest
import yaml

from doctree.doctree_cli.command_dispatcher import main as cli_main
from doctree.reference_hub import ReleaseCheckResult


def _setup_cli_workspace(tmp_path: Path, *, map_all: bool) -> Path:
    ws = tmp_path / "freeride"
    ref_dir = ws / "references"
    cfg_dir = ws / "doctree" / "config"
    store = ws / ".opensource"
    ref_dir.mkdir(parents=True)
    cfg_dir.mkdir(parents=True)
    (store / "postgres" / "REL_17_2").mkdir(parents=True)
    (store / "postgres" / "current").symlink_to("REL_17_2")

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
                            {"id": "databases.extra", "name": "추가"},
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
                    {"file_id": "f2", "title": "Extra Book", "category_id": "databases.extra"},
                ],
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    rules = [{"category_id": "databases.sql", "sources": ["postgres"], "standards": ["iso-sql"]}]
    if map_all:
        rules.append({"category_id": "databases.extra", "sources": [], "standards": []})

    reg = ref_dir / "registry.yaml"
    reg.write_text(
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
                "description": "cli test",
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
                "category_rules": rules,
            },
            allow_unicode=True,
        ),
        encoding="utf-8",
    )
    return reg


def _make_tar(dest: Path) -> None:
    with tarfile.open(dest, "w:gz") as tf:
        data = b"ok"
        info = tarfile.TarInfo(name="pg-17.5/README.md")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))


@pytest.mark.integration
def test_oss_find_and_render_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    reg_bad = _setup_cli_workspace(tmp_path / "bad", map_all=False)
    assert cli_main(["oss", "render", "--registry", str(reg_bad), "--strict"]) == 1
    capsys.readouterr()

    reg = _setup_cli_workspace(tmp_path / "ok", map_all=True)
    assert cli_main(["oss", "render", "--registry", str(reg), "--strict", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["mapped_items"] == 2

    assert cli_main(["oss", "find", "sql", "--registry", str(reg)]) == 0
    capsys.readouterr()
    assert cli_main(["oss", "find", "sql", "--track", "external_ref", "--registry", str(reg), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["sources"]) == 1
    assert cli_main(["oss", "find", "sql", "--track", "book_local", "--registry", str(reg), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["sources"]) == 0
    assert cli_main(["oss", "find", "iso-sql", "--registry", str(reg), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["standards"]) == 1


@pytest.mark.integration
def test_oss_check_and_sync_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    reg = _setup_cli_workspace(tmp_path, map_all=True)
    upd = ReleaseCheckResult("postgres", "REL_17_2", "REL_17_5", "UPDATE_AVAILABLE", "https://u", "https://t")
    err = ReleaseCheckResult("postgres", "REL_17_2", None, "ERROR", "https://u", None, "net err")

    with mock.patch("doctree.doctree_cli.oss_cli_handlers.check_source_release", return_value=upd):
        assert cli_main(["oss", "check", "--slug", "postgres", "--write", "--registry", str(reg)]) == 0
        capsys.readouterr()
        assert cli_main(["oss", "check", "--json", "--registry", str(reg)]) == 0
        assert json.loads(capsys.readouterr().out)[0]["latest_version"] == "REL_17_5"

    with mock.patch("doctree.doctree_cli.oss_cli_handlers.check_source_release", return_value=err):
        assert cli_main(["oss", "check", "--slug", "postgres", "--registry", str(reg)]) == 1
        capsys.readouterr()

    with pytest.raises(ValueError, match="없는 슬러그"):
        cli_main(["oss", "check", "--slug", "nope", "--registry", str(reg)])

    with (
        mock.patch("doctree.doctree_cli.oss_cli_handlers.check_source_release", return_value=upd),
        mock.patch("doctree.reference_hub.release_manager._download_url", side_effect=lambda _u, d: _make_tar(d)),
    ):
        assert cli_main(["oss", "sync", "--slug", "postgres", "--registry", str(reg)]) == 0
        capsys.readouterr()
        assert cli_main(["oss", "sync", "--slug", "postgres", "--outdated", "--apply", "--json", "--registry", str(reg)]) == 0
        assert json.loads(capsys.readouterr().out)[0]["action"] == "SYNCED"

    same = ReleaseCheckResult("postgres", "REL_17_5", "REL_17_5", "UP_TO_DATE", "https://u", "https://t")
    with mock.patch("doctree.doctree_cli.oss_cli_handlers.check_source_release", return_value=same):
        assert cli_main(["oss", "sync", "--outdated", "--apply", "--registry", str(reg)]) == 0
        capsys.readouterr()
        assert cli_main(["oss", "check", "--track", "all", "--registry", str(reg)]) == 0
        capsys.readouterr()
