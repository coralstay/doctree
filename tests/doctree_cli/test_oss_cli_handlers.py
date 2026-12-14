# ---
# title: test_oss_cli_handlers
# description: doctree_cli.oss_cli_handlers 통합 테스트 (doctree oss find·render·check·sync 사람/JSON/strict/dry-run/apply)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] doctree oss 4개 하위 명령이 doctree 라이브 포인터 기준으로 사람용 표·JSON·strict·--check·--write 비변이·
#   트랙 필터·부분 커밋·NFD 슬러그·DI 시계/체커 및 0바이트 무변이 동기화를 처리하는지 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, 『테스트 주도 개발』, ISTQB CTFL v4.0.1 §4.3, Papadakis et al. (2019).
# [동작] command_dispatcher.main에 인자를 전달해 각 하위 명령의 종료 코드·stdout·바이트/mtime 불변식을 단위·Hypothesis 프로퍼티로 단언한다.
# [확인] pytest tests/doctree_cli/test_oss_cli_handlers.py --cov=doctree.doctree_cli.oss_cli_handlers --cov-branch 100% 통과.
# [한계] 네트워크 조회·다운로드만 모킹하고 파일시스템과 CLI 파서는 실제 실행한다.
from __future__ import annotations

import io
import json
import tarfile
import tempfile
from pathlib import Path
from unittest import mock

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from doctree.doctree_cli.command_dispatcher import main as cli_main
from doctree.reference_hub import ReleaseCheckResult


def _setup_cli_workspace(tmp_path: Path, *, map_all: bool, book_slug: str | None = None) -> Path:
    ws = tmp_path / "freeride"
    ref_dir = ws / "references"
    cfg_dir = ws / "doctree" / "config"
    store = ws / ".opensource"
    ref_dir.mkdir(parents=True)
    cfg_dir.mkdir(parents=True)
    (store / "postgres" / "REL_17_2").mkdir(parents=True)
    (store / "postgres" / "current").symlink_to("REL_17_2")
    sources: list[dict[str, object]] = [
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
    ]
    if book_slug is not None:
        book_store = ws / ".book-sources"
        (book_store / book_slug / "main-abc").mkdir(parents=True)
        (book_store / book_slug / "current").symlink_to("main-abc")
        sources.append(
            {
                "slug": book_slug,
                "name": f"Book {book_slug}",
                "category": "java-spring",
                "ingestion_track": "book_local",
                "release_strategy": "git_branch",
                "upstream_repo": f"Apress/{book_slug}",
                "tag_prefix": None,
                "upstream_url": f"https://github.com/Apress/{book_slug}",
                "official_docs": [],
                "standards": [],
                "tracks": ["handcrafted-java"],
                "current_version": "main-abc",
                "latest_version": None,
                "latest_checked_at": None,
                "local_path": f".book-sources/{book_slug}/current",
                "doc_paths": [],
            }
        )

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
                "sources": sources,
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
    md_path = reg.parent / "OFFICIAL_DOCS_AND_SOURCES.md"
    json_path = reg.parent / "index.json"

    # --check: 파일 미존재 시 쓰기 없이 종료 코드 1 반환
    assert cli_main(["oss", "render", "--registry", str(reg), "--check"]) == 1
    assert "드리프트 감지" in capsys.readouterr().out
    assert not md_path.exists() and not json_path.exists()

    assert cli_main(["oss", "render", "--registry", str(reg), "--strict", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["mapped_items"] == 2

    # 2회 연속 render: 내용 변경 없으면 0바이트·동일 mtime 유지
    md_mtime = md_path.stat().st_mtime_ns
    json_mtime = json_path.stat().st_mtime_ns
    assert cli_main(["oss", "render", "--registry", str(reg), "--strict"]) == 0
    assert "최신 상태 유지" in capsys.readouterr().out
    assert md_path.stat().st_mtime_ns == md_mtime
    assert json_path.stat().st_mtime_ns == json_mtime

    # --check: 최신 상태에서 종료 코드 0 반환
    assert cli_main(["oss", "render", "--registry", str(reg), "--check"]) == 0
    assert "드리프트 없음" in capsys.readouterr().out
    assert cli_main(["oss", "render", "--registry", str(reg), "--check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["drifted_files"] == []

    # 본문 변조 후 --check: 디스크를 덮어쓰지 않고 종료 코드 1 반환
    md_path.write_text("# tampered\n", encoding="utf-8")
    assert cli_main(["oss", "render", "--registry", str(reg), "--check"]) == 1
    capsys.readouterr()
    assert md_path.read_text(encoding="utf-8") == "# tampered\n"

    assert cli_main(["oss", "find", "sql", "--registry", str(reg)]) == 0
    find_out = " ".join(capsys.readouterr().out.split())
    assert "[EXT] postgres (REL_17_2 | latest=-)" in find_out
    assert "DOC: PG Docs -> https://www.postgresql.org/docs/" in find_out
    assert "[STD] iso-sql | ISO SQL -> https://www.iso.org/standard/76583.html" in find_out
    assert "sources=postgres | stds=iso-sql" in find_out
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

    # --write 없이 oss check 실행 시 registry.yaml 바이트·mtime 무변경 및 index.json 미생성 검증 (if args.write 변이 킬)
    reg_bytes_before = reg.read_bytes()
    reg_mtime_before = reg.stat().st_mtime_ns
    with mock.patch("doctree.reference_hub.release_manager.check_source_release", return_value=upd):
        assert cli_main(["oss", "check", "--slug", "postgres", "--registry", str(reg)]) == 0
        no_write_out = capsys.readouterr().out
        assert "UPDATE_AVAILABLE" in no_write_out and "installed=REL_17_2" in no_write_out and "latest=REL_17_5" in no_write_out
        assert reg.read_bytes() == reg_bytes_before and reg.stat().st_mtime_ns == reg_mtime_before
        assert not (reg.parent / "index.json").exists()

        assert cli_main(["oss", "check", "--slug", "postgres", "--write", "--registry", str(reg)]) == 0
        write_out = capsys.readouterr().out
        assert "latest=REL_17_5" in write_out
        assert yaml.safe_load(reg.read_text(encoding="utf-8"))["sources"][0]["latest_version"] == "REL_17_5"
        assert (reg.parent / "index.json").is_file()
        assert cli_main(["oss", "check", "--json", "--registry", str(reg)]) == 0
        assert json.loads(capsys.readouterr().out)[0]["latest_version"] == "REL_17_5"

    err_uninstalled = ReleaseCheckResult("postgres", None, None, "ERROR", "https://u", None, "net err")
    with mock.patch("doctree.reference_hub.release_manager.check_source_release", return_value=err_uninstalled):
        assert cli_main(["oss", "check", "--slug", "postgres", "--registry", str(reg)]) == 1
        err_out = capsys.readouterr().out
        assert "ERROR" in err_out and "installed=-" in err_out and "latest=-" in err_out

    assert cli_main(["oss", "check", "--slug", "nope", "--registry", str(reg)]) == 1
    captured_bad_slug = capsys.readouterr()
    assert captured_bad_slug.out == ""
    assert "없는 슬러그" in captured_bad_slug.err

    with (
        mock.patch("doctree.reference_hub.release_manager.check_source_release", return_value=upd),
        mock.patch("doctree.reference_hub.release_manager.download_https_file", side_effect=lambda _u, d: _make_tar(d)),
    ):
        assert cli_main(["oss", "sync", "--slug", "postgres", "--registry", str(reg)]) == 0
        dry_out = capsys.readouterr().out
        assert "[DRY_RUN]" in dry_out and "postgres" in dry_out
        assert cli_main(["oss", "sync", "--slug", "postgres", "--outdated", "--apply", "--json", "--registry", str(reg)]) == 0
        assert json.loads(capsys.readouterr().out)[0]["action"] == "SYNCED"

    same = ReleaseCheckResult("postgres", "REL_17_5", "REL_17_5", "UP_TO_DATE", "https://u", "https://t")
    with mock.patch("doctree.reference_hub.release_manager.check_source_release", return_value=same):
        assert cli_main(["oss", "sync", "--outdated", "--apply", "--registry", str(reg)]) == 0
        capsys.readouterr()

        # 이미 최신 버전인 상태에서 --outdated 없이 --apply 재실행: UNCHANGED · 0바이트 무변이
        files = [reg, reg.parent / "OFFICIAL_DOCS_AND_SOURCES.md", reg.parent / "index.json"]
        before_bytes = [p.read_bytes() for p in files]
        before_mtimes = [p.stat().st_mtime_ns for p in files]
        assert cli_main(["oss", "sync", "--slug", "postgres", "--apply", "--json", "--registry", str(reg)]) == 0
        assert json.loads(capsys.readouterr().out)[0]["action"] == "UNCHANGED"
        assert [p.read_bytes() for p in files] == before_bytes
        assert [p.stat().st_mtime_ns for p in files] == before_mtimes

        assert cli_main(["oss", "check", "--track", "all", "--registry", str(reg)]) == 0
        capsys.readouterr()


@pytest.mark.integration
@settings(max_examples=25, deadline=None)
@given(book_slug=st.from_regex(r"[A-Za-z][A-Za-z0-9_-]{1,18}", fullmatch=True).filter(lambda s: s != "postgres"))
def test_property_oss_sync_book_local_zero_disk_mutation(book_slug: str) -> None:
    """임의 book_local 슬러그에 대해 doctree oss sync --apply는 SKIPPED이며 디스크 3종 파일에 0바이트 변이도 일으키지 않는다."""
    with tempfile.TemporaryDirectory() as tmp:
        reg = _setup_cli_workspace(Path(tmp), map_all=True, book_slug=book_slug)
        assert cli_main(["oss", "render", "--registry", str(reg), "--json"]) == 0
        files = [reg, reg.parent / "OFFICIAL_DOCS_AND_SOURCES.md", reg.parent / "index.json"]
        before_bytes = [p.read_bytes() for p in files]
        before_mtimes = [p.stat().st_mtime_ns for p in files]

        assert cli_main(["oss", "sync", "--slug", book_slug, "--apply", "--registry", str(reg)]) == 0
        assert [p.read_bytes() for p in files] == before_bytes
        assert [p.stat().st_mtime_ns for p in files] == before_mtimes


@pytest.mark.integration
def test_oss_sync_partial_commit_and_error_exit(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """[부분 동기화 커밋 + ERROR 종료코드] 2번째 소스 실패 시 1번째 SYNCED 커밋과 ERROR 종료코드 1을 검증한다."""
    reg = _setup_cli_workspace(tmp_path, map_all=True, book_slug="pro-spring")
    raw = yaml.safe_load(reg.read_text(encoding="utf-8"))
    raw["sources"].append({**raw["sources"][0], "slug": "sqlite", "name": "SQLite", "local_path": ".opensource/sqlite/current"})
    reg.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")

    upd_pg = ReleaseCheckResult("postgres", "REL_17_2", "REL_17_6", "UPDATE_AVAILABLE", "https://u", "https://t")
    upd_sq = ReleaseCheckResult("sqlite", None, "3.49.0", "LINK_ONLY", "https://u", "https://t")

    def _check_two(src: object, _store: Path) -> ReleaseCheckResult:
        return upd_pg if getattr(src, "slug", "") == "postgres" else upd_sq

    call_idx = 0

    def _dl_first_ok_second_fail(_u: str, dest: Path) -> None:
        nonlocal call_idx
        call_idx += 1
        if call_idx == 1:
            _make_tar(dest)
            return
        raise OSError("network dropped mid-sync")

    with (
        mock.patch("doctree.reference_hub.release_manager.check_source_release", side_effect=_check_two),
        mock.patch("doctree.reference_hub.release_manager.download_https_file", side_effect=_dl_first_ok_second_fail),
    ):
        rc_partial = cli_main(["oss", "sync", "--slug", "postgres", "--slug", "sqlite", "--apply", "--registry", str(reg)])
    assert rc_partial == 1
    assert "network dropped mid-sync" in capsys.readouterr().err
    saved_sources = {s["slug"]: s for s in yaml.safe_load(reg.read_text(encoding="utf-8"))["sources"]}
    assert saved_sources["postgres"]["current_version"] == "REL_17_6"

    err_chk = ReleaseCheckResult("postgres", "REL_17_6", None, "ERROR", "https://u", None, "boom")
    with mock.patch("doctree.reference_hub.release_manager.check_source_release", return_value=err_chk):
        assert cli_main(["oss", "sync", "--slug", "postgres", "--registry", str(reg)]) == 1
        capsys.readouterr()


@pytest.mark.integration
@pytest.mark.parametrize(
    ("use_json", "no_color", "track"),
    [
        (False, False, "all"),
        (True, True, "external_ref"),
        (False, True, "book_local"),
        (True, False, "all"),
    ],
)
def test_oss_pairwise_pw2_find_flag_combinations(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    use_json: bool,
    no_color: bool,
    track: str,
) -> None:
    """[Pairwise PW-2] oss find 2-way 쌍대 조합(json x no_color x track)을 검증한다."""
    reg = _setup_cli_workspace(tmp_path, map_all=True, book_slug="pro-spring")
    monkeypatch.setenv("NO_COLOR", "1") if no_color else monkeypatch.delenv("NO_COLOR", raising=False)
    argv = ["oss", "find", "postgres", "--track", track, "--registry", str(reg), *(["--json"] if use_json else [])]
    assert cli_main(argv) == 0
    out = capsys.readouterr().out
    if use_json:
        payload = json.loads(out)
        assert set(payload.keys()) == {"sources", "standards", "items"}
        assert [s["slug"] for s in payload["sources"]] == ([] if track == "book_local" else ["postgres"])
        return
    assert "검색 결과" in out
    assert ("[EXT] postgres" not in out) if track == "book_local" else ("[EXT] postgres (REL_17_2 | latest=-)" in out)
    assert not no_color or "\x1b[" not in out


@pytest.mark.integration
def test_oss_relative_registry_and_boundary_guarded_tar_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """[상대 --registry + TarError 경계 회귀] references/ 내부에서 --registry registry.yaml 실행 및 손상 tar 안전 종료를 검증한다."""
    reg = _setup_cli_workspace(tmp_path, map_all=True)
    monkeypatch.chdir(reg.parent)

    assert cli_main(["oss", "find", "postgres", "--registry", "registry.yaml", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["sources"]) == 1

    assert cli_main(["oss", "render", "--registry", "registry.yaml", "--strict"]) == 0
    capsys.readouterr()

    upd = ReleaseCheckResult("postgres", "REL_17_2", "REL_17_9", "UPDATE_AVAILABLE", "https://u", "https://t")
    with mock.patch("doctree.reference_hub.release_manager.check_source_release", return_value=upd):
        assert cli_main(["oss", "check", "--slug", "postgres", "--registry", "registry.yaml"]) == 0
        capsys.readouterr()

        # 손상된 tar 아카이브와 FIFO tar 멤버 모두 @boundary_guarded로 stderr + exit 1 처리된다
        with mock.patch(
            "doctree.reference_hub.release_manager.download_https_file",
            side_effect=lambda _u, d: d.write_bytes(b"corrupt tar bytes"),
        ):
            assert cli_main(["oss", "sync", "--slug", "postgres", "--apply", "--registry", "registry.yaml"]) == 1
            captured = capsys.readouterr()
            assert captured.out == ""
            assert "tar 아카이브" in captured.err


def test_oss_lazy_workspace_dir_override_and_named_cmd_oss_dispatch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """[파사드 계약 일관성 회귀] --registry 지연 해석(WORKSPACE_DIR 오버라이드), 비람다 cmd_oss_* 디스패치, 비표준 __getattr__ 부재를 검증한다."""
    from doctree.doctree_cli import command_dispatcher as cli
    from doctree.doctree_cli import oss_cli_handlers

    assert not hasattr(oss_cli_handlers, "__getattr__")

    parser = cli.build_parser()
    for action_argv, expected_name in (
        (["oss", "find", "postgres"], "cmd_oss_find"),
        (["oss", "render"], "cmd_oss_render"),
        (["oss", "check"], "cmd_oss_check"),
        (["oss", "sync"], "cmd_oss_sync"),
    ):
        parsed = parser.parse_args(action_argv)
        assert parsed.registry is None
        assert parsed.func.__name__ == expected_name

    # WORKSPACE_DIR 파사드 오버라이드가 --registry 생략 시 반영된다
    reg = _setup_cli_workspace(tmp_path, map_all=True)
    ws_root = reg.parent.parent
    with mock.patch.object(cli, "WORKSPACE_DIR", ws_root):
        assert cli_main(["oss", "find", "postgres", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["sources"]) == 1

    # command_dispatcher.cmd_oss_render 오버라이드가 _parse_and_dispatch를 통해 일관 반영된다
    called: list[str] = []
    with mock.patch.object(cli, "cmd_oss_render", side_effect=lambda _a: (called.append("render"), 0)[1]):
        assert cli_main(["oss", "render"]) == 0
    assert called == ["render"]


@pytest.mark.integration
def test_oss_track_filters_human_rendering_and_nfd_slugs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """[Round 4 변이 회귀] 트랙 필터, [BOOK]/[EXT]·미설치·빈 연계 출력, NFD 슬러그 및 check_source_release DI를 검증한다."""
    import unicodedata
    from types import SimpleNamespace

    from doctree.doctree_cli import oss_cli_handlers as och
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext

    reg = _setup_cli_workspace(tmp_path, map_all=True, book_slug="pro-spring")
    raw = yaml.safe_load(reg.read_text(encoding="utf-8"))
    raw["sources"].append({
        **raw["sources"][0],
        "slug": "uninst",
        "name": "Uninstalled SQL",
        "current_version": None,
        "latest_version": "v9.0",
        "local_path": ".opensource/uninst/current",
    })
    reg.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")

    # 1) 사람 출력: [BOOK]/[EXT], 미설치, latest값/'-', 빈 sources/stds '-' 검증
    assert cli_main(["oss", "find", "book", "--registry", str(reg)]) == 0
    book_out = " ".join(capsys.readouterr().out.split())
    assert "[BOOK] pro-spring (main-abc | latest=-)" in book_out and "sources=- | stds=-" in book_out
    assert cli_main(["oss", "find", "uninst", "--registry", str(reg)]) == 0
    assert "[EXT] uninst (미설치 | latest=v9.0)" in " ".join(capsys.readouterr().out.split())

    # 2) 기본 트랙 필터 vs --track all vs --track book_local 및 check_source_release DI 오버라이드 (:90, :77)
    def _di_checker(src: object, _store: Path) -> ReleaseCheckResult:
        return ReleaseCheckResult(
            getattr(src, "slug", ""),
            getattr(src, "current_version", None),
            "v1.0",
            "UP_TO_DATE",
            getattr(src, "upstream_url", ""),
            None,
        )

    ctx_checker = CliRuntimeContext(overrides={"check_source_release": _di_checker})
    assert cli_main(["oss", "check", "--json", "--registry", str(reg)], runtime_context=ctx_checker) == 0
    assert [r["slug"] for r in json.loads(capsys.readouterr().out)] == ["postgres", "uninst"]
    assert cli_main(["oss", "check", "--track", "all", "--json", "--registry", str(reg)], runtime_context=ctx_checker) == 0
    assert [r["slug"] for r in json.loads(capsys.readouterr().out)] == ["postgres", "pro-spring", "uninst"]
    assert cli_main(["oss", "check", "--track", "book_local", "--json", "--registry", str(reg)], runtime_context=ctx_checker) == 0
    assert [r["slug"] for r in json.loads(capsys.readouterr().out)] == ["pro-spring"]

    # 3) _select_sources: default_track=None 반환 및 GD-22 NFD 슬러그 정규화
    nfc_stub = SimpleNamespace(slug="한글", ingestion_track="external_ref")
    book_stub = SimpleNamespace(slug="book1", ingestion_track="book_local")
    assert och._select_sources((nfc_stub, book_stub), None, default_track=None) == [nfc_stub, book_stub]  # noqa: SLF001
    assert och._select_sources((nfc_stub, book_stub), [unicodedata.normalize("NFD", "한글")]) == [nfc_stub]  # noqa: SLF001


@pytest.mark.integration
def test_oss_partial_commit_sync_filter_and_clock_di_seams(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """[Round 4 변이 회귀] 부분 커밋 SYNCED+version 필터(:284) 및 explicit now_fn/oss_now_fn DI 시계(:67/:70)를 검증한다."""
    import argparse
    from datetime import UTC, datetime

    from doctree.doctree_cli import oss_cli_handlers as och
    from doctree.reference_hub.release_manager import SyncResult

    reg = _setup_cli_workspace(tmp_path, map_all=True, book_slug="pro-spring")
    raw = yaml.safe_load(reg.read_text(encoding="utf-8"))
    raw["sources"].append({
        **raw["sources"][0],
        "slug": "uninst",
        "name": "Uninstalled SQL",
        "current_version": None,
        "local_path": ".opensource/uninst/current",
    })
    reg.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")

    fixed_dt = datetime(2026, 12, 12, 1, 2, 3, tzinfo=UTC)
    och._commit_synced_outcomes(  # noqa: SLF001
        reg,
        [],
        [
            SyncResult("postgres", "REL_17_9", "SYNCED", "/p"),
            SyncResult("pro-spring", "SHOULD_NOT_WRITE", "SKIPPED", "/b"),
            SyncResult("uninst", None, "SYNCED", "/u"),
        ],
        lambda: fixed_dt,
    )
    committed = {s["slug"]: s for s in yaml.safe_load(reg.read_text(encoding="utf-8"))["sources"]}
    assert committed["postgres"]["current_version"] == "REL_17_9"
    assert committed["pro-spring"]["current_version"] == "main-abc"
    assert committed["uninst"]["current_version"] is None

    render_args = argparse.Namespace(registry=str(reg), check=False, strict=False, json=True)
    assert och.cmd_oss_render(render_args, now_fn=lambda: fixed_dt) == 0
    assert json.loads(capsys.readouterr().out)["generated_at"] == "2026-12-12 01:02:03 UTC"

    sub_root = argparse.ArgumentParser()
    sub_actions = sub_root.add_subparsers(required=True)
    fixed_dt2 = datetime(2026, 12, 12, 4, 5, 6, tzinfo=UTC)
    och.register_oss_subparser(sub_actions, formatter_class=argparse.HelpFormatter, now_fn=lambda: fixed_dt2)
    parsed_render = sub_root.parse_args(["oss", "render", "--registry", str(reg), "--json"])
    (reg.parent / "index.json").unlink()
    assert och.cmd_oss_render(parsed_render) == 0
    assert json.loads(capsys.readouterr().out)["generated_at"] == "2026-12-12 04:05:06 UTC"



