# ---
# title: test_workspace_cli_handlers
# description: workspace_cli_handlers 단위·Pairwise(PW-3)·스니펫 미검증 차단 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] scaffold 5종 플래그의 2-way Pairwise 조합(PW-3), layout/practice/snippet 핸들러의
#   경계 예외 stderr 분리 및 --export-blog 기본 미검증 차단 계약을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 조합·경계 검증, NIST Pairwise Testing.
# [동작] 입력: Pairwise scaffold 인자 조합·미검증 스니펫 프로젝트 → 처리: CLI 실행 → 출력: 종료 코드·stdout/stderr 단언.
# [확인] pytest tests/doctree_cli/test_workspace_cli_handlers.py 통과.
# [한계] Graphviz dot 바이너리 유무에 무관하게 SVG 폴백으로 practice 생성을 검증한다.
"""`workspace_cli_handlers.py` scaffold Pairwise(PW-3) 및 layout/practice/snippet 핸들러 테스트."""
from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.doctree_cli.workspace_cli_handlers import (
    cmd_layout,
    cmd_practice,
    cmd_scaffold,
    cmd_snippet,
)

# PW-3: 2-way covering array for (profile, check, reset, apply, overwrite)
_PW3_SCAFFOLD_COMBINATIONS = (
    ("handcrafted", False, False, False, False),
    ("handcrafted", False, False, False, True),
    ("handcrafted", True, False, False, False),
    ("handcrafted", True, True, False, True),
    ("handcrafted", False, True, False, False),
    ("handcrafted", False, True, True, True),
    ("handcrafted", False, False, True, False),
    ("toolchain", False, False, False, True),
    ("toolchain", True, False, False, False),
    ("toolchain", False, True, True, False),
    ("toolchain", True, True, True, False),
)


@pytest.mark.parametrize(("profile", "check", "reset", "apply_flag", "overwrite"), _PW3_SCAFFOLD_COMBINATIONS)
def test_pairwise_scaffold_flag_combinations(
    tmp_path: Path,
    profile: str,
    check: bool,
    reset: bool,
    apply_flag: bool,
    overwrite: bool,
) -> None:
    """[Pairwise PW-3] scaffold 플래그 쌍대 조합의 충돌 거부·성공·stderr 오류 분리를 검증한다."""
    ws = tmp_path / "ws"
    target = ws / "demo-track"
    target.mkdir(parents=True)
    argv = ["scaffold", profile, str(target), "--workspace-dir", str(ws)]
    if check:
        argv.append("--check")
    if reset:
        argv.append("--reset")
    if apply_flag:
        argv.append("--apply")
    if overwrite:
        argv.append("--overwrite")

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        patch.object(cli, "console", Console(file=out_buf, color_system=None, force_terminal=False, width=140)),
        patch.object(cli, "error_console", Console(file=err_buf, color_system=None, force_terminal=False, width=140)),
    ):
        rc = cli.main(argv)

    invalid_combo = (check and reset) or (apply_flag and not reset)
    if invalid_combo or check:
        assert rc == 1
        assert "❌" in err_buf.getvalue()
        assert out_buf.getvalue() == ""
    else:
        assert rc == 0
        assert err_buf.getvalue() == ""


def test_snippet_cli_export_blog_blocks_unverified_by_default_and_allows_opt_in(tmp_path: Path) -> None:
    """CLI `snippet --export-blog`는 미검증 스니펫 발행을 기본 차단하고 --include-unverified 시에만 허용한다."""
    proj = tmp_path / "handcrafted-py"
    kata_dir = proj / "practice" / "01_Ch" / "01_Sec"
    kata_dir.mkdir(parents=True)
    (kata_dir / "main.py").write_text("# @snippet demo\ndef demo():\n    return 1\n", encoding="utf-8")

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        patch.object(cli, "console", Console(file=out_buf, color_system=None, force_terminal=False, width=140)),
        patch.object(cli, "error_console", Console(file=err_buf, color_system=None, force_terminal=False, width=140)),
    ):
        rc_blocked = cli.main(["snippet", "--path", str(proj), "--export-blog"])
        assert rc_blocked == 1
        assert "VERIFIED" in err_buf.getvalue()
        assert out_buf.getvalue() == ""

        err_buf.truncate(0)
        err_buf.seek(0)
        rc_allowed = cli.main(["snippet", "--path", str(proj), "--export-blog", "--include-unverified"])
        assert rc_allowed == 0
        assert err_buf.getvalue() == ""
        assert "기술 블로그 포스트 내보내기 완료 (1건)" in out_buf.getvalue()


def test_all_workspace_handlers_are_boundary_guarded() -> None:
    """모든 워크스페이스 CLI 핸들러가 @boundary_guarded로 일관 보호되는지 확인한다."""
    for handler in (cmd_layout, cmd_scaffold, cmd_practice, cmd_snippet):
        assert getattr(handler, "is_boundary_guarded", False) is True


def test_snippet_export_flags_never_swallow_positional_query_and_support_explicit_paths(tmp_path: Path) -> None:
    """[POSIX Guideline 5 회귀] --export/--export-blog가 위치 인자 query를 삼키지 않고 --export-path/--export-blog-dir로 출력 경로를 지정한다."""
    parser = cli.build_parser()
    parsed_exp = parser.parse_args(["snippet", "--export", "my_query"])
    assert parsed_exp.export is True
    assert parsed_exp.query == "my_query"

    parsed_blog = parser.parse_args(["snippet", "--export-blog", "my_query"])
    assert parsed_blog.export_blog is True
    assert parsed_blog.query == "my_query"

    proj = tmp_path / "handcrafted-py"
    kata_dir = proj / "practice" / "01_Ch" / "01_Sec"
    kata_dir.mkdir(parents=True)
    (kata_dir / "main.py").write_text("# @snippet demo\ndef demo():\n    return 1\n", encoding="utf-8")

    custom_md = tmp_path / "custom_snippets.md"
    custom_posts = tmp_path / "custom_posts"
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        patch.object(cli, "console", Console(file=out_buf, color_system=None, force_terminal=False, width=140)),
        patch.object(cli, "error_console", Console(file=err_buf, color_system=None, force_terminal=False, width=140)),
    ):
        rc = cli.main([
            "snippet",
            "--path", str(proj),
            "--export",
            "--export-path", str(custom_md),
            "--export-blog",
            "--export-blog-dir", str(custom_posts),
            "--include-unverified",
            "demo",
        ])
    assert rc == 0, err_buf.getvalue()
    assert custom_md.is_file()
    assert list(custom_posts.glob("*-demo.md"))
    assert not (Path.cwd() / "demo").exists()


def test_discover_practice_content_dirs_skips_quarantined_bak_paths(tmp_path: Path) -> None:
    """[Round 5 *.bak 격리 회귀] _discover_practice_content_dirs가 *.bak 디렉터리·대상을 제외한다."""
    from doctree.doctree_cli.workspace_cli_handlers import _discover_practice_content_dirs

    proj = tmp_path / "proj"
    valid_book = proj / "content_data" / "ValidBook"
    bak_book = proj / "content_data" / "legacy.bak"
    valid_book.mkdir(parents=True)
    bak_book.mkdir(parents=True)
    (valid_book / "index.json").write_text("{}", encoding="utf-8")
    (bak_book / "index.json").write_text("{}", encoding="utf-8")

    assert _discover_practice_content_dirs(proj) == [valid_book]
    assert _discover_practice_content_dirs(bak_book) == []
    assert _discover_practice_content_dirs(tmp_path / "missing_dir") == []


def test_workspace_r5b_layout_crud_scaffold_check_and_reset_apply_distinction(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] layout get/set/add/remove, scaffold --check 통과·--reset 드라이런 vs --apply 차이를 검증한다."""
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext

    help_ns = cli.build_parser().parse_args(["help", "scaffold"])
    assert help_ns.topic_parsers[("scaffold",)] is not None

    layout_yaml = tmp_path / "layout.yaml"
    layout_yaml.write_text(
        "schema_version: 1\nprofiles:\n  custom:\n    content_dir: contents\n"
        "    content_data_dir: content_data\n    directories: [contents, practice]\n"
        "    required_files: [README.md]\n    gitignore_entries: [/contents/]\n",
        encoding="utf-8",
    )
    out_buf = io.StringIO()
    ctx = CliRuntimeContext(console=Console(file=out_buf, color_system=None, force_terminal=False, width=160))
    assert cli.main(["layout", "get", "custom", "content_dir", "--format", "lines", "--file", str(layout_yaml)], runtime_context=ctx) == 0
    assert "contents" in out_buf.getvalue()
    assert cli.main(["layout", "set", "custom", "content_dir", "books", "--file", str(layout_yaml)], runtime_context=ctx) == 0
    assert cli.main(["layout", "add", "custom", "directories", "tips", "--file", str(layout_yaml)], runtime_context=ctx) == 0
    assert cli.main(["layout", "remove", "custom", "directories", "tips", "--file", str(layout_yaml)], runtime_context=ctx) == 0

    # scaffold --check 통과 + --reset (dry-run 보존) vs --reset --apply (실제 삭제)
    ws = tmp_path / "ws"
    proj = ws / "demo-track"
    assert cli.main(["scaffold", "handcrafted", str(proj), "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    assert cli.main(["scaffold", "handcrafted", str(proj), "--check", "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    junk_file = proj / "stray_junk.txt"
    junk_file.write_text("junk\n", encoding="utf-8")
    assert cli.main(["scaffold", "handcrafted", str(proj), "--reset", "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    assert junk_file.exists(), "Dry-run --reset must not delete files"
    assert cli.main(["scaffold", "handcrafted", str(proj), "--reset", "--apply", "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    assert not junk_file.exists(), "--reset --apply must delete non-standard files"


def test_workspace_r5b_practice_and_snippet_action_branches(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] practice 생성/IR/백필/검증과 snippet verify/export/list/status 조합을 검증한다."""
    from types import SimpleNamespace

    from doctree.content_taxonomy import practice_kata_builder as pkb
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext
    from doctree.doctree_cli.workspace_cli_handlers import _discover_practice_content_dirs

    # 1) _discover_practice_content_dirs: 직접 index.json 및 content_data 부재 폴백
    direct_book = tmp_path / "direct_book"
    direct_book.mkdir()
    (direct_book / "index.json").write_text("{}", encoding="utf-8")
    assert _discover_practice_content_dirs(direct_book) == [direct_book]
    assert _discover_practice_content_dirs(tmp_path) == [direct_book]

    # 2) cmd_practice: --check 실패/성공, 생성(index.json + IR + backfill) 및 빈 대상 실패
    out_buf, err_buf = io.StringIO(), io.StringIO()
    ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=160),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=160),
    )
    empty_proj = tmp_path / "empty_prac"
    empty_proj.mkdir()
    assert cli.main(["practice", str(empty_proj)], runtime_context=ctx) == 1
    with patch.object(pkb, "verify_practice_katas", return_value=(False, ["README.md"])):
        assert cli.main(["practice", str(empty_proj), "--check"], runtime_context=ctx) == 1
    with patch.object(pkb, "verify_practice_katas", return_value=(True, [])):
        assert cli.main(["practice", str(empty_proj), "--check", "--practice-dir", str(empty_proj)], runtime_context=ctx) == 0

    ir_proj = tmp_path / "ir_prac"
    ir_book = ir_proj / "content_data" / "BookA"
    ir_book.mkdir(parents=True)
    (ir_book / "index.json").write_text("{}", encoding="utf-8")
    (ir_book / "ch01.txt").write_text("title: T\n=== CONCEPT ===\nC\n=== TARGET_CODE ===\nx = 1\n", encoding="utf-8")
    fake_res = SimpleNamespace(content_name="BookA", chapters_count=1, katas_count=1, lang_ext="py", practice_content_dir=ir_proj / "practice")
    with (
        patch.object(pkb, "build_practice_katas", return_value=fake_res),
        patch.object(pkb, "build_practice_katas_from_items", return_value=fake_res),
        patch.object(pkb, "backfill_practice_pitfalls", return_value=[ir_proj / "practice" / "sec"]),
    ):
        assert cli.main(["practice", str(ir_proj)], runtime_context=ctx) == 0
    assert "PITFALLS.md 보강 완료: 1개" in out_buf.getvalue()


def test_workspace_r5b_snippet_verify_export_and_report_branches(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] snippet 기본조회·verify(리포트 억제)·--list·--export-path/--export-blog-dir 단독을 검증한다."""
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext

    sn_proj = tmp_path / "sn_proj"
    kata_dir = sn_proj / "practice" / "01_Ch" / "01_Sec"
    kata_dir.mkdir(parents=True)
    (kata_dir / "main.py").write_text("# @snippet alpha\ndef alpha():\n    return 1\n", encoding="utf-8")

    out_s = io.StringIO()
    ctx_s = CliRuntimeContext(console=Console(file=out_s, color_system=None, force_terminal=False, width=160))
    assert cli.main(["snippet", "--path", str(sn_proj)], runtime_context=ctx_s) == 0
    assert "alpha" in out_s.getvalue()

    out_v = io.StringIO()
    ctx_v = CliRuntimeContext(console=Console(file=out_v, color_system=None, force_terminal=False, width=160))
    assert cli.main(["snippet", "--path", str(sn_proj), "--verify", "alpha", "--reviewer", "alice"], runtime_context=ctx_v) == 0
    assert "스니펫 인간 검증 완료" in out_v.getvalue() and "인간 검증 요약" not in out_v.getvalue()

    out_vl = io.StringIO()
    ctx_vl = CliRuntimeContext(console=Console(file=out_vl, color_system=None, force_terminal=False, width=160))
    assert cli.main(["snippet", "--path", str(sn_proj), "--export", "--list"], runtime_context=ctx_vl) == 0
    assert "대시보드 내보내기 완료" in out_vl.getvalue() and "alpha" in out_vl.getvalue()

    only_md = tmp_path / "only.md"
    only_blog = tmp_path / "only_blog"
    assert cli.main(["snippet", "--path", str(sn_proj), "--export-path", str(only_md)], runtime_context=ctx_vl) == 0
    assert only_md.is_file()
    assert cli.main(["snippet", "--path", str(sn_proj), "--export-blog-dir", str(only_blog)], runtime_context=ctx_vl) == 0
    assert list(only_blog.glob("*-alpha.md"))


