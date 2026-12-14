# ---
# title: test_pipeline_cli_handlers
# description: pipeline_cli_handlers(ocr·vlm·validate·migrate·parse) 단위·경계 오류 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] command_dispatcher.py에서 분리된 파이프라인 서브핸들러 5종과 IR 탐색·검증 헬퍼의
#   정상 흐름·경계 오류 stderr 분리·@boundary_guarded 일관성을 독립 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 모듈 단위 검증, 『리팩터링 2판』 Extract Module 검증.
# [동작] 입력: 격리 프로젝트 IR·레거시 .py 모듈·파서 인자 → 처리: validate/migrate/ocr/parse/vlm 호출
#   → 출력: 종료 코드·stdout/stderr 출력 단언.
# [확인] pytest tests/doctree_cli/test_pipeline_cli_handlers.py 통과.
# [한계] 실제 Apple Vision OCR/Gemini VLM 외부 백엔드 호출은 모킹으로 대체한다.
"""`pipeline_cli_handlers.py` 파이프라인 서브커맨드 핸들러 및 IR 검증 헬퍼 테스트."""
from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.doctree_cli.pipeline_cli_handlers import (
    cmd_migrate,
    cmd_ocr,
    cmd_parse,
    cmd_validate,
    cmd_vlm,
    discover_ir_book_dirs,
    validate_project_ir_dirs,
)


def test_discover_and_validate_ir_dirs_and_cli_migrate_validate(tmp_path: Path) -> None:
    """discover_ir_book_dirs, validate_project_ir_dirs 및 migrate/validate CLI 왕복을 검증한다."""
    ws = tmp_path / "ws"
    proj = ws / "handcrafted-python"
    book_dir = proj / "content_data" / "AlgoBook"
    book_dir.mkdir(parents=True)
    (book_dir / "chap01.py").write_text(
        'ITEMS = [{"title": "이진 탐색", "concept": "O(log n)", "target_code": "def f(x):\\n    return x\\n"}]\n',
        encoding="utf-8",
    )

    assert discover_ir_book_dirs(proj) == [book_dir]
    assert discover_ir_book_dirs(tmp_path / "missing") == []
    book_count, total_items, errors = validate_project_ir_dirs(proj, None, "python")
    assert (book_count, total_items, errors) == (1, 1, [])

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        patch.object(cli, "console", Console(file=out_buf, color_system=None, force_terminal=False, width=140)),
        patch.object(cli, "error_console", Console(file=err_buf, color_system=None, force_terminal=False, width=140)),
    ):
        rc_mig = cli.main(["migrate", str(book_dir)])
        assert rc_mig == 0
        assert (book_dir / "chap01.txt").is_file()
        assert "IR 마이그레이션 완료" in out_buf.getvalue()

        rc_val = cli.main(["validate", "handcrafted-python", "--workspace-dir", str(ws)])
        assert rc_val == 0
        assert "IR 스키마/구문 검증 통과" in out_buf.getvalue()

        # 존재하지 않는 도서 필터 시 stderr로 경계 오류 출력
        rc_empty = cli.main(["validate", "handcrafted-python", "NoSuchBook", "--workspace-dir", str(ws)])
        assert rc_empty == 1
        assert "❌" in err_buf.getvalue()


def test_all_pipeline_handlers_are_boundary_guarded() -> None:
    """모든 파이프라인 CLI 핸들러가 @boundary_guarded로 일관 보호되는지 확인한다."""
    for handler in (cmd_ocr, cmd_vlm, cmd_validate, cmd_migrate, cmd_parse):
        assert getattr(handler, "is_boundary_guarded", False) is True


def test_cmd_ocr_status_search_export_run_and_missing_book(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] cmd_ocr의 --status/미지정 book 거부/--search/--export-md/기본 실행 분기를 검증한다."""
    from types import SimpleNamespace

    from doctree.doctree_cli.cli_runtime import CliRuntimeContext
    from doctree.pipeline import vision_ocr

    ws = tmp_path / "ws"
    proj = ws / "demo-track"
    proj.mkdir(parents=True)
    out_buf, err_buf = io.StringIO(), io.StringIO()
    captured_ocr: list[tuple[Path, str, object]] = []

    def _stub_run_ocr(project_dir: Path, book: str, *, options: object) -> SimpleNamespace:
        captured_ocr.append((project_dir, book, options))
        return SimpleNamespace(book_rel="Algo", ocr_dir=project_dir / ".ocr" / "Algo")

    ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=140),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=140),
        overrides={"run_vision_ocr": _stub_run_ocr},
    )
    with (
        patch.object(vision_ocr, "get_ocr_status", return_value=[]),
        patch.object(vision_ocr, "format_ocr_status_report", return_value="STATUS_OK\n"),
    ):
        assert cli.main(["ocr", "demo-track", "--status", "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    assert "STATUS_OK" in out_buf.getvalue()

    assert cli.main(["ocr", "demo-track", "--workspace-dir", str(ws)], runtime_context=ctx) == 1
    assert "대상 도서 검색어" in err_buf.getvalue()

    fake_hits = [SimpleNamespace(page=3, line=5, matched_text="BTree node")]
    with patch.object(vision_ocr, "search_ocr_text", return_value=fake_hits):
        assert cli.main(["ocr", "demo-track", "Algo", "--search", "BTree", "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    assert "p.3:5 | BTree node" in out_buf.getvalue()

    export_out = tmp_path / "out.md"
    with patch.object(vision_ocr, "export_ocr_markdown", return_value=export_out):
        rc_exp = cli.main(
            ["ocr", "demo-track", "Algo", "--export-md", "--output", str(export_out), "--workspace-dir", str(ws)],
            runtime_context=ctx,
        )
        assert rc_exp == 0
    assert str(export_out) in out_buf.getvalue()

    rc_run = cli.main(
        ["ocr", "demo-track", "Algo", "--start", "2", "--end", "4", "--mode", "both", "--force", "--scale", "3.0", "--workers", "2", "--workspace-dir", str(ws)],
        runtime_context=ctx,
    )
    assert rc_run == 0 and len(captured_ocr) == 1
    opts = captured_ocr[0][2]
    assert (opts.start, opts.end, opts.mode, opts.force, opts.scale, opts.workers) == (2, 4, "both", True, 3.0, 2)


def test_cmd_vlm_strict_lang_fallback_and_cmd_validate_error_truncation(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] cmd_vlm의 언어 폴백·옵션 반전·--strict 종료코드 및 cmd_validate 20건 오류 절삭을 검증한다."""
    from types import SimpleNamespace

    from doctree.doctree_cli import pipeline_cli_handlers as pch
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext

    ws = tmp_path / "ws"
    proj_cpp = ws / "cpp-track"
    proj_cpp.mkdir(parents=True)
    (proj_cpp / ".doctree-track.yaml").write_text("schema_version: 1\ntrack: cpp\ntarget_lang: cpp\n", encoding="utf-8")
    proj_plain = ws / "plain-track"
    proj_plain.mkdir(parents=True)

    captured_vlm: list[tuple[object, bool]] = []
    failed_pages_state: list[int] = [1]

    def _stub_vlm(_proj: Path, _book: str, *, options: object, force: bool) -> SimpleNamespace:
        captured_vlm.append((options, force))
        return SimpleNamespace(book_rel="B", processed_pages=[1], passed_pages=[], failed_pages=list(failed_pages_state), skipped_pages=[])

    out_buf = io.StringIO()
    ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=140),
        overrides={"run_two_stage_book": _stub_vlm},
    )
    assert cli.main(["vlm", "cpp-track", "B", "--no-self-correct", "--no-escalation", "--force", "--strict", "--workspace-dir", str(ws)], runtime_context=ctx) == 1
    opts_cpp, force_cpp = captured_vlm[-1]
    assert (opts_cpp.target_lang, opts_cpp.allow_self_correct, opts_cpp.allow_escalation, force_cpp) == ("cpp", False, False, True)
    assert cli.main(["vlm", "plain-track", "B", "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    assert captured_vlm[-1][0].target_lang == "python"
    failed_pages_state.clear()
    assert cli.main(["vlm", "plain-track", "B", "--lang", "SQL", "--strict", "--workspace-dir", str(ws)], runtime_context=ctx) == 0
    assert captured_vlm[-1][0].target_lang == "sql"

    # cmd_validate 오류 25건 시 상위 20건만 출력하고 종료 1 반환
    many_errors = [f"err-{idx}" for idx in range(25)]
    out_val = io.StringIO()
    ctx_val = CliRuntimeContext(console=Console(file=out_val, color_system=None, force_terminal=False, width=140))
    with patch.object(pch, "validate_project_ir_dirs", return_value=(1, 25, many_errors)):
        assert cli.main(["validate", "plain-track", "--workspace-dir", str(ws)], runtime_context=ctx_val) == 1
    rendered_val = out_val.getvalue()
    assert rendered_val.count("❌ err-") == 20
    assert "err-20" not in rendered_val and "총 검증 오류 25건" in rendered_val


def test_cmd_parse_book_and_legacy_pdf_modes_and_subparser_defaults(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] cmd_parse --book/PDF 양 경로·기본값(--start 1/--end 0)·토픽 파서 등록을 검증한다."""
    from types import SimpleNamespace

    from doctree.doctree_cli.cli_runtime import CliRuntimeContext
    from doctree.pipeline import book_structurer

    parser = cli.build_parser()
    parsed_defaults = parser.parse_args(["parse", str(tmp_path)])
    assert (parsed_defaults.start, parsed_defaults.end) == (1, 0)
    help_ns = parser.parse_args(["help", "ocr"])
    for key in (("ocr",), ("parse",), ("vlm",), ("validate",), ("migrate",)):
        assert help_ns.topic_parsers[key] is not None

    out_buf, err_buf = io.StringIO(), io.StringIO()
    pdf_calls: list[tuple[Path, bool]] = []
    warn_count_box = [1]

    def _stub_parse_pdf(pdf_path: Path, *, output_dir: Path | None, verify: bool, dot_bin: str) -> SimpleNamespace:
        del output_dir, dot_bin
        pdf_calls.append((pdf_path, verify))
        return SimpleNamespace(
            content_name=pdf_path.stem,
            total_pages=2,
            passed_pages=1,
            warned_pages=warn_count_box[0],
            index_json_path=tmp_path / "index.json",
        )

    ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=140),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=140),
        overrides={"parse_pdf_to_content_data": _stub_parse_pdf},
    )
    book_res_fail = SimpleNamespace(
        book_rel="B", files_written=1, total_items=2, output_dir=tmp_path,
        inclusion=SimpleNamespace(token_recall=0.5, passed=False),
    )
    with patch.object(book_structurer, "build_book_content_data", return_value=book_res_fail):
        assert cli.main(["parse", str(tmp_path), "--book", "B", "--strict"], runtime_context=ctx) == 1
        assert cli.main(["parse", str(tmp_path), "--book", "B"], runtime_context=ctx) == 0

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert cli.main(["parse", str(empty_dir)], runtime_context=ctx) == 1
    assert "파싱할 PDF" in err_buf.getvalue()

    proj = tmp_path / "proj"
    (proj / "contents").mkdir(parents=True)
    pdf1 = proj / "contents" / "a.pdf"
    pdf1.write_bytes(b"%PDF-1.7\n%%EOF\n")
    assert cli.main(["parse", str(pdf1), "--strict"], runtime_context=ctx) == 1
    assert pdf_calls[-1] == (pdf1, True)
    warn_count_box[0] = 0
    assert cli.main(["parse", str(proj)], runtime_context=ctx) == 0
    assert pdf_calls[-1] == (pdf1, False)

