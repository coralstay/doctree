# ---
# title: test_vision_ocr
# description: Apple Vision OCR 빌더·텍스트 정제·검색·CLI(organize/ocr) 통합 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""`vision_ocr.py`, `pipeline/__init__.py`, `doctree organize` 및 `doctree ocr` 단위·CLI 테스트."""
from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import doctree.pipeline as pipeline_pkg
from doctree.doctree_cli import command_dispatcher as cli
from doctree.pipeline.vision_ocr import (
    DEFAULT_OCR_SCALE,
    OcrBookStatus,
    OcrRunOptions,
    OcrSearchOptions,
    build_ocr_binary,
    clean_ocr_text,
    export_ocr_markdown,
    format_ocr_status_report,
    get_ocr_status,
    is_running_header_or_footer,
    ocr_output_dir,
    resolve_book_pdf,
    resolve_ocr_text_path,
    resolve_page_files,
    run_vision_ocr,
    search_ocr_text,
    strip_code_line_numbers,
)
from doctree.runtime_env.boundary_errors import ClassificationError, SnapshotStorageError


def test_pipeline_lazy_exports() -> None:
    """`doctree.pipeline` 패키지의 지연 로더와 `__dir__` 동작을 검증한다."""
    assert pipeline_pkg.DEFAULT_OCR_SCALE == DEFAULT_OCR_SCALE
    assert callable(pipeline_pkg.run_vision_ocr)
    assert "run_vision_ocr" in dir(pipeline_pkg)
    with pytest.raises(AttributeError):
        _ = pipeline_pkg.nonexistent_symbol


def test_clean_ocr_text_headers_and_line_numbers() -> None:
    """DRM 워터마크 정제, 러닝 헤더/푸터 판별, 행 번호/콜아웃 제거를 검증한다."""
    raw = (
        "=== PAGE 1 ===\n"
        "KYOBO\n"
        "‘hello’\n\n\n\n"
        "“world” `py`\n"
        "2026.09.12\n"
    )
    assert clean_ocr_text(raw) == "'hello'\n\n\"world\" 'py'"

    assert is_running_header_or_footer("42", 0, 10) is True
    assert is_running_header_or_footer("PART 1 기초", 9, 10) is True
    assert is_running_header_or_footer("", 0, 10) is False
    assert is_running_header_or_footer("x" * 70, 0, 10) is False
    assert is_running_header_or_footer("42", 4, 10) is False
    assert is_running_header_or_footer("일반 본문 설명 줄입니다.", 0, 10) is False

    space_code = "01 import sys  ❶\n02 print(sys.version)  ❷\n\n03 x = 10\n"
    assert strip_code_line_numbers(space_code) == "import sys\nprint(sys.version)\n\nx = 10"

    kw_code = "1 from pathlib import Path\n2: p = Path('a')\n"
    assert strip_code_line_numbers(kw_code) == "from pathlib import Path\np = Path('a')"
    assert strip_code_line_numbers("print(1)") == "print(1)"


def test_resolve_ocr_paths_tiers_and_book_discovery(tmp_path: Path) -> None:
    """페이지 계층(`.md > .vlm.txt > .ocr.txt > .txt`), 격리 차단, 도서 탐색 분기를 검증한다."""
    ocr_dir = tmp_path / "ocr"
    ocr_dir.mkdir()
    assert resolve_page_files(tmp_path / "missing_ocr") == []

    # p1: .ocr.txt 우선, p2: .vlm.txt 우선, p3: failed.md 격리로 차단, p4: failed 후 .md 복원, p5: 0바이트 무시
    (ocr_dir / "page_0001.txt").write_text("legacy1", encoding="utf-8")
    (ocr_dir / "page_0001.ocr.txt").write_text("ocr1", encoding="utf-8")
    (ocr_dir / "page_0002.ocr.txt").write_text("ocr2", encoding="utf-8")
    (ocr_dir / "page_0002.vlm.txt").write_text("vlm2", encoding="utf-8")
    (ocr_dir / "page_0003.vlm.txt").write_text("blocked3", encoding="utf-8")
    (ocr_dir / "page_0003.failed.md").write_text("fail", encoding="utf-8")
    (ocr_dir / "page_0004.vlm.failed.txt").write_text("fail", encoding="utf-8")
    (ocr_dir / "page_0004.md").write_text("md4", encoding="utf-8")
    (ocr_dir / "page_0005.ocr.txt").write_text("", encoding="utf-8")
    (ocr_dir / "notes.tmp").write_text("ignored", encoding="utf-8")

    assert resolve_ocr_text_path(ocr_dir, 1) == ocr_dir / "page_0001.ocr.txt"
    (ocr_dir / "page_0001.ocr.txt").write_text("", encoding="utf-8")
    assert resolve_ocr_text_path(ocr_dir, 1) == ocr_dir / "page_0001.txt"
    assert resolve_ocr_text_path(ocr_dir, 99) is None

    (ocr_dir / "page_0001.ocr.txt").write_text("ocr1", encoding="utf-8")
    resolved = resolve_page_files(ocr_dir)
    assert [(pno, path.name) for pno, path in resolved] == [
        (1, "page_0001.ocr.txt"),
        (2, "page_0002.vlm.txt"),
        (4, "page_0004.md"),
    ]

    # contents/ 도서 탐색
    proj = tmp_path / "proj"
    with pytest.raises(ClassificationError, match="contents/"):
        get_ocr_status(proj)

    contents = proj / "contents"
    (contents / "BookExact").mkdir(parents=True)
    (contents / "BookExact" / "BookExact.pdf").write_bytes(b"%PDF")
    (contents / "FlatBook.pdf").write_bytes(b"%PDF")
    (contents / "EmptyDir").mkdir()
    (contents / "spring" / "01_toby").mkdir(parents=True)
    (contents / "spring" / "01_toby" / "toby.pdf").write_bytes(b"%PDF")
    (contents / "sample").mkdir()
    (contents / "sample" / "skip.pdf").write_bytes(b"%PDF")
    (contents / ".ocr").mkdir()
    (contents / ".ocr" / "skip.pdf").write_bytes(b"%PDF")

    assert resolve_book_pdf(contents, "contents/BookExact") == (
        "BookExact",
        contents / "BookExact" / "BookExact.pdf",
    )
    assert resolve_book_pdf(contents, "FlatBook") == ("FlatBook", contents / "FlatBook.pdf")
    assert resolve_book_pdf(contents, "toby") == (
        "spring/01_toby",
        contents / "spring" / "01_toby" / "toby.pdf",
    )
    with pytest.raises(ClassificationError):
        resolve_book_pdf(contents, "   ")
    with pytest.raises(ClassificationError):
        resolve_book_pdf(contents, "EmptyDir")


def test_build_and_run_vision_ocr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """ocr_pdf.swift 컴파일·캐시 재사용·실행 옵션 전달·오류 전파를 검증한다."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    missing_src = tmp_path / "missing.swift"
    with pytest.raises(SnapshotStorageError, match="OCR Swift 소스"):
        build_ocr_binary(tmp_path / "cache", swift_source=missing_src)

    swift_src = tmp_path / "ocr_pdf.swift"
    swift_src.write_text("// swift", encoding="utf-8")
    cache_dir = tmp_path / "cache"

    with (
        patch("doctree.pipeline.vision_ocr.shutil.which", return_value=None),
        pytest.raises(SnapshotStorageError, match="swiftc"),
    ):
        build_ocr_binary(cache_dir, swift_source=swift_src)

    fail_proc = MagicMock(returncode=1, stderr="compile err")
    with (
        patch("doctree.pipeline.vision_ocr.shutil.which", return_value="/usr/bin/swiftc"),
        patch("doctree.pipeline.vision_ocr.subprocess.run", return_value=fail_proc),
        pytest.raises(SnapshotStorageError, match="빌드 실패"),
    ):
        build_ocr_binary(cache_dir, swift_source=swift_src)

    def _fake_compile(cmd: list[str], **_kwargs: object) -> MagicMock:
        Path(cmd[-1]).write_bytes(b"bin")
        return MagicMock(returncode=0, stderr="")

    with (
        patch("doctree.pipeline.vision_ocr.shutil.which", return_value="/usr/bin/swiftc"),
        patch("doctree.pipeline.vision_ocr.subprocess.run", side_effect=_fake_compile) as run_mock,
    ):
        bin_path = build_ocr_binary(swift_source=swift_src)
        assert bin_path.is_file()
        assert run_mock.call_count == 1
        # 캐시 재사용 시 swiftc 재호출 없음
        os.utime(bin_path, (bin_path.stat().st_atime, swift_src.stat().st_mtime + 5))
        assert build_ocr_binary(swift_source=swift_src) == bin_path
        assert run_mock.call_count == 1

    # run_vision_ocr 테스트
    proj = tmp_path / "proj"
    book_dir = proj / "contents" / "BookA"
    book_dir.mkdir(parents=True)
    pdf_path = book_dir / "BookA.pdf"
    pdf_path.write_bytes(b"%PDF")

    opts = OcrRunOptions(start=1, end=3, mode="both", force=True, scale=3.0, workers=2)
    with patch("doctree.pipeline.vision_ocr.subprocess.run", return_value=MagicMock(returncode=0)) as run_mock:
        res = run_vision_ocr(proj, "BookA", options=opts, binary_path=bin_path)
        assert res.returncode == 0
        invoked = run_mock.call_args[0][0]
        assert "--start" in invoked and "--end" in invoked and "--force" in invoked
        assert "--scale" in invoked and "--workers" in invoked

    # 기본 옵션 및 non-zero exit
    with (
        patch("doctree.pipeline.vision_ocr.build_ocr_binary", return_value=bin_path),
        patch("doctree.pipeline.vision_ocr.subprocess.run", return_value=MagicMock(returncode=2)),
        pytest.raises(SnapshotStorageError, match="exit 2"),
    ):
        run_vision_ocr(proj, "BookA")


def test_status_search_export_and_cli_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """status/search/export 함수와 `doctree organize` / `doctree ocr` CLI 명령을 종단간 검증한다."""
    ws = tmp_path / "ws"
    proj = ws / "handcrafted-python"
    contents = proj / "contents"
    contents.mkdir(parents=True)

    assert format_ocr_status_report("handcrafted-python", []) == "📄 handcrafted-python: 대상 PDF가 없습니다.\n"
    assert OcrBookStatus("x", Path("x.pdf"), Path("ocr"), 0, 0, 0, 0, 0, False).percentage == 0

    (contents / "BookOne.pdf").write_bytes(b"%PDF")
    assert cli.main(["organize", "handcrafted-python", "--workspace-dir", str(ws)]) == 0
    assert "옮길 PDF 1개" in capsys.readouterr().out

    cache_file = tmp_path / "local_cache.json"
    assert (
        cli.main(["organize", "handcrafted-python", "--apply", "--workspace-dir", str(ws), "--cache-file", str(cache_file)])
        == 0
    )
    assert "이동 완료 1개" in capsys.readouterr().out
    pdf_path = contents / "BookOne" / "BookOne.pdf"
    assert pdf_path.is_file()

    # 아직 OCR 산출물이 없을 때 status / search / export 확인
    assert "0/0p (0%)" in format_ocr_status_report("p", get_ocr_status(proj))
    with pytest.raises(ClassificationError, match="OCR 결과가 없습니다"):
        search_ocr_text(proj, "BookOne", "hello")

    ocr_dir = ocr_output_dir(contents, "BookOne", pdf_path)
    ocr_dir.mkdir(parents=True)
    with pytest.raises(ClassificationError, match="추출된 페이지가 없습니다"):
        export_ocr_markdown(proj, "BookOne")

    # toc.json 없음(TOC-) + 실제 데이터 채우기 + broken toc.json 폴백
    (ocr_dir / "page_0001.ocr.txt").write_text("BTree root\nline2", encoding="utf-8")
    (ocr_dir / "page_0002.vlm.txt").write_text("BTree leaf", encoding="utf-8")
    (ocr_dir / "page_0003.md").write_text("# Chap 3\n\nBTree depth", encoding="utf-8")
    assert "TOC-" in format_ocr_status_report("p", get_ocr_status(proj))
    assert "## 목차" not in export_ocr_markdown(proj, "BookOne").read_text(encoding="utf-8")

    (ocr_dir / "toc.json").write_text("{broken", encoding="utf-8")
    assert export_ocr_markdown(proj, "BookOne").read_text(encoding="utf-8").count("## Page ") == 3
    (ocr_dir / "toc.json").write_text(json.dumps([{"title": "Intro", "page": 1, "level": 1}]), encoding="utf-8")
    assert "TOC✓" in format_ocr_status_report("p", get_ocr_status(proj))
    custom_md = tmp_path / "custom.md"
    assert export_ocr_markdown(proj, "BookOne", output_file=custom_md) == custom_md
    assert "- [Intro](#page-1) (p. 1)" in custom_md.read_text(encoding="utf-8")

    # search options & max_results early return
    single_hit = search_ocr_text(proj, "BookOne", "btree", options=OcrSearchOptions(max_results=1))
    assert len(single_hit) == 1
    assert "BTree root" in single_hit[0].context_lines
    assert len(search_ocr_text(proj, "BookOne", "BTree", options=OcrSearchOptions(case_sensitive=True))) == 3
    assert get_ocr_status(proj, book_query="MissingBook") == []


def test_cli_organize_and_ocr_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`doctree organize` / `doctree ocr` CLI 명령을 종단간 검증한다."""
    ws = tmp_path / "ws"
    proj = ws / "handcrafted-python"
    contents = proj / "contents"
    contents.mkdir(parents=True)
    (contents / "BookOne.pdf").write_bytes(b"%PDF")
    assert cli.main(["organize", "handcrafted-python", "--apply", "--workspace-dir", str(ws), "--cache-file", str(tmp_path / "c.json")]) == 0
    capsys.readouterr()

    ocr_dir = ocr_output_dir(contents, "BookOne", contents / "BookOne" / "BookOne.pdf")
    ocr_dir.mkdir(parents=True)
    (ocr_dir / "page_0001.ocr.txt").write_text("BTree root\nline2", encoding="utf-8")
    (ocr_dir / "page_0002.vlm.txt").write_text("BTree leaf", encoding="utf-8")
    (ocr_dir / "page_0003.md").write_text("# Chap 3\n\nBTree depth", encoding="utf-8")

    # CLI `doctree ocr` subcommands
    assert cli.main(["ocr", "handcrafted-python", "--status", "--workspace-dir", str(ws)]) == 0
    assert "BookOne: 3/3p (100%)" in capsys.readouterr().out

    assert cli.main(["ocr", "handcrafted-python", "--workspace-dir", str(ws)]) == 1
    assert "대상 도서 검색어" in capsys.readouterr().out

    assert cli.main(["ocr", "handcrafted-python", "BookOne", "--search", "BTree", "--workspace-dir", str(ws)]) == 0
    assert "검색 'BTree' 일치 3건" in capsys.readouterr().out

    assert cli.main(["ocr", "handcrafted-python", "BookOne", "--export-md", "--workspace-dir", str(ws)]) == 0
    assert "전체 마크다운 내보내기 완료" in capsys.readouterr().out

    with patch("doctree.doctree_cli.command_dispatcher.run_vision_ocr") as mock_run:
        mock_run.return_value = MagicMock(book_rel="BookOne", ocr_dir=ocr_dir, returncode=0)
        assert cli.main(["ocr", "handcrafted-python", "BookOne", "--workspace-dir", str(ws)]) == 0
        assert "✅ OCR 완료" in capsys.readouterr().out
