# ---
# title: test_vision_ocr
# description: Apple Vision OCR 빌더·텍스트 정제·검색·CLI(organize/ocr) 통합 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-14'
# ---
# [왜] Apple Vision OCR 헬퍼의 원자적 컴파일, 텍스트 정제(러닝헤더·2줄 번호코드 경계), OcrBookStatus 격리/카운트,
#   1-based 검색 문맥 윈도우, TOC 비정상 JSON 폴백 및 CLI 오류 stderr 출력 계약을 100% 분기·변이 강건하게 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC/IEEE 29119-4 Clause 5.2.3, ISTQB CTFL v4.0.1 §4.3,
#   Papadakis et al. (2019, arXiv:1808.05969), POSIX.1-2024 stderr 규약.
# [동작] 모킹된 swiftc/OCR 실행, 경계값 테스트, 상태 집계·검색·TOC 내보내기 및 organize/ocr 서브커맨드를 단언한다.
# [확인] pytest tests/pipeline/test_vision_ocr.py --cov=doctree.pipeline.vision_ocr --cov-branch 100% 및 mut-audit >= 85% 통과.
# [한계] 실제 macOS Vision Framework GPU 추론은 모킹으로 대체한다.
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
    assert is_running_header_or_footer("42", 1, 10) is True
    assert is_running_header_or_footer("42", 2, 10) is False
    assert is_running_header_or_footer("42", 7, 10) is False
    assert is_running_header_or_footer("42", 8, 10) is True
    assert is_running_header_or_footer("PART 1 기초", 9, 10) is True
    assert is_running_header_or_footer("", 0, 10) is False
    assert is_running_header_or_footer("PART 1 " + ("a" * 58), 0, 10) is True
    assert is_running_header_or_footer("PART 1 " + ("a" * 59), 0, 10) is False
    assert is_running_header_or_footer("일반 본문 설명 줄입니다.", 0, 10) is False

    space_code = "01 import sys  ❶\n02 print(sys.version)  ❷\n\n03 x = 10\n"
    assert strip_code_line_numbers(space_code) == "import sys\nprint(sys.version)\n\nx = 10"
    assert strip_code_line_numbers("1 alpha = 1\n2 beta = 2") == "alpha = 1\nbeta = 2"
    assert strip_code_line_numbers("1 alpha = 1") == "1 alpha = 1"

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
        assert (bin_path.parent / "ocr_pdf.sha256").is_file()
        assert run_mock.call_count == 1
        # 동일 해시 캐시 재사용 시 swiftc 재호출 없음
        assert build_ocr_binary(swift_source=swift_src) == bin_path
        assert run_mock.call_count == 1
        # 소스 내용이 바뀌면 mtime이 과거로 되돌아가도 SHA-256 불일치로 재빌드됨
        swift_src.write_text("// swift v2", encoding="utf-8")
        os.utime(swift_src, (bin_path.stat().st_atime, bin_path.stat().st_mtime - 60))
        assert build_ocr_binary(swift_source=swift_src) == bin_path
        assert run_mock.call_count == 2
        # 레거시 캐시(.sha256 누락)도 안전하게 재빌드됨
        (bin_path.parent / "ocr_pdf.sha256").unlink()
        assert build_ocr_binary(swift_source=swift_src) == bin_path
        assert run_mock.call_count == 3

    # ocr_pdf.swift 엄격한 약한 순서(Strict Weak Ordering) 회귀 방지
    bundled_swift = (Path(__file__).resolve().parents[2] / "src/doctree/pipeline/ocr_pdf.swift").read_text("utf-8")
    assert "abs(a.y - b.y) > 0.0075 ? a.y > b.y : a.x < b.x" not in bundled_swift
    assert "groupLinesIntoRows(rawLines).map" in bundled_swift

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


def _assert_toc_export_and_search(tmp_path: Path, proj: Path, ocr_dir: Path) -> None:
    (ocr_dir / "toc.json").write_text("{broken", encoding="utf-8")
    assert export_ocr_markdown(proj, "BookOne").read_text(encoding="utf-8").count("## Page ") == 3
    (ocr_dir / "toc.json").write_text('{"not": "list"}', encoding="utf-8")
    assert "## 목차" not in export_ocr_markdown(proj, "BookOne").read_text(encoding="utf-8")
    toc_entries = ["bad_item", {"title": "NoPage"}, {"title": "Intro", "page": 1}, {"title": "Sub", "page": 2, "level": 2}]
    (ocr_dir / "toc.json").write_text(json.dumps(toc_entries), encoding="utf-8")
    assert "TOC✓" in format_ocr_status_report("p", get_ocr_status(proj))
    custom_md = tmp_path / "custom.md"
    assert export_ocr_markdown(proj, "BookOne", output_file=custom_md) == custom_md
    custom_md_text = custom_md.read_text(encoding="utf-8")
    assert "\n- [Intro](#page-1) (p. 1)\n" in custom_md_text
    assert "\n  - [Sub](#page-2) (p. 2)\n" in custom_md_text
    assert "NoPage" not in custom_md_text

    # search options: 1-based line_number(:455), 정확한 context_lines 윈도우(:459), max_results 조기 종료
    single_hit = search_ocr_text(proj, "BookOne", "btree", options=OcrSearchOptions(context=1, max_results=1))
    assert len(single_hit) == 1
    assert single_hit[0].page == 1 and single_hit[0].line == 3
    assert single_hit[0].context_lines == ("L2", "BTree root", "L4")
    assert len(search_ocr_text(proj, "BookOne", "BTree", options=OcrSearchOptions(case_sensitive=True))) == 3
    assert get_ocr_status(proj, book_query="MissingBook") == []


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

    # 아직 OCR 산출물이 없을 때 status 필드(verified/quarantined/has_toc 모두 0/False) / search / export 확인
    missing_statuses = get_ocr_status(proj)
    assert len(missing_statuses) == 1
    assert (
        missing_statuses[0].verified_vlm_pages,
        missing_statuses[0].verified_md_pages,
        missing_statuses[0].quarantined_pages,
        missing_statuses[0].has_toc,
    ) == (0, 0, 0, False)
    assert "0/0p (0%)" in format_ocr_status_report("p", missing_statuses)
    with pytest.raises(ClassificationError, match="OCR 결과가 없습니다"):
        search_ocr_text(proj, "BookOne", "hello")

    ocr_dir = ocr_output_dir(contents, "BookOne", pdf_path)
    ocr_dir.mkdir(parents=True)
    with pytest.raises(ClassificationError, match="추출된 페이지가 없습니다"):
        export_ocr_markdown(proj, "BookOne")

    # toc.json 없음(TOC-) + 실제 데이터 채우기(격리 .failed.md / .vlm.failed.txt 포함) + broken/non-list/partial toc.json 폴백
    (ocr_dir / "page_0001.ocr.txt").write_text("L1\nL2\nBTree root\nL4\nL5", encoding="utf-8")
    (ocr_dir / "page_0002.vlm.txt").write_text("BTree leaf", encoding="utf-8")
    (ocr_dir / "page_0003.md").write_text("# Chap 3\n\nBTree depth", encoding="utf-8")
    (ocr_dir / "page_0004.failed.md").write_text("bad md", encoding="utf-8")
    (ocr_dir / "page_0005.vlm.failed.txt").write_text("bad vlm", encoding="utf-8")
    (ocr_dir / "page_0006.md").write_text("", encoding="utf-8")
    full_status = get_ocr_status(proj)[0]
    assert (full_status.verified_vlm_pages, full_status.verified_md_pages, full_status.quarantined_pages) == (1, 1, 2)
    assert "TOC-" in format_ocr_status_report("p", [full_status])
    assert "## 목차" not in export_ocr_markdown(proj, "BookOne").read_text(encoding="utf-8")
    _assert_toc_export_and_search(tmp_path, proj, ocr_dir)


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
    assert "대상 도서 검색어" in capsys.readouterr().err

    assert cli.main(["ocr", "handcrafted-python", "BookOne", "--search", "BTree", "--workspace-dir", str(ws)]) == 0
    assert "검색 'BTree' 일치 3건" in capsys.readouterr().out

    assert cli.main(["ocr", "handcrafted-python", "BookOne", "--export-md", "--workspace-dir", str(ws)]) == 0
    assert "전체 마크다운 내보내기 완료" in capsys.readouterr().out

    with patch("doctree.doctree_cli.command_dispatcher.run_vision_ocr") as mock_run:
        mock_run.return_value = MagicMock(book_rel="BookOne", ocr_dir=ocr_dir, returncode=0)
        assert cli.main(["ocr", "handcrafted-python", "BookOne", "--workspace-dir", str(ws)]) == 0
        assert "✅ OCR 완료" in capsys.readouterr().out


def test_default_ocr_cache_dir_honors_xdg_cache_home_and_ocr_swift_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[XDG Base Directory + ocr_pdf.swift 품질 회귀] XDG_CACHE_HOME 절대 경로 반영·상대 경로 무시 및 ocr_pdf.swift 헤더/옵션을 검증한다."""
    from doctree.pipeline.vision_ocr import OCR_SWIFT_FILENAME, default_ocr_cache_dir

    custom_cache = tmp_path / "custom_xdg_cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(custom_cache))
    assert default_ocr_cache_dir() == custom_cache / "doctree"

    monkeypatch.setenv("XDG_CACHE_HOME", "relative/cache/path")
    assert default_ocr_cache_dir() == Path.home() / ".cache" / "doctree"

    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    assert default_ocr_cache_dir() == Path.home() / ".cache" / "doctree"

    swift_path = Path(__file__).resolve().parents[2] / "src" / "doctree" / "pipeline" / OCR_SWIFT_FILENAME
    swift_src = swift_path.read_text(encoding="utf-8")
    assert "// [왜]" in swift_src and "// [동작]" in swift_src and "// [확인]" in swift_src and "// [한계]" in swift_src
    assert "--version" in swift_src and "--help" in swift_src and "options: .atomic" in swift_src
    # Round 3 회귀: --mode both 명시 분기 + Vision OCR 오류 전파(try? 무음 삼킴 금지) + 표준 하단 노트 키
    assert 'case "both":' in swift_src
    assert "[NATIVE PDF TEXT]" in swift_src and "[APPLE VISION OCR]" in swift_src
    assert "try? handler.perform" not in swift_src
    assert "try handler.perform([request])" in swift_src and "callbackError" in swift_src
    notes_tail = swift_src.split("======== 노트 ========", 1)[1]
    assert "//   참고:" not in notes_tail and "//   관련:" in notes_tail


def test_r5_resolve_book_pdf_traversal_symlinks_and_watermark_redos(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] resolve_book_pdf CWE-22/59 탈출 차단 및 WATERMARK_RE 선형 시간(ReDoS 방지)을 검증한다."""
    import time

    from doctree.pipeline.vision_ocr import WATERMARK_RE

    victim = tmp_path / "victim_dir"
    (victim / ".ocr" / "victim_dir").mkdir(parents=True)
    (victim / "victim_dir.pdf").write_bytes(b"%PDF-1.7\n%%EOF\n")
    (victim / ".ocr" / "victim_dir" / "page_0001.ocr.txt").write_text("SECRET_VICTIM", encoding="utf-8")

    proj = tmp_path / "sub" / "proj"
    contents = proj / "contents"
    contents.mkdir(parents=True)

    for bad_query in ("../../victim_dir", "/etc/passwd", "a\\b", "bad\x00name"):
        with pytest.raises(ClassificationError):
            resolve_book_pdf(contents, bad_query)

    with pytest.raises(ClassificationError):
        export_ocr_markdown(proj, "../../victim_dir")

    (contents / "LinkBook").symlink_to(victim)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        resolve_book_pdf(contents, "LinkBook")
    (contents / "LinkBook").unlink()

    (contents / "LinkFlat.pdf").symlink_to(victim / "victim_dir.pdf")
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        resolve_book_pdf(contents, "LinkFlat")
    with pytest.raises(ClassificationError):
        resolve_book_pdf(contents, "LinkFlatQuery")
    (contents / "LinkFlat.pdf").unlink()

    link_contents = tmp_path / "sym_contents"
    link_contents.symlink_to(contents)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        resolve_book_pdf(link_contents, "BookA")

    real_book = contents / "RealBook"
    real_book.mkdir()
    real_pdf = real_book / "RealBook.pdf"
    real_pdf.write_bytes(b"%PDF-1.7\n%%EOF\n")
    (real_book / ".ocr").symlink_to(victim)
    with pytest.raises(ClassificationError, match="허용 루트를 벗어납니다"):
        ocr_output_dir(contents, "RealBook", real_pdf)

    start_time = time.perf_counter()
    for adversarial_input in ("*:)" * 5000 + "X", "*:)(" * 5000 + "X", " " * 30000 + "X"):
        assert WATERMARK_RE.search(adversarial_input) is None
    assert (time.perf_counter() - start_time) < 0.5


