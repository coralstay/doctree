# ---
# title: test_book_structurer
# description: Stage 3 다언어 문서 구조 파서(.md/.vlm.txt -> 섹션형 .txt IR 및 포함관계 감사) 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] Stage 3 문서 구조 파서(book_structurer)의 장·절 분할, 제목 추출, 교차 페이지 스티칭, 인라인 수식 필터,
#   포함관계 감사(코드·표·도해 누락 탐지) 및 부분 --force 데이터 보존 가드를 변이 강건하게 검증한다.
#   참고: Papadakis et al. (2019, arXiv:1808.05969), ISTQB CTFL v4.0.1 §4.3, ISO/IEC/IEEE 29119-4 Clause 5.2.3,
#   『유닛 테스팅 단위 테스트』 Ch.4.
# [동작] 합성 페이지 텍스트 및 임시 프로젝트 픽스처로 parse_pages_into_units·verify_content_inclusion·build_book_content_data의
#   정확한 단락 병합·분할, 제목, 수식 목록, 코드 누락 탐지 및 부분 재생성 보존을 단언한다.
# [확인] pytest tests/pipeline/test_book_structurer.py --cov=doctree.pipeline.book_structurer --cov-branch 100% 및 mut-audit >= 85% 통과.
# [한계] 실제 VLM 호출 없이 사전 생성된 전사 텍스트(.md/.ocr.txt) 입력만 검증한다.
"""`book_structurer.py` 100% 분기 커버리지 단위·통합 테스트."""
from __future__ import annotations

from pathlib import Path

import pytest

from doctree.doctree_cli import command_dispatcher as cli
from doctree.pipeline.book_structurer import (
    ParagraphUnit,
    build_book_content_data,
    format_unit_as_item,
    parse_pages_into_units,
    slug_from_title,
    verify_content_inclusion,
)
from doctree.pipeline.section_ir import load_book_items
from doctree.runtime_env.boundary_errors import ClassificationError


def test_parse_pages_into_units_headings_stitched_and_elements() -> None:
    """챕터·절·문단 분할, 코드·수식·표·도해 추출, 미닫힘 버퍼 및 교차 페이지 스티칭을 정확 단언한다."""
    assert slug_from_title("---") == "item"
    p1 = "\n# Chapter 1: 자료구조 기초\n\n### 1.1 연결 리스트\n연결 리스트는 노드와 포인터로 이루어져 있으며 여기서 문장이 이어진다\n"
    p2 = (
        "계속 이어지는 두 번째 문단입니다. 인라인 수식 $x_1 = y_1 + 2$ 입니다.\n\n"
        "| col1 | col2 |\n| --- | --- |\n| a | 1 |\n\n"
        "| 한줄만있는파이프줄 |\n\n"
        "$$a^2 + b^2 = c^2$$\n\n$$\nE = mc^2\n$$\n\n$$\nF = ma\ny = kx$$\n\n"
        "```cpp\nint add(int a, int b) { return a + b; }\n```\n\n"
        "```text\nstdout: 3\n```\n\n"
        "```figure\ntype: chart\ncaption: Fig 1\n```\n\n"
        "```python\n```\n\n"
        "99.99 소수점 문장 끝입니다.\n\n"
        "충분히 긴 문단 텍스트가 80자를 넘어서 빈 줄 경계에서 문단이 분할되도록 길게 작성한 핵심 설명 문장입니다.\n\n\n다음 짧은 줄 마침표.\n"
    )
    p4 = "```python\nx = 1."  # 미닫힘 코드펜스 폴백 (마침표 종결로 스티칭 차단)
    p5 = "$$\nz = a + b"  # 미닫힘 수식 블록 폴백
    p6 = "ab."  # 4자 미만 짧은 줄 -> fallback 제목 분기
    p7 = "## 이름없는 소제목\n실제 문단 내용 끝입니다.\n"
    p8 = "```text\ninside\n```\n무명 단락의 실제 제목입니다."
    units = parse_pages_into_units(
        [(1, p1), (2, p2), (3, ""), (4, p4), (5, p5), (6, p6), (7, p7), (8, p8)],
        max_prose_chars=90,
        cross_page_stitch=True,
    )
    # p1 + p2 첫 문장이 단일 유닛으로 스티칭되어야 하며, 제목 줄("1.1 연결 리스트")은 본문에 중복 포함되지 않는다
    stitched = units[0]
    assert stitched.title == "1.1 연결 리스트"
    assert stitched.page == 1
    assert any("여기서 문장이 이어진다" in line for line in stitched.prose_lines)
    assert any("계속 이어지는 두 번째 문단입니다" in line for line in stitched.prose_lines)
    assert all("1.1 연결 리스트" not in line for line in stitched.prose_lines)
    assert any(("cpp", "int add(int a, int b) { return a + b; }") in u.code_blocks for u in units)
    assert any("x_1 = y_1 + 2" in u.formulas for u in units)
    assert any("a^2 + b^2 = c^2" in u.formulas for u in units)
    assert any("E = mc^2" in u.formulas for u in units)
    assert any("z = a + b" in u.formulas for u in units)
    assert any("한줄만있는파이프줄" in line for u in units for line in u.prose_lines)
    # p8 펜스 내부("inside")가 아닌 바깥 문장이 제목으로 추출되고, p6("ab.")은 fallback 제목 유지
    assert units[-1].title == "무명 단락의 실제 제목입니다"
    assert units[-2].title == "이름없는 소제목"
    assert any(u.page == 6 and u.title.endswith(f"문단 {u.unit_num}") for u in units)

    report = verify_content_inclusion([(2, p2)], units)
    assert report.passed is True
    assert report.formula_recall == 1.0 and report.token_recall == 1.0 and report.missing_tokens == ()
    assert report.code_block_recall == 1.0 and report.table_recall == 1.0 and report.figure_recall == 1.0

    tbl_item = format_unit_as_item(next(u for u in units if u.tables and u.formulas), target_lang="cpp")
    fig_item = format_unit_as_item(next(u for u in units if u.figures), target_lang="cpp")
    assert tbl_item["tables"] and tbl_item["formulas"] and fig_item["figures"]
    assert fig_item["target_code"].startswith("int add") or tbl_item["target_code"].startswith("int add")


def test_parse_pages_stitching_titles_inline_math_flush_and_inclusion_guards() -> None:
    """[변이 회귀] 교차 페이지 병합/분할, 절 제목 덮어쓰기, 긴 제목 절삭, 인라인 수식 필터, rich 분할, 코드 누락 탐지를 검증한다."""
    long_line = ("매우긴제목" * 12) + "로도착하는 긴 문장입니다."
    extra_pages = [
        (1, "1.2 서브섹션\n2.1 첫째절\n본문내용.\n2.2 둘째절\n```python\ndef only_code():\n    return 42\n```"),
        (2, f"{long_line}\n\n일반 본문입니다.\n\ndef heuristic():\n    return 9\n"),
        (3, "문장 끝에 쉼표 또는\n"),
        (4, ""),
        (5, "이어짐 없이 다음 제목이 나옴\n"),
        (6, "# 2장: 새 챕터\n\n중복 없는 수식 $x_1 + 1$ 과 $x_1 + 1$ 그리고 $nopy$"),
    ]
    extra_units = parse_pages_into_units(extra_pages, cross_page_stitch=True)
    assert extra_units[0].title == "2.1 첫째절" and extra_units[0].line == 2
    assert extra_units[0].prose_lines == ["본문내용."]
    assert extra_units[1].title == "2.2 둘째절"
    assert extra_units[1].code_blocks == [("python", "def only_code():\n    return 42")]
    assert extra_units[2].title == long_line[:42].rstrip()
    assert any("def heuristic():" in line for line in extra_units[2].prose_lines)
    assert "문장 끝에 쉼표 또는" in extra_units[2].prose_lines
    assert extra_units[3].page == 5
    ch2_unit = extra_units[-1]
    assert ch2_unit.title == "새 챕터" and ch2_unit.formulas == ["x_1 + 1"]

    # 마침표 종결 페이지 vs 미종결 페이지 스티칭 경계(:365,:370) 및 빈 줄 rich 분할 경계(:341)
    assert len(parse_pages_into_units([(1, "이어지는 문장"), (2, "계속되는 본문.")], cross_page_stitch=True)) == 1
    assert len(parse_pages_into_units([(1, "완결된 문장."), (2, "새 페이지 문장.")], cross_page_stitch=True)) == 2
    assert len(parse_pages_into_units([(1, "```python\nx = 1\n```"), (2, "새 본문.")], cross_page_stitch=True)) == 2

    prose_85 = "가" * 85
    plain_no_split = parse_pages_into_units([(1, f"{prose_85}\n\n후속 문단.")], max_prose_chars=500)
    rich_with_split = parse_pages_into_units(
        [(1, f"```python\nx = 1\n```\n{prose_85}\n\n후속 문단.")], max_prose_chars=500
    )
    assert len(plain_no_split) == 1 and len(rich_with_split) == 2

    # verify_content_inclusion: Python/C++ 코드 블록 누락 탐지(:438) 및 format_unit_as_item 검증
    missing_py_unit = ParagraphUnit(
        page=1, line=1, chapter_num=1, section_dir="01_ch", section_title="1장", unit_num=1, title="제목", prose_lines=["설명"]
    )
    rep_miss_py = verify_content_inclusion([(1, "설명\n\n```python\nx = 1\n```")], [missing_py_unit])
    assert rep_miss_py.passed is False and rep_miss_py.code_block_recall == 0.0
    rep_miss_cpp = verify_content_inclusion([(1, "설명\n\n```cpp\nint x = 1;\n```")], [missing_py_unit])
    assert rep_miss_cpp.passed is False and rep_miss_cpp.code_block_recall == 0.0

    code_only_item = format_unit_as_item(extra_units[1], target_lang="cpp")
    assert code_only_item["target_code"] == "def only_code():\n    return 42" and code_only_item["lang"] == "cpp"
    empty_item = format_unit_as_item(missing_py_unit, target_lang="sql")
    assert empty_item["steps"] and empty_item["target_code"] == ""


def test_book_structurer_boundary_tables_chapters_recall_and_slug() -> None:
    """[변이 회귀] 2행·단일열 표(:162,:347), 제N장 제목(:286), 절 번호 30/31 경계(:302,:304), 4자리 반올림·20토큰·36슬러그(:470,:474,:502)를 검증한다."""
    # 1) 2행 표(:162 >=2) 및 단일열 2-파이프 표(:347 count('|')>=2)
    tbl_units = parse_pages_into_units([(1, "| col1 |\n| val1 |\n\n본문.")])
    assert len(tbl_units) == 1 and tbl_units[0].tables == ["| col1 |\n| val1 |"]

    # 2) 제N장 group(3)/group(4)(:286), 절 번호 30.1 허용 vs 31.1·99.99 거부(:302,:304)
    ch_units = parse_pages_into_units(
        [(1, "# 제 3장: 메모리 관리\n본문.\n30.1 경계 절 제목\n내용A.\n31.1 범위초과 절 제목\n99.99 소수점 문장 끝입니다.\n")]
    )
    assert ch_units[0].title == "메모리 관리" and ch_units[0].section_title == "3장. 메모리 관리"
    assert ch_units[1].title == "30.1 경계 절 제목"
    assert "31.1 범위초과 절 제목" in ch_units[1].prose_lines
    assert "99.99 소수점 문장 끝입니다." in ch_units[1].prose_lines

    # 3) code_block_recall 4자리 반올림(:470), missing_tokens[:20](:474), slug max_len=36(:502)
    raw_3_codes = "```python\na = 1\n```\n```python\nb = 2\n```\n```python\nc = 3\n```\n" + " ".join(
        f"missingtok{i:02d}" for i in range(25)
    )
    one_code_unit = ParagraphUnit(
        page=1, line=1, chapter_num=1, section_dir="01_ch", section_title="1장", unit_num=1,
        title="a" * 40, prose_lines=["only"], code_blocks=[("python", "a = 1")],
    )
    rep = verify_content_inclusion([(1, raw_3_codes)], [one_code_unit])
    assert rep.code_block_recall == 0.3333
    assert len(rep.missing_tokens) == 20
    assert len(format_unit_as_item(one_code_unit)["slug"]) == 36


def test_build_book_content_data_writes_ir_and_respects_manifest(tmp_path: Path) -> None:
    """도서 `.ocr/` -> `content_data/<도서>/*.txt` IR 생성, 매니페스트 언어, 덮어쓰기 제어 검증."""
    proj = tmp_path / "proj"
    contents = proj / "contents" / "CppBook"
    ocr_dir = contents / ".ocr" / "CppBook"
    contents.mkdir(parents=True)
    (contents / "CppBook.pdf").write_bytes(b"%PDF")
    (proj / ".doctree-track.yaml").write_text("schema_version: 1\ntrack: cpp\ntarget_lang: cpp\n", encoding="utf-8")

    ocr_dir.mkdir(parents=True)
    with pytest.raises(ClassificationError, match="파싱할 전사 페이지"):
        build_book_content_data(proj, "CppBook")

    (ocr_dir / "page_0001.md").write_text(
        "# 1장: 포인터\n\n핵심 개념 설명\n\n```cpp\nint main() { return 0; }\n```\n",
        encoding="utf-8",
    )
    (ocr_dir / "page_0002.md").write_text("두번째 문단 설명 충분히 길게 적는 핵심 내용입니다.\n\n두번째 블록", encoding="utf-8")

    res = build_book_content_data(proj, "CppBook", start=1, end=0, force=False)
    assert res.book_rel == "CppBook"
    assert res.files_written == res.total_items
    assert res.inclusion.passed is True
    items = load_book_items(res.output_dir)
    assert all(it["lang"] == "cpp" for it in items)

    # force=False 재실행 시 기존 파일 유지 (files_written == 0)
    res_skip = build_book_content_data(proj, "CppBook", force=False)
    assert res_skip.files_written == 0

    # 부분 범위 force=True(start=2 또는 end=1)는 범위 밖 기존 IR(.txt) 파일을 삭제하지 않는다(:555 데이터 유실 가드)
    page1_files = sorted(res.output_dir.glob("CppBook_001_*.txt"))
    page2_files = sorted(res.output_dir.glob("CppBook_002_*.txt"))
    assert page1_files and page2_files
    build_book_content_data(proj, "CppBook", start=2, end=0, force=True)
    assert all(p.is_file() for p in page1_files)
    build_book_content_data(proj, "CppBook", start=1, end=1, force=True)
    assert all(p.is_file() for p in page2_files)

    # 전체 범위 force=True(start=1, end=0) 시 잔여 구버전 파일을 삭제 후 재작성한다
    stale_txt = res.output_dir / "CppBook_999_01.txt"
    stale_txt.write_text("title: stale\n", encoding="utf-8")
    res_force = build_book_content_data(proj, "CppBook", force=True)
    assert res_force.files_written == res.total_items
    assert not stale_txt.exists()


def test_cli_parse_book_command(tmp_path: Path) -> None:
    """`doctree parse --book` CLI가 Stage 3 구조화와 --strict 포함성 게이트 종료 코드를 반환함을 검증한다."""
    proj = tmp_path / "proj"
    ocr_dir = proj / "contents" / "BookCli" / ".ocr" / "BookCli"
    ocr_dir.mkdir(parents=True)
    (proj / "contents" / "BookCli" / "BookCli.pdf").write_bytes(b"%PDF")
    (ocr_dir / "page_0001.md").write_text(
        "# Chapter 1: CLI\n\n```python\nx = 10\n```\n",
        encoding="utf-8",
    )
    (ocr_dir / "page_0001.ocr.txt").write_text("CLI x = 10", encoding="utf-8")

    assert cli.main(["parse", str(proj), "--book", "BookCli", "--lang", "python"]) == 0
    assert any((proj / "content_data" / "BookCli").glob("*.txt"))

    (ocr_dir / "page_0001.ocr.txt").write_text(
        "totallyMissingAnchorOne totallyMissingAnchorTwo totallyMissingAnchorThree",
        encoding="utf-8",
    )
    assert cli.main(["parse", str(proj), "--book", "BookCli", "--strict", "--force"]) == 1


def test_r5_build_book_content_data_blocks_traversal_and_symlink_outputs(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] book_query 경로 탈출과 content_data 심링크 출력으로 인한 외부 파일 삭제/쓰기를 차단한다."""
    victim = tmp_path / "victim_dir"
    (victim / ".ocr" / "victim_dir").mkdir(parents=True)
    (victim / "victim_dir.pdf").write_bytes(b"%PDF-1.7\n%%EOF\n")
    (victim / ".ocr" / "victim_dir" / "page_0001.md").write_text("# Sec\n\nBody.\n", encoding="utf-8")
    precious = victim / "victim_dir_999_01.txt"
    precious.write_text("KEEP_ME", encoding="utf-8")

    proj = tmp_path / "nest" / "proj"
    (proj / "contents").mkdir(parents=True)
    with pytest.raises(ClassificationError):
        build_book_content_data(proj, "../../victim_dir", force=True)
    assert precious.is_file() and precious.read_text(encoding="utf-8") == "KEEP_ME"

    book_ocr = proj / "contents" / "SafeBook" / ".ocr" / "SafeBook"
    book_ocr.mkdir(parents=True)
    (proj / "contents" / "SafeBook" / "SafeBook.pdf").write_bytes(b"%PDF-1.7\n%%EOF\n")
    (book_ocr / "page_0001.md").write_text("# Chap 1\n\nSafe body.\n", encoding="utf-8")

    (proj / "content_data").symlink_to(victim)
    with pytest.raises(ClassificationError, match="심볼릭 링크 content_data"):
        build_book_content_data(proj, "SafeBook", force=True)
    (proj / "content_data").unlink()

    (proj / "content_data").mkdir()
    (proj / "content_data" / "SafeBook").symlink_to(victim)
    with pytest.raises(ClassificationError, match="content_data/ 경계를 벗어납니다"):
        build_book_content_data(proj, "SafeBook", force=True)
    assert precious.is_file()

