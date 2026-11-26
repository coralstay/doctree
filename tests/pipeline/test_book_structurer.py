# ---
# title: test_book_structurer
# description: Stage 3 다언어 문서 구조 파서(.md/.vlm.txt -> 섹션형 .txt IR 및 포함관계 감사) 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""`book_structurer.py` 100% 분기 커버리지 단위·통합 테스트."""
from __future__ import annotations

from pathlib import Path

import pytest

from doctree.doctree_cli import command_dispatcher as cli
from doctree.pipeline.book_structurer import (
    build_book_content_data,
    format_unit_as_item,
    parse_pages_into_units,
    slug_from_title,
    verify_content_inclusion,
)
from doctree.pipeline.section_ir import load_book_items
from doctree.runtime_env.boundary_errors import ClassificationError


def test_parse_pages_into_units_headings_stitched_and_elements() -> None:
    """챕터·절·문단 분할, 코드·수식·표·도해 추출, 미닫힘 버퍼 및 교차 페이지 스티칭을 검증한다."""
    assert slug_from_title("---") == "item"

    p1 = (
        "\n"
        "# Chapter 1: 자료구조 기초\n\n"
        "### 1.1 연결 리스트\n"
        "연결 리스트는 노드와 포인터로 이루어져 있으며 여기서 문장이 이어진다\n"
    )
    p2 = (
        "계속 이어지는 두 번째 문단입니다. 인라인 수식 $x_1 = y_1 + 2$ 입니다.\n\n"
        "| col1 | col2 |\n"
        "| --- | --- |\n"
        "| a | 1 |\n\n"
        "| 한줄만있는파이프줄 |\n\n"
        "$$a^2 + b^2 = c^2$$\n\n"
        "$$\n"
        "E = mc^2\n"
        "$$\n\n"
        "$$\n"
        "F = ma\n"
        "y = kx$$\n\n"
        "```cpp\n"
        "int add(int a, int b) { return a + b; }\n"
        "```\n\n"
        "```text\n"
        "stdout: 3\n"
        "```\n\n"
        "```figure\n"
        "type: chart\n"
        "caption: Fig 1\n"
        "```\n\n"
        "```python\n"
        "```\n\n"
        "99.99 소수점 문장 끝입니다.\n\n"
        "충분히 긴 문단 텍스트가 80자를 넘어서 빈 줄 경계에서 문단이 분할되도록 길게 작성한 핵심 설명 문장입니다.\n\n\n다음 짧은 줄 마침표.\n"
    )
    p3 = ""  # 빈 페이지 스킵 분기
    p4 = (
        "```python\n"
        "x = 1."  # 미닫힘 코드펜스 폴백 (마침표 종결로 스티칭 차단)
    )
    p5 = (
        "$$\n"
        "z = a + b"  # 미닫힘 수식 블록 폴백
    )
    p6 = "ab."  # 4자 미만 짧은 줄(마침표 종결로 스티칭 차단) -> fallback 제목 분기
    p7 = "## 이름없는 소제목\n실제 문단 내용 끝입니다.\n"
    p8 = "```text\ninside\n```\n무명 단락의 실제 제목입니다."
    units = parse_pages_into_units(
        [(1, p1), (2, p2), (3, p3), (4, p4), (5, p5), (6, p6), (7, p7), (8, p8)],
        max_prose_chars=90,
        cross_page_stitch=True,
    )
    assert any(("cpp", "int add(int a, int b) { return a + b; }") in u.code_blocks for u in units)
    assert any("x_1 = y_1 + 2" in u.formulas for u in units)
    assert any("a^2 + b^2 = c^2" in u.formulas for u in units)
    assert any("E = mc^2" in u.formulas for u in units)
    assert any("z = a + b" in u.formulas for u in units)
    assert any("한줄만있는파이프줄" in line for u in units for line in u.prose_lines)

    # 첫 줄부터 번호 절 시작, 동일 장 내 다음 절(2.2), 무관한 전역/휴리스틱 코드, 긴 제목 분기
    extra_pages = [
        (1, "1.2 서브섹션\n2.1 첫째절\n본문내용.\n2.2 둘째절\n```python\ndef only_code():\n    return 42\n```"),
        (2, "매우긴제목" * 12 + "로도착하는 긴 문장입니다.\n\n일반 본문입니다.\n\ndef heuristic():\n    return 9\n"),
        (3, "문장 끝에 쉼표 또는\n"),
        (4, ""),
        (5, "이어짐 없이 다음 제목이 나옴\n"),
        (6, "# 2장: 새 챕터\n\n중복 없는 수식 $x_1 + 1$ 과 $x_1 + 1$ 그리고 $nopy$"),
    ]
    extra_units = parse_pages_into_units(extra_pages, cross_page_stitch=True)
    assert any(u.code_blocks for u in extra_units)

    report = verify_content_inclusion([(2, p2)], units)
    assert report.passed is True
    assert report.formula_recall == 1.0 and report.token_recall == 1.0 and report.missing_tokens == ()
    assert report.code_block_recall == 1.0 and report.table_recall == 1.0 and report.figure_recall == 1.0

    code_only_item = format_unit_as_item(next(u for u in extra_units if u.code_blocks), target_lang="cpp")
    assert code_only_item["target_code"] == "def only_code():\n    return 42"
    assert code_only_item["lang"] == "cpp"
    empty_item = format_unit_as_item(units[0], target_lang="sql")
    assert empty_item["steps"] and "target_code" in empty_item
    tbl_item = format_unit_as_item(next(u for u in units if u.tables and u.formulas), target_lang="cpp")
    fig_item = format_unit_as_item(next(u for u in units if u.figures), target_lang="cpp")
    assert tbl_item["tables"] and tbl_item["formulas"] and fig_item["figures"]
    assert fig_item["target_code"].startswith("int add") or tbl_item["target_code"].startswith("int add")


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

    # force=True 시 삭제 후 재작성
    res_force = build_book_content_data(proj, "CppBook", force=True)
    assert res_force.files_written == res.total_items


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
