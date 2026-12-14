# ---
# title: test_section_ir
# description: 통합 섹션형 .txt IR 코덱 및 레거시 .py(ITEMS/ITEM/ENGINE/SECTIONS) 마이그레이션 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] 통합 .txt IR 코덱의 라운드트립 무손실, LF/CRLF/CR 메타모픽 동등성(MR-5) 및 sys.modules 무누출을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, 『읽기 쉬운 코드』 Ch.8.
# [동작] 직렬화/파싱 왕복, 레거시 .py 마이그레이션, 개행 변성(MR-5) 및 임시 모듈 정리 테스트를 실행한다.
# [확인] pytest tests/pipeline/test_section_ir.py 통과.
# [한계] 동적 .py 모듈은 신뢰된 로컬 트랙 파일만 대상으로 가정한다.
"""`section_ir.py` 라운드트립 직렬화, 이스케이프, 레거시 `.py` 어댑터 및 일괄 마이그레이션 테스트."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from doctree.doctree_cli import command_dispatcher as cli
from doctree.pipeline.section_ir import (
    discover_data_files,
    discover_ir_book_dirs,
    format_items_txt,
    load_book_items,
    load_raw_items,
    migrate_data_directory,
    migrate_legacy_module,
    parse_item_filename,
    parse_items_txt,
)
from doctree.runtime_env.boundary_errors import ClassificationError


def test_format_and_parse_roundtrip_escaping_and_edges() -> None:
    """스칼라·다줄 폴백·빈/비어있지 않은 리스트·JSON·헤더 이스케이프·NEXT_ITEM 라운드트립 검증."""
    items = [
        {
            "section_dir": "01_ch",
            "section_title": "line1\n=== CONCEPT ===\n\\=== STEP ===\nline2",
            "num": 7,  # non-str scalar -> EXTRA_META_JSON
            "concept": "핵심 설명\n=== TARGET_CODE ===\n본문 속 가짜 태그",
            "target_code": ["not-a-str-field"],  # wrong type for text field -> EXTRA_META_JSON
            "steps": [],
            "pitfalls": ["주의 1", "주의 2"],
            "source_files": [123],  # non-str element -> EXTRA_META_JSON
            "refs": [{"page": 10}],
            "custom_tag": "preserve_me",
        },
        {
            "section_dir": "02_ch",
            "title": "002. 두번째",
            "concept": "두번째 항목",
        },
    ]
    serialized = format_items_txt(items, header_comment="제목 주석\n# 이미 # 포함")
    assert "# 제목 주석" in serialized
    assert "# 이미 # 포함" in serialized
    assert "\\=== CONCEPT ===" in serialized
    assert "\\\\=== STEP ===" in serialized

    restored = parse_items_txt(serialized, source_path="demo.txt")
    assert restored == items
    assert parse_items_txt("") == []
    assert format_items_txt([{"title": "no_hdr"}]) == "title: no_hdr\n"
    assert parse_items_txt("title: no_newline") == [{"title": "no_newline"}]
    assert parse_item_filename("other_name.txt") is None
    assert parse_item_filename("BookA_030_02.txt") == ("BookA", 30, 2)


def test_parse_items_txt_errors(tmp_path: Path) -> None:
    """알 수 없는 헤더 줄과 잘못된 JSON 섹션을 거부한다."""
    with pytest.raises(ClassificationError, match="메타데이터 줄"):
        parse_items_txt("unknown_key: bad\n", source_path=tmp_path / "a.txt")

    with pytest.raises(ClassificationError, match="REFS_JSON JSON 파싱 실패"):
        parse_items_txt("title: ok\n=== REFS_JSON ===\n{broken\n")

    with pytest.raises(ClassificationError, match="EXTRA_META_JSON JSON 파싱 실패"):
        parse_items_txt("title: ok\n=== EXTRA_META_JSON ===\n[broken\n")

    # EXTRA_META_JSON이 dict가 아닌 JSON 리스트인 경우 무시하고 정상 파싱
    parsed = parse_items_txt("title: ok\n=== EXTRA_META_JSON ===\n[1, 2]\n")
    assert parsed == [{"title": "ok"}]


def test_legacy_python_adapters_and_discovery(tmp_path: Path) -> None:
    """`.txt` 우선 탐색, `ITEMS`/`ITEM`/`SECTIONS`/`ENGINE`/`SCHEMA_FIXTURES`, 오류 분기 검증."""
    assert discover_data_files(tmp_path / "missing") == []

    book_dir = tmp_path / "BookA"
    book_dir.mkdir()
    (book_dir / "_helper.py").write_text("X = 1\n", encoding="utf-8")
    (book_dir / "README.txt").write_text("readme\n", encoding="utf-8")
    (book_dir / "BookA_001_01.py").write_text(
        'ENGINE = "sqlite"\n'
        'SCHEMA_FIXTURES = "CREATE TABLE t(id INT);"\n'
        'PART = "Part 1"\n'
        'ITEMS = [{"title": "SQL A", "concept": "c"}, "ignore_non_dict"]\n',
        encoding="utf-8",
    )
    (book_dir / "BookA_002_01.py").write_text(
        'ITEM = {"section_dir": "01", "title": "Single"}\n',
        encoding="utf-8",
    )
    (book_dir / "BookA_003_01.py").write_text(
        'SECTIONS = [("01", "01_ch", "01.1", "제목", "설명", "int main(){}", "int main(){return 0;}")]\n',
        encoding="utf-8",
    )
    (book_dir / "BookA_004_01.py").write_text("OTHER = 123\n", encoding="utf-8")

    # .py와 동일 스템 .txt가 공존하면 .txt 우선
    (book_dir / "BookA_002_01.txt").write_text("section_dir: 02\n=== CONCEPT ===\nfrom txt\n", encoding="utf-8")

    files = discover_data_files(book_dir)
    assert [f.name for f in files] == [
        "BookA_001_01.py",
        "BookA_002_01.txt",
        "BookA_003_01.py",
        "BookA_004_01.py",
    ]

    all_items = load_book_items(book_dir)
    assert all_items[0]["engine"] == "sqlite"
    assert all_items[0]["schema_fixtures"] == "CREATE TABLE t(id INT);"
    assert all_items[0]["part"] == "Part 1"
    assert all_items[0]["page"] == "p.1"
    assert all_items[0]["line"] == "1"
    assert all_items[1] == {"section_dir": "02", "concept": "from txt", "page": "p.2", "line": "1"}
    assert all_items[2]["chapter_dir"] == "01_ch"
    assert all_items[2]["test_code"] == "int main(){return 0;}"


def test_legacy_python_loader_errors_and_discover_ir_book_dirs(tmp_path: Path) -> None:
    """레거시 .py 로더 오류 분기, discover_ir_book_dirs(부재·평면·중첩) 및 중첩 패키지 캐시 재사용을 검증한다."""
    single_py = tmp_path / "single.py"
    single_py.write_text('ITEM = {"title": "Only"}\n', encoding="utf-8")
    assert load_raw_items(single_py) == [{"title": "Only"}]

    for bad_name, src_code, err_match in (
        ("bad_syntax.py", "def broken(:\n", "모듈 실행 실패"),
        ("bad_items.py", "ITEMS = {}\n", "ITEMS는 list"),
        ("bad_item.py", "ITEM = []\n", "ITEM은 dict"),
        ("bad_sec_type.py", "SECTIONS = {}\n", "SECTIONS는 list"),
        ("bad_sec_tuple.py", 'SECTIONS = [("short",)]\n', "SECTIONS 튜플"),
    ):
        bad_file = tmp_path / bad_name
        bad_file.write_text(src_code, encoding="utf-8")
        with pytest.raises(ClassificationError, match=err_match):
            load_raw_items(bad_file)

    with (
        patch("doctree.pipeline.section_ir.importlib.util.spec_from_file_location", return_value=None),
        pytest.raises(ClassificationError, match="모듈을 로드할 수 없습니다"),
    ):
        load_raw_items(single_py, allow_unsafe_py_exec=True)

    # discover_ir_book_dirs: 부재 경로(:397), 평면 디렉터리(:399), 중첩 content_data/<book>
    assert discover_ir_book_dirs(tmp_path / "does_not_exist") == []
    flat_dir = tmp_path / "flat_book"
    flat_dir.mkdir()
    (flat_dir / "chap01.txt").write_text("title: Flat\n=== CONCEPT ===\nok\n", encoding="utf-8")
    assert discover_ir_book_dirs(flat_dir) == [flat_dir]

    nested_proj = tmp_path / "nested_proj"
    nested_book = nested_proj / "content_data" / "BookOne"
    nested_book.mkdir(parents=True)
    (nested_book / "chap01.txt").write_text("title: Nested\n=== CONCEPT ===\nok\n", encoding="utf-8")
    assert discover_ir_book_dirs(nested_proj) == [nested_book]

    # 중첩 load_raw_items 호출 시 기존 합성 패키지 sys.modules 엔트리 재사용(:414) 및 외부 호출 종료 후 정리 검증
    nested_pkg = tmp_path / "nested_pkg"
    nested_pkg.mkdir()
    (nested_pkg / "__init__.py").write_text("", encoding="utf-8")
    (nested_pkg / "inner.py").write_text('ITEMS = [{"title": "Inner"}]\n', encoding="utf-8")
    (nested_pkg / "outer.py").write_text(
        "from pathlib import Path\n"
        "from doctree.pipeline.section_ir import load_raw_items\n"
        "ITEMS = load_raw_items(Path(__file__).with_name('inner.py'), allow_unsafe_py_exec=True)\n",
        encoding="utf-8",
    )
    assert load_raw_items(nested_pkg / "outer.py", allow_unsafe_py_exec=True) == [{"title": "Inner"}]


def test_migrate_legacy_module_and_directory(tmp_path: Path) -> None:
    """단일 모듈 및 디렉터리 일괄 마이그레이션과 건너뛰기/덮어쓰기 동작을 검증한다."""
    with pytest.raises(ClassificationError, match="마이그레이션 대상"):
        migrate_data_directory(tmp_path / "absent")

    src = tmp_path / "legacy"
    (src / "sub").mkdir(parents=True)
    (src / "_skip.py").write_text("X = 1\n", encoding="utf-8")
    (src / "sub" / "empty.py").write_text("X = 1\n", encoding="utf-8")
    mod_a = src / "sub" / "part1.py"
    mod_a.write_text('ITEMS = [{"title": "A", "concept": "hello"}]\n', encoding="utf-8")

    out_a, count_a = migrate_legacy_module(mod_a)
    assert count_a == 1
    assert out_a == mod_a.with_suffix(".txt")
    assert load_raw_items(out_a)[0]["title"] == "A"

    # 대상 디렉터리에 이미 .txt가 있으면 overwrite=False 시 건너뛰고, overwrite=True 시 덮어씀
    report_skip = migrate_data_directory(src, overwrite=False)
    assert len(report_skip.converted_files) == 0
    assert len(report_skip.skipped_files) == 2

    dst = tmp_path / "migrated"
    report_go = migrate_data_directory(src, dst, overwrite=True)
    assert report_go.source_dir == src.resolve()
    assert report_go.target_dir == dst.resolve()
    assert report_go.total_items == 1
    assert [p.relative_to(dst).as_posix() for p in report_go.converted_files] == ["sub/part1.txt"]

    cli_dst = tmp_path / "migrated_cli"
    assert cli.main(["migrate", str(src), "--output-dir", str(cli_dst), "--overwrite"]) == 0
    assert (cli_dst / "sub" / "part1.txt").is_file()

    # 패키지(__init__.py) 내 상대 임포트(.helper) 모듈 로딩 및 마이그레이션 검증
    pkg = tmp_path / "rel_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "helper.py").write_text('SUB = [{"title": "Rel", "concept": "relative ok"}]\n', encoding="utf-8")
    (pkg / "bundle.py").write_text("from .helper import SUB\nITEMS = list(SUB)\n", encoding="utf-8")
    assert load_raw_items(pkg / "bundle.py", allow_unsafe_py_exec=True)[0]["title"] == "Rel"
    assert load_raw_items(pkg / "bundle.py", allow_unsafe_py_exec=True)[0]["title"] == "Rel"  # cached pkg_name branch


def test_metamorphic_mr5_crlf_cr_lf_equivalence_and_zero_sys_modules_leak(tmp_path: Path) -> None:
    """[Metamorphic MR-5 + Fault Injection] LF==CRLF==CR 개행 정규화 동등성과 모듈 로드 후 sys.modules 무누출을 검증한다."""
    import sys

    from doctree.pipeline.section_ir import parse_items_txt

    lf_doc = "title: OS 커널\n=== CONCEPT ===\n줄 1\n줄 2\n"
    crlf_doc = lf_doc.replace("\n", "\r\n")
    cr_doc = lf_doc.replace("\n", "\r")
    assert parse_items_txt(lf_doc) == parse_items_txt(crlf_doc) == parse_items_txt(cr_doc)

    # 임시 파이썬 모듈 로드(정상 및 예외) 후 sys.modules에 잔여 엔트리가 남지 않아야 한다
    before_keys = set(sys.modules)
    good_py = tmp_path / "ephemeral_good.py"
    good_py.write_text('ITEMS = [{"title": "Clean"}]\n', encoding="utf-8")
    assert load_raw_items(good_py) == [{"title": "Clean"}]
    assert set(sys.modules) - before_keys == set()

    bad_py = tmp_path / "ephemeral_bad.py"
    bad_py.write_text("raise RuntimeError('boom')\n", encoding="utf-8")
    with pytest.raises(ClassificationError):
        load_raw_items(bad_py, allow_unsafe_py_exec=True)
    assert set(sys.modules) - before_keys == set()

    # 패키지(__init__.py) 디렉터리 내 .py 로드 시에도 합성 _doctree_pkg_* 부모/하위 모듈이 sys.modules에 영구 누출되지 않는다
    pkg_dir = tmp_path / "ephemeral_pkg"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "helper.py").write_text('DATA = [{"title": "PkgClean"}]\n', encoding="utf-8")
    (pkg_dir / "ch01_001_01.py").write_text("from .helper import DATA\nITEMS = list(DATA)\n", encoding="utf-8")
    before_pkg_keys = set(sys.modules)
    assert load_raw_items(pkg_dir / "ch01_001_01.py", allow_unsafe_py_exec=True) == [
        {"title": "PkgClean", "page": "p.1", "line": "1"}
    ]
    leaked_pkg = [key for key in (set(sys.modules) - before_pkg_keys) if key.startswith("_doctree_pkg_")]
    assert leaked_pkg == []


def test_r5_section_ir_blocks_rce_and_symlinks_by_default(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] 기본 정적 AST 파서는 임의 Python 실행을 차단하고 심링크·.bak 경로를 거부/배제한다."""
    proof_file = tmp_path / "ir_rce_proof.txt"
    static_annotated = tmp_path / "annotated.py"
    static_annotated.write_text(
        '"""docstring allowed."""\nITEMS: list[dict[str, str]] = [{"title": "Annotated"}]\n',
        encoding="utf-8",
    )
    assert load_raw_items(static_annotated) == [{"title": "Annotated"}]

    rce_stmt = tmp_path / "rce_stmt.py"
    rce_stmt.write_text(
        f"import pathlib\npathlib.Path({str(proof_file)!r}).write_text('PWNED')\nITEMS = [{{'title': 'x'}}]\n",
        encoding="utf-8",
    )
    with pytest.raises(ClassificationError, match="정적 리터럴 데이터 외 Python 코드 실행은 차단"):
        load_raw_items(rce_stmt)
    assert not proof_file.exists()

    rce_expr = tmp_path / "rce_expr.py"
    rce_expr.write_text("ITEMS = [__import__('os').getpid()]\n", encoding="utf-8")
    with pytest.raises(ClassificationError, match="정적 리터럴 데이터 외 Python 표현식은 차단"):
        load_raw_items(rce_expr)

    # 심링크 파일/디렉터리 및 .bak 도서 디렉터리 차단
    outside = tmp_path / "outside.py"
    outside.write_text('ITEMS = [{"title": "Outside"}]\n', encoding="utf-8")
    book_dir = tmp_path / "proj" / "content_data" / "BookSym"
    book_dir.mkdir(parents=True)
    (book_dir / "linked_001_01.py").symlink_to(outside)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        discover_data_files(book_dir)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        load_raw_items(book_dir / "linked_001_01.py")
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        migrate_legacy_module(book_dir / "linked_001_01.py")
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        migrate_data_directory(book_dir)

    bak_book = tmp_path / "proj" / "content_data" / "OldBook.bak"
    bak_book.mkdir(parents=True)
    (bak_book / "chap01.txt").write_text("title: Bak\n=== CONCEPT ===\nx\n", encoding="utf-8")
    (book_dir / "linked_001_01.py").unlink()
    assert discover_ir_book_dirs(tmp_path / "proj") == []


