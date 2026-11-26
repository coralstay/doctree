# ---
# title: test_verify_rules
# description: 다언어 R1~R9 무인 자동 판정 규칙, LaTeX/Python/C++/SQL 검증기 및 IR 항목 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""`verify_rules.py` 100% 분기 커버리지 단위·통합 테스트."""
from __future__ import annotations

from pathlib import Path

from doctree.doctree_cli import command_dispatcher as cli
from doctree.pipeline.verify_rules import (
    RULE_KO,
    RULE_NAMES,
    PageVerifyOptions,
    auto_verify_page,
    code_parses_python,
    compute_reading_order_metrics,
    deplot_rnss,
    diagnose_formula_syntax,
    diagnose_python_block,
    edit_distance,
    extract_anchors,
    extract_page_figure_captions,
    figure_schema_ok,
    formula_syntax_ok,
    has_repetition_loop,
    norm_compact,
    parse_figure_fields,
    select_stratified_anchors,
    similarity,
    split_page_parts,
    validate_code_syntax,
    validate_ir_items,
    verify_python_static_semantics,
)


def test_text_metrics_and_part_splitting() -> None:
    """문자열 정규화, 편집 거리, 마크다운 요소 분해 및 R1~R9 상수를 검증한다."""
    assert set(RULE_NAMES) == set(RULE_KO)
    assert norm_compact(" Hello \n 세계 ") == "hello세계"
    assert edit_distance("cat", "cutting") > 0
    assert edit_distance("abcd", "ab") == 2
    assert similarity("", "") == 1.0
    assert 0.0 <= similarity("abc", "abd") <= 1.0

    md = (
        "설명 텍스트 `$keep_inline$` 및 인라인 수식 $x_1 + y_1$ 그리고 블록:\n\n"
        "$$\n\\frac{a}{b}\n$$\n\n"
        "| col1 | col2 |\n"
        "| --- | --- |\n"
        "| `a | b` | val\\|1 |\n\n"
        "```\ndef hello():\n    return 1\n```\n\n"
        "```cpp\nint main() { return 0; }\n```\n\n"
        "```figure\ntype: chart\ncaption: Fig 1\ndescription: Chart desc\n```\n"
    )
    parts = split_page_parts(md)
    assert len(parts.code) == 1
    assert parts.other_code == [("cpp", "int main() { return 0; }")]
    assert parts.tables[0][1] == ["`a | b`", "val\\|1"]
    assert parts.formulas == ["\\frac{a}{b}", "x_1 + y_1"]
    assert len(parts.figures) == 1
    assert "`$keep_inline$`" in parts.text

    # untagged code under default_lang='python' vs 'sql'
    assert split_page_parts("```\nSELECT 1\n```\n", default_lang="sql").other_code == [("sql", "SELECT 1")]
    assert split_page_parts("```\nx = 1\n```\n", default_lang="python").code == ["x = 1"]
    assert parts.raw == md


def test_anchors_reading_order_and_loop_detection() -> None:
    """앵커 추출, 층화 표집, 읽기 순서 다중 지표 및 반복 환각 루프를 검증한다."""
    ocr = "12\nKYOBO\nAlpha Beta Gamma Delta 100 200\nalpha delta\n45\n"
    anchors = extract_anchors(ocr)
    assert "KYOBO" not in anchors
    assert select_stratified_anchors(anchors, max_count=10) == anchors
    sampled = select_stratified_anchors([f"tok_{i}" for i in range(40)], max_count=10)
    assert len(sampled) == 10

    assert compute_reading_order_metrics([10])["nid"] == 1.0
    ordered = compute_reading_order_metrics([10, 20, 100, 300])
    assert ordered["nid"] == 1.0
    disordered = compute_reading_order_metrics([400, 100, 10])
    assert disordered["nid"] < 0.5

    assert has_repetition_loop("---\n===\nshort\n") is False
    assert has_repetition_loop("동일한긴문장이계속반복됩니다\n" * 4) is True
    assert has_repetition_loop("abcdefghijklmnopqrstuvwxyz" * 4) is True


def test_formula_diagnostics_figure_schema_and_rnss() -> None:
    """LaTeX 수식 AST 진단, figure 스키마, 캡션 추출 및 DePlot RNSS를 검증한다."""
    assert diagnose_formula_syntax("   ")[0] is False
    assert formula_syntax_ok(r"\{x\} + \left( \frac{1}{2} + \frac12 + \frac {a{1}} {\beta} \right)") is True
    assert formula_syntax_ok(r"\begin{pmatrix} a & b \\ c & d \end{pmatrix}") is True
    assert formula_syntax_ok(r"\begin{aligned} x &= 1 \\ y &= 2 \end{aligned}") is True
    assert formula_syntax_ok(r"\begin{cases} a \\ b \end{cases}") is True

    bad_formulas = [
        r"\frac{a}{b}}",
        r"\frac{a}{b",
        r"\right( x \left)",
        r"\left( x",
        r"\begin{pmatrix} x \end{cases}",
        r"\begin{array}{cc} 1 & 2 \\ 3 \end{array}",
        r"\begin{pmatrix} x",
        r"\frac",
        r"\frac{a}",
        r"\frac{a}b",
        r"\sum_",
        r"x^a^b",
    ]
    for bad in bad_formulas:
        assert formula_syntax_ok(bad) is False

    # brace edge in unclosed brace inside \frac and escaped brace
    assert formula_syntax_ok(r"\frac{a{b") is False
    assert formula_syntax_ok(r"\frac{a\{}{b}") is True
    assert formula_syntax_ok(r"\frac{a\}}{b}") is True

    assert figure_schema_ok("flowchart TD\nA --> B")[0] is True
    fig_md = "> type: graphic\n> labels:\n>   - nodeA\n>     sub: kv\n>   -\n\n> description: 구조 요약\n"
    assert parse_figure_fields(fig_md)["labels"] == "nodeA sub: kv"
    assert figure_schema_ok(fig_md) == (True, "graphic")
    assert figure_schema_ok("type: unknown\ndescription: <placeholder>")[0] is False
    assert extract_page_figure_captions("그림 1.2 신경망 구조\n본문") == ["그림 1.2 신경망 구조"]

    assert deplot_rnss([], []) == {"rnss": 1.0, "ra_5pct": 1.0}
    assert deplot_rnss([1.0], []) == {"rnss": 0.0, "ra_5pct": 0.0}
    rnss = deplot_rnss([10.0, 20.1], [10.0, 20.0, 30.0])
    assert rnss["ra_5pct"] > 0.5


def test_python_semantics_and_multilang_code_validators() -> None:
    """Python AST·symtable 호모글리프 오타 및 SQL/C++/JSON 다언어 R6 검증기를 테스트한다."""
    assert code_parses_python("   ") is True
    assert code_parses_python(">>> x = 1\n... y = x\nIn [1]: print(y)") is True
    assert code_parses_python("x = )", allow_fragment=False) is False
    assert code_parses_python("    for i in range(3):\n", allow_fragment=True) is True
    assert code_parses_python("        return i\n", allow_fragment=True) is True
    # top-level non-zero indent + unindented outer line triggers _build_fragment_candidates header wrap
    assert code_parses_python("    a = 1\nb = 2\n", allow_fragment=True) is True
    assert code_parses_python("if == broken", allow_fragment=True) is False
    assert code_parses_python("") is True

    assert verify_python_static_semantics("   ") == (True, "빈 블록")
    assert verify_python_static_semantics("if ==") == (True, "fragment")
    assert verify_python_static_semantics("import np\nnp.artay([1])")[0] is False
    assert "OCR 식별자 오타" in verify_python_static_semantics("def f(value_l):\n    return value_1\n")[1]
    assert verify_python_static_semantics("def f(value_l):\n    return value_1\n")[0] is False
    # 클래스 스코프, 정상 라이브러리 속성, 무관한 전역 참조, 알려지지 않은 메서드 통과
    assert verify_python_static_semantics("class Box:\n    pass\ndef g(val):\n    obj.x()\n    np.array([1])\n    np.foobar(1)\n    return val + ZETA\n")[0] is True
    # 복수형(promos/promo) · 내장 심볼(list/dist) · 모듈 임포트(clone/cloned) · 클래스/변수 대소문자(City/city) 통과
    assert verify_python_static_semantics("def f(promo, x):\n    return [promo] + promos\n")[0] is True
    assert (
        verify_python_static_semantics(
            "from mod import clone\n"
            "def f(dist: int, cloned: int):\n"
            "    out = list[int]\n"
            "    return clone(cloned, dist, out)\n"
        )[0]
        is True
    )
    assert verify_python_static_semantics("def match_city(city):\n    return City(city)\n")[0] is True

    assert "OCR 코드 오타" in diagnose_python_block("x = np.artay([1])")
    assert "OCR" in diagnose_python_block("def f(val_l):\n    return val_1")
    assert diagnose_python_block("x = 1") == "정상"
    assert diagnose_python_block("            dfs(1)\n        return 0\n") == "정상"
    assert "SyntaxError" in diagnose_python_block("def broken(:")
    assert "null bytes" in diagnose_python_block("x = 'a\x00b'")

    assert validate_code_syntax("", "python")[0] is False
    assert validate_code_syntax("x = np.artay([1])", "python")[0] is False
    assert validate_code_syntax("import np\nnp.arrey([1])", "python")[0] is False
    assert validate_code_syntax("def f(v_l):\n    return v_1", "python")[0] is False
    assert validate_code_syntax("def broken(:", "python", allow_fragment=False)[0] is False
    assert validate_code_syntax("x = 1", "python")[0] is True

    assert validate_code_syntax("SELECT count(*) FROM t WHERE a = 'x\\'y'; -- comment", "sql")[0] is True
    assert validate_code_syntax("", "sql")[0] is False
    assert validate_code_syntax("SELECT (1", "sql")[0] is False
    assert validate_code_syntax("SELECT 'unclosed", "sql")[0] is False
    assert validate_code_syntax("int f() { return 0; } // ok", "cpp")[0] is True
    assert validate_code_syntax(
        '/* don\'t break */ const int k = 1\'000; auto u = "https://ex.com"; auto r = R"p(a\\nb)p";',
        "cpp",
    )[0] is True
    assert validate_code_syntax('auto r = R"(unclosed raw', "cpp")[0] is False
    assert validate_code_syntax('auto x = fooR"abc"; auto y = R"hdr"; auto z = "a\\"b";', "cpp")[0] is True
    assert validate_code_syntax('auto unclosed_q = "oops', "cpp")[0] is False
    assert validate_code_syntax("int f() { return 0; } /* ok */", "cpp")[0] is True
    assert validate_code_syntax("", "cpp")[0] is False
    assert validate_code_syntax("int f() { return (0; }", "java")[0] is False
    assert validate_code_syntax('{"k": 1}', "json")[0] is True
    assert validate_code_syntax("{bad", "json")[0] is False
    assert validate_code_syntax("echo hi", "bash") == (True, "skip:bash")
    assert validate_code_syntax("", "bash")[0] is False


def test_auto_verify_page_all_rules_and_ir_items() -> None:
    """R1~R9 종단간 합격/불합격 판정, 세부 details 및 IR 항목 일괄 검증을 테스트한다."""
    good_md = (
        "# 핵심 알고리즘 인덱스\n\n"
        "네트워크 텐서 파라미터 가중치 편향 배열과 행렬 연산을 수행하며 값은 100과 200입니다. 수식 $x_1 + y_1$ 입니다.\n\n"
        "```python\n"
        "def calc(value):\n"
        "    return value + 100\n"
        "```\n\n"
        "| 항목 | 수치 |\n| --- | --- |\n| alpha | 100 |\n\n"
        "```figure\ntype: chart\ncaption: Fig 1\ndescription: 분포 요약 1\n```\n\n"
        "```figure\ntype: chart\ncaption: Fig 2\ndescription: 분포 요약 2\n```\n"
    )
    ocr_txt = "핵심 알고리즘 인덱스 네트워크 텐서 파라미터 가중치 편향\n배열과 행렬 연산을 수행하며 값은 100과 200입니다.\nalpha 100 Fig 1"
    opts = PageVerifyOptions(
        gold_text=ocr_txt,
        gold_codes=("def calc(value):\n    return value + 100\n", "x"),
        consensus_text=ocr_txt + " 추가토큰1 추가토큰2 추가토큰3",
    )
    verdict = auto_verify_page(good_md, ocr_txt, options=opts)
    assert verdict.page_passed is True
    assert verdict.unit_pass_rate == 1.0
    assert verdict.details["R6_code_syntax"] == "통과"

    # R1~R9 실패 및 경계: 짧은 consensus (<5), gold_text 앵커 0개, gold_code 미매칭(<0.5), 3-펜스 말미 닫힘, df 2글자 누락
    edge_md = "본문 텍스트\n```python\ndef fn_one():\n    return 1\n```\n```"
    edge_v = auto_verify_page(
        edge_md,
        "토큰하나 토큰둘 df",
        options=PageVerifyOptions(
            gold_text="x",
            gold_codes=("totally_different_long_function_definition_here()",),
            consensus_text="토큰하나",
        ),
    )
    assert "R1_gold_text" not in edge_v.rules
    assert "R2_gold_code" not in edge_v.rules
    # OCR 텍스트 없는 표 그라운딩 분기
    assert auto_verify_page("| a | b |\n| --- | --- |\n| 1 | 2 |\n", "").rules["R7_table_integrity"] is True

    # R1~R9 실패 케이스: 미닫힌 펜스, 미닫힌 $$, 퍼지 앵커 누락
    bad_md = "짧은 텍스트 10.5\n$$\nx_1\n```python\ndef broken(:\n"
    bad_ocr = "숫자 999 missingTokenOne missingTokenTwo missingTokenThree missingTokenFour alpha beta gamma"
    bad_verdict = auto_verify_page(
        bad_md,
        bad_ocr,
        options=PageVerifyOptions(gold_text="distinct_gold_term", gold_codes=("def calc(value): return value + 100",)),
    )
    assert bad_verdict.page_passed is False
    assert "R8_formula_integrity" in bad_verdict.details

    # 공허한 참 방어: OCR에 파이썬 코드가 있는데 마크다운 펜스가 누락된 경우
    missing_fence = auto_verify_page(
        "일반 문단 설명만 존재합니다.",
        "def foo():\n    return 1\nimport os\n",
    )
    assert missing_fence.rules["R6_code_syntax"] is False

    # perception_only & reading order threshold branch (콜아웃 포함 문서)
    callout_md = "① 첫째 ② 둘째 ③ 셋째 항목 설명과 충분한 길이의 본문입니다."
    p_verdict = auto_verify_page(
        callout_md,
        callout_md + " 추가단어1 추가단어2",
        options=PageVerifyOptions(perception_only=True),
    )
    assert "R6_code_syntax" not in p_verdict.rules

    # fuzzy typo match branch in _anchor_matches
    fuzzy_verdict = auto_verify_page(
        "MartalStatus Marital_Status income 알고리즘 설명 본문입니다.",
        "Marital_Status lncome missingTokenA",
    )
    assert "R3_anchor_retention" in fuzzy_verdict.rules
    assert auto_verify_page("no anchors here long enough", "x").unit_total >= 2

    # validate_ir_items
    ok_issues = validate_ir_items(
        [
            {"title": "A", "concept": "c", "target_code": "SELECT 1;", "lang": "sql"},
            {"title": "M", "concept": "mongo", "engine": "mongo", "target_code": "db.col.find({})"},
            {"title": "B", "concept": "bash", "target_code": "#!/bin/bash\ncase $1 in start) ;; esac\n"},
        ],
        target_lang="cpp",
    )
    assert ok_issues == ()
    bad_issues = validate_ir_items(
        [{"title": "", "concept": "", "target_code": "def broken(:"}],
        target_lang="python",
    )
    assert len(bad_issues) == 3


def test_cli_validate_command(tmp_path: Path) -> None:
    """`doctree validate` CLI가 도서 없음·정상 IR·스펙/구문 오류 종료 코드를 정확히 반환함을 검증한다."""
    proj = tmp_path / "proj"
    proj.mkdir()
    assert cli.main(["validate", str(proj), "--workspace-dir", str(tmp_path)]) == 1

    book_ok = proj / "content_data" / "BookOk"
    book_ok.mkdir(parents=True)
    (book_ok / "chap01.txt").write_text(
        "title: OK\n=== CONCEPT ===\nvalid concept\n=== TARGET_CODE ===\nx = 1\n",
        encoding="utf-8",
    )
    assert cli.main(["validate", str(proj), "--workspace-dir", str(tmp_path)]) == 0
    assert cli.main(["validate", str(proj), "BookOk", "--workspace-dir", str(tmp_path)]) == 0
    assert cli.main(["validate", str(proj), "OtherBook", "--workspace-dir", str(tmp_path)]) == 1

    book_bad = proj / "content_data" / "BookBad"
    book_bad.mkdir(parents=True)
    (book_bad / "chap01.txt").write_text(
        "title: Bad\n=== CONCEPT ===\nbroken\n=== TARGET_CODE ===\ndef broken(:\n",
        encoding="utf-8",
    )
    assert cli.main(["validate", str(proj), "BookBad", "--lang", "python", "--workspace-dir", str(tmp_path)]) == 1
