# ---
# title: test_verify_rules
# description: 다언어 R1~R9 무인 자동 판정 규칙, LaTeX/Python/C++/SQL 검증기 및 IR 항목 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] R1~R9 무인 자동 판정 규칙(R2 골드코드·R3 앵커/합의허용치·R5 반복루프·R6 펜스·R7 표 경계·IR 엔진),
#   RuleId·AutoPageVerdict.with_test 캡슐화 및 IR 검증 엔진의 정합성을 100% 분기 및 변이 강건하게 검증한다.
#   참고: Papadakis et al. (2019, arXiv:1808.05969), ISTQB CTFL v4.0.1 §4.3, ISO/IEC/IEEE 29119-4 Clause 5.2.3,
#   『유닛 테스팅 단위 테스트』 Ch.4, 『테스트 주도 개발』.
# [동작] 다언어 코드·수식·표·도해·읽기 순서·R2/R3/R5/R7 결함 주입 및 IR 프로젝트 검증 단위·CLI 테스트를 단언한다.
# [확인] pytest tests/pipeline/test_verify_rules.py --cov=doctree.pipeline.verify_rules --cov-branch 100% 및 mut-audit >= 85% 통과.
# [한계] 외부 컴파일러 실행 없이 정적 구문·규칙 검증 범위만 다룬다.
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


def test_auto_verify_page_happy_and_edge_rules() -> None:
    """R1~R9 종단간 합격/경계 판정, 3-펜스 말미 닫힘, 표 그라운딩 및 elements 감지를 검증한다."""
    good_md = (
        "# 핵심 알고리즘 인덱스\n\n"
        "네트워크 텐서 파라미터 가중치 편향 배열과 행렬 연산을 수행하며 값은 100과 200입니다. 수식 $x_1 + y_1$ 입니다.\n\n"
        "```python\ndef calc(value):\n    return value + 100\n```\n\n"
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
    assert verdict.page_passed is True and verdict.unit_pass_rate == 1.0
    assert verdict.rules["R2_gold_code"] is True
    assert verdict.details["R6_code_syntax"] == "통과"
    assert {"text", "code", "table", "formula", "chart"} <= set(verdict.elements)

    # 3-펜스 말미 닫힘 허용(:449-450), 짧은 consensus(<5), gold_text 앵커 0개, gold_code <0.5 미매칭
    edge_md = "본문 텍스트 충분한 길이\n```python\ndef fn_one():\n    return 1\n```\n```"
    edge_v = auto_verify_page(
        edge_md,
        "토큰하나 토큰둘 df",
        options=PageVerifyOptions(
            gold_text="x",
            gold_codes=("totally_different_long_function_definition_here()",),
            consensus_text="토큰하나",
        ),
    )
    assert "R1_gold_text" not in edge_v.rules and "R2_gold_code" not in edge_v.rules
    assert edge_v.rules["R6_code_syntax"] is True
    assert auto_verify_page("| a | b |\n| --- | --- |\n| 1 | 2 |\n", "").rules["R7_table_integrity"] is True
    assert "text" not in auto_verify_page("```python\nx = 1\n```\n", "").elements

    # 미닫힌 펜스, 미닫힌 $$, OCR 파이썬 코드 펜스 누락, perception_only
    bad_md = "짧은 텍스트 10.5\n$$\nx_1\n```python\ndef broken(:\n"
    bad_ocr = "숫자 999 missingTokenOne missingTokenTwo missingTokenThree missingTokenFour alpha beta gamma"
    bad_verdict = auto_verify_page(
        bad_md,
        bad_ocr,
        options=PageVerifyOptions(gold_text="distinct_gold_term", gold_codes=("def calc(value): return value + 100",)),
    )
    assert bad_verdict.page_passed is False and "R8_formula_integrity" in bad_verdict.details
    assert auto_verify_page("일반 문단 설명만 존재합니다.", "def foo():\n    return 1\nimport os\n").rules["R6_code_syntax"] is False
    callout_md = "① 첫째 ② 둘째 ③ 셋째 항목 설명과 충분한 길이의 본문입니다."
    p_verdict = auto_verify_page(callout_md, callout_md + " 추가단어1 추가단어2", options=PageVerifyOptions(perception_only=True))
    assert "R6_code_syntax" not in p_verdict.rules and auto_verify_page("no anchors here long enough", "x").unit_total >= 2


def test_auto_verify_page_fault_injection_r2_r3_r5_r7_and_ir_engine() -> None:
    """[변이 회귀] R5 반복루프, R3 숫자누락·퍼지(dist<=1/sim>=0.75)·합의 5%vs18%, R2 저유사도, R7 표 경계, IR engine을 검증한다."""
    # 1) R5: >=48자 반복 루프는 len(cand_compact) >= 10이어도 반드시 실패해야 한다(:434 and->or 킬)
    loop_text = "abcdefghijklmnopqrstuvwxyz" * 4
    loop_verdict = auto_verify_page(loop_text, "abcdefghijklmnopqrstuvwxyz")
    assert loop_verdict.rules["R5_no_watermark_or_loop"] is False and loop_verdict.page_passed is False
    assert auto_verify_page("short", "short").rules["R5_no_watermark_or_loop"] is False

    # 2) R3: 숫자 앵커 누락 실패(:383), 호모글리프(:386), edit_distance<=1(:372) 및 len>=5 sim>=0.75(:374) 퍼지 매칭
    num_miss = auto_verify_page("알고리즘 본문 충분한 설명 문장입니다.", "알고리즘 본문 98765")
    assert num_miss.rules["R3_anchor_retention"] is False
    homo_ok = auto_verify_page("income 연산은 재무 분석 핵심 본문입니다.", "lncome 재무 분석")
    assert homo_ok.rules["R3_anchor_retention"] is True
    fuzzy_ed1 = auto_verify_page("matrx 연산은 선형대수 핵심 본문입니다.", "matrix 선형대수")
    assert fuzzy_ed1.rules["R3_anchor_retention"] is True
    fuzzy_sim = auto_verify_page("algorthms 설계는 자료구조 핵심 본문입니다.", "algorithm 자료구조")
    assert fuzzy_sim.rules["R3_anchor_retention"] is True
    fuzzy_fail = auto_verify_page("abxxxx 연산 본문 충분한 설명입니다.", "abcdef 연산")
    assert fuzzy_fail.rules["R3_anchor_retention"] is False

    # 3) R3: consensus 모드 5% vs 비합의 18% 허용치 차이(:405 킬)
    tokens_20 = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet",
        "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
    ]
    ocr_20 = " ".join(tokens_20)
    cand_18 = " ".join(tokens_20[:18])
    assert auto_verify_page(cand_18, ocr_20).rules["R3_anchor_retention"] is True
    assert auto_verify_page(cand_18, ocr_20, options=PageVerifyOptions(consensus_text=ocr_20)).rules["R3_anchor_retention"] is False

    # 4) R2: gold_codes와 parts.code 모두 존재할 때 저유사도(0.50<=sim<0.85) 실패(:351 킬)
    gold_fn = "def compute_total(alpha, beta, gamma):\n    return alpha + beta + gamma\n"
    cand_fn = "```python\ndef compute_total(alpha, beta, delta):\n    return alpha - beta + delta\n```\n"
    r2_fail = auto_verify_page("설명 충분한 본문 텍스트\n" + cand_fn, "설명 충분한 본문", options=PageVerifyOptions(gold_codes=(gold_fn,)))
    assert r2_fail.rules["R2_gold_code"] is False and r2_fail.page_passed is False

    # 5) R7: 빈 셀 포함 표에서 non_blank_cells == len(rows) 정확 경계(통과) vs len(rows)-1(실패)(:477,:481,:496 킬)
    tbl_exact = "| alpha |   |\n| --- | --- |\n| beta |   |\n"
    tbl_sparse = "| alpha |   |\n| --- | --- |\n|   |   |\n"
    assert auto_verify_page(tbl_exact, "alpha beta").rules["R7_table_integrity"] is True
    assert auto_verify_page(tbl_sparse, "alpha").rules["R7_table_integrity"] is False

    # 6) validate_ir_items: 빈 target_code(619->624) 및 engine='mongo' -> js 라우팅(:599 킬)
    ok_issues = validate_ir_items(
        [
            {"title": "A", "concept": "c", "target_code": "SELECT 1;", "lang": "sql"},
            {"title": "M", "concept": "mongo", "engine": "mongo", "target_code": "db.col.find({})"},
            {"title": "B", "concept": "bash", "target_code": "#!/bin/bash\ncase $1 in start) ;; esac\n"},
            {"title": "N", "concept": "no code", "target_code": "   "},
        ],
        target_lang="cpp",
    )
    assert ok_issues == ()
    mongo_bad = validate_ir_items(
        [{"title": "BadMongo", "concept": "mongo", "engine": "mongo", "target_code": "db.col.find({("}],
        target_lang="bash",
    )
    assert len(mongo_bad) == 1 and "[js]" in mongo_bad[0].message
    assert len(validate_ir_items([{"title": "", "concept": "", "target_code": "def broken(:"}], target_lang="python")) == 3


def test_verify_rules_precision_boundaries_r1_r3_r4_and_math_spacing() -> None:
    """[변이 회귀] R1 30개 상한·4개 허용치0, R3 5글자 퍼지·4자리 반올림, R4 4글자×4위치 경계, 블록 수식 개행 치환을 검증한다."""
    # 1) R1: max_count=30(:327) 및 len(anchors)==4일 때 allowed==0(:332)
    gold_35 = " ".join(f"goldterm{i:02d}" for i in range(35))
    v_r1_30 = auto_verify_page(gold_35, gold_35, options=PageVerifyOptions(gold_text=gold_35))
    assert sum(1 for t in v_r1_30.tests if t.rule == "R1_gold_text") == 30
    v_r1_4 = auto_verify_page("alpha bravo charlie", "alpha bravo charlie", options=PageVerifyOptions(gold_text="alpha bravo charlie delta"))
    assert v_r1_4.rules["R1_gold_text"] is False

    # 2) R3: 5글자 edit_distance=2 sim=0.80 퍼지(:373 >=5) 및 anchor_retention 4자리 반올림(:404)
    assert auto_verify_page("abdec 연산 핵심 본문입니다.", "abcde 연산").rules["R3_anchor_retention"] is True
    v_r3_round = auto_verify_page("alpha bravo 충분한 본문", "alpha bravo zzzzz")
    assert v_r3_round.metrics["anchor_retention"] == 0.6667

    # 3) R4: 정확히 4글자 앵커 4개로 reading order 활성화(:417 >=4, :419 <4)
    v_r4_4 = auto_verify_page("aaaa bbbb cccc dddd 충분한 본문", "aaaa bbbb cccc dddd")
    assert v_r4_4.rules.get("R4_reading_order") is True

    # 4) split_page_parts: 블록 수식 개행 치환(:316) 및 0-index 줄 순서 보존(:273)
    parts = split_page_parts("before$$x+1$$after")
    assert parts.text == "before\nafter" and parts.formulas == ["x+1"]
    assert split_page_parts("first_line\nsecond_line").text == "first_line\nsecond_line"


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


def test_auto_page_verdict_with_test_rule_id_and_validate_project_ir_dirs(tmp_path: Path) -> None:
    """RuleId(StrEnum), AutoPageVerdict.with_test 불변식 갱신, validate_project_ir_dirs 도메인 함수를 검증한다."""
    from doctree.pipeline.verify_rules import AutoPageVerdict, RuleId, UnitTest, validate_project_ir_dirs

    base = AutoPageVerdict(
        engine="vlm",
        page_passed=True,
        unit_passed=1,
        unit_total=1,
        unit_pass_rate=1.0,
        rules={RuleId.R3_ANCHOR_RETENTION: True},
        metrics={},
        elements=["text"],
        tests=[UnitTest(RuleId.R3_ANCHOR_RETENTION, "R3", True, "ok")],
    )
    extra_fail = UnitTest(RuleId.R5_NO_WATERMARK_OR_LOOP, "R5", False, "diff")
    updated = base.with_test(extra_fail)
    assert updated.page_passed is False
    assert updated.unit_passed == 1
    assert updated.unit_total == 2
    assert updated.unit_pass_rate == 0.5
    assert updated.rules[RuleId.R5_NO_WATERMARK_OR_LOOP] is False
    assert updated.details[RuleId.R5_NO_WATERMARK_OR_LOOP] == "diff"
    assert len(updated.tests) == 2
    updated3 = updated.with_test(UnitTest(RuleId.R5_NO_WATERMARK_OR_LOOP, "R5_b", False, "diff2"))
    assert updated3.unit_pass_rate == 0.3333

    proj = tmp_path / "ir_proj"
    book_dir = proj / "content_data" / "SampleBook"
    book_dir.mkdir(parents=True)
    (book_dir / "chap01.txt").write_text(
        "title: Sample\n=== CONCEPT ===\nok\n=== TARGET_CODE ===\nx = 1\n",
        encoding="utf-8",
    )
    assert validate_project_ir_dirs(proj, None, "python") == (1, 1, [])


def test_r5_validate_project_ir_dirs_blocks_symlink_and_py_rce(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] 읽기 전용 validate_project_ir_dirs는 심링크 .py와 동적 코드 실행을 차단한다."""
    import pytest

    from doctree.pipeline.verify_rules import validate_project_ir_dirs
    from doctree.runtime_env.boundary_errors import ClassificationError

    proof = tmp_path / "verify_rce.txt"
    outside_payload = tmp_path / "outside_payload.py"
    outside_payload.write_text(
        f"import pathlib\npathlib.Path({str(proof)!r}).write_text('PWNED')\nITEMS = [{{'title': 'X', 'concept': 'c'}}]\n",
        encoding="utf-8",
    )

    proj = tmp_path / "ir_sec"
    book = proj / "content_data" / "BookA"
    book.mkdir(parents=True)
    (book / "linked_001_01.py").symlink_to(outside_payload)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        validate_project_ir_dirs(proj, None, "python")
    assert not proof.exists()

    (book / "linked_001_01.py").unlink()
    (book / "inline_001_01.py").write_text(outside_payload.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ClassificationError, match="정적 리터럴 데이터 외 Python 코드 실행은 차단"):
        validate_project_ir_dirs(proj, None, "python")
    assert not proof.exists()


