# ---
# title: test_code_syntax_validator
# description: Python AST·symtable 정적 의미론 및 C/C++/Java/TS/SQL/JSON 다언어 코드 구문 검증기 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] verify_rules에서 분리된 code_syntax_validator의 다언어 구문·Python 호모글리프/편집거리 오타·
#   다줄 프래그먼트 들여쓰기·닫힘 따옴표 직후 구분자·식별자 접두 비-raw 문자열·C++ 1'0 숫자 구분자·SQL R"( 경계를 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC/IEEE 29119-4 Clause 5.2.3, Papadakis et al. (2019, arXiv:1808.05969).
# [동작] Python/C++/SQL/JSON 정상·오류 블록, 경계 파서 입력 및 함수 스코프 OCR 오타(1/l, m/rn)를 단언한다.
# [확인] pytest tests/pipeline/test_code_syntax_validator.py --cov=doctree.pipeline.code_syntax_validator --cov-branch 100% 및 mut-audit >= 85% 통과.
# [한계] 외부 컴파일러(g++/javac) 실행이 아닌 정적 AST·구분자 균형 검증 범위만 다룬다.
from __future__ import annotations

from doctree.pipeline.code_syntax_validator import (
    code_parses_python,
    diagnose_python_block,
    homoglyph_norm,
    strip_repl_prompts,
    validate_code_syntax,
    verify_python_static_semantics,
)


def test_code_syntax_validator_multilang_and_homoglyphs() -> None:
    """Python AST·호모글리프·REPL, C++ raw string/digit sep, SQL, JSON 구문 검증을 확인한다."""
    assert homoglyph_norm("rn01vv") == "molw"
    assert strip_repl_prompts(">>> x = 1\n... x + 2") == "x = 1\nx + 2"
    assert code_parses_python(">>> x = 1\n>>> print(x)") is True
    assert code_parses_python("if x > 0:", allow_fragment=True) is True
    assert code_parses_python("def broken(:", allow_fragment=False) is False

    sem_ok, sem_msg = verify_python_static_semantics("def f(value):\n    return va1ue\n")
    assert not sem_ok and "va1ue" in sem_msg

    lib_ok, lib_msg = verify_python_static_semantics("import numpy as np\nx = np.arrav([1, 2])\n")
    assert not lib_ok and "np.arrav" in lib_msg
    assert "OCR" in diagnose_python_block("x = np.artay([1])")

    assert validate_code_syntax('int x = 1\'000; auto s = R"raw(a(b)raw";', "cpp")[0] is True
    assert validate_code_syntax("int main() { return 0;", "cpp")[0] is False
    assert validate_code_syntax("SELECT (1 + 2) FROM dual -- (ignored", "sql")[0] is True
    assert validate_code_syntax('{"a": 1}', "json")[0] is True
    assert validate_code_syntax("{bad", "json")[0] is False


def test_code_syntax_validator_homoglyph_branches_dedent_and_repl_prompts() -> None:
    """[변이 회귀] 비호모글리프 dist-1·rn/m dist-2 오타, 대문자 클래스/오타, 복수 로컬 변수, _dedent·In [N]: REPL을 검증한다."""
    from doctree.pipeline.code_syntax_validator import _dedent

    # 1) strip_repl_prompts: In [1]: 제거 vs 일반 배열 인덱싱 arr[0]: 및 미완성 In [ 보존 (:85)
    assert strip_repl_prompts("In [1]: x = 1\n  In [2]: y = 2\narr[0]: 1\nIn [broken") == "x = 1\ny = 2\narr[0]: 1\nIn [broken"

    # 2) _dedent: 빈 줄/최소 들여쓰기 미만 줄 보존 및 공백 전용 입력 (:97)
    assert _dedent(["    x = 1", "", " ", "    y = 2"]) == ["x = 1", "", " ", "y = 2"]
    assert _dedent(["", "   "]) == ["", "   "]

    # 3) _collect_free_references: 유사 로컬 변수 2개, 복수 파라미터, import 심볼 정상 허용 (:119)
    assert verify_python_static_semantics("def f():\n    val_a = 1\n    val_b = 2\n    return val_a + val_b\n")[0] is True
    assert verify_python_static_semantics("def f(item_a, item_b):\n    return item_a + item_b\n")[0] is True
    assert verify_python_static_semantics("import math\ndef f(maths):\n    return math.sqrt(maths)\n")[0] is True

    # 4) _is_suspect_homoglyph_typo: 비호모글리프 dist-1, rn/m dist-2, 대문자 오타 vs 클래스명, 2/3글자·복수형 경계 (:128,:130,:132)
    ok_d1, msg_d1 = verify_python_static_semantics("def f(value):\n    return valne\n")
    assert not ok_d1 and "valne" in msg_d1
    ok_rn, msg_rn = verify_python_static_semantics("def f(name):\n    return narne\n")
    assert not ok_rn and "narne" in msg_rn
    ok_upper_typo, _ = verify_python_static_semantics("def f(count_l):\n    return Count_1\n")
    assert not ok_upper_typo
    assert verify_python_static_semantics("def f(city):\n    return City(city)\n")[0] is True
    assert verify_python_static_semantics("def f(ab):\n    return ac\n")[0] is True
    assert verify_python_static_semantics("def f(abc):\n    return abd\n")[0] is False
    assert verify_python_static_semantics("def f(item):\n    return items\n")[0] is True
    assert verify_python_static_semantics("def f(items):\n    return item\n")[0] is True
    assert verify_python_static_semantics("   ")[0] is True


def test_code_syntax_validator_cpp_raw_string_index0_delimiters_and_fragments() -> None:
    """[변이 회귀] C++ raw string 내부 인용부호·미닫힘, 인덱스 0 불일치 구분자, 숫자 구분자·주석·프래그먼트·빈 블록을 검증한다."""
    # 1) C++ raw string 내부에 큰따옴표와 짝 안 맞는 괄호 포함 (_skip_cpp_raw_string :273-276 킬)
    assert validate_code_syntax('auto s = R"raw(say "hi" (oops)raw";', "cpp")[0] is True
    ok_unclosed_raw, msg_unclosed_raw = validate_code_syntax('auto s = R"raw(unterminated', "cpp")
    assert not ok_unclosed_raw and "raw" in msg_unclosed_raw
    assert validate_code_syntax('auto s = fooR"(ok)";', "cpp")[0] is True

    # 2) 인덱스 0 불일치 구분자(C++/SQL) (:293 cursor=0->1 킬)
    assert validate_code_syntax(")", "cpp")[0] is False
    assert validate_code_syntax("{x", "cpp")[0] is False
    assert validate_code_syntax(")", "sql")[0] is False
    assert validate_code_syntax("(SELECT 1", "sql")[0] is False

    # 3) 이스케이프 따옴표, 미닫힘 따옴표, 블록 주석, C++ 16진 숫자 구분자, 빈 블록, 미지원 언어
    assert validate_code_syntax('auto s = "he said \\"(\\""; /* (ignored */', "cpp")[0] is True
    assert validate_code_syntax('auto s = "unclosed', "cpp")[0] is False
    assert validate_code_syntax("int x = 0x1'aF;", "cpp")[0] is True
    assert validate_code_syntax("char c = 'a;", "cpp")[0] is False
    assert validate_code_syntax("   ", "python")[0] is False
    assert validate_code_syntax("   ", "cpp")[0] is False
    assert validate_code_syntax("   ", "sql")[0] is False
    assert validate_code_syntax("   ", "yaml")[0] is False
    assert validate_code_syntax("key: 1", "yaml") == (True, "skip:yaml")

    # 4) 들여쓰기 프래그먼트 및 diagnose_python_block SyntaxError 진단
    assert code_parses_python("        x = 1\n        y = 2", allow_fragment=True) is True
    assert code_parses_python("x = 1\nif cond:\n    if inner:", allow_fragment=True) is True
    assert code_parses_python("def f():\n    return 1\n", allow_fragment=False) is True
    assert code_parses_python("   ", allow_fragment=False) is True
    assert "SyntaxError (L1:" in diagnose_python_block("def broken(:")
    assert diagnose_python_block("x = 1") == "정상"
    assert diagnose_python_block("if cond:") == "정상"


def test_code_syntax_validator_parser_boundaries_quotes_raw_digits_and_sql() -> None:
    """[Round 4 변이 회귀] 닫힘 따옴표 직후 구분자(:251), 식별자+R\"(:230), 1'0 숫자구분자(:260,:262), SQL R\"(:273)를 검증한다."""
    # 1) 닫힘 따옴표 직후 닫힘 괄호 건너뜀 방지(:251 cursor+1 -> cursor+2 킬)
    assert validate_code_syntax('foo("a")', "cpp")[0] is True
    assert validate_code_syntax('foo("a"', "cpp")[0] is False
    assert validate_code_syntax('foo("a"))', "cpp")[0] is False
    assert validate_code_syntax("SELECT ('a')", "sql")[0] is True

    # 2) 식별자/언더스코어 접두 비-raw 문자열과 offset 0 raw 문자열(:230 isalnum() or == '_' 킬)
    assert validate_code_syntax('auto a = fooR"(not_raw";', "cpp")[0] is True
    assert validate_code_syntax('auto b = _R"(not_raw";', "cpp")[0] is True
    assert validate_code_syntax('R"(raw_at_zero)"', "cpp")[0] is True
    assert validate_code_syntax('R"(unclosed_at_zero', "cpp")[0] is False

    # 3) C++ 단일 자릿수 구분자 1'0 및 문자열 끝 경계(:260,:262 킬) + SQL 비적용 확인
    assert validate_code_syntax("int x = 1'0;", "cpp")[0] is True
    assert validate_code_syntax("1'0", "cpp")[0] is True
    assert validate_code_syntax("'0", "cpp")[0] is False
    assert validate_code_syntax("SELECT 1'0", "sql")[0] is False

    # 4) SQL에서 R"(는 C++ raw string으로 파싱하지 않는다(:273 line_comment=='//' and -> or 킬)
    assert validate_code_syntax('SELECT \'a\' FROM t WHERE x = R"(ok"', "sql")[0] is True

    # 5) 단위 전용 100% 커버리지 및 _build_fragment_candidates(:180,:181,:182)·_validate_python_block·diagnose(:226) 검증
    import ast

    from doctree.pipeline.code_syntax_validator import _check_lib_attribute_typos

    assert _check_lib_attribute_typos(ast.parse("x = 1")) == ""
    assert code_parses_python("    a = 1234567890\nb = 1", allow_fragment=True) is True
    assert code_parses_python("        a = 1\n    b = 2\nc = 3", allow_fragment=True) is True
    assert code_parses_python("if == broken", allow_fragment=True) is False
    assert "SyntaxError (L1:C1):" in diagnose_python_block("x = 'a\x00b'")
    assert "OCR 식별자 오타" in diagnose_python_block("def f(val_l):\n    return val_1\n")
    assert verify_python_static_semantics("import np\nnp.foobar(1)\n")[0] is True
    assert validate_code_syntax('auto y = R"hdr";', "cpp")[0] is True
    assert validate_code_syntax("x = np.artay([1])", "python")[0] is False
    assert validate_code_syntax("def f(v_l):\n    return v_1\n", "python")[0] is False
    assert validate_code_syntax("def broken(:", "python", allow_fragment=False)[0] is False
    assert validate_code_syntax("x = 1", "python")[0] is True
