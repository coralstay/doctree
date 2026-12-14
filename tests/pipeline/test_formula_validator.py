# ---
# title: test_formula_validator
# description: LaTeX 수식 AST·행렬·이항 연산자 진단 및 ```figure 스키마 검증기 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] verify_rules에서 분리된 formula_validator의 LaTeX 중괄호 음수 깊이·이스케이프 홀짝·LIFO 환경·
#   행렬 열 일치·이항 연산자 및 figure 스키마 앵커/플레이스홀더 계약을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC/IEEE 29119-4, Papadakis et al. (2019).
# [동작] 정상·오류 수식과 figure/mermaid/캡션 입력으로 diagnose_formula_syntax·figure_schema_ok·extract_page_figure_captions를 단언한다.
# [확인] pytest tests/pipeline/test_formula_validator.py 통과.
# [한계] 외부 TeX 엔진 컴파일은 범위 밖이며 정적 구문 정합성만 검증한다.
from __future__ import annotations

from doctree.pipeline.formula_validator import (
    diagnose_formula_syntax,
    extract_page_figure_captions,
    figure_schema_ok,
    formula_syntax_ok,
    parse_figure_fields,
)


def test_formula_syntax_and_figure_schema_validation() -> None:
    """LaTeX 수식 정상·오류 진단, 행렬 열 일치, 그림 스키마 및 캡션 추출을 검증한다."""
    assert formula_syntax_ok(r"\frac{a}{b} + \left(x\right)") is True
    ok_empty, msg_empty = diagnose_formula_syntax("   ")
    assert not ok_empty and "빈 수식" in msg_empty

    ok_brace, msg_brace = diagnose_formula_syntax(r"\frac{a}{b}}")
    assert not ok_brace and "중괄호" in msg_brace

    ok_lr, msg_lr = diagnose_formula_syntax(r"\right) \left(")
    assert not ok_lr and r"\right" in msg_lr

    ok_mat, msg_mat = diagnose_formula_syntax(r"\begin{pmatrix} 1 & 2 \\ 3 \end{pmatrix}")
    assert not ok_mat and "행렬" in msg_mat

    ok_bin, msg_bin = diagnose_formula_syntax(r"\frac{a}")
    assert not ok_bin and "인자 누락" in msg_bin

    assert figure_schema_ok("flowchart LR\n  A --> B") == (True, "figure")
    fields = parse_figure_fields("type: chart\ncaption: Fig 1\ndescription: Growth\n  - steady")
    assert fields["type"] == "chart"
    assert "steady" in fields["description"]
    assert figure_schema_ok("type: chart\ncaption: Fig 1\ndescription: Growth") == (True, "chart")
    assert figure_schema_ok("type: chart\ndescription: <placeholder>") == (False, "chart")

    captions = extract_page_figure_captions("본문\n그림 1.2 시스템 구조\nFigure 3: Pipeline\n")
    assert len(captions) == 2


def test_formula_validator_escape_parity_negative_depth_lifo_matrix_and_r9_guards() -> None:
    """[변이 회귀] 음수 깊이 중괄호, 이스케이프 홀짝, 중첩 환경 LIFO, array/aligned 행렬, 이항 연산자 및 R9 앵커 게이트를 검증한다."""
    # 1) 순깊이 0이지만 중간 음수 깊이(-1) 중괄호 거부 (depth < 0 -> < -1 변이 킬)
    assert formula_syntax_ok(r"a } + { b") is False
    assert formula_syntax_ok(r"a { b") is False

    # 2) 이스케이프 역슬래시 홀짝 (backslashes % 2 == 1 -> % 3 == 1 변이 킬)
    assert formula_syntax_ok(r"\{a") is True
    assert formula_syntax_ok(r"\\{a}") is True
    assert formula_syntax_ok(r"\\{a") is False
    assert formula_syntax_ok(r"\\\{a}") is False

    # 3) 중첩 LaTeX 환경 LIFO 검증 (stack[-1] -> stack[-0] 변이 킬) 및 미닫힘/여분 \end
    assert formula_syntax_ok(r"\begin{equation}\begin{pmatrix} a \end{equation}\end{pmatrix}") is False
    assert formula_syntax_ok(r"\begin{equation}\begin{pmatrix} 1 & 2 \\ 3 & 4 \end{pmatrix}\end{equation}") is True
    assert formula_syntax_ok(r"\begin{equation} x") is False
    assert formula_syntax_ok(r"\end{equation}") is False
    assert formula_syntax_ok(r"\left( x") is False

    # 4) array 열 명세 제거 vs pmatrix 및 aligned/align 다중 열 예외 (:102,:104)
    assert formula_syntax_ok(r"\begin{array}{cc} \\ 1 & 2 \\ 3 & 4 \end{array}") is True
    assert formula_syntax_ok(r"\begin{pmatrix} {1 & 2} \\ 3 \end{pmatrix}") is False
    assert formula_syntax_ok(r"\begin{aligned} a &= 1 \\ b & c &= 2 \end{aligned}") is True
    assert formula_syntax_ok(r"\begin{pmatrix} 1 & 2 \end{pmatrix}") is True

    # 5) 이항 연산자 2자리 단축·2번째 중괄호 누락·말미 미완성·이중 첨자
    assert formula_syntax_ok(r"\frac12") is True
    assert formula_syntax_ok(r"\frac{a}\beta") is True
    assert formula_syntax_ok(r"\frac{a}b") is False
    assert formula_syntax_ok(r"\sqrt") is False
    assert formula_syntax_ok(r"x^a^b") is False

    # 6) R9 figure 스키마: 앵커 없는 chart 거부, graphic 예외 허용, 플레이스홀더 한쪽 꺾쇠, type 분할 및 들여쓰기 연속줄
    assert figure_schema_ok("type: chart\ndescription: valid desc without anchor") == (False, "chart")
    assert figure_schema_ok("type: graphic\ndescription: valid graphic without anchor") == (True, "graphic")
    assert figure_schema_ok("type: chart | bar (2026)\ncaption: <not-closed\ndescription: not-opened>") == (True, "chart")
    assert figure_schema_ok("type: unknown_kind\ncaption: Fig 2\ndescription: ok") == (True, "figure")
    parsed = parse_figure_fields(
        "> description: intro\n"
        "  - bullet: detail\n"
        "    nested_unknown: stays_in_desc\n"
        "    caption: Inner Cap\n"
    )
    assert parsed["caption"] == "Inner Cap"
    assert "nested_unknown" not in parsed
    assert "bullet: detail" in parsed["description"] and "nested_unknown: stays_in_desc" in parsed["description"]
