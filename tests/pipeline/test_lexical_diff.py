# ---
# title: test_lexical_diff
# description: Stage 1-B 평문 정제, 마크다운 역변환 및 Stage 2 어휘·숫자 보존율 검증 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] two_stage_vlm에서 분리된 lexical_diff의 평문 정제(밀착 표·단일열 파이프), 금지 번역 차단,
#   어휘·숫자 재현율/정밀도 정확 경계·4자리 반올림·12개 절삭·도해 리터럴 유지 및 역변환 계약을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC/IEEE 29119-4 Clause 5.2.3, Papadakis et al. (2019, arXiv:1808.05969).
# [동작] 정상 변환·환각 추가·금지 번역·도해 리터럴/스킵·비병합 한글 줄바꿈·15토큰 절삭·밀착 표 역변환 시나리오를 단언한다.
# [확인] pytest tests/pipeline/test_lexical_diff.py --cov=doctree.pipeline.lexical_diff --cov-branch 100% 및 mut-audit >= 85% 통과.
# [한계] 멀티셋 토큰 보존율만 검증하며 읽기 순서 검증은 test_reading_order_metrics.py에서 다룬다.
from __future__ import annotations

from doctree.pipeline.lexical_diff import (
    LexicalDiffReport,
    markdown_to_plain_vlm_text,
    sanitize_stage1b_plain_text,
    verify_lexical_preservation,
)


def test_lexical_diff_sanitize_verify_and_markdown_roundtrip() -> None:
    """평문 정제, 어휘·숫자 보존율 합격/불합격, 금지 번역 차단 및 마크다운 역변환을 검증한다."""
    sanitized = sanitize_stage1b_plain_text("```text\n# 제목\n| A | B |\n| --- | --- |\n| 1 | 2 |\n```")
    assert "```" not in sanitized
    assert "A\tB" in sanitized and "1\t2" in sanitized

    vlm_txt = "알고리즘 성능은 99.5 이고 비용은 42 입니다."
    good_md = "## 알고리즘 성능은 99.5 이고 비용은 42 입니다."
    report = verify_lexical_preservation(vlm_txt, good_md)
    assert isinstance(report, LexicalDiffReport)
    assert report.passed is True
    assert report.token_recall == 1.0 and report.numeric_recall == 1.0
    assert report.non_figure_precision == 1.0
    assert report.missing_tokens == [] and report.invented_tokens == []

    bad_md = good_md + "\n# [Python 변환 코드]\nprint(1)"
    bad_report = verify_lexical_preservation(vlm_txt, bad_md)
    assert bad_report.passed is False and bad_report.has_forbidden_translation is True

    plain = markdown_to_plain_vlm_text("## 제목\n\n```python\n# [Python 변환 코드]\nx = 1\n```\n본문 **강조**\n")
    assert "x = 1" not in plain
    assert "본문 강조" in plain


def test_lexical_diff_exact_precision_recall_boundaries_and_missing_tokens() -> None:
    """[ISO 29119-4 BVA·변이 회귀] 50% 환각 정밀도, 단일 토큰 0 적중, 정확 임계치(0.975/0.985/0.965) 및 누락 토큰을 검증한다."""
    # 1) 50% 환각 정밀도 (sum(1) -> sum(2) 변이 킬) 및 빈 입력/누락 토큰 검증
    half_halluc = verify_lexical_preservation("alpha beta", "alpha beta ghostone ghosttwo")
    assert half_halluc.non_figure_precision == 0.5
    assert half_halluc.passed is False
    assert half_halluc.invented_tokens == ["ghostone", "ghosttwo"]
    assert half_halluc.missing_tokens == []

    drop_rep = verify_lexical_preservation("alpha alpha beta", "alpha beta")
    assert drop_rep.missing_tokens == ["alpha"]

    # 2) 단일 토큰/단일 숫자 total == 1 0적중 (total <= 0 -> <= 1 변이 킬) 및 빈 소스 분기
    assert verify_lexical_preservation("alpha", "beta").token_recall == 0.0
    assert verify_lexical_preservation("42", "99").numeric_recall == 0.0
    empty_ok = verify_lexical_preservation("...", "...")
    assert empty_ok.passed is True and empty_ok.token_recall == 1.0 and empty_ok.non_figure_precision == 1.0
    assert verify_lexical_preservation("...", "# [Python 변환 코드]\nx=1").passed is False

    # 3) 정확 임계치 경계: token_recall==0.975, numeric_recall==0.985, non_figure_precision==0.965 (>= vs > 변이 킬)
    words_40 = [f"tok{i:02d}w" for i in range(40)]
    rep_tok_pass = verify_lexical_preservation(" ".join(words_40), " ".join(words_40[:39]))
    assert rep_tok_pass.token_recall == 0.975 and rep_tok_pass.passed is True
    rep_tok_fail = verify_lexical_preservation(" ".join(words_40), " ".join(words_40[:38]))
    assert rep_tok_fail.token_recall == 0.95 and rep_tok_fail.passed is False

    nums_200 = [str(1000 + i) for i in range(200)]
    rep_num_pass = verify_lexical_preservation(" ".join(nums_200), " ".join(nums_200[:197]))
    assert rep_num_pass.numeric_recall == 0.985 and rep_num_pass.passed is True
    rep_num_fail = verify_lexical_preservation(" ".join(nums_200), " ".join(nums_200[:196]))
    assert rep_num_fail.numeric_recall == 0.98 and rep_num_fail.passed is False

    base_193 = [f"word{i:03d}x" for i in range(193)]
    halluc_7 = [f"fake{i}z" for i in range(7)]
    rep_prec_pass = verify_lexical_preservation(" ".join(base_193), " ".join([*base_193, *halluc_7]))
    assert rep_prec_pass.non_figure_precision == 0.965 and rep_prec_pass.passed is True
    rep_prec_fail = verify_lexical_preservation(" ".join(base_193), " ".join([*base_193, *halluc_7, "extra8z"]))
    assert rep_prec_fail.passed is False

    # 4) 줄바꿈 한글 병합 vs 비병합(:106 m.group(0) 킬) 및 도해 리터럴/스킵 필터(:115,:117 킬)
    wrapped = verify_lexical_preservation("알고\n리즘 분석", "알고리즘 분석\n```figure\ntype: chart\ndescription: extra\n```")
    assert wrapped.passed is True and wrapped.token_recall == 1.0 and wrapped.non_figure_precision == 1.0
    non_merged = verify_lexical_preservation("가나\n다라", "가나 다라")
    assert non_merged.passed is True and non_merged.token_recall == 1.0

    fig_lit_md = "본문\n```figure\ncaption: 그림캡션\nlabels: 라벨원\ndescription: 스킵설명\n```"
    fig_lit_ok = verify_lexical_preservation("그림캡션 라벨원 본문", fig_lit_md)
    assert fig_lit_ok.passed is True and fig_lit_ok.token_recall == 1.0
    fig_skip_miss = verify_lexical_preservation("본문 스킵설명", fig_lit_md)
    assert fig_skip_miss.passed is False and fig_skip_miss.missing_tokens == ["스킵설명"]

    # 5) >12개 누락/환각 토큰 절삭(:130,:149) 및 비유한소수 4자리 반올림(:154-156)
    src_15 = " ".join(f"src{i:02d}" for i in range(15))
    inv_15 = " ".join(f"inv{i:02d}" for i in range(15))
    rep_trunc = verify_lexical_preservation(src_15, inv_15)
    assert len(rep_trunc.missing_tokens) == 12 and len(rep_trunc.invented_tokens) == 12
    rep_round = verify_lexical_preservation("100 200 300", "100 200 extra")
    assert rep_round.token_recall == 0.6667
    assert rep_round.numeric_recall == 0.6667
    assert rep_round.non_figure_precision == 0.6667


def test_lexical_diff_fence_preservation_math_table_and_figure_unwrapping() -> None:
    """[변이 회귀] 밀착 표·단일열 파이프(:87,:88,:194,:195), labels 뒤 caption(:175), 구분선 무빈줄(:190) 및 도해 역변환을 검증한다."""
    # 1) sanitize_stage1b_plain_text: 밀착 표(|A|1|), 단일열 파이프(|x|), 4칸 들여쓰기 및 구분선 없는 파이프 보존
    s1b = sanitize_stage1b_plain_text("가  나<sup>2</sup>\n    다  라\n| raw | pipe |")
    assert "가 나 2" in s1b and "    다  라" in s1b and "| raw | pipe |" in s1b
    s1b_tight = sanitize_stage1b_plain_text("헤더\n|A|1|\n|---|---|\n|x|")
    assert s1b_tight == "헤더\nA\t1\n|x|"

    # 2) markdown_to_plain_vlm_text: 밀착 표, 단일열 파이프, 구분선 무빈줄(:190), labels 뒤 caption(:175)
    assert markdown_to_plain_vlm_text("첫줄\n---\n둘째줄") == "첫줄\n둘째줄"
    assert markdown_to_plain_vlm_text("|A|1|\n|---|---|\n|x|") == "A\t1\n|x|"
    after_labels_fig = "```figure\nlabels: alpha, beta\ncaption: [Fig After Labels]\ndescription: drop me\n```"
    assert markdown_to_plain_vlm_text(after_labels_fig) == "[그림] Fig After Labels\nalpha, beta"

    # 3) 비번역 Python 코드 블록 보존, 수식/구분선/표 역변환, 도해 N/A 필터
    md_sample = (
        "## 제목\n---\n$$x + 1$$\n"
        "| col1 | col2 |\n| --- | --- |\n| v1 | v2 |\n"
        "```python\n# keep comment heading\nmsg = '**keep bold**'\ny = 2\n```\n"
        "```figure\ntype: chart\ncaption: [그림 1 성능 추이]\nlabels: A, B\ndata: N/A\ndescription: skip desc\n보조 리터럴 줄\n```\n"
    )
    plain = markdown_to_plain_vlm_text(md_sample)
    lines = plain.splitlines()
    assert "---" not in lines and "| --- | --- |" not in lines
    assert "x + 1" in lines and "$$x + 1$$" not in plain
    assert "col1\tcol2" in lines and "v1\tv2" in lines
    assert "# keep comment heading" in lines and "msg = '**keep bold**'" in lines and "y = 2" in lines
    assert "[그림] 그림 1 성능 추이" in lines and "A, B" in lines and "보조 리터럴 줄" in lines
    assert "N/A" not in plain and "skip desc" not in plain and "type: chart" not in plain
