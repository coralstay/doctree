# ---
# title: test_reading_order_metrics
# description: 텍스트 정규화·편집 거리·층화 앵커 표집·반복 루프 검출·RNSS 및 읽기 순서 지표 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] verify_rules에서 분리된 reading_order_metrics의 순수 문자열·수치·읽기 순서 6대 지표의
#   정확 수식과 경계값(Levenshtein 삽입/삭제·빈 문자열 유사도·반복 3/4회·RNSS 5%·±15자 동률)을 검증한다.
#   참고: 『테스트 주도 개발』, ISO/IEC/IEEE 29119-4 Clause 5.2.3, Papadakis et al. (2019).
# [동작] 정규화·편집거리·유사도·앵커·반복 루프·RNSS·NID/Kendall τ_b/LIS 경계값을 단언한다.
# [확인] pytest tests/pipeline/test_reading_order_metrics.py 통과.
# [한계] 다단 PDF 좌표 기반 레이아웃 해석은 제외하고 1차원 오프셋 기반 지표만 검증한다.
from __future__ import annotations

from doctree.pipeline.reading_order_metrics import (
    compute_reading_order_metrics,
    deplot_rnss,
    edit_distance,
    extract_anchors,
    has_repetition_loop,
    norm_compact,
    normalize_compact,
    select_stratified_anchors,
    similarity,
)


def test_reading_order_metrics_and_text_helpers() -> None:
    """정규화 별칭, 편집 거리, 앵커 추출/표집, 반복 루프, RNSS 및 읽기 순서 지표를 검증한다."""
    assert normalize_compact("  Clean  Code ") == "cleancode"
    assert norm_compact is normalize_compact
    assert edit_distance("kitten", "sitting") == 3
    assert similarity("", "") == 1.0
    assert 0.5 < similarity("abcdef", "abcdeg") < 1.0

    anchors = extract_anchors("1장 개요\n성능 120.5 및 algorithm 데이터\n")
    assert "120.5" in anchors and "algorithm" in anchors
    assert len(select_stratified_anchors([f"tok{i}" for i in range(100)], max_count=10)) == 10

    assert has_repetition_loop("동일한 문장이 반복됩니다.\n" * 5) is True
    assert has_repetition_loop("서로 다른 첫 번째 문장입니다.\n두 번째 문장입니다.\n") is False

    assert deplot_rnss([], []) == {"rnss": 1.0, "ra_5pct": 1.0}
    assert deplot_rnss([10.0, 20.0], [10.0, 20.5])["ra_5pct"] == 1.0
    assert deplot_rnss([], [1.0]) == {"rnss": 0.0, "ra_5pct": 0.0}

    ordered = compute_reading_order_metrics([10, 50, 100, 180])
    assert ordered == {
        "nid": 1.0,
        "kendall_tau_b": 1.0,
        "lis_score": 1.0,
        "footrule_sim": 1.0,
        "ard_sim": 1.0,
        "block_coherence": 1.0,
    }
    reversed_metrics = compute_reading_order_metrics([200, 140, 80, 10])
    assert reversed_metrics == {
        "nid": 0.0,
        "kendall_tau_b": 0.0,
        "lis_score": 0.25,
        "footrule_sim": 0.0,
        "ard_sim": 0.0,
        "block_coherence": 1.0,
    }


def test_reading_order_metrics_exact_formulas_and_boundaries() -> None:
    """[ISO 29119-4 BVA·정확 오라클 회귀] 편집거리 삽입/삭제, 빈 문자열 유사도, 반복 3/4 경계, RNSS 5%, 6대 지표 정확값을 검증한다."""
    # 1) edit_distance 삽입/삭제/치환/빈 문자열 (curr[j-1]+1 -> +0 변이 킬)
    assert edit_distance("ab", "axb") == 1
    assert edit_distance("axb", "ab") == 1
    assert edit_distance("xab", "aby") == 2
    assert edit_distance("ab", "ba") == 2
    assert edit_distance("", "abc") == 3
    assert edit_distance("abc", "") == 3
    assert edit_distance("", "") == 0

    # 2) similarity 빈 문자열 한쪽만 빈 경우 0.0 (and -> or 변이 킬)
    assert similarity("", "abc") == 0.0
    assert similarity("abc", "") == 0.0
    assert similarity("abc", "abc") == 1.0

    # 3) select_stratified_anchors 기본값(45) 및 균등 간격 표집 정확 검증
    anchors_50 = [f"t{i}" for i in range(50)]
    assert len(select_stratified_anchors(anchors_50)) == 45
    assert select_stratified_anchors(anchors_50[:45]) == anchors_50[:45]
    assert select_stratified_anchors([f"t{i}" for i in range(10)], max_count=5) == ["t0", "t2", "t4", "t6", "t8"]

    # 4) has_repetition_loop: 3회(False) vs 4회(True), 구분선 전용 줄, 길이 11 vs 12, 인라인 4회 반복
    line12 = "abcdefghijkl"
    assert has_repetition_loop((line12 + "\n") * 3) is False
    assert has_repetition_loop((line12 + "\n") * 4) is True
    assert has_repetition_loop(("abcdefghijk\n") * 5) is False
    assert has_repetition_loop("---\n===\n***\n...\n" * 5) is False
    assert has_repetition_loop(("a_very_long_repeated_phrase_" * 4) + "\n") is True

    # 5) deplot_rnss 정확 5% 경계(rel_err==0.05 -> 1.0, 0.051 -> 0.0) 및 비대칭/초과 오차
    assert deplot_rnss([105.0], [100.0]) == {"rnss": 0.95, "ra_5pct": 1.0}
    assert deplot_rnss([105.1], [100.0]) == {"rnss": 0.949, "ra_5pct": 0.0}
    assert deplot_rnss([10.0, 20.0, 999.0], [10.0, 20.0]) == {"rnss": 0.6667, "ra_5pct": 1.0}
    assert deplot_rnss([1.0], []) == {"rnss": 0.0, "ra_5pct": 0.0}
    assert deplot_rnss([300.0], [100.0]) == {"rnss": 0.0, "ra_5pct": 0.0}


def test_compute_reading_order_metrics_count2_ties_and_partial_disorder() -> None:
    """[변이 회귀] count<2 vs count==2, ±15자 동률 경계(15 vs 16) 및 부분 무질서 6대 지표 정확값을 검증한다."""
    # count < 2 -> 모두 1.0, count == 2 역순 -> 0.0 (count < 2 -> <= 2 / < 3 변이 킬)
    assert compute_reading_order_metrics([42]) == {
        "nid": 1.0, "kendall_tau_b": 1.0, "lis_score": 1.0,
        "footrule_sim": 1.0, "ard_sim": 1.0, "block_coherence": 1.0,
    }
    assert compute_reading_order_metrics([100, 10]) == {
        "nid": 0.0, "kendall_tau_b": 0.0, "lis_score": 0.5,
        "footrule_sim": 0.0, "ard_sim": 0.0, "block_coherence": 1.0,
    }

    # ±15자 동률 경계: abs(diff)==15(tied) vs abs(diff)==16(discordant/concordant)
    assert compute_reading_order_metrics([100, 85]) == {
        "nid": 1.0, "kendall_tau_b": 0.5, "lis_score": 1.0,
        "footrule_sim": 0.0, "ard_sim": 0.0, "block_coherence": 1.0,
    }
    assert compute_reading_order_metrics([100, 84]) == {
        "nid": 0.0, "kendall_tau_b": 0.0, "lis_score": 0.5,
        "footrule_sim": 0.0, "ard_sim": 0.0, "block_coherence": 1.0,
    }
    assert compute_reading_order_metrics([100, 115])["kendall_tau_b"] == 0.5
    assert compute_reading_order_metrics([100, 116])["kendall_tau_b"] == 1.0

    # 부분 무질서 [200, 10, 140, 80] (ranks=[3, 0, 2, 1]): 모든 6대 지표가 비자명한 분수값을 가진다
    partial = compute_reading_order_metrics([200, 10, 140, 80])
    assert partial == {
        "nid": 0.3333,
        "kendall_tau_b": 0.3333,
        "lis_score": 0.5,
        "footrule_sim": 0.25,
        "ard_sim": 0.25,
        "block_coherence": 0.6667,
    }
