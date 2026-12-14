# ---
# title: test_vlm_prompts
# description: VLM 프롬프트 템플릿, 광학 혼동 감지기, 블록 인지형 불일치 추출기 및 외곽 펜스 정리 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] VLM 프롬프트 템플릿, 광학 혼동 감지기, 블록 인지 불일치 추출기(종류/우선순위/도해 필터/중복 방지) 및
#   외곽 펜스 제거·JSON 요소 파싱 동작을 100% 분기 및 변이 강건하게 검증한다.
#   참고: Papadakis et al. (2019, arXiv:1808.05969), ISTQB CTFL v4.0.1 §4.3, ISO/IEC/IEEE 29119-4 Clause 5.2.3,
#   『유닛 테스팅 단위 테스트』 Ch.4.
# [동작] 숫자/연산자/호모글리프/한글 음절 혼동, 블록별 태그·priority_score 가중치·ocr_only/vlm_only 정확 바인딩·leftovers 비중복·4펜스 보존·래핑 JSON을 단언한다.
# [확인] pytest tests/pipeline/test_vlm_prompts.py --cov=doctree.pipeline.vlm_prompts --cov-branch 100% 및 mut-audit >= 85% 통과.
# [한계] 모델 응답 생성 품질이 아닌 프롬프트·불일치 추출 순수 로직만 검증한다.
"""`vlm_prompts.py` 100% 분기 커버리지 단위 테스트."""
from __future__ import annotations

from doctree.pipeline.vlm_prompts import (
    ELEMENT_NAMES,
    HINT_STYLES,
    TRANSCRIBE_PROMPT,
    detect_optical_confusion,
    extract_disagreements,
    format_disagreements,
    parse_elements,
    strip_outer_fence,
)


def test_optical_confusion_detection() -> None:
    """숫자·연산자·영문 호모글리프·한글 단일 음절 광학 혼동 패턴 판별 및 경계 조건을 검증한다."""
    assert "strict" in HINT_STYLES and TRANSCRIBE_PROMPT
    assert detect_optical_confusion("", "abc") == ""
    assert detect_optical_confusion("abc", "") == ""
    assert detect_optical_confusion("abc", "abc") == ""
    assert "숫자" in detect_optical_confusion("108", "178")
    assert "숫자" in detect_optical_confusion("3.14", "3.74")
    assert detect_optical_confusion("108", "abc") == ""
    assert "코드 기호" in detect_optical_confusion("]", "1")
    assert "코드 기호" in detect_optical_confusion("1", "]")
    assert "코드 기호" in detect_optical_confusion("]", "12")
    assert "코드 기호" in detect_optical_confusion("12", "]")
    assert detect_optical_confusion("]", "123") == ""
    assert detect_optical_confusion("123", "]") == ""
    assert "영문 호모글리프" in detect_optical_confusion("kernel", "kerne1")
    assert "영문 호모글리프" in detect_optical_confusion("return", "retum")
    assert "철자" in detect_optical_confusion("alpha", "alxha")
    assert "철자" in detect_optical_confusion("alpha", "alphab")
    assert detect_optical_confusion("alpha", "alphabc") == ""
    assert detect_optical_confusion("1abc", "1abd") == ""
    assert detect_optical_confusion("alpha", "abc!") == ""
    assert "한글" in detect_optical_confusion("자료구조", "자류구조")
    assert detect_optical_confusion("자료구조", "자류구주") == ""
    assert detect_optical_confusion("자료", "전혀다른") == ""


def test_extract_and_format_disagreements_exact_semantics_and_leftovers() -> None:
    """ocr_only/vlm_only 정확 바인딩, 포맷 레이블, leftovers 비중복, 빈 입력 및 구두점 스킵을 검증한다."""
    assert extract_disagreements("", "") == []
    vlm_only_empty_ocr = extract_disagreements("onlyVlmToken", "")
    assert len(vlm_only_empty_ocr) == 1
    assert vlm_only_empty_ocr[0].kind == "vlm_only" and vlm_only_empty_ocr[0].vlm_span == "onlyVlmToken"
    ocr_only_empty_vlm = extract_disagreements("", "onlyOcrToken")
    assert len(ocr_only_empty_vlm) == 1
    assert ocr_only_empty_vlm[0].kind == "ocr_only" and ocr_only_empty_vlm[0].ocr_span == "onlyOcrToken"
    assert ocr_only_empty_vlm[0].block_type == "prose"

    md = (
        "# 1장 서론\n\n"
        "본문에서 값이 100 이고 연산자 = 와 비교 여기 vlmAddedOnly 끝 입니다.\n\n"
        "```python\n# [Python 변환 코드]\ntranslatedHidden = 1\n```\n\n"
        "```python\n01 def f(a):\n02     return a + 10\n```\n"
    )
    ocr = (
        "1장 서론\n"
        "본문에서 값이 180 이고 연산자 - 와 비교 여기 끝 입니다. ocrInsertedOnly\n"
        "def f(a): return a + 10\n"
    )
    diffs = extract_disagreements(md, ocr, max_items=10)
    replace_100 = [d for d in diffs if d.kind == "replace" and d.vlm_span == "100"]
    ocr_only = [d for d in diffs if d.kind == "ocr_only"]
    vlm_only = [d for d in diffs if d.kind == "vlm_only"]
    assert len(replace_100) == 1 and replace_100[0].ocr_span == "180" and replace_100[0].confusion_hint
    assert [d.ocr_span for d in ocr_only] == ["ocrInsertedOnly"] and ocr_only[0].vlm_span == ""
    assert [d.vlm_span for d in vlm_only] == ["vlmAddedOnly"] and vlm_only[0].ocr_span == ""
    assert all("translatedHidden" not in d.vlm_span for d in diffs)

    formatted = format_disagreements(diffs)
    assert formatted.startswith("1. ")
    assert '[교체] VLM 1차: "100"' in formatted and 'OCR: "180"' in formatted and "※" in formatted
    assert '[OCR에만 있음][code] OCR: "ocrInsertedOnly"' in formatted
    assert '[VLM 1차에만 있음] VLM 1차: "vlmAddedOnly"' in formatted
    assert "[prose]" not in formatted

    # max_items leftovers 충원 시 중복 선택 금지(:395) 및 원문 순서 보존
    md_many = " ".join(f"eq{i} w{i}" for i in range(12))
    ocr_many = " ".join(f"eq{i} z{i}" for i in range(12))
    selected_5 = extract_disagreements(md_many, ocr_many, max_items=5)
    assert len(selected_5) == 5 and len({d.vlm_span for d in selected_5}) == 5
    assert len(extract_disagreements("eq1 a eq2 eq3", "eq1 b eq2 ins eq3", max_items=1)) == 1
    assert extract_disagreements("hello 3 . 5 world", "hello 3.5 world") == []
    assert extract_disagreements("hello", "hello ...") == []


def test_block_types_figure_filtering_and_priority_scores() -> None:
    """code/formula/table/figure 블록 태깅, figure skip·placeholder 차단 및 priority_score 가중치를 검증한다."""
    md_blocks = (
        "sep1\n```python\ncodeTok\n```\nsep2\n"
        "| colA | colB |\n| --- | --- |\n| tableTok | val |\nsep3\n"
        "$$\nformulaTok\n$$\nsep4\n"
        "afterMathProse\nsep5\n"
        "$inlineMathTok$\nsep6\n"
        "```figure\n"
        "type: chart\n"
        "description: skipSecretDesc\n"
        "  - ignoredAfterSkip\n"
        "caption: FigLiteral\n"
        "labels:\n"
        "  - validLabel\n"
        "  - N/A\n"
        "  - -\n"
        "data: <placeholder>\n"
        "```\nsep7\n"
    )
    ocr_anchors = "sep1 sep2 colA colB val sep3 sep4 sep5 sep6 sep7"
    diffs = extract_disagreements(md_blocks, ocr_anchors, max_items=20)
    by_span = {d.vlm_span: d for d in diffs}
    assert by_span["codeTok"].block_type == "code" and by_span["codeTok"].priority_score == 3.5
    assert by_span["tableTok"].block_type == "table" and by_span["tableTok"].priority_score == 2.5
    assert by_span["formulaTok"].block_type == "formula" and by_span["formulaTok"].priority_score == 3.0
    assert by_span["inlineMathTok"].block_type == "formula"
    assert by_span["afterMathProse"].block_type == "prose" and by_span["afterMathProse"].priority_score == 1.0
    assert by_span["FigLiteral validLabel"].block_type == "figure"
    assert by_span["FigLiteral validLabel"].priority_score == 2.0
    all_vlm_text = " ".join(d.vlm_span for d in diffs)
    for forbidden in ("skipSecretDesc", "ignoredAfterSkip", "placeholder", "chart", "N/A"):
        assert forbidden not in all_vlm_text
    assert "[code]" in format_disagreements([by_span["codeTok"]])

    # priority_score 가중치 검증: 기본(1.0), 숫자(+1.2), 기호(+1.0), 혼동 힌트(+1.5)
    score_plain = extract_disagreements("plainWord", "")[0].priority_score
    score_digit = extract_disagreements("word123", "")[0].priority_score
    score_sym = extract_disagreements("word + a", "")[0].priority_score
    score_hint = extract_disagreements("return", "retum")[0].priority_score
    score_no_hint = extract_disagreements("alpha", "completelydifferent")[0].priority_score
    assert score_plain == 1.0 and score_digit == 2.2 and score_sym == 2.0
    assert score_no_hint == 1.0 and score_hint == 2.5


def test_strip_outer_fence_and_parse_elements() -> None:
    """외곽 ```markdown 언랩, 중첩/4-펜스 균형 보존, 말미 여분 ``` 제거 및 래핑 JSON 요소 파싱을 검증한다."""
    wrapped = "```markdown\n# Title\n```python\nx = 1\n```nested\n```\n\n```text\ntext\n```\n```"
    unwrapped = strip_outer_fence(wrapped)
    assert unwrapped.startswith("# Title")

    broken_inner = "```md\n```\n# Oops\n```"
    assert strip_outer_fence(broken_inner).startswith("```md")

    # 짝이 맞는 4-펜스 마크다운은 끝 ```를 절대 잘라내지 않는다(:474 and->or 킬)
    balanced_four = "```python\nx = 1\n```\n\n```python\ny = 2\n```"
    assert strip_outer_fence(balanced_four) == balanced_four

    dangling = "```python\nx = 1\n```\n```"
    assert strip_outer_fence(dangling) == "```python\nx = 1\n```"
    odd_mid = "```python\nx = 1\n```\n```text\ntail"
    assert strip_outer_fence(odd_mid) == odd_mid

    clean = "```python\nx = 1\n```\n본문"
    assert strip_outer_fence(clean) == clean

    # 산문으로 감싼 JSON에서 바깥 단어("text")가 아닌 내부 JSON elements만 추출(:485 킬)
    assert parse_elements('text wrapper: {"elements": ["table", "code", "bogus"]} end') == ["code", "table"]
    assert parse_elements('["table", "FORMULA"]') == ["formula", "table"]
    assert parse_elements("plain text chart figure") == ["chart", "figure", "text"]
    assert set(ELEMENT_NAMES) >= {"text", "code", "formula", "table", "figure", "graphic", "chart", "graph"}


def test_disagreement_truncation_context_window_quotas_and_edge_guards() -> None:
    """[변이 회귀] 120/180 절삭, 3토큰 문맥 창, 기본 max_items=30, 최소 쿼터=1, 코드 2행 번역 및 비표 파이프를 검증한다."""
    # 1) 비첫줄 번역 주석 유지(:276), 시작 파이프 비표(:298), 기호 차이 replace 보존(:356), 끝 삽입 블록(:420)
    code_2nd = extract_disagreements("```python\nrealLine = 1\n# [Python 변환 코드]\nkeepLine = 2\n```", "realLine = 1")
    assert any("keepLine" in d.vlm_span for d in code_2nd)
    assert extract_disagreements("| pipeStartProse", "")[0].block_type == "prose"
    assert len(extract_disagreements("x = a - b", "x = a + b")) == 1
    assert extract_disagreements("prose\n```python\ncodeEnd\n```", "prose codeEnd tailInsert")[0].block_type == "code"

    # 2) 정확 3-토큰 문맥 창(:418,:419) 및 인덱스 0 경계
    mid_diff = extract_disagreements("t0 t1 t2 t3 vlmMid t4 t5 t6 t7", "t0 t1 t2 t3 ocrMid t4 t5 t6 t7")[0]
    assert mid_diff.vlm_context == "t1 t2 t3 vlmMid t4 t5 t6"
    assert mid_diff.ocr_context == "t1 t2 t3 ocrMid t4 t5 t6"
    head_diff = extract_disagreements("vlm0 t1 t2 t3 t4", "ocr0 t1 t2 t3 t4")[0]
    assert head_diff.vlm_context == "vlm0 t1 t2 t3" and head_diff.ocr_context == "ocr0 t1 t2 t3"

    # 3) replace/ocr_only/vlm_only 120자 스팬 및 180자 문맥 절삭(:362-373)
    pad = " ".join(f"padtoken{i:02d}" for i in range(4))
    long_v = " ".join(f"vtok{i:02d}abcde" for i in range(16))
    long_o = " ".join(f"otok{i:02d}fghij" for i in range(16))
    rep_long = extract_disagreements(f"{pad} {long_v} {pad}", f"{pad} {long_o} {pad}")[0]
    assert (len(rep_long.vlm_span), len(rep_long.ocr_span)) == (120, 120)
    assert (len(rep_long.vlm_context), len(rep_long.ocr_context)) == (180, 180)
    pad_big = " ".join(f"anchorpad{i:02d}{'x' * 25}" for i in range(6))
    ocr_long = extract_disagreements(f"{pad_big} {pad_big}", f"{pad_big} {long_o} {pad_big}")[0]
    assert len(ocr_long.ocr_span) == 120 and (len(ocr_long.vlm_context), len(ocr_long.ocr_context)) == (180, 180)
    vlm_long = extract_disagreements(f"{pad_big} {long_v} {pad_big}", f"{pad_big} {pad_big}")[0]
    assert len(vlm_long.vlm_span) == 120 and (len(vlm_long.vlm_context), len(vlm_long.ocr_context)) == (180, 180)

    # 4) 기본 max_items=30(:403) 및 max_items=3 최소 쿼터(replace/ocr_only/vlm_only 각 1건, :384-386)
    md_35 = " ".join(f"eq{i} w{i}" for i in range(35))
    ocr_35 = " ".join(f"eq{i} z{i}" for i in range(35))
    assert len(extract_disagreements(md_35, ocr_35)) == 30
    q_md = "s0 r1 s1 r2 s2 v1 s3 v2 s4 s5 s6"
    q_ocr = "s0 q1 s1 q2 s2 s3 s4 o1 s5 o2 s6"
    q3 = extract_disagreements(q_md, q_ocr, max_items=3)
    assert {d.kind for d in q3} == {"replace", "ocr_only", "vlm_only"}
