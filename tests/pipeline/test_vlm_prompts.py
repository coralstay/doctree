# ---
# title: test_vlm_prompts
# description: VLM 프롬프트 템플릿, 광학 혼동 감지기, 블록 인지형 불일치 추출기 및 외곽 펜스 정리 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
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
    """숫자·연산자·영문 호모글리프·한글 단일 음절 광학 혼동 패턴 판별을 검증한다."""
    assert "strict" in HINT_STYLES and TRANSCRIBE_PROMPT
    assert detect_optical_confusion("", "abc") == ""
    assert detect_optical_confusion("abc", "abc") == ""
    assert "숫자" in detect_optical_confusion("108", "178")
    assert "코드 기호" in detect_optical_confusion("]", "1")
    assert "영문 호모글리프" in detect_optical_confusion("kernel", "kerne1")
    assert "영문 호모글리프" in detect_optical_confusion("return", "retum")
    assert "철자" in detect_optical_confusion("alpha", "alxha")
    assert detect_optical_confusion("alpha", "completelydifferent") == ""
    assert "한글" in detect_optical_confusion("자료구조", "자류구조")
    assert detect_optical_confusion("자료", "전혀다른") == ""


def test_extract_and_format_disagreements_across_blocks() -> None:
    """prose/code/table/formula/figure 블록 인지 불일치 추출, 쿼터 선발, 포맷팅을 검증한다."""
    assert extract_disagreements("", "") == []

    md = (
        "# 1장 서론\n\n"
        "본문에서 값이 100 이고 연산자 = 와 비교 여기 vlmAddedOnly 끝 입니다.\n\n"
        "```python\n"
        "# [Python 변환 코드]\n"
        "x = 1\n"
        "```\n\n"
        "```python\n"
        "def f(a):\n"
        "    return a + 10\n"
        "```\n\n"
        "| k | v |\n"
        "| --- | --- |\n"
        "| row1 | 200 |\n\n"
        "$$\n"
        "x_1 = 300\n"
        "$$\n\n"
        "```figure\n"
        "type: chart\n"
        "description: skip me\n"
        "caption: Fig 1\n"
        "labels:\n"
        "  - nodeA\n"
        "  - -\n\n"
        "data: <placeholder>\n"
        "```\n\n"
        "```figure\n"
        "caption: Fig 2\n"
        "description: reset keep multiline\n"
        "```\n"
    )
    ocr = (
        "1장 서론\n"
        "본문에서 값이 180 이고 연산자 - 와 비교 여기 끝 입니다. ocrInsertedOnly\n"
        "def f(a): return a + 10\n"
        "row1 200\n"
        "x_1 = 300\n"
        "Fig 1 nodeA Fig 2\n"
    )
    diffs = extract_disagreements(md, ocr, max_items=10)
    assert any(d.kind == "replace" and d.vlm_span == "100" for d in diffs)
    assert any(d.kind == "ocr_only" for d in diffs)
    assert any(d.kind == "vlm_only" for d in diffs)
    formatted = format_disagreements(diffs)
    assert "[교체]" in formatted and "[OCR에만 있음]" in formatted and "[VLM 1차에만 있음]" in formatted

    # 구두점/공백-분할 동일 replace 제외 및 max_items leftovers 충원 검증
    md_many = " ".join(f"eq{i} w{i}" for i in range(12))
    ocr_many = " ".join(f"eq{i} z{i}" for i in range(12))
    assert len(extract_disagreements(md_many, ocr_many, max_items=5)) == 5
    # quota만으로 max_items를 채워 leftovers 생략 분기 검증
    assert len(extract_disagreements("eq1 a eq2 eq3", "eq1 b eq2 ins eq3", max_items=1)) == 1
    # 소수점 토큰 공백 분리 동일 replace 스킵, 순수 구두점 삽입 스킵
    assert extract_disagreements("hello 3 . 5 world", "hello 3.5 world") == []
    assert extract_disagreements("hello", "hello ...") == []
    assert extract_disagreements("", "onlyOcrToken")[0].block_type == "prose"


def test_strip_outer_fence_and_parse_elements() -> None:
    """외곽 ```markdown 언랩, 중첩 펜스 보존, 말미 여분 ``` 제거 및 요소 파싱을 검증한다."""
    wrapped = "```markdown\n# Title\n```python\nx = 1\n```nested\n```\n\n```text\ntext\n```\n```"
    unwrapped = strip_outer_fence(wrapped)
    assert unwrapped.startswith("# Title")

    # 안쪽 펜스 구조가 깨져 있으면 외곽 언랩 금지
    broken_inner = "```md\n```\n# Oops\n```"
    assert strip_outer_fence(broken_inner).startswith("```md")

    # 짝 안 맞는 끝부분 잉여 ``` 제거 vs 중간 불일치
    dangling = "```python\nx = 1\n```\n```"
    assert strip_outer_fence(dangling) == "```python\nx = 1\n```"
    odd_mid = "```python\nx = 1\n```\n```text\ntail"
    assert strip_outer_fence(odd_mid) == odd_mid

    # 유효한 다중 블록 그대로 유지
    clean = "```python\nx = 1\n```\n본문"
    assert strip_outer_fence(clean) == clean

    assert parse_elements('{"elements": ["code", "text", "bogus"]}') == ["code", "text"]
    assert parse_elements('["table", "FORMULA"]') == ["formula", "table"]
    assert parse_elements("plain text chart figure") == ["chart", "figure", "text"]
    assert set(ELEMENT_NAMES) >= {"text", "code", "formula", "table", "figure", "graphic", "chart", "graph"}
