# ---
# title: test_two_stage_vlm
# description: 2단 VLM 파이프라인(Gemini 클라이언트·평문 정제·트리거 로그·Lexical Diff·역추적·일괄 실행) 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] 2단 VLM 파이프라인의 Stage 1-B 지각·Stage 2 구조화·시각 모호성 트리거·어휘 보존율·1회 역추적 계약을 검증한다.
# [동작] 페이크 VlmClient 주입으로 정상·재교정·역추적·일괄 도서 실행 및 CLI vlm 명령을 단언한다.
# [확인] pytest tests/pipeline/test_two_stage_vlm.py 통과.
# [한계] 실제 외부 Gemini API 호출은 모킹·페이크 클라이언트로 대체한다.
"""`two_stage_vlm.py` 100% 분기 커버리지 단위·통합 테스트."""
from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from doctree.doctree_cli import command_dispatcher as cli
from doctree.pipeline.two_stage_vlm import (
    GeminiVlmClient,
    TwoStageBookResult,
    TwoStagePageOptions,
    VlmCallResult,
    classify_stage2_failure_for_escalation,
    detect_visual_consult_triggers,
    markdown_to_plain_vlm_text,
    run_two_stage_book,
    run_two_stage_page,
    sanitize_stage1b_plain_text,
    verify_lexical_preservation,
    verify_stage1b_perception,
)
from doctree.pipeline.verify_rules import AutoPageVerdict, UnitTest
from doctree.runtime_env.boundary_errors import ClassificationError, SnapshotStorageError


class _ScriptedVlmClient:
    def __init__(self, responses: Sequence[str]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, Path | None, int]] = []

    def call_prompt(
        self,
        prompt: str,
        *,
        image: Path | None = None,
        thinking_budget: int = 0,
    ) -> VlmCallResult:
        self.calls.append((prompt, image, thinking_budget))
        text = self._responses.pop(0)
        return VlmCallResult(
            text=text,
            tokens=12,
            prompt_tokens=5,
            candidate_tokens=5,
            thought_tokens=2,
            seconds=0.1,
            avg_logprobs=-0.05,
            perplexity=1.05,
            confidence=0.95,
        )


def test_gemini_vlm_client_guards_and_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """API 키 누락, 선택 의존성 미설치 및 정상 Gemini 호출·usage 추출을 검증한다."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    client = GeminiVlmClient()
    with pytest.raises(ClassificationError, match="GEMINI_API_KEY"):
        client.call_prompt("hi")

    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    with (
        patch("doctree.pipeline.vlm_client.importlib.import_module", side_effect=ImportError("missing")),
        pytest.raises(SnapshotStorageError, match="google-genai"),
    ):
        client.call_prompt("hi")

    fake_usage = SimpleNamespace(
        prompt_token_count=10,
        candidates_token_count=20,
        thoughts_token_count=5,
        total_token_count=35,
    )
    fake_models = SimpleNamespace(generate_content=lambda **_kw: SimpleNamespace(text="ok", usage_metadata=fake_usage))
    fake_genai = SimpleNamespace(Client=lambda **_kw: SimpleNamespace(models=fake_models))
    fake_types = SimpleNamespace(
        Part=SimpleNamespace(from_bytes=lambda data, mime_type: (len(data), mime_type)),
        ThinkingConfig=lambda thinking_budget: thinking_budget,
        GenerateContentConfig=lambda thinking_config: thinking_config,
    )
    with patch.dict(sys.modules, {"google.genai": fake_genai, "google.genai.types": fake_types}):
        res_text = client.call_prompt("prompt only")
        assert res_text.text == "ok" and res_text.tokens == 35
        png = tmp_path / "p.png"
        png.write_bytes(b"png")
        res_img = client.call_prompt("with img", image=png, thinking_budget=1024)
        assert res_img.prompt_tokens == 10 and res_img.thought_tokens == 5


def test_sanitize_triggers_lexical_diff_and_markdown_reverse() -> None:
    """평문 정제, Gate 1 순수성, 시각 트리거 3종, 어휘 보존 및 역변환 유틸리티를 검증한다."""
    raw = (
        "```markdown\n"
        "# 제목 설명  두칸\n"
        "    x = 1\n"
        "| col1 | col2 |\n"
        "| --- | --- |\n"
        "| v1 | 10<sup>2</sup> |\n"
        "```python\n"
        "```"
    )
    clean = sanitize_stage1b_plain_text(raw)
    assert "제목 설명 두칸" in clean
    assert "v1\t10 2" in clean
    assert "```" not in clean

    assert verify_stage1b_perception("본문 알고리즘 alpha 100 충분한 길이", "알고리즘 alpha 100").page_passed is True
    assert verify_stage1b_perception("```python\nx = 1\n```\n충분한길이", "충분한길이").page_passed is False

    vlm_sample = (
        "1.1 계층 트리\n\n"
        "[그림] 그림 1 흐름\nA -> B\nB -> C\n\n"
        "a\tb\t1\nc\td\n\n"
        "\\begin{cases}\nx = 1\n"
    )
    triggers = detect_visual_consult_triggers(vlm_sample, book="BookA", page=2)
    codes = {t.why["trigger_code"] for t in triggers}
    assert codes == {"TRIGGER_VISUAL_TOPOLOGY", "TRIGGER_SPAN_TABLE_GRID", "TRIGGER_MULTILINE_FORMULA"}
    assert triggers[0].timestamp and triggers[0].where["page"] == 2
    assert triggers[0].to_dict()["where"]["page"] == 2
    assert "도해 캡션 감지" in triggers[0].why["ambiguity_detail"]

    arrow_only = detect_visual_consult_triggers("\n\nX -> Y\nY -> Z\n\n", book="B", page=1)
    assert "화살표" in arrow_only[0].why["ambiguity_detail"]


def test_lexical_preservation_and_markdown_reverse_from_two_stage() -> None:
    """two_stage_vlm 경유 어휘 보존율 및 마크다운 역변환 통합 동작을 검증한다."""
    assert verify_lexical_preservation("", "no source tokens").passed is True
    lex_ok = verify_lexical_preservation("파라미터\n를 100 적용", "파라미터를 100 적용")
    assert lex_ok.passed is True
    lex_bad = verify_lexical_preservation("원문 100 200 누락어", "환각토큰 만 있음")
    assert lex_bad.passed is False and lex_bad.missing_tokens and lex_bad.invented_tokens
    assert lex_bad.numeric_recall == 0.0 and lex_bad.non_figure_precision == 0.0 and not lex_bad.has_forbidden_translation

    md_source = (
        "# Chap 1\n\n"
        "> 인용 10<sup>2</sup> <br/> 줄\n\n"
        "```python\n# [Python 변환 코드]\nx = 999\n```\n\n"
        "```python\na = 1 ** 2\nKYOBO\n```\n\n"
        "| A | B |\n| --- | --- |\n| `c` | **2** |\n\n"
        "$$x+1$$\n\n---\n\n"
        "```figure\ntype: chart\ncaption: [Fig 1]\n\nx_axis: X축\ndata: -\n추가 설명줄\ndescription: skip\n```\n"
    )
    reversed_txt = markdown_to_plain_vlm_text(md_source)
    assert "x = 999" not in reversed_txt
    assert "[그림] Fig 1" in reversed_txt and "c\t2" in reversed_txt
    assert "a = 1 ** 2" in reversed_txt and "KYOBO" not in reversed_txt


def test_escalation_classifier_and_two_stage_page_flows(tmp_path: Path) -> None:
    """Zero-Vision 통과, Stage 1/2 자기교정, 코드·수식 역추적 및 실패 폴백을 검증한다."""
    png = tmp_path / "page_0001.png"
    png.write_bytes(b"png")

    # 1) Happy path Zero-Vision
    ocr_txt = "파이썬 함수 정의 alpha beta 100"
    clean_vlm = "파이썬 함수 정의 alpha beta 100\ndef calc(x):\n    return x + 1\n"
    clean_md = "파이썬 함수 정의 alpha beta 100\n\n```python\ndef calc(x):\n    return x + 1\n```\n"
    res_ok = run_two_stage_page(
        _ScriptedVlmClient([clean_vlm, clean_md]),
        png,
        ocr_txt,
        options=TwoStagePageOptions(book="Book", page=1),
    )
    assert res_ok.page_passed is True and res_ok.stage2_verdict.page_passed and res_ok.lexical_diff.passed
    assert res_ok.vision_calls == 1 and res_ok.text_only_calls == 1 and res_ok.total_tokens == 24

    # 2) Stage 1 자기교정 실패 방어(더 나쁜 retry 버림) + R6 코드 역추적 성공
    bad_vlm_code = "파이썬 코드 예제 alpha beta gamma\ndef broken(:\n"
    bad_s2_code = "파이썬 코드 예제 alpha beta gamma\n\n```python\ndef broken(:\n```\n"
    good_vlm_esc = "파이썬 코드 예제 alpha beta gamma\ndef fixed():\n    return 1\n"
    good_md_esc = "파이썬 코드 예제 alpha beta gamma\n\n```python\ndef fixed():\n    return 1\n```\n"
    client_esc = _ScriptedVlmClient(["파이썬 코드 예제 alpha beta KYOBO", "!", "파이썬 코드 예제 alpha beta", "!"])
    res_s1_keep = run_two_stage_page(
        client_esc,
        png,
        "파이썬 코드 예제 alpha beta",
        options=TwoStagePageOptions(allow_escalation=False, allow_self_correct=True),
    )
    assert res_s1_keep.stage1_self_corrected is False

    client_esc2 = _ScriptedVlmClient(["KYOBO alpha beta", bad_vlm_code, bad_s2_code, good_vlm_esc, good_md_esc])
    res_esc = run_two_stage_page(
        client_esc2,
        png,
        "파이썬 코드 예제 alpha beta gamma",
        options=TwoStagePageOptions(allow_self_correct=True, allow_escalation=True),
    )
    assert res_esc.escalated_to_stage1 is True
    assert res_esc.stage1_self_corrected is True
    assert res_esc.escalation_log[0].timestamp and res_esc.escalation_log[0].where["page"] == 1
    assert res_esc.escalation_log[0].to_dict()["resolved"] is True
    assert res_esc.page_passed is True

    # 3) Stage 1 성공 후 Stage 2 표/수식 실패 + 역추적 Stage 1 실패 + Stage 2 재시도 Visual Consult
    vlm_tbl = "수식 \\frac{a}{b 에러 alpha beta gamma 100\nA\tB\n1\n"
    bad_md_tbl = "수식 $\\frac{a}{b$ 에러 alpha beta gamma 100 extraGhost\n\n| A | B |\n| --- | --- |\n| 1 |\n"
    fixed_retry_md = "수식 $\\frac{a}{b}$ 에러 alpha beta gamma 100\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n"
    res_retry = run_two_stage_page(
        _ScriptedVlmClient([vlm_tbl, bad_md_tbl, "KYOBO", fixed_retry_md]),
        png,
        "수식 에러 alpha beta gamma 100",
        options=TwoStagePageOptions(allow_self_correct=True, allow_escalation=True),
    )
    assert res_retry.visual_consulted is True
    assert res_retry.stage2_self_corrected is True


def test_escalation_classifier_branches_and_stage2_retry_rejection(tmp_path: Path) -> None:
    """역추적 분류기 세부 분기(통과·한글 주석 코드·한글 산문 제외·수식 미일치) 및 Stage 2 재시도 거부를 검증한다."""
    png = tmp_path / "page_0001.png"
    png.write_bytes(b"png")

    passed_v = AutoPageVerdict("e", True, 1, 1, 1.0, {"R6_code_syntax": True, "R8_formula_integrity": True}, {}, [])
    assert classify_stage2_failure_for_escalation("a", "b", passed_v, book="B", page=1) is None

    r6_v = AutoPageVerdict(
        "e", False, 0, 1, 0.0, {"R6_code_syntax": False}, {}, [], [UnitTest("R6_code_syntax", "b", False, "")]
    )
    prose_md = "```python\n한글이 섞인 출력 오류\n```\n"
    assert classify_stage2_failure_for_escalation("한글이 섞인 출력 오류", prose_md, r6_v, book="B", page=1) is None
    assert classify_stage2_failure_for_escalation("different text", "```python\ndef ghost_unmatched(:\n```\n", r6_v, book="B", page=1) is None
    # 한글 주석/문자열 줄(# 한글 주석)은 산문 제외 대상이 아니므로 정상 역추적된다(:436 커버)
    commented_md = "```python\n# 한글 주석입니다\ndef broken_with_comment(:\n```\n"
    esc_commented = classify_stage2_failure_for_escalation(
        "# 한글 주석입니다\ndef broken_with_comment(:\n", commented_md, r6_v, book="B", page=1
    )
    assert esc_commented is not None and esc_commented.where["page"] == 1

    r8_v = AutoPageVerdict("e", False, 0, 1, 0.0, {"R8_formula_integrity": False}, {}, [])
    assert classify_stage2_failure_for_escalation("plain text", "no match $$\\frac{a}$$", r8_v, book="B", page=1) is None
    assert classify_stage2_failure_for_escalation("no formula block", "only prose", r8_v, book="B", page=1) is None

    # Stage 1 자기교정 성공 + esc is None + Stage 2 재시도 거부 분기
    res_s1_fix = run_two_stage_page(
        _ScriptedVlmClient(["KYOBO", "충분한 길이 alpha beta 100", "충분한 길이 alpha 100 ghostBad", "!"]),
        png,
        "충분한 길이 alpha beta 100",
        options=TwoStagePageOptions(allow_self_correct=True, allow_escalation=True),
    )
    assert res_s1_fix.stage1_self_corrected is True
    assert res_s1_fix.stage2_self_corrected is False
    assert res_s1_fix.api_calls == 4


def test_run_two_stage_book_batch_execution(tmp_path: Path) -> None:
    """도서 단위 일괄 실행(스킵, 비-PNG 무시, 통과, 격리, visual_consult_log.json)을 검증한다."""
    proj = tmp_path / "proj"
    book_dir = proj / "contents" / "BookB"
    ocr_dir = book_dir / ".ocr" / "BookB"
    book_dir.mkdir(parents=True)
    (book_dir / "BookB.pdf").write_bytes(b"%PDF")

    with pytest.raises(ClassificationError, match="OCR 결과 디렉터리"):
        run_two_stage_book(proj, "BookB")

    # [Round 5 보안 회귀] 경로 탈출 book_query 및 심링크 .ocr 디렉터리 차단
    with pytest.raises(ClassificationError):
        run_two_stage_book(proj, "../../outside_victim")
    outside_ocr = tmp_path / "outside_ocr"
    outside_ocr.mkdir()
    (book_dir / ".ocr").symlink_to(outside_ocr)
    with pytest.raises(ClassificationError, match="허용 루트를 벗어납니다"):
        run_two_stage_book(proj, "BookB")
    (book_dir / ".ocr").unlink()

    ocr_dir.mkdir(parents=True)
    (ocr_dir / "page_custom.png").write_bytes(b"ignored")
    (ocr_dir / "page_0001.png").write_bytes(b"p1")
    (ocr_dir / "page_0001.md").write_text("# Already done", encoding="utf-8")
    (ocr_dir / "page_0002.png").write_bytes(b"p2")
    (ocr_dir / "page_0002.ocr.txt").write_text("그림 1 설명 alpha beta 100", encoding="utf-8")
    (ocr_dir / "page_0003.png").write_bytes(b"p3")

    client = _ScriptedVlmClient(
        [
            "[그림] 그림 1 설명\nalpha beta 100",
            "```figure\ntype: figure\ncaption: 그림 1 설명\nlabels: alpha beta 100\ndescription: 그림 설명\n```",
            "KYOBO",
            "KYOBO",
        ]
    )
    opts = TwoStagePageOptions(book="BookB", allow_self_correct=False, allow_escalation=False)
    res = run_two_stage_book(proj, "BookB", vlm_client=client, options=opts, force=False)
    assert res.book_rel == "BookB" and res.ocr_dir == ocr_dir
    assert res.skipped_pages == (1,)
    assert res.processed_pages == (2, 3)
    assert res.passed_pages == (2,)
    assert res.failed_pages == (3,)
    assert res.visual_consult_log_path == ocr_dir / "visual_consult_log.json"
    assert len(json.loads(res.visual_consult_log_path.read_text(encoding="utf-8"))) >= 1
    assert (ocr_dir / "page_0002.vlm.txt").is_file()
    assert (ocr_dir / "page_0002.md").is_file()
    assert (ocr_dir / "page_0003.vlm.failed.txt").is_file()
    assert (ocr_dir / "page_0003.failed.md").is_file()

    # force=True 시 page_0001도 재처리
    res_force = run_two_stage_book(
        proj,
        "BookB",
        vlm_client=_ScriptedVlmClient(["충분한 텍스트 페이지1 alpha beta", "충분한 텍스트 페이지1 alpha beta"] * 3),
        options=opts,
        force=True,
    )
    assert res_force.skipped_pages == ()


def test_cli_vlm_command(tmp_path: Path) -> None:
    """`doctree vlm` CLI가 2단 정제를 위임하고 --strict 실패 페이지 시 종료 코드 1을 반환함을 검증한다."""
    proj = tmp_path / "proj"
    proj.mkdir()
    ok_res = TwoStageBookResult(
        book_rel="BookB",
        ocr_dir=proj,
        processed_pages=(1,),
        passed_pages=(1,),
        failed_pages=(),
        skipped_pages=(),
        visual_consult_log_path=None,
    )
    fail_res = TwoStageBookResult(
        book_rel="BookB",
        ocr_dir=proj,
        processed_pages=(1,),
        passed_pages=(),
        failed_pages=(1,),
        skipped_pages=(),
        visual_consult_log_path=proj / "visual_consult_log.json",
    )
    with patch("doctree.doctree_cli.command_dispatcher.run_two_stage_book", return_value=ok_res):
        assert cli.main(["vlm", str(proj), "BookB", "--workspace-dir", str(tmp_path)]) == 0
    with patch("doctree.doctree_cli.command_dispatcher.run_two_stage_book", return_value=fail_res):
        assert cli.main(["vlm", str(proj), "BookB", "--strict", "--lang", "python", "--workspace-dir", str(tmp_path)]) == 1
