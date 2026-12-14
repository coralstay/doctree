# ---
# title: test_vlm_client
# description: VlmCallResult·VlmClient 프로토콜·GeminiVlmClient 지연 로딩 어댑터 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] two_stage_vlm에서 분리된 vlm_client의 API 키 누락·환경변수 폴백, 미설치 SDK 경계,
#   VlmCallResult 기본값·전체 토큰 필드·usage_metadata=None 폴백 및 generate_content 호출 인자를 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.5, ISTQB CTFL v4.0.1 §4.3, Papadakis et al. (2019).
# [동작] 환경변수 격리와 가짜 google.genai 모듈 주입으로 GeminiVlmClient.call_prompt 전 분기를 단언한다.
# [확인] pytest tests/pipeline/test_vlm_client.py 통과.
# [한계] 실제 외부 Gemini API 호출은 모킹으로 대체한다.
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from doctree.pipeline.vlm_client import GeminiVlmClient, VlmCallResult
from doctree.runtime_env.boundary_errors import ClassificationError, SnapshotStorageError


def test_gemini_vlm_client_key_import_and_telemetry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """API 키 누락, google-genai 미설치 오류, 이미지 첨부 정상 호출 텔레메트리 반환을 검증한다."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ClassificationError, match="GEMINI_API_KEY"):
        GeminiVlmClient().call_prompt("hello")

    with (
        patch("doctree.pipeline.vlm_client.importlib.import_module", side_effect=ImportError("no genai")),
        pytest.raises(SnapshotStorageError, match="google-genai"),
    ):
        GeminiVlmClient(api_key="k").call_prompt("hello")

    fake_resp = SimpleNamespace(
        text="ok text",
        usage_metadata=SimpleNamespace(
            prompt_token_count=10,
            candidates_token_count=5,
            thoughts_token_count=2,
            total_token_count=17,
        ),
    )

    captured_calls: list[dict[str, object]] = []

    class _FakeClient:
        def __init__(self, api_key: str) -> None:
            assert api_key in {"k", "env-key"}
            self.models = SimpleNamespace(
                generate_content=lambda **kw: (captured_calls.append(kw), fake_resp)[1]
            )

    fake_genai = SimpleNamespace(Client=_FakeClient)
    fake_types = SimpleNamespace(
        Part=SimpleNamespace(from_bytes=lambda data, mime_type: (data, mime_type)),
        GenerateContentConfig=lambda thinking_config: thinking_config,
        ThinkingConfig=lambda thinking_budget: thinking_budget,
    )
    img = tmp_path / "p1.png"
    img.write_bytes(b"\x89PNG\r\n\x1a\n")

    def _fake_import(name: str) -> object:
        return fake_genai if name == "google.genai" else fake_types

    with patch("doctree.pipeline.vlm_client.importlib.import_module", side_effect=_fake_import):
        res = GeminiVlmClient(api_key="k").call_prompt("prompt", image=img, thinking_budget=128)
    assert isinstance(res, VlmCallResult)
    assert res.text == "ok text"
    assert res.prompt_tokens == 10
    assert res.candidate_tokens == 5
    assert res.thought_tokens == 2
    assert res.tokens == 17
    assert res.seconds >= 0.0
    assert captured_calls[-1] == {
        "model": "gemini-2.5-flash",
        "contents": ["prompt", (b"\x89PNG\r\n\x1a\n", "image/png")],
        "config": 128,
    }


def test_vlm_call_result_defaults_and_gemini_usage_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    """[변이 회귀] VlmCallResult 기본 필드값, GEMINI_API_KEY 환경변수, image=None 기본 thinking_budget=0, usage_metadata=None/누락 폴백을 검증한다."""
    default_res = VlmCallResult("x")
    assert default_res.text == "x"
    assert default_res.tokens == 0
    assert default_res.prompt_tokens == 0
    assert default_res.candidate_tokens == 0
    assert default_res.thought_tokens == 0
    assert default_res.seconds == 0.0
    assert default_res.avg_logprobs == 0.0
    assert default_res.perplexity == 1.0
    assert default_res.confidence == 1.0

    monkeypatch.setenv("GEMINI_API_KEY", "  env-key  ")
    captured_calls: list[dict[str, object]] = []
    responses = [
        SimpleNamespace(text=None, usage_metadata=None),
        SimpleNamespace(
            text="summed",
            usage_metadata=SimpleNamespace(prompt_token_count=3, candidates_token_count=4, thoughts_token_count=5),
        ),
        SimpleNamespace(
            text="nones",
            usage_metadata=SimpleNamespace(
                prompt_token_count=None, candidates_token_count=None, thoughts_token_count=None, total_token_count=None
            ),
        ),
    ]

    class _SeqClient:
        def __init__(self, api_key: str) -> None:
            assert api_key == "env-key"
            self.models = SimpleNamespace(
                generate_content=lambda **kw: (captured_calls.append(kw), responses.pop(0))[1]
            )

    fake_genai = SimpleNamespace(Client=_SeqClient)
    fake_types = SimpleNamespace(
        Part=SimpleNamespace(from_bytes=lambda data, mime_type: (data, mime_type)),
        GenerateContentConfig=lambda thinking_config: thinking_config,
        ThinkingConfig=lambda thinking_budget: thinking_budget,
    )

    def _fake_import(name: str) -> object:
        return fake_genai if name == "google.genai" else fake_types

    with patch("doctree.pipeline.vlm_client.importlib.import_module", side_effect=_fake_import):
        res_none = GeminiVlmClient().call_prompt("text only")
        res_sum = GeminiVlmClient().call_prompt("sum test")
        res_nulls = GeminiVlmClient().call_prompt("nulls test")

    assert captured_calls[0] == {"model": "gemini-2.5-flash", "contents": ["text only"], "config": 0}
    assert (res_none.text, res_none.tokens, res_none.prompt_tokens, res_none.candidate_tokens, res_none.thought_tokens) == (
        "", 0, 0, 0, 0
    )
    assert (res_sum.text, res_sum.tokens, res_sum.prompt_tokens, res_sum.candidate_tokens, res_sum.thought_tokens) == (
        "summed", 12, 3, 4, 5
    )
    assert (res_nulls.text, res_nulls.tokens, res_nulls.prompt_tokens, res_nulls.candidate_tokens, res_nulls.thought_tokens) == (
        "nones", 0, 0, 0, 0
    )
    # Round 5 CWE-532 회귀: repr(GeminiVlmClient)에 원문 API 키가 노출되지 않는다
    assert "SUPER-SECRET-GEMINI" not in repr(GeminiVlmClient(api_key="SUPER-SECRET-GEMINI"))
