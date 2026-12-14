# ---
# title: vlm_client
# description: VLM 호출 추상 포트(VlmClient Protocol), 응답 밸류 타입(VlmCallResult) 및 Gemini 어댑터(GeminiVlmClient)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] two_stage_vlm.py에서 외부 SDK 지연 로딩·타이밍·API 키 조회 책임(importlib·os·time)을 분리해
#   FF-06 import 상한(<=15)과 포트/어댑터 분리를 충족한다.
#   참고: 『만들면서 배우는 클린아키텍처』 Ch.4(Ports & Adapters), 『클린 소프트웨어』 SRP/DIP,
#   PEP 544(https://peps.python.org/pep-0544/).
# [동작] 입력: 프롬프트·선택적 페이지 이미지·thinking_budget → 처리: google-genai SDK 지연 로드 및 호출
#   → 출력: 토큰·시간 텔레메트리가 담긴 불변 VlmCallResult.
# [확인] pytest tests/pipeline/test_vlm_client.py 및 test_two_stage_vlm.py 통과.
# [한계] 실제 Gemini API 호출에는 선택 의존성 google-genai 및 GEMINI_API_KEY 환경 변수가 필요하다.
"""VLM 호출 추상 프로토콜(VlmClient), 호출 결과 모델(VlmCallResult) 및 Gemini 어댑터."""
from __future__ import annotations

import importlib
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from doctree.runtime_env.boundary_errors import ClassificationError, SnapshotStorageError

__all__ = [
    "GeminiVlmClient",
    "VlmCallResult",
    "VlmClient",
]


@dataclass(frozen=True, slots=True)
class VlmCallResult:
    """단일 VLM 모델 호출 응답 및 사용량 메타데이터."""

    text: str
    tokens: int = 0
    prompt_tokens: int = 0
    candidate_tokens: int = 0
    thought_tokens: int = 0
    seconds: float = 0.0
    avg_logprobs: float = 0.0
    perplexity: float = 1.0
    confidence: float = 1.0


class VlmClient(Protocol):  # ---- 1
    """VLM 호출 백엔드 추상 프로토콜."""

    __slots__ = ()

    def call_prompt(
        self,
        prompt: str,
        *,
        image: Path | None = None,
        thinking_budget: int = 0,
    ) -> VlmCallResult:
        """프롬프트(및 선택적 페이지 이미지)로 VLM을 호출해 텍스트와 토큰 사용량을 반환한다."""


@dataclass(slots=True)
class GeminiVlmClient:  # ---- 2
    """선택 의존성 `google-genai` 기반 Gemini 백엔드 클라이언트."""

    model: str = "gemini-2.5-flash"
    api_key: str | None = field(default=None, repr=False)

    def call_prompt(
        self,
        prompt: str,
        *,
        image: Path | None = None,
        thinking_budget: int = 0,
    ) -> VlmCallResult:
        """`google-genai` SDK를 지연 로드해 Gemini generate_content를 호출한다."""
        key = self.api_key or os.environ.get("GEMINI_API_KEY", "").strip()
        if not key:
            raise ClassificationError("GEMINI_API_KEY 환경 변수가 설정되어 있지 않습니다.")
        try:
            genai_mod = importlib.import_module("google.genai")
            types_mod = importlib.import_module("google.genai.types")
        except ImportError as exc:
            raise SnapshotStorageError(
                "`google-genai` 패키지가 필요합니다 (`pip install doctree[pipeline]`)."
            ) from exc

        client = genai_mod.Client(api_key=key)
        contents: list[Any] = [prompt]
        if image is not None:
            contents.append(types_mod.Part.from_bytes(data=image.read_bytes(), mime_type="image/png"))

        config = types_mod.GenerateContentConfig(
            thinking_config=types_mod.ThinkingConfig(thinking_budget=thinking_budget)
        )
        start_time = time.monotonic()
        resp = client.models.generate_content(model=self.model, contents=contents, config=config)
        elapsed = time.monotonic() - start_time
        usage = getattr(resp, "usage_metadata", None)
        prompt_toks = int(getattr(usage, "prompt_token_count", 0) or 0)
        cand_toks = int(getattr(usage, "candidates_token_count", 0) or 0)
        thought_toks = int(getattr(usage, "thoughts_token_count", 0) or 0)
        total_toks = int(getattr(usage, "total_token_count", prompt_toks + cand_toks + thought_toks) or 0)
        return VlmCallResult(
            text=str(getattr(resp, "text", "") or ""),
            tokens=total_toks,
            prompt_tokens=prompt_toks,
            candidate_tokens=cand_toks,
            thought_tokens=thought_toks,
            seconds=elapsed,
        )


# ======== 노트 ========
# 1 VLM 호출 포트 (PEP 544)
#   설명: 테스트 더블 및 대체 VLM 백엔드를 주입할 수 있는 구조적 서브타이핑 인터페이스다.
# 2 google-genai 지연 로딩 어댑터
#   설명: 선택 의존성 미설치 환경에서도 오프라인 파이프라인과 단위 테스트가 깨지지 않도록 호출 시점에만 SDK를 로드한다.
