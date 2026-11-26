# ---
# title: two_stage_vlm
# description: 2단 분리 VLM 정본(.vlm.txt) -> 마크다운(.md) 변환 · 선택적 이미지 참조 로그 · 1회 역추적(Escalation) 엔진
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""2단 분리(Stage 1-B .vlm.txt -> Gate 1 -> Stage 2 .md -> Gate 2 + 1회 역추적) VLM 정제 엔진 (`doctree vlm`)."""
from __future__ import annotations

import datetime as _dt
import importlib
import json
import os
import re
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol

from doctree.pipeline.verify_rules import (
    AutoPageVerdict,
    PageVerifyOptions,
    UnitTest,
    auto_verify_page,
    split_page_parts,
    validate_code_syntax,
)
from doctree.pipeline.vision_ocr import (
    WATERMARK_RE,
    ocr_output_dir,
    resolve_book_pdf,
    resolve_ocr_text_path,
)
from doctree.pipeline.vlm_prompts import (
    HINT_STYLES,
    STAGE1B_ESCALATION_PROMPT,
    STAGE1B_SELF_CORRECT_PROMPT,
    STAGE1B_TRANSCRIBE_PROMPT,
    STAGE2_SELF_CORRECT_PROMPT,
    STAGE2_STRUCTURE_TEXT_PROMPT,
    STAGE2_VISUAL_SUPPLEMENT_NOTE,
    strip_outer_fence,
)
from doctree.runtime_env.boundary_errors import ClassificationError, SnapshotStorageError
from doctree.runtime_env.workspace_settings import PathLike, atomic_write_text

__all__ = [
    "EscalationRecord",
    "GeminiVlmClient",
    "LexicalDiffReport",
    "TwoStageBookResult",
    "TwoStagePageOptions",
    "TwoStagePageResult",
    "VisualConsultTrigger",
    "VlmCallResult",
    "VlmClient",
    "classify_stage2_failure_for_escalation",
    "detect_visual_consult_triggers",
    "markdown_to_plain_vlm_text",
    "run_two_stage_book",
    "run_two_stage_page",
    "sanitize_stage1b_plain_text",
    "verify_lexical_preservation",
    "verify_stage1b_perception",
]

KST: Final[_dt.timezone] = _dt.timezone(_dt.timedelta(hours=9))

_FENCE_LINE_ONLY_RE: Final[re.Pattern[str]] = re.compile(r"^\s*```[A-Za-z0-9_+-]*\s*$")
_MD_TABLE_SEP_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-*:?\s*\|?\s*$")
_SUP_SUB_TAG_RE: Final[re.Pattern[str]] = re.compile(r"</?(?:sup|sub)\b[^>]*>", re.IGNORECASE)
_MD_HEADING_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)#{1,6}\s+(?=\S)")
_HEADING_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:(?:PART|CHAPTER|Chapter|제\s*\d+\s*[장부편절]|\d+\s*장|\d+\.\d+(?:\.\d+)?)\b.*|[가-힣A-Za-z0-9][^\n]{1,42})$"
)
_FIGURE_CUE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\[\s*그림\s*\](?:\s|$)"
    r"|^\[\s*(?:그림|차트|그래프|도표|Figure|Fig\.|Chart|Graph)\s*[\d.\-]+[^\]]*\]\s*$"
    r"|^(?:그림|Figure|Fig\.|Chart)\s*\d[\d.\-]*\s+\S",
    re.IGNORECASE,
)
_FIGURE_MARKER_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\[\s*그림\s*\]\s*", re.MULTILINE)
_ARROW_CUE_RE: Final[re.Pattern[str]] = re.compile(r"(?:->|<-|↔|→|←|⇒|⟹)")
_MULTILINE_MATH_CUE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\\begin\{(?:cases|matrix|pmatrix|bmatrix|vmatrix|align\*?|aligned|array)\}|\\\\\s*&|&\s*\\\\)"
)
_LEXICAL_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*|[가-힣]+")
_NUMERIC_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"^\d+(?:\.\d+)?$")
_FORBIDDEN_TRANSLATION_RE: Final[re.Pattern[str]] = re.compile(
    r"#\s*\[?(?:Python|파이썬|R\s*->\s*Python)\s*변환\s*코드\]?", re.IGNORECASE
)
_HTML_LAYOUT_TAG_RE: Final[re.Pattern[str]] = re.compile(r"</?(?:table|tr|th|td|br|sup|sub|thead|tbody)[^>]*>", re.IGNORECASE)
_LATEX_ENV_CMD_RE: Final[re.Pattern[str]] = re.compile(r"\\(?:begin|end)\{[^}]+\}")
_LATEX_STYLE_CMD_RE: Final[re.Pattern[str]] = re.compile(
    r"\\(?:text|mathrm|mathbf|mathit|mathbb|operatorname|left|right|qquad|quad|displaystyle|textstyle|scriptstyle)\b"
)
_FIGURE_FENCE_BLOCK_RE: Final[re.Pattern[str]] = re.compile(r"```(?:figure|mermaid)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_FIGURE_SYNTH_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:type|유형|description|summary|설명|dot)\s*:", re.IGNORECASE)
_FIGURE_META_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:caption|labels|data|x_axis|y_axis|legend)\s*:", re.IGNORECASE)
_PNG_PAGE_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.png$")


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


class VlmClient(Protocol):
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
class GeminiVlmClient:
    """선택 의존성 `google-genai` 기반 Gemini 백엔드 클라이언트."""

    model: str = "gemini-2.5-flash"
    api_key: str | None = None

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

        config = types_mod.GenerateContentConfig(thinking_config=types_mod.ThinkingConfig(thinking_budget=thinking_budget))
        t0 = time.monotonic()
        resp = client.models.generate_content(model=self.model, contents=contents, config=config)
        elapsed = time.monotonic() - t0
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


@dataclass(slots=True)
class VisualConsultTrigger:
    """Stage 2에서 페이지 이미지를 보조 참조하게 만든 문단 트리거 감사 기록."""

    timestamp: str
    stage_pass: str
    where: dict[str, Any]
    context: dict[str, str]
    why: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class EscalationRecord:
    """Stage 2 실패가 `.vlm.txt` 원문 오독으로 판명되어 Stage 1-B로 역추적한 기록."""

    timestamp: str
    where: dict[str, Any]
    context: dict[str, str]
    why: dict[str, str]
    resolved: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class LexicalDiffReport:
    """Stage 1-B(`.vlm.txt`) 대비 Stage 2(`.md`)의 어휘·숫자 보존율 검증 결과."""

    passed: bool
    token_recall: float
    numeric_recall: float
    non_figure_precision: float
    missing_tokens: list[str] = field(default_factory=list)
    invented_tokens: list[str] = field(default_factory=list)
    has_forbidden_translation: bool = False


@dataclass(frozen=True, slots=True)
class TwoStagePageOptions:
    """`run_two_stage_page` 실행 옵션 묶음."""

    book: str = "Book"
    page: int = 1
    style: str = "strict"
    target_lang: str = "python"
    gold_text: str = ""
    gold_codes: tuple[str, ...] = ()
    allow_self_correct: bool = True
    allow_escalation: bool = True
    stage1_thinking_budget: int = 4096
    stage2_thinking_budget: int = 1024


@dataclass(slots=True)
class TwoStagePageResult:
    """단일 페이지 2단 VLM 실행·검증·텔레메트리 결과."""

    vlm_txt: str
    markdown: str
    stage1_verdict: AutoPageVerdict
    stage2_verdict: AutoPageVerdict
    lexical_diff: LexicalDiffReport
    page_passed: bool
    stage1_self_corrected: bool = False
    stage2_self_corrected: bool = False
    escalated_to_stage1: bool = False
    visual_consulted: bool = False
    visual_consult_log: list[VisualConsultTrigger] = field(default_factory=list)
    escalation_log: list[EscalationRecord] = field(default_factory=list)
    api_calls: int = 0
    stage1_calls: int = 0
    stage2_calls: int = 0
    vision_calls: int = 0
    text_only_calls: int = 0
    total_tokens: int = 0
    stage1_tokens: int = 0
    stage2_tokens: int = 0
    total_thought_tokens: int = 0
    total_seconds: float = 0.0
    call_breakdown: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class TwoStageBookResult:
    """도서 단위 `doctree vlm` 일괄 정제 결과."""

    book_rel: str
    ocr_dir: Path
    processed_pages: tuple[int, ...]
    passed_pages: tuple[int, ...]
    failed_pages: tuple[int, ...]
    skipped_pages: tuple[int, ...]
    visual_consult_log_path: Path | None


@dataclass(slots=True)
class _RunTelemetry:
    visual_consult_log: list[VisualConsultTrigger] = field(default_factory=list)
    escalation_log: list[EscalationRecord] = field(default_factory=list)
    stage1_calls: int = 0
    stage2_calls: int = 0
    vision_calls: int = 0
    text_only_calls: int = 0
    stage1_tokens: int = 0
    stage2_tokens: int = 0
    total_thought_tokens: int = 0
    total_seconds: float = 0.0
    call_breakdown: list[dict[str, Any]] = field(default_factory=list)

    def record(self, stage: str, res: VlmCallResult, *, used_image: bool, note: str = "") -> None:
        if stage.startswith("stage1"):
            self.stage1_calls += 1
            self.stage1_tokens += res.tokens
        else:
            self.stage2_calls += 1
            self.stage2_tokens += res.tokens
        if used_image:
            self.vision_calls += 1
        else:
            self.text_only_calls += 1
        self.total_thought_tokens += res.thought_tokens
        self.total_seconds += res.seconds
        self.call_breakdown.append(
            {
                "stage": stage,
                "used_image": used_image,
                "tokens": res.tokens,
                "prompt_tokens": res.prompt_tokens,
                "candidate_tokens": res.candidate_tokens,
                "thought_tokens": res.thought_tokens,
                "seconds": round(res.seconds, 2),
                "avg_logprobs": res.avg_logprobs,
                "perplexity": res.perplexity,
                "confidence": res.confidence,
                "note": note,
            }
        )


def _now_kst_iso() -> str:
    return _dt.datetime.now(KST).isoformat(timespec="seconds")


def sanitize_stage1b_plain_text(raw_text: str) -> str:
    """Stage 1-B 모델 응답에서 우발적 마크다운 펜스·구분선·HTML 태그만 걷어내고 원문을 보존한다."""
    raw_lines = strip_outer_fence(raw_text).splitlines()
    has_md_sep = any(_MD_TABLE_SEP_LINE_RE.match(ln) for ln in raw_lines)
    cleaned: list[str] = []
    for line in raw_lines:
        if _FENCE_LINE_ONLY_RE.match(line) or _MD_TABLE_SEP_LINE_RE.match(line):
            continue
        proc = _SUP_SUB_TAG_RE.sub(" ", line)
        if not proc.startswith("    "):
            proc = re.sub(r"  +(?=[가-힣])", " ", proc)
        proc = _MD_HEADING_PREFIX_RE.sub(r"\1", proc)
        stripped_p = proc.strip()
        if has_md_sep and stripped_p.startswith("|") and stripped_p.endswith("|") and "|" in stripped_p[1:-1]:
            proc = "\t".join(cell.strip() for cell in stripped_p[1:-1].split("|"))
        cleaned.append(proc.rstrip(" "))
    return "\n".join(cleaned).strip()


def verify_stage1b_perception(
    vlm_txt: str,
    ocr_text: str,
    *,
    gold_text: str = "",
    gold_codes: tuple[str, ...] = (),
    consensus_text: str = "",
) -> AutoPageVerdict:
    """Gate 1: 순수 평문(`.vlm.txt`)의 R1~R5 지각 규칙 및 마크다운 미오염 순수성을 검증한다."""
    verdict = auto_verify_page(
        vlm_txt,
        ocr_text,
        options=PageVerifyOptions(
            engine="vlm_stage1b",
            gold_text=gold_text,
            gold_codes=gold_codes,
            consensus_text=consensus_text,
            perception_only=True,
        ),
    )
    purity_ok = not (
        bool(re.search(r"^\s*```", vlm_txt, re.MULTILINE))
        or bool(re.search(r"^\s*\|[\s:|-]+\|\s*$", vlm_txt, re.MULTILINE))
        or bool(_FORBIDDEN_TRANSLATION_RE.search(vlm_txt))
    )
    verdict.tests.append(
        UnitTest("R5_no_watermark_or_loop", "plain_text_purity", purity_ok, "ok" if purity_ok else "평문 순수성 위반")
    )
    verdict.rules["R5_no_watermark_or_loop"] = verdict.rules.get("R5_no_watermark_or_loop", True) and purity_ok
    verdict.unit_total = len(verdict.tests)
    verdict.unit_passed = sum(t.passed for t in verdict.tests)
    verdict.unit_pass_rate = round(verdict.unit_passed / verdict.unit_total if verdict.unit_total else 0.0, 4)
    verdict.page_passed = bool(verdict.rules) and all(verdict.rules.values())
    return verdict


def _format_failed_verdict_diagnostics(verdict: AutoPageVerdict) -> list[str]:
    failed: list[str] = []
    for rule_name, passed in verdict.rules.items():
        if passed:
            continue
        bad = [f"{t.name}={t.detail}" if t.detail else t.name for t in verdict.tests if t.rule == rule_name and not t.passed]
        failed.append(f"{rule_name}: " + (", ".join(bad[:6]) if bad else "실패"))
    return failed


def _split_paragraphs_with_spans(vlm_txt: str) -> list[tuple[int, int, list[str]]]:
    paragraphs: list[tuple[int, int, list[str]]] = []
    buf: list[str] = []
    start = 1
    for lineno, line in enumerate(vlm_txt.splitlines(), start=1):
        if line.strip():
            if not buf:
                start = lineno
            buf.append(line)
        elif buf:
            paragraphs.append((start, lineno - 1, buf))
            buf = []
    if buf:
        paragraphs.append((start, len(vlm_txt.splitlines()), buf))
    return paragraphs


def _make_consult_trigger(
    meta: tuple[str, str, int, int, int, int],
    context: tuple[str, str, str, str],
    why: tuple[str, str, str],
) -> VisualConsultTrigger:
    stage_pass, book, page, s_ln, e_ln, para_idx = meta
    section_path, para_id, prev_preview, preview = context
    code, detail, resolution = why
    return VisualConsultTrigger(
        timestamp=_now_kst_iso(),
        stage_pass=stage_pass,
        where={"book": book, "page": page, "vlm_txt_line_span": [s_ln, e_ln], "target_md_block_index": para_idx},
        context={"section_path": section_path, "paragraph_id": para_id, "preceding_text_preview": prev_preview, "target_text_preview": preview},
        why={"trigger_code": code, "ambiguity_detail": detail, "resolution_summary": resolution},
    )


def _check_paragraph_triggers(
    para_lines: list[str],
    meta: tuple[str, str, int, int, int, int],
    ctx: tuple[str, str, str, str],
) -> list[VisualConsultTrigger]:
    out: list[VisualConsultTrigger] = []
    joined = "\n".join(para_lines).strip()
    arrows = [ln for ln in para_lines if _ARROW_CUE_RE.search(ln) and len(ln.strip()) <= 60]
    arrow_hits = sum(len(_ARROW_CUE_RE.findall(ln)) for ln in arrows)
    fig_cue = any(_FIGURE_CUE_RE.search(ln.strip()) for ln in para_lines)
    if fig_cue or (len(arrows) >= 2 and arrow_hits >= 2):
        reason = f"도해 캡션 감지('{para_lines[0].strip()[:40]}')" if fig_cue else f"화살표({arrow_hits}개) 위상 감지"
        out.append(_make_consult_trigger(meta, ctx, ("TRIGGER_VISUAL_TOPOLOGY", reason, "```figure 구조화")))

    tabs = [ln for ln in para_lines if "\t" in ln and not ln.startswith("    ")]
    if len(tabs) >= 2 and len({ln.count("\t") + 1 for ln in tabs}) > 1:
        out.append(_make_consult_trigger(meta, ctx, ("TRIGGER_SPAN_TABLE_GRID", "불균일 탭 표 병합 경계 확인", "직사각형 표 정렬")))

    if _MULTILINE_MATH_CUE_RE.search(joined) or (len(para_lines) >= 2 and "\\" in joined and joined.count("{") != joined.count("}")):
        out.append(_make_consult_trigger(meta, ctx, ("TRIGGER_MULTILINE_FORMULA", "다줄 수식 블록 묶음 확인", "$$ 수식 구조화")))
    return out


def detect_visual_consult_triggers(
    vlm_txt: str,
    *,
    book: str,
    page: int,
    stage_pass: str = "stage2_initial",
) -> list[VisualConsultTrigger]:
    """`.vlm.txt` 문단에서 이미지 보조 참조가 필요한 시각 구조 모호성 구간을 탐지한다."""
    triggers: list[VisualConsultTrigger] = []
    section = "(페이지 상단 본문)"
    prev_preview = ""
    for p_idx, (s_ln, e_ln, p_lines) in enumerate(_split_paragraphs_with_spans(vlm_txt), start=1):
        joined = "\n".join(p_lines).strip()
        preview = re.sub(r"\s+", " ", joined)[:110]
        if (
            len(p_lines) == 1
            and len(joined) <= 55
            and not joined.startswith((" ", "\t", ">>>", "$"))
            and _HEADING_CANDIDATE_RE.match(joined)
            and not joined.endswith((".", "다.", "요.", "음.", ":"))
        ):
            section = joined
        ctx = (section, f"p{page:04d}_u{p_idx:02d}", prev_preview, preview)
        triggers.extend(_check_paragraph_triggers(p_lines, (stage_pass, book, page, s_ln, e_ln, p_idx), ctx))
        prev_preview = preview[:80]
    return triggers


def _extract_lexical_tokens(text: str) -> list[str]:
    cleaned = _FIGURE_MARKER_LINE_RE.sub("", text)
    cleaned = _HTML_LAYOUT_TAG_RE.sub(" ", cleaned)
    cleaned = _LATEX_ENV_CMD_RE.sub(" ", cleaned)
    cleaned = _LATEX_STYLE_CMD_RE.sub(" ", cleaned)
    cleaned = re.sub(r"^\s*```[A-Za-z0-9_+-]*\s*$", " ", cleaned, flags=re.MULTILINE)
    cleaned = re.sub(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-*:?\s*\|?\s*$", " ", cleaned, flags=re.MULTILINE)
    return [tok.lower() for tok in _LEXICAL_TOKEN_RE.findall(cleaned)]


def _merge_wrapped_hangul(text: str, reference: str) -> str:
    ref_words = set(re.findall(r"[가-힣]{2,}", reference))
    return re.sub(
        r"([가-힣]+)\n([가-힣]+)",
        lambda m: (m.group(1) + m.group(2)) if (m.group(1) + m.group(2)) in ref_words else m.group(0),
        text,
    )


def _keep_figure_literals(match: re.Match[str]) -> str:
    kept = [_FIGURE_META_KEY_RE.sub("", ln) for ln in match.group(1).splitlines() if not _FIGURE_SYNTH_LINE_RE.match(ln)]
    return "\n".join(kept)


def verify_lexical_preservation(vlm_txt: str, candidate_md: str) -> LexicalDiffReport:
    """`.vlm.txt` 대비 `.md`의 어휘 재현율(Recall)과 비도해 영역 정밀도(Precision)를 검증한다."""
    forbidden = bool(_FORBIDDEN_TRANSLATION_RE.search(candidate_md))
    md_recall = _FIGURE_FENCE_BLOCK_RE.sub(_keep_figure_literals, candidate_md)
    md_prose = _FIGURE_FENCE_BLOCK_RE.sub(" ", candidate_md)
    src_tokens = _extract_lexical_tokens(_merge_wrapped_hangul(vlm_txt, md_recall))
    md_tokens = _extract_lexical_tokens(_merge_wrapped_hangul(md_recall, vlm_txt))
    md_prose_tokens = _extract_lexical_tokens(_merge_wrapped_hangul(md_prose, vlm_txt))
    if not src_tokens:
        return LexicalDiffReport(not forbidden, 1.0, 1.0, 1.0, has_forbidden_translation=forbidden)

    src_c, md_c = Counter(src_tokens), Counter(md_tokens)
    tok_rec = sum(min(c, md_c[t]) for t, c in src_c.items()) / len(src_tokens)
    num_tokens = [t for t in src_tokens if _NUMERIC_TOKEN_RE.match(t)]
    num_c = Counter(num_tokens)
    num_rec = (sum(min(c, md_c[t]) for t, c in num_c.items()) / len(num_tokens)) if num_tokens else 1.0
    missing = [t for t, c in src_c.items() if md_c[t] < c][:12]

    src_vocab = set(src_c)
    non_fig_valid = sum(1 for t in md_prose_tokens if t in src_vocab)
    precision = (non_fig_valid / len(md_prose_tokens)) if md_prose_tokens else 1.0
    invented = list(dict.fromkeys(t for t in md_prose_tokens if t not in src_vocab))[:12]
    passed = not forbidden and tok_rec >= 0.975 and num_rec >= 0.985 and precision >= 0.965
    return LexicalDiffReport(passed, round(tok_rec, 4), round(num_rec, 4), round(precision, 4), missing, invented, forbidden)


def _find_code_escalation(
    blocks: list[tuple[str, str]],
    vlm_lines: list[str],
    verdict: AutoPageVerdict,
    meta: tuple[str, int],
) -> EscalationRecord | None:
    book, page = meta
    for lang, block in blocks:
        lines = [ln for ln in block.splitlines() if ln.strip()]
        has_prose = any(re.search(r"[가-힣]{3,}", ln) and not ln.lstrip().startswith("#") and "'" not in ln and '"' not in ln for ln in lines)
        if has_prose or validate_code_syntax(block, lang, allow_fragment=False)[0]:
            continue
        matched = [(i, v) for i, v in enumerate(vlm_lines, 1) if any(v.strip() == b.strip() for b in lines if len(b.strip()) >= 4)]
        if matched:
            diag = "; ".join(t.detail for t in verdict.tests if t.rule == "R6_code_syntax" and not t.passed)
            return EscalationRecord(
                timestamp=_now_kst_iso(),
                where={"book": book, "page": page, "vlm_txt_line_span": [matched[0][0], matched[-1][0]]},
                context={"suspected_lines": "\n".join(v for _, v in matched[:8])},
                why={"rule": "R6_code_syntax", "diagnostic": diag or "구문 오류", "reason": "원문 .vlm.txt 줄에서 직접 유래"},
            )
    return None


def _find_formula_escalation(
    formulas: list[str],
    vlm_txt: str,
    vlm_lines: list[str],
    verdict: AutoPageVerdict,
    meta: tuple[str, int],
) -> EscalationRecord | None:
    book, page = meta
    for fml in formulas:
        compact_f = fml.strip()
        if not compact_f or compact_f not in vlm_txt:
            continue
        matched = [i for i, ln in enumerate(vlm_lines, 1) if compact_f[:15] in ln]
        span = [matched[0], matched[-1]] if matched else [1, len(vlm_lines)]
        diag = "; ".join(t.detail for t in verdict.tests if t.rule == "R8_formula_integrity" and not t.passed)
        return EscalationRecord(
            timestamp=_now_kst_iso(),
            where={"book": book, "page": page, "vlm_txt_line_span": span},
            context={"suspected_lines": compact_f[:120]},
            why={"rule": "R8_formula_integrity", "diagnostic": diag or "수식 오류", "reason": "불균형 수식이 .vlm.txt에 존재"},
        )
    return None


def classify_stage2_failure_for_escalation(
    vlm_txt: str,
    candidate_md: str,
    verdict: AutoPageVerdict,
    *,
    book: str,
    page: int,
    target_lang: str = "python",
) -> EscalationRecord | None:
    """Gate 2 실패가 Stage 2 마크다운 조립이 아니라 `.vlm.txt` 원문 오독인지 판별한다."""
    r6_bad = not verdict.rules.get("R6_code_syntax", True)
    r8_bad = not verdict.rules.get("R8_formula_integrity", True)
    if not (r6_bad or r8_bad):
        return None
    parts = split_page_parts(candidate_md, default_lang=target_lang)
    vlm_lines = vlm_txt.splitlines()
    if r6_bad:
        blocks = [*((("python", c)) for c in parts.code), *parts.other_code]
        esc = _find_code_escalation(blocks, vlm_lines, verdict, (book, page))
        if esc is not None:
            return esc
    if r8_bad and parts.formulas:
        return _find_formula_escalation(parts.formulas, vlm_txt, vlm_lines, verdict, (book, page))
    return None


def _run_stage1b(
    vlm_client: VlmClient,
    image_path: Path,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
    tel: _RunTelemetry,
) -> tuple[str, AutoPageVerdict, bool]:
    stripped_hint = ocr_hint_text.strip()
    prompt = STAGE1B_TRANSCRIBE_PROMPT + (HINT_STYLES[opts.style].format(hint=stripped_hint) if stripped_hint else "")
    res = vlm_client.call_prompt(prompt, image=image_path, thinking_budget=opts.stage1_thinking_budget)
    tel.record("stage1b_initial", res, used_image=True)
    vlm_txt = sanitize_stage1b_plain_text(res.text)
    verdict = verify_stage1b_perception(vlm_txt, ocr_hint_text, gold_text=opts.gold_text, gold_codes=opts.gold_codes)
    if verdict.page_passed or not opts.allow_self_correct:
        return vlm_txt, verdict, False

    diag = _format_failed_verdict_diagnostics(verdict)
    retry_prompt = STAGE1B_SELF_CORRECT_PROMPT.format(failed_rules="\n".join(f"- {d}" for d in diag), draft=vlm_txt)
    retry_res = vlm_client.call_prompt(retry_prompt, image=image_path, thinking_budget=opts.stage1_thinking_budget)
    tel.record("stage1b_self_correct", retry_res, used_image=True, note="; ".join(diag))
    retry_txt = sanitize_stage1b_plain_text(retry_res.text)
    retry_verdict = verify_stage1b_perception(retry_txt, ocr_hint_text, gold_text=opts.gold_text, gold_codes=opts.gold_codes)
    if retry_verdict.page_passed or retry_verdict.unit_passed >= verdict.unit_passed:
        return retry_txt, retry_verdict, True
    return vlm_txt, verdict, False


def _execute_stage2_pass(
    vlm_client: VlmClient,
    image_path: Path,
    current_vlm_txt: str,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
    tel: _RunTelemetry,
    pass_label: str,
) -> tuple[str, AutoPageVerdict, LexicalDiffReport]:
    triggers = detect_visual_consult_triggers(current_vlm_txt, book=opts.book, page=opts.page, stage_pass=pass_label)
    prompt = STAGE2_STRUCTURE_TEXT_PROMPT.format(vlm_txt=current_vlm_txt)
    if triggers:
        tel.visual_consult_log.extend(triggers)
        codes = ", ".join(sorted({t.why["trigger_code"] for t in triggers}))
        prompt += STAGE2_VISUAL_SUPPLEMENT_NOTE.format(trigger_summary=codes)
    res = vlm_client.call_prompt(prompt, image=image_path if triggers else None, thinking_budget=opts.stage2_thinking_budget)
    tel.record(pass_label, res, used_image=bool(triggers), note="visual" if triggers else "text_only")
    return _score_stage2_candidate(strip_outer_fence(res.text), current_vlm_txt, ocr_hint_text, opts)


def _score_stage2_candidate(
    md_text: str,
    vlm_txt: str,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
) -> tuple[str, AutoPageVerdict, LexicalDiffReport]:
    lex_diff = verify_lexical_preservation(vlm_txt, md_text)
    verdict = auto_verify_page(
        md_text,
        ocr_hint_text,
        options=PageVerifyOptions(
            engine="vlm_stage2",
            target_lang=opts.target_lang,
            gold_text=opts.gold_text,
            gold_codes=opts.gold_codes,
            consensus_text=vlm_txt,
        ),
    )
    verdict.tests.append(
        UnitTest("R3_anchor_retention", "lexical_diff_invariant", lex_diff.passed, f"recall={lex_diff.token_recall:.3f}")
    )
    if not lex_diff.passed:
        verdict.rules["R3_anchor_retention"] = False
    verdict.unit_total = len(verdict.tests)
    verdict.unit_passed = sum(t.passed for t in verdict.tests)
    verdict.unit_pass_rate = round(verdict.unit_passed / verdict.unit_total, 4)
    verdict.page_passed = bool(verdict.rules) and all(verdict.rules.values()) and lex_diff.passed
    return md_text, verdict, lex_diff


def _retry_stage2_with_diagnostics(
    vlm_client: VlmClient,
    image_path: Path,
    state: dict[str, Any],
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
    tel: _RunTelemetry,
) -> None:
    s2_verdict: AutoPageVerdict = state["s2_verdict"]
    lex_diff: LexicalDiffReport = state["lex_diff"]
    diag = _format_failed_verdict_diagnostics(s2_verdict)
    if lex_diff.missing_tokens:
        diag.append(f"누락 토큰: {', '.join(lex_diff.missing_tokens)}")
    if lex_diff.invented_tokens:
        diag.append(f"추가 토큰: {', '.join(lex_diff.invented_tokens)}")

    visual_retry = not s2_verdict.rules.get("R7_table_integrity", True) or not s2_verdict.rules.get("R9_figure_schema", True)
    if visual_retry:
        tel.visual_consult_log.append(
            _make_consult_trigger(
                ("stage2_self_correct", opts.book, opts.page, 1, max(1, len(state["vlm_txt"].splitlines())), 0),
                ("(Gate 2 표/도해 재교정)", f"p{opts.page:04d}_retry", "", state["vlm_txt"][:110]),
                ("TRIGGER_RETRY_TABLE_OR_FIGURE", "; ".join(diag), "표/도해 마크다운 교정"),
            )
        )
    prompt = STAGE2_SELF_CORRECT_PROMPT.format(failed_rules="\n".join(f"- {d}" for d in diag), vlm_txt=state["vlm_txt"], draft=state["md"])
    res = vlm_client.call_prompt(prompt, image=image_path if visual_retry else None, thinking_budget=opts.stage2_thinking_budget)
    tel.record("stage2_self_correct", res, used_image=visual_retry, note="; ".join(diag))
    retry_md, retry_verdict, retry_diff = _score_stage2_candidate(strip_outer_fence(res.text), state["vlm_txt"], ocr_hint_text, opts)
    if retry_verdict.page_passed or retry_verdict.unit_passed >= s2_verdict.unit_passed:
        state.update(md=retry_md, s2_verdict=retry_verdict, lex_diff=retry_diff, s2_corrected=True)


def run_two_stage_page(
    vlm_client: VlmClient,
    image_path: Path,
    ocr_hint_text: str,
    *,
    options: TwoStagePageOptions | None = None,
) -> TwoStagePageResult:
    """단일 페이지에 대해 Stage 1-B(.vlm.txt) -> Stage 2(.md) -> 1회 역추적/재교정을 수행한다."""
    opts = options or TwoStagePageOptions()
    tel = _RunTelemetry()
    vlm_txt, s1_verdict, s1_corr = _run_stage1b(vlm_client, image_path, ocr_hint_text, opts, tel)
    md, s2_verdict, lex_diff = _execute_stage2_pass(vlm_client, image_path, vlm_txt, ocr_hint_text, opts, tel, "stage2_initial")
    state: dict[str, Any] = {
        "vlm_txt": vlm_txt,
        "s1_verdict": s1_verdict,
        "md": md,
        "s2_verdict": s2_verdict,
        "lex_diff": lex_diff,
        "s2_corrected": False,
        "escalated": False,
    }
    if not s2_verdict.page_passed and opts.allow_escalation:
        esc = classify_stage2_failure_for_escalation(vlm_txt, md, s2_verdict, book=opts.book, page=opts.page, target_lang=opts.target_lang)
        if esc is not None:
            state["escalated"] = True
            detail = f"{esc.why['rule']}: {esc.why['diagnostic']}\n{esc.context['suspected_lines']}"
            esc_res = vlm_client.call_prompt(STAGE1B_ESCALATION_PROMPT.format(escalation_detail=detail, draft=vlm_txt), image=image_path, thinking_budget=opts.stage1_thinking_budget)
            tel.record("stage1b_escalation", esc_res, used_image=True, note=esc.why["rule"])
            esc_txt = sanitize_stage1b_plain_text(esc_res.text)
            esc_s1 = verify_stage1b_perception(esc_txt, ocr_hint_text, gold_text=opts.gold_text, gold_codes=opts.gold_codes)
            if esc_s1.page_passed:
                esc_md, esc_s2, esc_diff = _execute_stage2_pass(vlm_client, image_path, esc_txt, ocr_hint_text, opts, tel, "stage2_after_escalation")
                esc.resolved = esc_s2.page_passed
                state.update(vlm_txt=esc_txt, s1_verdict=esc_s1, md=esc_md, s2_verdict=esc_s2, lex_diff=esc_diff)
            tel.escalation_log.append(esc)

    if not state["s2_verdict"].page_passed and opts.allow_self_correct:
        _retry_stage2_with_diagnostics(vlm_client, image_path, state, ocr_hint_text, opts, tel)

    final_passed = bool(state["s1_verdict"].page_passed and state["s2_verdict"].page_passed and state["lex_diff"].passed)
    return TwoStagePageResult(
        vlm_txt=state["vlm_txt"],
        markdown=state["md"],
        stage1_verdict=state["s1_verdict"],
        stage2_verdict=state["s2_verdict"],
        lexical_diff=state["lex_diff"],
        page_passed=final_passed,
        stage1_self_corrected=s1_corr,
        stage2_self_corrected=state["s2_corrected"],
        escalated_to_stage1=state["escalated"],
        visual_consulted=bool(tel.visual_consult_log),
        visual_consult_log=tel.visual_consult_log,
        escalation_log=tel.escalation_log,
        api_calls=tel.stage1_calls + tel.stage2_calls,
        stage1_calls=tel.stage1_calls,
        stage2_calls=tel.stage2_calls,
        vision_calls=tel.vision_calls,
        text_only_calls=tel.text_only_calls,
        total_tokens=tel.stage1_tokens + tel.stage2_tokens,
        stage1_tokens=tel.stage1_tokens,
        stage2_tokens=tel.stage2_tokens,
        total_thought_tokens=tel.total_thought_tokens,
        total_seconds=round(tel.total_seconds, 2),
        call_breakdown=tel.call_breakdown,
    )


def _unwrap_figure_line(raw_line: str, out_lines: list[str]) -> None:
    if _FIGURE_SYNTH_LINE_RE.match(raw_line):
        return
    km = re.match(r"^\s*(caption|x_axis|y_axis|legend|labels|data)\s*:\s*(.*)$", raw_line, re.IGNORECASE)
    if not km:
        if raw_line.strip():
            out_lines.append(raw_line.rstrip())
        return
    val = km.group(2).strip()
    if not val or val in {"-", "없음", "생략", "N/A"}:
        return
    if km.group(1).lower() == "caption":
        out_lines[0] = f"[그림] {val.strip('[]').strip()}"
    else:
        out_lines.append(val)


def _unwrap_figure_block(match: re.Match[str]) -> str:
    out_lines = ["[그림]"]
    for raw_line in match.group(1).splitlines():
        _unwrap_figure_line(raw_line, out_lines)
    return "\n" + "\n".join(out_lines) + "\n"


def _md_prose_or_table_to_plain(line: str) -> str | None:
    if line.strip() in {"$$", "---", "***", "___"} or _MD_TABLE_SEP_LINE_RE.match(line):
        return None
    row = re.sub(r"<br\s*/?>", " ", _SUP_SUB_TAG_RE.sub(" ", line), flags=re.IGNORECASE)
    row = re.sub(r"\*\*(.+?)\*\*", r"\1", row)
    row = re.sub(r"`([^`\n]+)`", r"\1", row)
    if row.strip().startswith("|") and row.strip().endswith("|") and "|" in row.strip()[1:-1]:
        row = "\t".join(cell.strip() for cell in row.strip()[1:-1].split("|"))
    else:
        row = _MD_HEADING_PREFIX_RE.sub(r"\1", re.sub(r"^\s*(?:>\s*)+", "", row))
        if row.strip().startswith("$$"):
            row = re.sub(r"^\$\$(.+)\$\$$", r"\1", row.strip())
    return None if WATERMARK_RE.search(row) else row.rstrip(" ")


def markdown_to_plain_vlm_text(md_text: str) -> str:
    """기합격 `page_NNNN.md`에서 마크다운 서식만 역제거해 `.vlm.txt` 정본을 복원한다."""
    cleaned = re.sub(
        r"```python[^\n]*\n\s*#\s*\[?(?:Python|파이썬|R\s*->\s*Python)\s*변환[^\n]*\n.*?```\n?",
        "",
        md_text,
        flags=re.DOTALL | re.IGNORECASE,
    )
    cleaned = _FIGURE_FENCE_BLOCK_RE.sub(_unwrap_figure_block, cleaned)
    out_lines: list[str] = []
    in_fence = False
    for line in cleaned.splitlines():
        if _FENCE_LINE_ONLY_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            if not WATERMARK_RE.search(line):
                out_lines.append(line.rstrip(" "))
            continue
        plain_row = _md_prose_or_table_to_plain(line)
        if plain_row is not None:
            out_lines.append(plain_row)
    return "\n".join(out_lines).strip()


def run_two_stage_book(
    project_dir: PathLike,
    book_query: str,
    *,
    vlm_client: VlmClient | None = None,
    options: TwoStagePageOptions | None = None,
    force: bool = False,
) -> TwoStageBookResult:
    """도서 `.ocr/<book>/` PNG + OCR 힌트를 일괄 2단 VLM 정제하여 `.vlm.txt`와 `.md`를 기록한다."""
    contents_dir = Path(project_dir).resolve() / "contents"
    book_rel, pdf_path = resolve_book_pdf(contents_dir, book_query)
    ocr_dir = ocr_output_dir(contents_dir, book_rel, pdf_path)
    if not ocr_dir.is_dir():
        raise ClassificationError(f"OCR 결과 디렉터리가 없습니다: {ocr_dir}")

    client = vlm_client or GeminiVlmClient()
    base_opts = options or TwoStagePageOptions(book=book_rel)
    processed: list[int] = []
    passed: list[int] = []
    failed: list[int] = []
    skipped: list[int] = []
    all_consults: list[dict[str, Any]] = []

    for png in sorted(ocr_dir.glob("page_*.png")):
        m = _PNG_PAGE_RE.match(png.name)
        if not m:
            continue
        pno = int(m.group(1))
        md_path = ocr_dir / f"page_{pno:04d}.md"
        if md_path.is_file() and md_path.stat().st_size > 0 and not force:
            skipped.append(pno)
            continue
        ocr_file = resolve_ocr_text_path(ocr_dir, pno)
        ocr_hint = ocr_file.read_text(encoding="utf-8", errors="replace") if ocr_file else ""
        page_opts = TwoStagePageOptions(
            book=book_rel,
            page=pno,
            style=base_opts.style,
            target_lang=base_opts.target_lang,
            allow_self_correct=base_opts.allow_self_correct,
            allow_escalation=base_opts.allow_escalation,
        )
        res = run_two_stage_page(client, png, ocr_hint, options=page_opts)
        processed.append(pno)
        all_consults.extend(t.to_dict() for t in res.visual_consult_log)
        vlm_dst = ocr_dir / (f"page_{pno:04d}.vlm.txt" if res.stage1_verdict.page_passed else f"page_{pno:04d}.vlm.failed.txt")
        md_dst = ocr_dir / (f"page_{pno:04d}.md" if res.page_passed else f"page_{pno:04d}.failed.md")
        atomic_write_text(vlm_dst, res.vlm_txt + "\n")
        atomic_write_text(md_dst, res.markdown + "\n")
        (passed if res.page_passed else failed).append(pno)

    log_path: Path | None = None
    if all_consults:
        log_path = ocr_dir / "visual_consult_log.json"
        atomic_write_text(log_path, json.dumps(all_consults, ensure_ascii=False, indent=2) + "\n")
    return TwoStageBookResult(book_rel, ocr_dir, tuple(processed), tuple(passed), tuple(failed), tuple(skipped), log_path)
