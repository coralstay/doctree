# ---
# title: two_stage_vlm
# description: 2단 분리 VLM 정본(.vlm.txt) -> 마크다운(.md) 변환 · 선택적 이미지 참조 로그 · 1회 역추적(Escalation) 엔진
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] VLM 클라이언트(vlm_client)와 어휘 보존 검증(lexical_diff)을 분리해 FF-06(<=15)을 충족하고,
#   13개 위치 튜플을 불변 데이터클래스(ParagraphSpanMeta·ParagraphContext·ConsultReason)로,
#   비형식 상태 dict를 _PageRunState로, AutoPageVerdict 직접 변조를 with_test()+RuleId로 치환한다.
#   참고: 『리팩터링 2판』 Introduce Parameter Object·Move Function·Replace Primitive with Object,
#   『오브젝트』 Ch.4(자율적 객체·캡슐화), 『소프트웨어 아키텍처 The Hard Parts』 Connascence·FF-03·FF-06.
# [동작] 입력: 페이지 PNG·OCR 힌트·VlmClient → 처리: Stage 1-B 전사/Gate 1 검증 → Stage 2 구조화/어휘 보존/Gate 2 검증
#   및 필요 시 1회 역추적 → 출력: TwoStagePageResult 또는 TwoStageBookResult.
# [확인] pytest tests/pipeline/test_two_stage_vlm.py (지각·어휘 보존·트리거·역추적·일괄 정제).
# [한계] 실제 Gemini API 호출은 선택 의존성 google-genai 및 GEMINI_API_KEY 환경변수가 필요하다.
"""2단 분리(Stage 1-B .vlm.txt -> Gate 1 -> Stage 2 .md -> Gate 2 + 1회 역추적) VLM 정제 엔진 (`doctree vlm`)."""
from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Final

from doctree.pipeline.lexical_diff import (
    FORBIDDEN_TRANSLATION_RE,
    LexicalDiffReport,
    markdown_to_plain_vlm_text,
    sanitize_stage1b_plain_text,
    verify_lexical_preservation,
)
from doctree.pipeline.verify_rules import (
    AutoPageVerdict,
    PageVerifyOptions,
    RuleId,
    UnitTest,
    auto_verify_page,
    split_page_parts,
    validate_code_syntax,
)
from doctree.pipeline.vision_ocr import ocr_output_dir, resolve_book_pdf, resolve_ocr_text_path
from doctree.pipeline.vlm_client import GeminiVlmClient, VlmCallResult, VlmClient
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
from doctree.runtime_env.atomic_io import atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import KST, PathLike

__all__ = [
    "ConsultReason",
    "EscalationRecord",
    "GeminiVlmClient",
    "LexicalDiffReport",
    "ParagraphContext",
    "ParagraphSpanMeta",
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

_HEADING_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:(?:PART|CHAPTER|Chapter|제\s*\d+\s*[장부편절]|\d+\s*장|\d+\.\d+(?:\.\d+)?)\b.*|[가-힣A-Za-z0-9][^\n]{1,42})$"
)
_FIGURE_CUE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\[\s*그림\s*\](?:\s|$)"
    r"|^\[\s*(?:그림|차트|그래프|도표|Figure|Fig\.|Chart|Graph)\s*[\d.\-]+[^\]]*\]\s*$"
    r"|^(?:그림|Figure|Fig\.|Chart)\s*\d[\d.\-]*\s+\S",
    re.IGNORECASE,
)
_ARROW_CUE_RE: Final[re.Pattern[str]] = re.compile(r"(?:->|<-|↔|→|←|⇒|⟹)")
_MULTILINE_MATH_CUE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:\\begin\{(?:cases|matrix|pmatrix|bmatrix|vmatrix|align\*?|aligned|array)\}|\\\\\s*&|&\s*\\\\)"
)
_PNG_PAGE_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.png$")


@dataclass(frozen=True, slots=True)
class ParagraphSpanMeta:  # ---- 1
    """문단 위치 및 단계 패스 식별 메타데이터 (위치 튜플 대체)."""

    stage_pass: str
    book: str
    page: int
    start_line: int
    end_line: int
    paragraph_index: int


@dataclass(frozen=True, slots=True)
class ParagraphContext:
    """문단이 속한 절 경로 및 앞뒤 프리뷰 컨텍스트."""

    section_path: str
    paragraph_id: str
    preceding_preview: str
    target_preview: str


@dataclass(frozen=True, slots=True)
class ConsultReason:
    """시각 보조 참조가 유발된 코드·사유·해결 요약."""

    trigger_code: str
    ambiguity_detail: str
    resolution_summary: str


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
class _PageRunState:  # ---- 2
    """단일 페이지 2단 실행 중 전이되는 형식화된 상태 객체 (비형식 dict 대체)."""

    vlm_txt: str
    stage1_verdict: AutoPageVerdict
    markdown: str
    stage2_verdict: AutoPageVerdict
    lex_diff: LexicalDiffReport
    stage2_corrected: bool = False
    escalated: bool = False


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

    def record(self, stage: str, call_result: VlmCallResult, *, used_image: bool, note: str = "") -> None:
        if stage.startswith("stage1"):
            self.stage1_calls += 1
            self.stage1_tokens += call_result.tokens
        else:
            self.stage2_calls += 1
            self.stage2_tokens += call_result.tokens
        if used_image:
            self.vision_calls += 1
        else:
            self.text_only_calls += 1
        self.total_thought_tokens += call_result.thought_tokens
        self.total_seconds += call_result.seconds
        self.call_breakdown.append(
            {
                "stage": stage,
                "used_image": used_image,
                "tokens": call_result.tokens,
                "prompt_tokens": call_result.prompt_tokens,
                "candidate_tokens": call_result.candidate_tokens,
                "thought_tokens": call_result.thought_tokens,
                "seconds": round(call_result.seconds, 2),
                "avg_logprobs": call_result.avg_logprobs,
                "perplexity": call_result.perplexity,
                "confidence": call_result.confidence,
                "note": note,
            }
        )


def _now_kst_iso() -> str:
    return _dt.datetime.now(KST).isoformat(timespec="seconds")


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
        or bool(FORBIDDEN_TRANSLATION_RE.search(vlm_txt))
    )
    return verdict.with_test(
        UnitTest(RuleId.R5_NO_WATERMARK_OR_LOOP, "plain_text_purity", purity_ok, "ok" if purity_ok else "평문 순수성 위반"),
        rule_ok=purity_ok,
    )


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
    current_lines: list[str] = []
    start = 1
    for lineno, line in enumerate(vlm_txt.splitlines(), start=1):
        if line.strip():
            if not current_lines:
                start = lineno
            current_lines.append(line)
        elif current_lines:
            paragraphs.append((start, lineno - 1, current_lines))
            current_lines = []
    if current_lines:
        paragraphs.append((start, len(vlm_txt.splitlines()), current_lines))
    return paragraphs


def _make_consult_trigger(
    meta: ParagraphSpanMeta,
    context: ParagraphContext,
    why: ConsultReason,
) -> VisualConsultTrigger:
    return VisualConsultTrigger(
        timestamp=_now_kst_iso(),
        stage_pass=meta.stage_pass,
        where={
            "book": meta.book,
            "page": meta.page,
            "vlm_txt_line_span": [meta.start_line, meta.end_line],
            "target_md_block_index": meta.paragraph_index,
        },
        context={
            "section_path": context.section_path,
            "paragraph_id": context.paragraph_id,
            "preceding_text_preview": context.preceding_preview,
            "target_text_preview": context.target_preview,
        },
        why={
            "trigger_code": why.trigger_code,
            "ambiguity_detail": why.ambiguity_detail,
            "resolution_summary": why.resolution_summary,
        },
    )


def _visual_topology_reason(para_lines: list[str]) -> ConsultReason | None:
    if any(_FIGURE_CUE_RE.search(line.strip()) for line in para_lines):
        return ConsultReason("TRIGGER_VISUAL_TOPOLOGY", f"도해 캡션 감지('{para_lines[0].strip()[:40]}')", "```figure 구조화")
    arrows = [line for line in para_lines if _ARROW_CUE_RE.search(line) and len(line.strip()) <= 60]
    arrow_hits = sum(len(_ARROW_CUE_RE.findall(line)) for line in arrows)
    if len(arrows) >= 2 and arrow_hits >= 2:
        return ConsultReason("TRIGGER_VISUAL_TOPOLOGY", f"화살표({arrow_hits}개) 위상 감지", "```figure 구조화")
    return None


def _span_table_reason(para_lines: list[str]) -> ConsultReason | None:
    tabs = [line for line in para_lines if "\t" in line and not line.startswith("    ")]
    if len(tabs) >= 2 and len({line.count("\t") + 1 for line in tabs}) > 1:
        return ConsultReason("TRIGGER_SPAN_TABLE_GRID", "불균일 탭 표 병합 경계 확인", "직사각형 표 정렬")
    return None


def _multiline_math_reason(para_lines: list[str]) -> ConsultReason | None:
    joined = "\n".join(para_lines).strip()
    unbalanced_multiline = len(para_lines) >= 2 and "\\" in joined and joined.count("{") != joined.count("}")
    if _MULTILINE_MATH_CUE_RE.search(joined) or unbalanced_multiline:
        return ConsultReason("TRIGGER_MULTILINE_FORMULA", "다줄 수식 블록 묶음 확인", "$$ 수식 구조화")
    return None


def _check_paragraph_triggers(
    para_lines: list[str],
    meta: ParagraphSpanMeta,
    context: ParagraphContext,
) -> list[VisualConsultTrigger]:
    reasons = (
        _visual_topology_reason(para_lines),
        _span_table_reason(para_lines),
        _multiline_math_reason(para_lines),
    )
    return [_make_consult_trigger(meta, context, reason) for reason in reasons if reason is not None]


def _is_section_heading_candidate(paragraph_lines: list[str], joined: str) -> bool:
    if len(paragraph_lines) != 1 or len(joined) > 55 or joined.startswith((" ", "\t", ">>>", "$")):
        return False
    return bool(_HEADING_CANDIDATE_RE.match(joined) and not joined.endswith((".", "다.", "요.", "음.", ":")))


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
    for paragraph_index, (start_line, end_line, paragraph_lines) in enumerate(
        _split_paragraphs_with_spans(vlm_txt), start=1
    ):
        joined = "\n".join(paragraph_lines).strip()
        preview = re.sub(r"\s+", " ", joined)[:110]
        if _is_section_heading_candidate(paragraph_lines, joined):
            section = joined
        meta = ParagraphSpanMeta(stage_pass, book, page, start_line, end_line, paragraph_index)
        context = ParagraphContext(section, f"p{page:04d}_u{paragraph_index:02d}", prev_preview, preview)
        triggers.extend(_check_paragraph_triggers(paragraph_lines, meta, context))
        prev_preview = preview[:80]
    return triggers


def _has_korean_prose_line(lines: list[str]) -> bool:
    for line in lines:
        if line.lstrip().startswith("#") or "'" in line or '"' in line:
            continue
        if re.search(r"[가-힣]{3,}", line):
            return True
    return False


def _match_vlm_source_lines(block_lines: list[str], vlm_lines: list[str]) -> list[tuple[int, str]]:
    needles = {line.strip() for line in block_lines if len(line.strip()) >= 4}
    return [(idx, vlm_line) for idx, vlm_line in enumerate(vlm_lines, 1) if vlm_line.strip() in needles]


def _find_code_escalation(
    blocks: list[tuple[str, str]],
    vlm_lines: list[str],
    verdict: AutoPageVerdict,
    book: str,
    page: int,
) -> EscalationRecord | None:
    for lang, block in blocks:
        lines = [line for line in block.splitlines() if line.strip()]
        if _has_korean_prose_line(lines) or validate_code_syntax(block, lang, allow_fragment=False)[0]:
            continue
        matched = _match_vlm_source_lines(lines, vlm_lines)
        if matched:
            diag = "; ".join(t.detail for t in verdict.tests if t.rule == RuleId.R6_CODE_SYNTAX and not t.passed)
            return EscalationRecord(
                timestamp=_now_kst_iso(),
                where={"book": book, "page": page, "vlm_txt_line_span": [matched[0][0], matched[-1][0]]},
                context={"suspected_lines": "\n".join(v for _, v in matched[:8])},
                why={"rule": str(RuleId.R6_CODE_SYNTAX), "diagnostic": diag or "구문 오류", "reason": "원문 .vlm.txt 줄에서 직접 유래"},
            )
    return None


def _find_formula_escalation(
    formulas: list[str],
    vlm_txt: str,
    vlm_lines: list[str],
    verdict: AutoPageVerdict,
    book: str,
    page: int,
) -> EscalationRecord | None:
    for formula in formulas:
        compact_f = formula.strip()
        if not compact_f or compact_f not in vlm_txt:
            continue
        matched = [idx for idx, line in enumerate(vlm_lines, 1) if compact_f[:15] in line]
        span = [matched[0], matched[-1]] if matched else [1, len(vlm_lines)]
        diag = "; ".join(t.detail for t in verdict.tests if t.rule == RuleId.R8_FORMULA_INTEGRITY and not t.passed)
        return EscalationRecord(
            timestamp=_now_kst_iso(),
            where={"book": book, "page": page, "vlm_txt_line_span": span},
            context={"suspected_lines": compact_f[:120]},
            why={"rule": str(RuleId.R8_FORMULA_INTEGRITY), "diagnostic": diag or "수식 오류", "reason": "불균형 수식이 .vlm.txt에 존재"},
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
    r6_bad = not verdict.rules.get(RuleId.R6_CODE_SYNTAX, True)
    r8_bad = not verdict.rules.get(RuleId.R8_FORMULA_INTEGRITY, True)
    if not (r6_bad or r8_bad):
        return None
    parts = split_page_parts(candidate_md, default_lang=target_lang)
    vlm_lines = vlm_txt.splitlines()
    if r6_bad:
        blocks = [*((("python", code)) for code in parts.code), *parts.other_code]
        esc = _find_code_escalation(blocks, vlm_lines, verdict, book, page)
        if esc is not None:
            return esc
    if r8_bad and parts.formulas:
        return _find_formula_escalation(parts.formulas, vlm_txt, vlm_lines, verdict, book, page)
    return None


def _run_stage1b(
    vlm_client: VlmClient,
    image_path: Path,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
    telemetry: _RunTelemetry,
) -> tuple[str, AutoPageVerdict, bool]:
    stripped_hint = ocr_hint_text.strip()
    prompt = STAGE1B_TRANSCRIBE_PROMPT + (HINT_STYLES[opts.style].format(hint=stripped_hint) if stripped_hint else "")
    initial_response = vlm_client.call_prompt(prompt, image=image_path, thinking_budget=opts.stage1_thinking_budget)
    telemetry.record("stage1b_initial", initial_response, used_image=True)
    vlm_txt = sanitize_stage1b_plain_text(initial_response.text)
    verdict = verify_stage1b_perception(vlm_txt, ocr_hint_text, gold_text=opts.gold_text, gold_codes=opts.gold_codes)
    if verdict.page_passed or not opts.allow_self_correct:
        return vlm_txt, verdict, False

    diag = _format_failed_verdict_diagnostics(verdict)
    retry_prompt = STAGE1B_SELF_CORRECT_PROMPT.format(failed_rules="\n".join(f"- {d}" for d in diag), draft=vlm_txt)
    retry_response = vlm_client.call_prompt(retry_prompt, image=image_path, thinking_budget=opts.stage1_thinking_budget)
    telemetry.record("stage1b_self_correct", retry_response, used_image=True, note="; ".join(diag))
    retry_txt = sanitize_stage1b_plain_text(retry_response.text)
    retry_verdict = verify_stage1b_perception(retry_txt, ocr_hint_text, gold_text=opts.gold_text, gold_codes=opts.gold_codes)
    if retry_verdict.page_passed or retry_verdict.unit_passed >= verdict.unit_passed:
        return retry_txt, retry_verdict, True
    return vlm_txt, verdict, False


def _score_stage2_candidate(
    md_text: str,
    vlm_txt: str,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
) -> tuple[str, AutoPageVerdict, LexicalDiffReport]:
    lex_diff = verify_lexical_preservation(vlm_txt, md_text)
    base_verdict = auto_verify_page(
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
    verdict = base_verdict.with_test(
        UnitTest(RuleId.R3_ANCHOR_RETENTION, "lexical_diff_invariant", lex_diff.passed, f"recall={lex_diff.token_recall:.3f}"),
        rule_ok=lex_diff.passed,
    )
    return md_text, verdict, lex_diff


def _execute_stage2_pass(
    vlm_client: VlmClient,
    image_path: Path,
    current_vlm_txt: str,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
    telemetry: _RunTelemetry,
    pass_label: str,
) -> tuple[str, AutoPageVerdict, LexicalDiffReport]:
    triggers = detect_visual_consult_triggers(current_vlm_txt, book=opts.book, page=opts.page, stage_pass=pass_label)
    prompt = STAGE2_STRUCTURE_TEXT_PROMPT.format(vlm_txt=current_vlm_txt)
    if triggers:
        telemetry.visual_consult_log.extend(triggers)
        codes = ", ".join(sorted({trigger.why["trigger_code"] for trigger in triggers}))
        prompt += STAGE2_VISUAL_SUPPLEMENT_NOTE.format(trigger_summary=codes)
    stage2_response = vlm_client.call_prompt(prompt, image=image_path if triggers else None, thinking_budget=opts.stage2_thinking_budget)
    telemetry.record(pass_label, stage2_response, used_image=bool(triggers), note="visual" if triggers else "text_only")
    return _score_stage2_candidate(strip_outer_fence(stage2_response.text), current_vlm_txt, ocr_hint_text, opts)


def _try_stage1_escalation(
    vlm_client: VlmClient,
    image_path: Path,
    state: _PageRunState,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
    telemetry: _RunTelemetry,
) -> None:
    esc = classify_stage2_failure_for_escalation(
        state.vlm_txt, state.markdown, state.stage2_verdict, book=opts.book, page=opts.page, target_lang=opts.target_lang
    )
    if esc is None:
        return
    state.escalated = True
    detail = f"{esc.why['rule']}: {esc.why['diagnostic']}\n{esc.context['suspected_lines']}"
    escalation_response = vlm_client.call_prompt(
        STAGE1B_ESCALATION_PROMPT.format(escalation_detail=detail, draft=state.vlm_txt),
        image=image_path,
        thinking_budget=opts.stage1_thinking_budget,
    )
    telemetry.record("stage1b_escalation", escalation_response, used_image=True, note=esc.why["rule"])
    esc_txt = sanitize_stage1b_plain_text(escalation_response.text)
    esc_stage1 = verify_stage1b_perception(esc_txt, ocr_hint_text, gold_text=opts.gold_text, gold_codes=opts.gold_codes)
    if esc_stage1.page_passed:
        esc_md, esc_stage2, esc_diff = _execute_stage2_pass(
            vlm_client, image_path, esc_txt, ocr_hint_text, opts, telemetry, "stage2_after_escalation"
        )
        esc.resolved = esc_stage2.page_passed
        state.vlm_txt = esc_txt
        state.stage1_verdict = esc_stage1
        state.markdown = esc_md
        state.stage2_verdict = esc_stage2
        state.lex_diff = esc_diff
    telemetry.escalation_log.append(esc)


def _retry_stage2_with_diagnostics(
    vlm_client: VlmClient,
    image_path: Path,
    state: _PageRunState,
    ocr_hint_text: str,
    opts: TwoStagePageOptions,
    telemetry: _RunTelemetry,
) -> None:
    diag = _format_failed_verdict_diagnostics(state.stage2_verdict)
    if state.lex_diff.missing_tokens:
        diag.append(f"누락 토큰: {', '.join(state.lex_diff.missing_tokens)}")
    if state.lex_diff.invented_tokens:
        diag.append(f"추가 토큰: {', '.join(state.lex_diff.invented_tokens)}")

    visual_retry = (
        not state.stage2_verdict.rules.get(RuleId.R7_TABLE_INTEGRITY, True)
        or not state.stage2_verdict.rules.get(RuleId.R9_FIGURE_SCHEMA, True)
    )
    if visual_retry:
        meta = ParagraphSpanMeta("stage2_self_correct", opts.book, opts.page, 1, max(1, len(state.vlm_txt.splitlines())), 0)
        context = ParagraphContext("(Gate 2 표/도해 재교정)", f"p{opts.page:04d}_retry", "", state.vlm_txt[:110])
        reason = ConsultReason("TRIGGER_RETRY_TABLE_OR_FIGURE", "; ".join(diag), "표/도해 마크다운 교정")
        telemetry.visual_consult_log.append(_make_consult_trigger(meta, context, reason))
    prompt = STAGE2_SELF_CORRECT_PROMPT.format(
        failed_rules="\n".join(f"- {d}" for d in diag),
        vlm_txt=state.vlm_txt,
        draft=state.markdown,
    )
    retry_response = vlm_client.call_prompt(prompt, image=image_path if visual_retry else None, thinking_budget=opts.stage2_thinking_budget)
    telemetry.record("stage2_self_correct", retry_response, used_image=visual_retry, note="; ".join(diag))
    retry_md, retry_verdict, retry_diff = _score_stage2_candidate(
        strip_outer_fence(retry_response.text), state.vlm_txt, ocr_hint_text, opts
    )
    if retry_verdict.page_passed or retry_verdict.unit_passed >= state.stage2_verdict.unit_passed:
        state.markdown = retry_md
        state.stage2_verdict = retry_verdict
        state.lex_diff = retry_diff
        state.stage2_corrected = True


def run_two_stage_page(
    vlm_client: VlmClient,
    image_path: Path,
    ocr_hint_text: str,
    *,
    options: TwoStagePageOptions | None = None,
) -> TwoStagePageResult:
    """단일 페이지에 대해 Stage 1-B(.vlm.txt) -> Stage 2(.md) -> 1회 역추적/재교정을 수행한다."""
    opts = options or TwoStagePageOptions()
    telemetry = _RunTelemetry()
    vlm_txt, stage1_verdict, stage1_corrected = _run_stage1b(vlm_client, image_path, ocr_hint_text, opts, telemetry)
    md, stage2_verdict, lex_diff = _execute_stage2_pass(
        vlm_client, image_path, vlm_txt, ocr_hint_text, opts, telemetry, "stage2_initial"
    )
    state = _PageRunState(
        vlm_txt=vlm_txt,
        stage1_verdict=stage1_verdict,
        markdown=md,
        stage2_verdict=stage2_verdict,
        lex_diff=lex_diff,
    )
    if not state.stage2_verdict.page_passed and opts.allow_escalation:
        _try_stage1_escalation(vlm_client, image_path, state, ocr_hint_text, opts, telemetry)
    if not state.stage2_verdict.page_passed and opts.allow_self_correct:
        _retry_stage2_with_diagnostics(vlm_client, image_path, state, ocr_hint_text, opts, telemetry)

    final_passed = bool(state.stage1_verdict.page_passed and state.stage2_verdict.page_passed and state.lex_diff.passed)
    return TwoStagePageResult(
        vlm_txt=state.vlm_txt,
        markdown=state.markdown,
        stage1_verdict=state.stage1_verdict,
        stage2_verdict=state.stage2_verdict,
        lexical_diff=state.lex_diff,
        page_passed=final_passed,
        stage1_self_corrected=stage1_corrected,
        stage2_self_corrected=state.stage2_corrected,
        escalated_to_stage1=state.escalated,
        visual_consulted=bool(telemetry.visual_consult_log),
        visual_consult_log=telemetry.visual_consult_log,
        escalation_log=telemetry.escalation_log,
        api_calls=telemetry.stage1_calls + telemetry.stage2_calls,
        stage1_calls=telemetry.stage1_calls,
        stage2_calls=telemetry.stage2_calls,
        vision_calls=telemetry.vision_calls,
        text_only_calls=telemetry.text_only_calls,
        total_tokens=telemetry.stage1_tokens + telemetry.stage2_tokens,
        stage1_tokens=telemetry.stage1_tokens,
        stage2_tokens=telemetry.stage2_tokens,
        total_thought_tokens=telemetry.total_thought_tokens,
        total_seconds=round(telemetry.total_seconds, 2),
        call_breakdown=telemetry.call_breakdown,
    )


def _process_book_page_png(
    client: VlmClient,
    ocr_dir: Path,
    png: Path,
    book_rel: str,
    base_opts: TwoStagePageOptions,
    *,
    force: bool,
) -> tuple[int, bool | None, list[dict[str, Any]]]:
    match = _PNG_PAGE_RE.match(png.name)
    if not match:
        return 0, None, []
    page_number = int(match.group(1))
    md_path = ocr_dir / f"page_{page_number:04d}.md"
    if md_path.is_file() and md_path.stat().st_size > 0 and not force:
        return page_number, None, []
    ocr_file = resolve_ocr_text_path(ocr_dir, page_number)
    ocr_hint = ocr_file.read_text(encoding="utf-8", errors="replace") if ocr_file else ""
    page_opts = TwoStagePageOptions(
        book=book_rel,
        page=page_number,
        style=base_opts.style,
        target_lang=base_opts.target_lang,
        allow_self_correct=base_opts.allow_self_correct,
        allow_escalation=base_opts.allow_escalation,
    )
    page_result = run_two_stage_page(client, png, ocr_hint, options=page_opts)
    vlm_suffix = ".vlm.txt" if page_result.stage1_verdict.page_passed else ".vlm.failed.txt"
    md_suffix = ".md" if page_result.page_passed else ".failed.md"
    atomic_write_text(ocr_dir / f"page_{page_number:04d}{vlm_suffix}", page_result.vlm_txt + "\n")
    atomic_write_text(ocr_dir / f"page_{page_number:04d}{md_suffix}", page_result.markdown + "\n")
    return page_number, page_result.page_passed, [trigger.to_dict() for trigger in page_result.visual_consult_log]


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
        page_number, outcome, consults = _process_book_page_png(
            client, ocr_dir, png, book_rel, base_opts, force=force
        )
        if page_number == 0:
            continue
        if outcome is None:
            skipped.append(page_number)
            continue
        processed.append(page_number)
        all_consults.extend(consults)
        (passed if outcome else failed).append(page_number)

    log_path: Path | None = None
    if all_consults:
        log_path = ocr_dir / "visual_consult_log.json"
        atomic_write_text(log_path, json.dumps(all_consults, ensure_ascii=False, indent=2) + "\n")
    return TwoStageBookResult(book_rel, ocr_dir, tuple(processed), tuple(passed), tuple(failed), tuple(skipped), log_path)


# ======== 노트 ========
# 1 위치 튜플 제거 (ParagraphSpanMeta·ParagraphContext·ConsultReason)
#   설명: 13개 무명 필드를 3개 튜플에 밀어 넣던 Connascence of Position을 불변 데이터클래스로 대체했다.
# 2 형식화된 상태 객체 (_PageRunState)
#   설명: 비형식 dict[str, Any] 상태 가방을 슬롯 데이터클래스로 교체해 키 오타와 암묵 변이를 방지한다.
