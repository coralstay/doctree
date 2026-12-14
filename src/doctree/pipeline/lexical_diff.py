# ---
# title: lexical_diff
# description: Stage 1-B 평문 정제, Stage 2 마크다운 역변환 및 어휘·숫자 보존율(Recall/Precision) 검증기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] two_stage_vlm.py에서 평문 정제·역변환·어휘 보존율(verify_lexical_preservation CC=17)을 독립 모듈로 분리하고,
#   vlm_prompts.py와 중복되던 그림 필드·LaTeX·번역 코드 정규식을 단일 원천으로 공유한다.
#   참고: 『리팩터링 2판』 Extract Module·Duplicated Code, 『소프트웨어 아키텍처 The Hard Parts』 FF-03·FF-06,
#   ISO/IEC 25010:2023 Maintainability.
# [동작] 입력: .vlm.txt 원문 및 .md 마크다운 후보 → 처리: 평문 정제·도해 블록 분리·멀티셋 Recall/Precision 계산
#   → 출력: LexicalDiffReport 또는 정제된 평문 문자열.
# [확인] pytest tests/pipeline/test_lexical_diff.py 및 test_two_stage_vlm.py 통과.
# [한계] 어휘 보존 검증은 토큰 멀티셋(Counter) 기준이며 단어 순서 검증은 verify_rules R4에 위임한다.
"""Stage 1-B 평문 정제, 마크다운 역변환 및 Stage 2 어휘·숫자 보존율 검증기."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Final

from doctree.pipeline.vision_ocr import WATERMARK_RE
from doctree.pipeline.vlm_prompts import (
    FIG_SKIP_FIELD_RE,
    LATEX_CMD_RE,
    TRANSLATION_FIRST_LINE_RE,
    strip_outer_fence,
)

__all__ = [
    "FORBIDDEN_TRANSLATION_RE",
    "LexicalDiffReport",
    "markdown_to_plain_vlm_text",
    "sanitize_stage1b_plain_text",
    "verify_lexical_preservation",
]

FORBIDDEN_TRANSLATION_RE: Final[re.Pattern[str]] = re.compile(
    r"#\s*\[?(?:Python|파이썬|R\s*->\s*Python)\s*변환\s*코드\]?", re.IGNORECASE
)
_FENCE_LINE_ONLY_RE: Final[re.Pattern[str]] = re.compile(r"^\s*```[A-Za-z0-9_+-]*\s*$")
_MD_TABLE_SEP_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-*:?\s*\|?\s*$")
_SUP_SUB_TAG_RE: Final[re.Pattern[str]] = re.compile(r"</?(?:sup|sub)\b[^>]*>", re.IGNORECASE)
_MD_HEADING_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)#{1,6}\s+(?=\S)")
_FIGURE_MARKER_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\[\s*그림\s*\]\s*", re.MULTILINE)
_LEXICAL_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*|[가-힣]+")
_NUMERIC_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"^\d+(?:\.\d+)?$")
_HTML_LAYOUT_TAG_RE: Final[re.Pattern[str]] = re.compile(r"</?(?:table|tr|th|td|br|sup|sub|thead|tbody)[^>]*>", re.IGNORECASE)
_FIGURE_FENCE_BLOCK_RE: Final[re.Pattern[str]] = re.compile(r"```(?:figure|mermaid)\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_FIGURE_META_KEY_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:caption|labels|data|x_axis|y_axis|legend)\s*:", re.IGNORECASE)
_UNWRAP_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(caption|x_axis|y_axis|legend|labels|data)\s*:\s*(.*)$", re.IGNORECASE
)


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


def sanitize_stage1b_plain_text(raw_text: str) -> str:  # ---- 1
    """Stage 1-B 모델 응답에서 우발적 마크다운 펜스·구분선·HTML 태그만 걷어내고 원문을 보존한다."""
    raw_lines = strip_outer_fence(raw_text).splitlines()
    has_md_sep = any(_MD_TABLE_SEP_LINE_RE.match(ln) for ln in raw_lines)
    cleaned: list[str] = []
    for line in raw_lines:
        if _FENCE_LINE_ONLY_RE.match(line) or _MD_TABLE_SEP_LINE_RE.match(line):
            continue
        processed = _SUP_SUB_TAG_RE.sub(" ", line)
        if not processed.startswith("    "):
            processed = re.sub(r"  +(?=[가-힣])", " ", processed)
        processed = _MD_HEADING_PREFIX_RE.sub(r"\1", processed)
        stripped_p = processed.strip()
        if has_md_sep and stripped_p.startswith("|") and stripped_p.endswith("|") and "|" in stripped_p[1:-1]:
            processed = "\t".join(cell.strip() for cell in stripped_p[1:-1].split("|"))
        cleaned.append(processed.rstrip(" "))
    return "\n".join(cleaned).strip()


def _extract_lexical_tokens(text: str) -> list[str]:
    cleaned = _FIGURE_MARKER_LINE_RE.sub("", text)
    cleaned = _HTML_LAYOUT_TAG_RE.sub(" ", cleaned)
    cleaned = LATEX_CMD_RE.sub(" ", cleaned)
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
    kept = [
        _FIGURE_META_KEY_RE.sub("", line)
        for line in match.group(1).splitlines()
        if not FIG_SKIP_FIELD_RE.match(line)
    ]
    return "\n".join(kept)


def _multiset_recall(target_counts: Counter[str], cand_counts: Counter[str], total: int) -> float:
    if total <= 0:
        return 1.0
    return sum(min(count, cand_counts[token]) for token, count in target_counts.items()) / total


def _compute_prose_precision(src_vocab: set[str], md_prose_tokens: list[str]) -> tuple[float, list[str]]:
    if not md_prose_tokens:
        return 1.0, []
    valid = sum(1 for token in md_prose_tokens if token in src_vocab)
    invented = list(dict.fromkeys(token for token in md_prose_tokens if token not in src_vocab))[:12]
    return valid / len(md_prose_tokens), invented


def verify_lexical_preservation(vlm_txt: str, candidate_md: str) -> LexicalDiffReport:  # ---- 2
    """`.vlm.txt` 대비 `.md`의 어휘 재현율(Recall)과 비도해 영역 정밀도(Precision)를 검증한다."""
    forbidden = bool(FORBIDDEN_TRANSLATION_RE.search(candidate_md))
    md_recall = _FIGURE_FENCE_BLOCK_RE.sub(_keep_figure_literals, candidate_md)
    md_prose = _FIGURE_FENCE_BLOCK_RE.sub(" ", candidate_md)
    src_tokens = _extract_lexical_tokens(_merge_wrapped_hangul(vlm_txt, md_recall))
    md_tokens = _extract_lexical_tokens(_merge_wrapped_hangul(md_recall, vlm_txt))
    md_prose_tokens = _extract_lexical_tokens(_merge_wrapped_hangul(md_prose, vlm_txt))
    if not src_tokens:
        return LexicalDiffReport(not forbidden, 1.0, 1.0, 1.0, has_forbidden_translation=forbidden)

    src_counts, md_counts = Counter(src_tokens), Counter(md_tokens)
    token_recall = _multiset_recall(src_counts, md_counts, len(src_tokens))
    num_tokens = [token for token in src_tokens if _NUMERIC_TOKEN_RE.match(token)]
    numeric_recall = _multiset_recall(Counter(num_tokens), md_counts, len(num_tokens))
    missing = [token for token, count in src_counts.items() if md_counts[token] < count][:12]
    precision, invented = _compute_prose_precision(set(src_counts), md_prose_tokens)
    passed = not forbidden and token_recall >= 0.975 and numeric_recall >= 0.985 and precision >= 0.965
    return LexicalDiffReport(
        passed,
        round(token_recall, 4),
        round(numeric_recall, 4),
        round(precision, 4),
        missing,
        invented,
        forbidden,
    )


def _unwrap_figure_line(raw_line: str, out_lines: list[str]) -> None:
    if FIG_SKIP_FIELD_RE.match(raw_line):
        return
    key_match = _UNWRAP_KEY_RE.match(raw_line)
    if not key_match:
        if raw_line.strip():
            out_lines.append(raw_line.rstrip())
        return
    field_value = key_match.group(2).strip()
    if not field_value or field_value in {"-", "없음", "생략", "N/A"}:
        return
    if key_match.group(1).lower() == "caption":
        out_lines[0] = f"[그림] {field_value.strip('[]').strip()}"
    else:
        out_lines.append(field_value)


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


def _strip_translation_python_blocks(md_text: str) -> str:
    def _drop_if_translation(match: re.Match[str]) -> str:
        first_line = match.group(1).lstrip()
        return "" if TRANSLATION_FIRST_LINE_RE.match(first_line) else match.group(0)

    return re.sub(r"```python[^\n]*\n([^\n]*)\n.*?```\n?", _drop_if_translation, md_text, flags=re.DOTALL | re.IGNORECASE)


def markdown_to_plain_vlm_text(md_text: str) -> str:
    """기합격 `page_NNNN.md`에서 마크다운 서식만 역제거해 `.vlm.txt` 정본을 복원한다."""
    cleaned = _strip_translation_python_blocks(md_text)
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


# ======== 노트 ========
# 1 Stage 1-B 평문 정제
#   설명: 우발적 마크다운 펜스·구분선·HTML 태그만 제거하고 원문 토큰과 탭 표 구조는 손실 없이 보존한다.
# 2 어휘·숫자 보존율 검증
#   설명: vlm_prompts의 공통 LaTeX·도해 정규식을 공유해 토큰 재현율(>=0.975)·숫자 재현율(>=0.985)·비도해 정밀도(>=0.965)를 판정한다.
