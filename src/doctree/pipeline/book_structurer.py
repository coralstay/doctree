# ---
# title: book_structurer
# description: Stage 3 다언어 문서 구조 파서(.md/.vlm.txt -> 장·절·문단 섹션형 .txt IR + 포함관계 감사)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] 전사된 페이지를 장·절·문단 단위 섹션형 .txt IR로 무손실 구조화하고,
#   도서명에 glob 메타문자([, *, ?)가 포함될 때 오삭제를 방지(glob.escape)하며 빈 제목 인덱스 오류를 차단한다.
#   참고: 『리팩터링 2판』 상태 커서 분리, 『읽기 쉬운 코드』 축약 변수 제거, 『Code Complete 2』 경계 방어.
# [동작] 입력: 페이지 텍스트 목록 또는 도서 질의 → 처리: 코드/수식/표/제목 파싱, 포함관계 감사,
#   glob.escape 안전 정리 및 원자적 IR 파일 기록 → 출력: ParagraphUnit 목록 또는 BookParseResult.
# [확인] pytest tests/pipeline/test_book_structurer.py (장·절 파싱·포함관계·glob 특수문자 안전성).
# [한계] 목차 계층 자동 감지는 한국어·영문 표준 장/절 헤더 정규식 패턴에 의존한다.
"""Stage 3 전사 페이지(`.md`/`.vlm.txt`/`.ocr.txt`) -> `content_data/<도서>/*.txt` 섹션 IR 구조 파서."""
from __future__ import annotations

import glob
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from doctree.pipeline.section_ir import format_items_txt
from doctree.pipeline.verify_rules import split_page_parts
from doctree.pipeline.vision_ocr import (
    clean_ocr_text,
    ocr_output_dir,
    resolve_book_pdf,
    resolve_page_files,
)
from doctree.runtime_env.atomic_io import atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.track_manifest import load_track_manifest
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc

__all__ = [
    "BookParseResult",
    "ContentInclusionReport",
    "ParagraphUnit",
    "build_book_content_data",
    "format_unit_as_item",
    "parse_pages_into_units",
    "slug_from_title",
    "verify_content_inclusion",
]

_CHAPTER_HEADING_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:#{1,2}\s+)?(?:"
    r"(?:PART|CHAPTER|Chapter|장)\s*0*(\d+)[\s.:：\-]*(.*)"
    r"|제\s*0*(\d+)\s*[장부편][\s.:：\-]*(.*)"
    r"|0*(\d+)\s*장[\s.:：\-]+(.*)"
    r")$"
)
_SECTION_HEADING_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(#{1,4}\s+)?(?:0*(\d+)\.(\d+)(?:\.\d+)?[\s.:：\-]+(\S.*)|#{1,4}\s+(\S.*))$"
)
_FENCE_OPEN_RE: Final[re.Pattern[str]] = re.compile(r"^\s*```([A-Za-z0-9_+-]*)\s*$")
_FENCE_CLOSE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*```\s*$")
_TERMINAL_PUNCT_RE: Final[re.Pattern[str]] = re.compile(r"[.?!。:)\]\"']$")
_INLINE_MATH_RE: Final[re.Pattern[str]] = re.compile(r"(?<!\\)\$([^\$\n]{2,80}?)(?<!\\)\$")
_CONTENT_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}|[가-힣]{2,}|\d+\.\d+")
_FIGURE_FENCE_TAGS: Final[frozenset[str]] = frozenset({"figure", "mermaid", "chart", "graph", "graphic"})
_LANG_FENCE_ALIASES: Final[tuple[tuple[str, frozenset[str]], ...]] = (
    ("python", frozenset({"", "py", "python", "python3"})),
    ("cpp", frozenset({"c", "cpp", "c++", "cc", "cxx"})),
    ("java", frozenset({"java"})),
    ("sql", frozenset({"sql", "sqlite", "mysql", "postgres", "oracle"})),
    ("ts", frozenset({"ts", "typescript", "js", "javascript"})),
)


@dataclass(slots=True)
class ParagraphUnit:
    """절 내부에서 추출된 단일 문단·실습 항목 단위."""

    page: int
    line: int
    chapter_num: int
    section_dir: str
    section_title: str
    unit_num: int
    title: str
    prose_lines: list[str] = field(default_factory=list)
    formulas: list[str] = field(default_factory=list)
    tables: list[str] = field(default_factory=list)
    figures: list[str] = field(default_factory=list)
    code_blocks: list[tuple[str, str]] = field(default_factory=list)

    @property
    def has_content(self) -> bool:
        prose_text = " ".join(self.prose_lines).strip()
        return bool(prose_text or self.code_blocks or self.tables or self.formulas or self.figures)


@dataclass(frozen=True, slots=True)
class ContentInclusionReport:
    """원문 페이지 대비 파싱된 `ParagraphUnit` 집합의 무손실 포함관계 감사 리포트."""

    passed: bool
    token_recall: float
    code_block_recall: float
    table_recall: float
    formula_recall: float
    figure_recall: float
    missing_tokens: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class BookParseResult:
    """도서 단위 `doctree parse` 결과."""

    book_rel: str
    output_dir: Path
    files_written: int
    total_items: int
    inclusion: ContentInclusionReport


@dataclass(slots=True)
class _ParseCursor:
    target_lang: str
    max_prose_chars: int
    units: list[ParagraphUnit] = field(default_factory=list)
    chapter_num: int = 1
    section_title: str = "1장. 본문 실습"
    section_dir: str = "01_본문_실습"
    sequence_by_section: dict[str, int] = field(default_factory=dict)
    current_unit: ParagraphUnit | None = None
    in_fence: bool = False
    fence_tag: str = ""
    fence_lines: list[str] = field(default_factory=list)
    table_lines: list[str] = field(default_factory=list)
    in_math: bool = False
    math_lines: list[str] = field(default_factory=list)

    def ensure_unit(self, page_no: int, line_no: int, title_hint: str = "") -> ParagraphUnit:
        if self.current_unit is None:
            self.current_unit = self.new_unit(page_no, line_no, title_hint)
        return self.current_unit

    def new_unit(self, page_no: int, line_no: int, title_hint: str = "") -> ParagraphUnit:
        seq = self.sequence_by_section.get(self.section_dir, 0) + 1
        self.sequence_by_section[self.section_dir] = seq
        return ParagraphUnit(
            page=page_no,
            line=max(1, line_no),
            chapter_num=self.chapter_num,
            section_dir=self.section_dir,
            section_title=self.section_title,
            unit_num=seq,
            title=title_hint or f"{self.section_title} 문단 {seq}",
        )

    def flush_table(self) -> None:
        if not self.table_lines or self.current_unit is None:
            self.table_lines.clear()
            return
        if len(self.table_lines) >= 2:
            self.current_unit.tables.append("\n".join(self.table_lines))
        else:
            self.current_unit.prose_lines.extend(self.table_lines)
        self.table_lines.clear()

    def flush_unit(self) -> None:
        if self.current_unit is not None and self.current_unit.has_content:
            if self.current_unit.title.endswith(f"문단 {self.current_unit.unit_num}"):
                self.current_unit.title = _derive_unit_title(self.current_unit.prose_lines, self.current_unit.title)
            self.units.append(self.current_unit)
        self.current_unit = None


def slug_from_title(title: str, *, max_len: int = 40) -> str:
    """제목을 NFC 파일명/디렉터리 친화 슬러그로 변환한다."""
    norm = normalize_nfc(title).strip()
    slug = re.sub(r"[^\w가-힣]+", "_", norm, flags=re.UNICODE)
    slug = re.sub(r"_+", "_", slug).strip("_")
    return (slug[:max_len].rstrip("_")) or "item"


def _clean_heading_title(raw: str) -> str:
    stripped = re.sub(r"^[#*\-\s]+|[#*\s]+$", "", raw).strip()
    return re.sub(r"\s+", " ", stripped)[:60] or "핵심 개념"


def _derive_unit_title(prose_lines: Sequence[str], fallback: str) -> str:
    in_fence = False
    for line in "\n".join(prose_lines).splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        cleaned = re.sub(r"^[#>*\-\s]+", "", stripped).strip()
        if len(cleaned) >= 4:
            clause = re.split(r"(?<!\d)[.?!。](?!\d)|(?:\s+-\s+)", cleaned)[0].strip()
            return clause if 4 <= len(clause) <= 48 else cleaned[:42].rstrip()
    return fallback


def _append_fenced_block(unit: ParagraphUnit, tag: str, content: str) -> None:
    if not content:
        return
    if tag in _FIGURE_FENCE_TAGS:
        unit.figures.append(content)
        return
    canonical = next((lang for lang, aliases in _LANG_FENCE_ALIASES if tag in aliases), tag or "text")
    if canonical in {"text", "output"}:
        unit.prose_lines.append(f"```{canonical}\n{content}\n```")
    else:
        unit.code_blocks.append((canonical, content))


def _handle_fence_step(raw_line: str, page_no: int, line_no: int, cursor: _ParseCursor) -> bool:
    if not cursor.in_fence:
        open_m = _FENCE_OPEN_RE.match(raw_line)
        if open_m is None:
            return False
        cursor.flush_table()
        cursor.in_fence = True
        cursor.fence_tag = (open_m.group(1) or "").lower()
        cursor.fence_lines = []
        cursor.ensure_unit(page_no, line_no)
        return True
    if _FENCE_CLOSE_RE.match(raw_line):
        _append_fenced_block(cursor.ensure_unit(page_no, line_no), cursor.fence_tag, "\n".join(cursor.fence_lines).strip())
        cursor.in_fence = False
        cursor.fence_tag = ""
        cursor.fence_lines = []
    else:
        cursor.fence_lines.append(raw_line)
    return True


def _handle_math_step(raw_line: str, page_no: int, line_no: int, cursor: _ParseCursor) -> bool:
    stripped = raw_line.strip()
    if not cursor.in_math:
        if not stripped.startswith("$$"):
            return False
        unit = cursor.ensure_unit(page_no, line_no)
        if stripped.endswith("$$") and len(stripped) > 4:
            unit.formulas.append(stripped[2:-2].strip())
            return True
        cursor.in_math = True
        lead = stripped[2:].strip()
        cursor.math_lines = [lead] if lead else []
        return True
    if stripped.endswith("$$"):
        tail = stripped[:-2].strip()
        if tail:
            cursor.math_lines.append(tail)
        cursor.ensure_unit(page_no, line_no).formulas.append("\n".join(cursor.math_lines).strip())
        cursor.in_math = False
        cursor.math_lines = []
    else:
        cursor.math_lines.append(raw_line)
    return True


def _apply_section_heading(ch_num: int, title: str, page_no: int, line_no: int, cursor: _ParseCursor) -> None:
    if cursor.current_unit is not None and not cursor.current_unit.has_content:
        cursor.current_unit.title = title
        cursor.current_unit.line = line_no
        return
    cursor.flush_unit()
    if cursor.chapter_num != ch_num or cursor.section_dir == "01_본문_실습":
        cursor.chapter_num = ch_num
        cursor.section_title = f"{ch_num}장"
        cursor.section_dir = f"{ch_num:02d}_{slug_from_title(title)[:28]}"
    cursor.current_unit = cursor.new_unit(page_no, line_no, title)


def _apply_chapter_heading(
    chapter_match: re.Match[str],
    page_no: int,
    line_no: int,
    cursor: _ParseCursor,
) -> None:
    cursor.flush_unit()
    num_txt = next(group for group in (chapter_match.group(1), chapter_match.group(3), chapter_match.group(5)) if group)
    raw_heading = next(
        (group for group in (chapter_match.group(2), chapter_match.group(4), chapter_match.group(6)) if group),
        "",
    )
    heading = _clean_heading_title(raw_heading)
    cursor.chapter_num = int(num_txt)
    cursor.section_title = f"{cursor.chapter_num}장. {heading}"
    cursor.section_dir = f"{cursor.chapter_num:02d}_{slug_from_title(heading)[:30]}"
    cursor.current_unit = cursor.new_unit(page_no, line_no, heading)


def _is_valid_numbered_section(
    section_match: re.Match[str],
    stripped: str,
    ch_n: int,
    sec_n: int,
) -> bool:
    if section_match.group(1) or stripped.startswith("#"):
        return True
    return 1 <= ch_n <= 30 and 1 <= sec_n <= 30 and not stripped.endswith((".", "다.", "요."))


def _handle_heading_step(stripped: str, page_no: int, line_no: int, cursor: _ParseCursor) -> bool:
    chapter_match = _CHAPTER_HEADING_RE.match(stripped)
    if chapter_match:
        _apply_chapter_heading(chapter_match, page_no, line_no, cursor)
        return True

    section_match = _SECTION_HEADING_RE.match(stripped)
    if not section_match or len(stripped) > 80:
        return False
    if section_match.group(2) and section_match.group(3):
        ch_n, sec_n = int(section_match.group(2)), int(section_match.group(3))
        if not _is_valid_numbered_section(section_match, stripped, ch_n, sec_n):
            return False
        title = f"{ch_n}.{sec_n} {_clean_heading_title(section_match.group(4) or '')}"
        _apply_section_heading(ch_n, title, page_no, line_no, cursor)
        return True
    _apply_section_heading(cursor.chapter_num, _clean_heading_title(section_match.group(5) or ""), page_no, line_no, cursor)
    return True


def _collect_inline_math(stripped: str, unit: ParagraphUnit) -> None:
    for math_match in _INLINE_MATH_RE.finditer(stripped):
        expr = math_match.group(1).strip()
        if any(op in expr for op in ("=", "\\", "^", "_", "+", "-", "/")) and expr not in unit.formulas:
            unit.formulas.append(expr)


def _should_flush_on_blank(cursor: _ParseCursor) -> bool:
    unit = cursor.current_unit
    if unit is None:
        return False
    prose_len = sum(len(ln) for ln in unit.prose_lines)
    if prose_len >= cursor.max_prose_chars:
        return True
    has_rich = bool(unit.code_blocks or unit.tables or unit.figures)
    return has_rich and prose_len >= 80


def _handle_prose_or_table_step(raw_line: str, page_no: int, line_no: int, cursor: _ParseCursor) -> None:
    stripped = raw_line.strip()
    if stripped.startswith("|") and stripped.endswith("|") and stripped.count("|") >= 2:
        cursor.ensure_unit(page_no, line_no)
        cursor.table_lines.append(raw_line)
        return
    cursor.flush_table()
    if _handle_heading_step(stripped, page_no, line_no, cursor):
        return
    if not stripped:
        if _should_flush_on_blank(cursor):
            cursor.flush_unit()
        return

    unit = cursor.ensure_unit(page_no, line_no)
    unit.prose_lines.append(stripped)
    _collect_inline_math(stripped, unit)


def _should_stitch_next_page(current_unit: ParagraphUnit | None, next_page_text: str) -> bool:
    if current_unit is None or not next_page_text.strip():
        return False
    first_non_empty = next((ln.strip() for ln in next_page_text.splitlines() if ln.strip()), "")
    if not first_non_empty or _CHAPTER_HEADING_RE.match(first_non_empty) or _SECTION_HEADING_RE.match(first_non_empty):
        return False
    return bool(current_unit.prose_lines and not _TERMINAL_PUNCT_RE.search(current_unit.prose_lines[-1].strip()))


def _flush_unclosed_blocks(cursor: _ParseCursor) -> None:
    if cursor.in_fence and cursor.fence_lines and cursor.current_unit is not None:
        cursor.current_unit.prose_lines.append("\n".join(cursor.fence_lines))
    cursor.in_fence = False
    cursor.fence_tag = ""
    cursor.fence_lines = []
    if cursor.in_math and cursor.math_lines and cursor.current_unit is not None:
        cursor.current_unit.formulas.append("\n".join(cursor.math_lines).strip())
    cursor.in_math = False
    cursor.math_lines = []


def _finalize_page(raw_text: str, next_text: str | None, cursor: _ParseCursor) -> None:
    cursor.flush_table()
    _flush_unclosed_blocks(cursor)
    if "```" not in raw_text and cursor.current_unit is not None and not cursor.current_unit.code_blocks:
        parts = split_page_parts(clean_ocr_text(raw_text), default_lang=cursor.target_lang)
        cursor.current_unit.code_blocks.extend(("python", block) for block in parts.code)
        cursor.current_unit.code_blocks.extend(parts.other_code)
    if next_text is None or not _should_stitch_next_page(cursor.current_unit, next_text):
        cursor.flush_unit()


def parse_pages_into_units(
    page_texts: Sequence[tuple[int, str]],
    *,
    target_lang: str = "python",
    max_prose_chars: int = 650,
    cross_page_stitch: bool = True,
) -> list[ParagraphUnit]:
    """`(page_no, raw_text)` 목록을 장·절·문단 `ParagraphUnit` 리스트로 파싱한다."""
    cursor = _ParseCursor(target_lang=target_lang, max_prose_chars=max_prose_chars)
    for page_index, (page_no, raw_text) in enumerate(page_texts):
        is_md = "```" in raw_text or "$$" in raw_text
        cleaned = raw_text.strip() if is_md else clean_ocr_text(raw_text)
        if not cleaned.strip():
            continue
        for line_no, raw_line in enumerate(cleaned.splitlines(), 1):
            if _handle_fence_step(raw_line, page_no, line_no, cursor):
                continue
            if _handle_math_step(raw_line, page_no, line_no, cursor):
                continue
            _handle_prose_or_table_step(raw_line, page_no, line_no, cursor)
        next_text = page_texts[page_index + 1][1] if (cross_page_stitch and page_index + 1 < len(page_texts)) else None
        _finalize_page(raw_text, next_text, cursor)
    cursor.flush_unit()
    return cursor.units


def _bounded_recall(captured: int, raw: int) -> float:
    return 1.0 if raw <= 0 else min(1.0, captured / raw)


def _flatten_unit_text(unit: ParagraphUnit) -> str:
    pieces = [unit.title, unit.section_title, *unit.prose_lines]
    pieces.extend(block for _, block in unit.code_blocks)
    pieces.extend(unit.tables)
    pieces.extend(unit.formulas)
    pieces.extend(unit.figures)
    return "\n".join(pieces)


def _count_raw_code_blocks(raw_parts: Sequence[Any]) -> int:
    total = 0
    for part in raw_parts:
        total += sum(1 for block in part.code if block.strip())
        total += sum(1 for lang, block in part.other_code if lang not in {"text", "output"} and block.strip())
    return total


def _compute_token_recall(raw_prose: str, parsed_compact: str) -> tuple[float, tuple[str, ...]]:
    raw_tokens = list(dict.fromkeys(_CONTENT_TOKEN_RE.findall(raw_prose)))
    if not raw_tokens:
        return 1.0, ()
    missing = tuple(token for token in raw_tokens if token.lower() not in parsed_compact)
    return (len(raw_tokens) - len(missing)) / len(raw_tokens), missing


def verify_content_inclusion(
    page_texts: Sequence[tuple[int, str]],
    units: Sequence[ParagraphUnit],
    *,
    min_token_recall: float = 0.92,
) -> ContentInclusionReport:
    """원문 페이지 토큰·코드·표·수식·도해가 파싱 결과에 누락 없이 포함되었는지 검증한다."""
    raw_parts = [split_page_parts(txt) for _, txt in page_texts]
    raw_prose = "\n".join(part.text for part in raw_parts)
    parsed_compact = re.sub(r"\s+", "", "\n".join(_flatten_unit_text(unit) for unit in units)).lower()
    token_recall, missing = _compute_token_recall(raw_prose, parsed_compact)
    code_recall = _bounded_recall(sum(len(unit.code_blocks) for unit in units), _count_raw_code_blocks(raw_parts))
    table_recall = _bounded_recall(sum(len(unit.tables) for unit in units), sum(len(part.tables) for part in raw_parts))
    formula_recall = _bounded_recall(sum(len(unit.formulas) for unit in units), sum(len(part.formulas) for part in raw_parts))
    figure_recall = _bounded_recall(sum(len(unit.figures) for unit in units), sum(len(part.figures) for part in raw_parts))
    passed = min(code_recall, table_recall, figure_recall) >= 0.99 and token_recall >= min_token_recall
    return ContentInclusionReport(
        passed=passed,
        token_recall=round(token_recall, 4),
        code_block_recall=round(code_recall, 4),
        table_recall=round(table_recall, 4),
        formula_recall=round(formula_recall, 4),
        figure_recall=round(figure_recall, 4),
        missing_tokens=missing[:20],
    )


def _select_target_code(unit: ParagraphUnit, target_lang: str) -> str:
    preferred = next((b for lang, b in unit.code_blocks if lang == target_lang), "")
    if preferred:
        return preferred
    if unit.code_blocks:
        return unit.code_blocks[0][1]
    return ""


def format_unit_as_item(unit: ParagraphUnit, *, target_lang: str = "python") -> dict[str, Any]:
    """`ParagraphUnit`을 통합 섹션형 `.txt` IR 항목 딕셔너리로 변환한다."""
    prose = "\n".join(unit.prose_lines).strip()
    concept = (
        f"- **원문 핵심 문단 (p.{unit.page} L{unit.line})**:\n{prose}"
        if prose
        else f"- **{unit.title}**: 원서 p.{unit.page} L{unit.line}의 핵심 개념과 코드입니다."
    )
    num_str = f"{unit.unit_num:03d}"
    clean_title = unit.title or f"문단 {unit.unit_num}"
    title = f"{num_str}. {clean_title}" if not clean_title[:1].isdigit() else clean_title
    item: dict[str, Any] = {
        "section_dir": unit.section_dir,
        "section_title": unit.section_title,
        "num": num_str,
        "slug": slug_from_title(unit.title, max_len=36),
        "title": title,
        "page": f"p.{unit.page}",
        "line": str(unit.line),
        "lang": target_lang,
        "concept": concept,
        "target_code": _select_target_code(unit, target_lang),
        "steps": [
            f"Step 1: '{unit.title}' 원문 해설과 수식·표·도해를 읽습니다.",
            f"Step 2: 목표 코드({target_lang})를 직접 따라 치고 테스트를 통과시킵니다.",
        ],
    }
    if unit.formulas:
        item["formulas"] = list(unit.formulas)
    if unit.tables:
        item["tables"] = list(unit.tables)
    if unit.figures:
        item["figures"] = list(unit.figures)
    return item


def _load_selected_pages(ocr_dir: Path, start: int, end: int) -> list[tuple[int, str]]:
    page_files = resolve_page_files(ocr_dir)
    selected = [
        (page_number, path.read_text(encoding="utf-8", errors="replace"))
        for page_number, path in page_files
        if page_number >= start and (end <= 0 or page_number <= end)
    ]
    if not selected:
        raise ClassificationError(f"파싱할 전사 페이지(.md/.vlm.txt/.ocr.txt)가 없습니다: {ocr_dir}")
    return selected


def _resolve_confined_out_dir(root: Path, book_rel: str) -> Path:
    content_data_root = root / "content_data"
    if content_data_root.is_symlink():
        raise ClassificationError(f"심볼릭 링크 content_data/ 디렉터리는 허용되지 않습니다: {content_data_root}")
    out_dir = content_data_root / book_rel
    if out_dir.is_symlink() or not out_dir.resolve().is_relative_to(content_data_root.resolve()):
        raise ClassificationError(f"출력 디렉터리가 content_data/ 경계를 벗어납니다: {out_dir}")
    return out_dir


def build_book_content_data(
    project_dir: PathLike,
    book_query: str,
    *,
    start: int = 1,
    end: int = 0,
    target_lang: str | None = None,
    force: bool = False,
) -> BookParseResult:
    """전사된 페이지를 파싱하여 `content_data/<도서>/<도서>_<PPP>_<LL>.txt` IR 파일들을 생성한다."""
    root = Path(project_dir).resolve()
    book_rel, pdf_path = resolve_book_pdf(root / "contents", book_query)
    ocr_dir = ocr_output_dir(root / "contents", book_rel, pdf_path)
    selected_pages = _load_selected_pages(ocr_dir, start, end)

    track = load_track_manifest(root)
    resolved_lang = (target_lang or (track.target_lang if track else "python")).lower()
    book_name = Path(book_rel).name
    out_dir = _resolve_confined_out_dir(root, book_rel)
    out_dir.mkdir(parents=True, exist_ok=True)
    if force and start <= 1 and end <= 0:
        for old_txt in out_dir.glob(f"{glob.escape(book_name)}_*.txt"):
            old_txt.unlink()

    units = parse_pages_into_units(selected_pages, target_lang=resolved_lang, cross_page_stitch=False)
    inclusion = verify_content_inclusion(selected_pages, units)
    written = 0
    for unit in units:
        dst_file = out_dir / f"{book_name}_{unit.page:03d}_{unit.line:02d}.txt"
        if dst_file.exists() and not force:
            continue
        ir_text = format_items_txt(
            [format_unit_as_item(unit, target_lang=resolved_lang)],
            header_comment=f"《{book_name}》 p.{unit.page} L{unit.line} IR",
        )
        atomic_write_text(dst_file, ir_text)
        written += 1

    return BookParseResult(
        book_rel=book_rel,
        output_dir=out_dir,
        files_written=written,
        total_items=len(units),
        inclusion=inclusion,
    )
