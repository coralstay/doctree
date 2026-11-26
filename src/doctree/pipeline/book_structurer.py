# ---
# title: book_structurer
# description: Stage 3 다언어 문서 구조 파서(.md/.vlm.txt -> 장·절·문단 섹션형 .txt IR + 포함관계 감사)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""Stage 3 전사 페이지(`.md`/`.vlm.txt`/`.ocr.txt`) -> `content_data/<도서>/*.txt` 섹션 IR 구조 파서."""
from __future__ import annotations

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
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.track_manifest import load_track_manifest
from doctree.runtime_env.workspace_settings import PathLike, atomic_write_text, normalize_nfc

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
    fence_buf: list[str] = field(default_factory=list)
    table_buf: list[str] = field(default_factory=list)
    in_math: bool = False
    math_buf: list[str] = field(default_factory=list)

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
        if not self.table_buf or self.current_unit is None:
            self.table_buf.clear()
            return
        if len(self.table_buf) >= 2:
            self.current_unit.tables.append("\n".join(self.table_buf))
        else:
            self.current_unit.prose_lines.extend(self.table_buf)
        self.table_buf.clear()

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


def _handle_fence_step(raw_line: str, page_no: int, line_no: int, c: _ParseCursor) -> bool:
    if not c.in_fence:
        open_m = _FENCE_OPEN_RE.match(raw_line)
        if open_m is None:
            return False
        c.flush_table()
        c.in_fence = True
        c.fence_tag = (open_m.group(1) or "").lower()
        c.fence_buf = []
        c.ensure_unit(page_no, line_no)
        return True
    if _FENCE_CLOSE_RE.match(raw_line):
        _append_fenced_block(c.ensure_unit(page_no, line_no), c.fence_tag, "\n".join(c.fence_buf).strip())
        c.in_fence = False
        c.fence_tag = ""
        c.fence_buf = []
    else:
        c.fence_buf.append(raw_line)
    return True


def _handle_math_step(raw_line: str, page_no: int, line_no: int, c: _ParseCursor) -> bool:
    stripped = raw_line.strip()
    if not c.in_math:
        if not stripped.startswith("$$"):
            return False
        unit = c.ensure_unit(page_no, line_no)
        if stripped.endswith("$$") and len(stripped) > 4:
            unit.formulas.append(stripped[2:-2].strip())
            return True
        c.in_math = True
        lead = stripped[2:].strip()
        c.math_buf = [lead] if lead else []
        return True
    if stripped.endswith("$$"):
        tail = stripped[:-2].strip()
        if tail:
            c.math_buf.append(tail)
        c.ensure_unit(page_no, line_no).formulas.append("\n".join(c.math_buf).strip())
        c.in_math = False
        c.math_buf = []
    else:
        c.math_buf.append(raw_line)
    return True


def _apply_section_heading(ch_num: int, title: str, page_no: int, line_no: int, c: _ParseCursor) -> None:
    if c.current_unit is not None and not c.current_unit.has_content:
        c.current_unit.title = title
        c.current_unit.line = line_no
        return
    c.flush_unit()
    if c.chapter_num != ch_num or c.section_dir == "01_본문_실습":
        c.chapter_num = ch_num
        c.section_title = f"{ch_num}장"
        c.section_dir = f"{ch_num:02d}_{slug_from_title(title)[:28]}"
    c.current_unit = c.new_unit(page_no, line_no, title)


def _handle_heading_step(stripped: str, page_no: int, line_no: int, c: _ParseCursor) -> bool:
    chap_m = _CHAPTER_HEADING_RE.match(stripped)
    if chap_m:
        c.flush_unit()
        num_txt = chap_m.group(1) or chap_m.group(3) or chap_m.group(5)
        heading = _clean_heading_title(chap_m.group(2) or chap_m.group(4) or chap_m.group(6) or "")
        c.chapter_num = int(num_txt)
        c.section_title = f"{c.chapter_num}장. {heading}"
        c.section_dir = f"{c.chapter_num:02d}_{slug_from_title(heading)[:30]}"
        c.current_unit = c.new_unit(page_no, line_no, heading)
        return True

    sec_m = _SECTION_HEADING_RE.match(stripped)
    if not sec_m or len(stripped) > 80:
        return False
    if sec_m.group(2) and sec_m.group(3):
        ch_n, sec_n = int(sec_m.group(2)), int(sec_m.group(3))
        if (bool(sec_m.group(1)) or stripped.startswith("#")) or (1 <= ch_n <= 30 and 1 <= sec_n <= 30 and not stripped.endswith((".", "다.", "요."))):
            _apply_section_heading(ch_n, f"{ch_n}.{sec_n} {_clean_heading_title(sec_m.group(4) or '')}", page_no, line_no, c)
            return True
        return False
    _apply_section_heading(c.chapter_num, _clean_heading_title(sec_m.group(5) or ""), page_no, line_no, c)
    return True


def _collect_inline_math(stripped: str, unit: ParagraphUnit) -> None:
    for m_math in _INLINE_MATH_RE.finditer(stripped):
        expr = m_math.group(1).strip()
        if any(op in expr for op in ("=", "\\", "^", "_", "+", "-", "/")) and expr not in unit.formulas:
            unit.formulas.append(expr)


def _handle_prose_or_table_step(raw_line: str, page_no: int, line_no: int, c: _ParseCursor) -> None:
    stripped = raw_line.strip()
    if stripped.startswith("|") and stripped.endswith("|") and stripped.count("|") >= 2:
        c.ensure_unit(page_no, line_no)
        c.table_buf.append(raw_line)
        return
    c.flush_table()
    if _handle_heading_step(stripped, page_no, line_no, c):
        return
    if not stripped:
        if c.current_unit is not None:
            prose_len = sum(len(ln) for ln in c.current_unit.prose_lines)
            rich = bool(c.current_unit.code_blocks or c.current_unit.tables or c.current_unit.figures)
            if (rich and prose_len >= 80) or prose_len >= c.max_prose_chars:
                c.flush_unit()
        return

    unit = c.ensure_unit(page_no, line_no)
    unit.prose_lines.append(stripped)
    _collect_inline_math(stripped, unit)


def _should_stitch_next_page(current_unit: ParagraphUnit | None, next_page_text: str) -> bool:
    if current_unit is None or not next_page_text.strip():
        return False
    first_non_empty = next((ln.strip() for ln in next_page_text.splitlines() if ln.strip()), "")
    if not first_non_empty or _CHAPTER_HEADING_RE.match(first_non_empty) or _SECTION_HEADING_RE.match(first_non_empty):
        return False
    return bool(current_unit.prose_lines and not _TERMINAL_PUNCT_RE.search(current_unit.prose_lines[-1].strip()))


def _finalize_page(raw_text: str, next_text: str | None, c: _ParseCursor) -> None:
    c.flush_table()
    if c.in_fence and c.fence_buf and c.current_unit is not None:
        c.current_unit.prose_lines.append("\n".join(c.fence_buf))
    c.in_fence = False
    c.fence_tag = ""
    c.fence_buf = []
    if c.in_math and c.math_buf and c.current_unit is not None:
        c.current_unit.formulas.append("\n".join(c.math_buf).strip())
    c.in_math = False
    c.math_buf = []
    if "```" not in raw_text and c.current_unit is not None and not c.current_unit.code_blocks:
        parts = split_page_parts(clean_ocr_text(raw_text), default_lang=c.target_lang)
        c.current_unit.code_blocks.extend(("python", b) for b in parts.code)
        c.current_unit.code_blocks.extend(parts.other_code)
    if next_text is None or not _should_stitch_next_page(c.current_unit, next_text):
        c.flush_unit()


def parse_pages_into_units(
    page_texts: Sequence[tuple[int, str]],
    *,
    target_lang: str = "python",
    max_prose_chars: int = 650,
    cross_page_stitch: bool = True,
) -> list[ParagraphUnit]:
    """`(page_no, raw_text)` 목록을 장·절·문단 `ParagraphUnit` 리스트로 파싱한다."""
    cursor = _ParseCursor(target_lang=target_lang, max_prose_chars=max_prose_chars)
    for idx, (page_no, raw_text) in enumerate(page_texts):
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
        next_text = page_texts[idx + 1][1] if (cross_page_stitch and idx + 1 < len(page_texts)) else None
        _finalize_page(raw_text, next_text, cursor)
    cursor.flush_unit()
    return cursor.units


def _bounded_recall(captured: int, raw: int) -> float:
    return 1.0 if raw <= 0 else min(1.0, captured / raw)


def verify_content_inclusion(
    page_texts: Sequence[tuple[int, str]],
    units: Sequence[ParagraphUnit],
    *,
    min_token_recall: float = 0.92,
) -> ContentInclusionReport:
    """원문 페이지 토큰·코드·표·수식·도해가 파싱 결과에 누락 없이 포함되었는지 검증한다."""
    raw_parts = [split_page_parts(txt) for _, txt in page_texts]
    raw_prose = "\n".join(p.text for p in raw_parts)
    parsed_chunks = [
        "\n".join(
            [u.title, u.section_title]
            + u.prose_lines
            + [b for _, b in u.code_blocks]
            + u.tables
            + u.formulas
            + u.figures
        )
        for u in units
    ]
    parsed_compact = re.sub(r"\s+", "", "\n".join(parsed_chunks)).lower()
    raw_tokens = list(dict.fromkeys(_CONTENT_TOKEN_RE.findall(raw_prose)))
    missing = tuple(t for t in raw_tokens if t.lower() not in parsed_compact)
    token_rec = (len(raw_tokens) - len(missing)) / len(raw_tokens) if raw_tokens else 1.0
    raw_code_cnt = sum(
        len([b for b in p.code if b.strip()]) + len([b for lang, b in p.other_code if lang not in {"text", "output"} and b.strip()])
        for p in raw_parts
    )
    code_rec = _bounded_recall(sum(len(u.code_blocks) for u in units), raw_code_cnt)
    tbl_rec = _bounded_recall(sum(len(u.tables) for u in units), sum(len(p.tables) for p in raw_parts))
    fml_rec = _bounded_recall(sum(len(u.formulas) for u in units), sum(len(p.formulas) for p in raw_parts))
    fig_rec = _bounded_recall(sum(len(u.figures) for u in units), sum(len(p.figures) for p in raw_parts))
    passed = token_rec >= min_token_recall and code_rec >= 0.99 and tbl_rec >= 0.99 and fig_rec >= 0.99
    return ContentInclusionReport(
        passed=passed,
        token_recall=round(token_rec, 4),
        code_block_recall=round(code_rec, 4),
        table_recall=round(tbl_rec, 4),
        formula_recall=round(fml_rec, 4),
        figure_recall=round(fig_rec, 4),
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
    title = f"{num_str}. {unit.title}" if not unit.title[0].isdigit() else unit.title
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
        (pno, path.read_text(encoding="utf-8", errors="replace"))
        for pno, path in page_files
        if pno >= start and (end <= 0 or pno <= end)
    ]
    if not selected:
        raise ClassificationError(f"파싱할 전사 페이지(.md/.vlm.txt/.ocr.txt)가 없습니다: {ocr_dir}")
    return selected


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
    out_dir = root / "content_data" / book_rel
    out_dir.mkdir(parents=True, exist_ok=True)
    if force and start <= 1 and end <= 0:
        for old_txt in out_dir.glob(f"{book_name}_*.txt"):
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
