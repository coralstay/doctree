# ---
# title: verify_rules
# description: Stage 1-B/2/3 다언어(Python/C++/Java/TS/SQL) 9대 무인 자동 판정 규칙 및 IR 검증 엔진
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""Stage 1-B / Stage 2 / Stage 3 다언어 9대 무인 자동 판정 규칙(R1~R9) 및 IR 구문 검증 엔진."""
from __future__ import annotations

import ast
import bisect
import builtins
import json
import re
import symtable
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from types import MappingProxyType
from typing import Final

from doctree.pipeline.vision_ocr import WATERMARK_RE, is_running_header_or_footer, strip_code_line_numbers
from doctree.runtime_env.workspace_settings import normalize_nfc

__all__ = [
    "RULE_KO",
    "RULE_NAMES",
    "AutoPageVerdict",
    "IRValidationIssue",
    "PageVerifyOptions",
    "ParsedPageParts",
    "UnitTest",
    "auto_verify_page",
    "code_parses_python",
    "compute_reading_order_metrics",
    "deplot_rnss",
    "diagnose_formula_syntax",
    "diagnose_python_block",
    "edit_distance",
    "extract_anchors",
    "extract_page_figure_captions",
    "figure_schema_ok",
    "formula_syntax_ok",
    "has_repetition_loop",
    "norm_compact",
    "parse_figure_fields",
    "select_stratified_anchors",
    "similarity",
    "split_page_parts",
    "validate_code_syntax",
    "validate_ir_items",
    "verify_python_static_semantics",
]

RULE_NAMES: Final[tuple[str, ...]] = (
    "R1_gold_text",
    "R2_gold_code",
    "R3_anchor_retention",
    "R4_reading_order",
    "R5_no_watermark_or_loop",
    "R6_code_syntax",
    "R7_table_integrity",
    "R8_formula_integrity",
    "R9_figure_schema",
)

RULE_KO: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "R1_gold_text": "1. 디지털 원본 텍스트 대조",
        "R2_gold_code": "2. 원본 소스코드 유사도 대조",
        "R3_anchor_retention": "3. 고신뢰 앵커(숫자·식별자·용어) 보존",
        "R4_reading_order": "4. 위→아래 읽기 순서(Kendall τ_b·NID·LIS) 단조성",
        "R5_no_watermark_or_loop": "5. 워터마크 제거 및 무한 반복 환각 부재",
        "R6_code_syntax": "6. 코드 구문·정적 의미론 무결성",
        "R7_table_integrity": "7. 표 2D 그리드 정렬 무결성 및 셀 수치 보존",
        "R8_formula_integrity": "8. 수식 LaTeX AST·행렬·괄호·연산자 항수 무결성",
        "R9_figure_schema": "9. 그림·차트 스키마 및 시각 앵커 보존",
    }
)

_ANCHOR_RE: Final[re.Pattern[str]] = re.compile(
    r"\d+\.\d+|\d{2,}|[A-Za-z_][A-Za-z0-9_]{3,}|"
    r"\b(?:def|for|return|import|class|select|from|where|int|void|std|np|pd|df|plt)\b|"
    r"[가-힣]{3,}"
)
_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"```([\w+-]*)[^\n]*\n(.*?)```", re.DOTALL)
_INLINE_CODE_RE: Final[re.Pattern[str]] = re.compile(r"`[^`\n]+`")
_MATH_BLOCK_RE: Final[re.Pattern[str]] = re.compile(r"\$\$(.+?)\$\$", re.DOTALL)
_MATH_INLINE_RE: Final[re.Pattern[str]] = re.compile(r"(?<![\\$\w])\$(?!\$|\s)([^$\n]+?)(?<!\\|\s)\$(?!\$|\d)")
_TABLE_SEP_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\|?(\s*:?-{2,}:?\s*\|)+\s*:?-*:?\s*\|?\s*$")
_REPL_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^(?:>>>|\.\.\.) ?")
_PYTHON_LANGS: Final[frozenset[str]] = frozenset(
    {"", "python", "py", "python3", "py3", "ipython", "pycon", "default"}
)
_PY_BUILTINS: Final[frozenset[str]] = frozenset(dir(builtins))
_C_LIKE_LANGS: Final[frozenset[str]] = frozenset(
    {"c", "cpp", "c++", "cc", "cxx", "h", "hpp", "java", "js", "javascript", "ts", "typescript"}
)
_SQL_LANGS: Final[frozenset[str]] = frozenset({"sql", "sqlite", "mysql", "postgres", "postgresql", "oracle"})
_HEX_DIGIT_CHARS: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")
_RAW_CPP_STR_RE: Final[re.Pattern[str]] = re.compile(r'R"([A-Za-z0-9_]{0,16})\(')
_FIGURE_LANGS: Final[frozenset[str]] = frozenset({"figure", "mermaid", "chart", "graph", "graphic"})
_EXPLICIT_PY_OCR_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:def\s+[A-Za-z_]\w*\s*\(|class\s+[A-Za-z_]\w*|return\s+\S|"
    r"from\s+[A-Za-z_][\w.]*\s+import\s+|import\s+[A-Za-z_]\w*|>>>\s+\S)"
)
_OCR_CODE_TYPOS: Final[tuple[str, ...]] = (
    "np.artay",
    "np.arroy",
    "pd.DataFrarne",
    "plt.pl0t",
    "imporf ",
    "defaul1",
    "returm ",
    "retrun ",
    "prinf(",
)
_KNOWN_LIB_ATTRS: Final[MappingProxyType[str, frozenset[str]]] = MappingProxyType(
    {
        "np": frozenset({"array", "arange", "zeros", "ones", "mean", "std", "sum", "dot", "reshape", "linspace"}),
        "pd": frozenset({"DataFrame", "Series", "read_csv", "concat", "merge", "groupby", "to_numeric"}),
        "plt": frozenset({"plot", "scatter", "hist", "bar", "imshow", "show", "xlabel", "ylabel", "title"}),
    }
)
_MATRIX_ENVS: Final[frozenset[str]] = frozenset(
    {"matrix", "pmatrix", "bmatrix", "Bmatrix", "vmatrix", "Vmatrix", "smallmatrix", "array", "aligned", "align"}
)
_BINARY_LATEX_OPS: Final[tuple[str, ...]] = (
    "\\frac",
    "\\dfrac",
    "\\tfrac",
    "\\cfrac",
    "\\binom",
    "\\overset",
    "\\underset",
)
_KNOWN_FIG_KEYS: Final[frozenset[str]] = frozenset(
    {
        "type",
        "caption",
        "labels",
        "data",
        "x_axis",
        "y_axis",
        "legend",
        "description",
        "summary",
        "유형",
        "캡션",
        "라벨",
        "요소",
        "설명",
        "핵심 내용",
        "핵심내용",
    }
)
_CAPTION_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:<\s*)?(?:그림|도표|차트|Figure|Fig\.|Chart)\s*\d+(?:[.\-]\d+)?(?:\s*>|\s*[:.])?\s*\S[^\n]*",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass(frozen=True, slots=True)
class UnitTest:
    """개별 규칙 내 원자적 검증 단위 판정 결과."""

    rule: str
    name: str
    passed: bool
    detail: str = ""


@dataclass(slots=True)
class ParsedPageParts:
    """마크다운 또는 OCR 페이지에서 추출된 요소별 컨테이너."""

    text: str = ""
    code: list[str] = field(default_factory=list)
    other_code: list[tuple[str, str]] = field(default_factory=list)
    tables: list[list[list[str]]] = field(default_factory=list)
    formulas: list[str] = field(default_factory=list)
    figures: list[str] = field(default_factory=list)
    raw: str = ""


@dataclass(frozen=True, slots=True)
class PageVerifyOptions:
    """`auto_verify_page` 실행 옵션 묶음."""

    engine: str = "vlm"
    target_lang: str = "python"
    gold_text: str = ""
    gold_codes: tuple[str, ...] = ()
    consensus_text: str = ""
    pass_threshold: float = 0.98
    perception_only: bool = False


@dataclass(slots=True)
class AutoPageVerdict:
    """단일 페이지에 대한 9대 규칙 종합 판정 결과."""

    engine: str
    page_passed: bool
    unit_passed: int
    unit_total: int
    unit_pass_rate: float
    rules: dict[str, bool]
    metrics: dict[str, float]
    elements: list[str]
    tests: list[UnitTest] = field(default_factory=list)

    @property
    def details(self) -> dict[str, str]:
        """규칙별 통과 여부 및 실패 시 상세 사유 문자열 매핑을 반환한다."""
        rule_details: dict[str, str] = {}
        for rule_name, rule_passed in self.rules.items():
            failure_msgs = [t.detail for t in self.tests if t.rule == rule_name and not t.passed and t.detail]
            if failure_msgs:
                rule_details[rule_name] = "; ".join(failure_msgs)
            else:
                rule_details[rule_name] = "통과" if rule_passed else "불합격"
        return rule_details


@dataclass(frozen=True, slots=True)
class IRValidationIssue:
    """단일 IR 항목에 대한 스키마·구문 검증 결함."""

    index: int
    title: str
    field: str
    message: str


@dataclass(slots=True)
class _PageContext:
    candidate: str
    ocr_text: str
    parts: ParsedPageParts
    cand_compact: str
    ocr_compact: str
    cons_compact: str
    opts: PageVerifyOptions
    elements: list[str] = field(default_factory=list)
    rules: dict[str, bool] = field(default_factory=dict)
    metrics: dict[str, float] = field(default_factory=dict)
    tests: list[UnitTest] = field(default_factory=list)


def norm_compact(text: str) -> str:
    """공백·구두점을 제거하고 소문자 NFC로 정규화한 비교용 문자열을 반환한다."""
    return re.sub(r"\s+", "", unicodedata.normalize("NFC", text)).lower()


def edit_distance(a: str, b: str) -> int:
    """두 문자열 사이의 Levenshtein 편집 거리를 계산한다."""
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, 1):
        curr = [i]
        for j, ch_b in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ch_a != ch_b)))
        prev = curr
    return prev[-1]


def similarity(a: str, b: str) -> float:
    """`0.0~1.0` 범위의 문자열 유사도를 반환한다."""
    if not a and not b:
        return 1.0
    return SequenceMatcher(None, a, b).ratio()


def _strip_repl(code: str) -> str:
    cleaned: list[str] = []
    for line in code.splitlines():
        if _REPL_PREFIX_RE.match(line):
            cleaned.append(_REPL_PREFIX_RE.sub("", line, count=1))
        elif line.strip().startswith("In [") and "]:" in line:
            cleaned.append(line.split("]:", 1)[1].lstrip(" "))
        else:
            cleaned.append(line)
    return "\n".join(cleaned)


def _dedent(lines: Sequence[str]) -> list[str]:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return list(lines)
    min_indent = min(len(ln) - len(ln.lstrip(" ")) for ln in non_empty)
    return [ln[min_indent:] if len(ln) >= min_indent else ln for ln in lines]


def _looks_like_python(text: str) -> bool:
    return bool(re.search(r"^\s*(?:def |class |import |from |if |for |while |return )", text, re.MULTILINE))


def _split_table_row(line: str) -> list[str]:
    stripped = re.sub(r"^\||\|$", "", line.strip())
    cells: list[str] = []
    buf: list[str] = []
    in_code = False
    idx = 0
    while idx < len(stripped):
        ch = stripped[idx]
        if ch == "`":
            in_code = not in_code
            buf.append(ch)
        elif ch == "|" and not in_code and not (idx > 0 and stripped[idx - 1] == "\\"):
            cells.append("".join(buf).strip())
            buf.clear()
        else:
            buf.append(ch)
        idx += 1
    cells.append("".join(buf).strip())
    return cells


def _extract_markdown_tables(body: str, tables: list[list[list[str]]]) -> str:
    out_lines: list[str] = []
    lines = body.splitlines()
    idx = 0
    while idx < len(lines):
        if idx + 1 < len(lines) and "|" in lines[idx] and _TABLE_SEP_RE.match(lines[idx + 1]):
            table_rows = [_split_table_row(lines[idx])]
            idx += 2
            while idx < len(lines) and "|" in lines[idx] and lines[idx].strip():
                table_rows.append(_split_table_row(lines[idx]))
                idx += 1
            tables.append(table_rows)
        else:
            out_lines.append(lines[idx])
            idx += 1
    return "\n".join(out_lines)


def _consume_fence(match: re.Match[str], parts: ParsedPageParts, default_lang: str) -> str:
    lang = match.group(1).lower().strip()
    content = match.group(2).rstrip("\n")
    if lang in _FIGURE_LANGS:
        parts.figures.append(content)
    elif lang in _PYTHON_LANGS and (lang or _looks_like_python(content)):
        parts.code.append(content)
    else:
        resolved = lang or default_lang or "text"
        if resolved in _PYTHON_LANGS:
            parts.code.append(content)
        else:
            parts.other_code.append((resolved, content))
    return "\n"


def split_page_parts(md: str, *, default_lang: str = "python") -> ParsedPageParts:
    """마크다운 문서를 산문·코드·표·수식·그림 요소별로 분해한다."""
    parts = ParsedPageParts(raw=md)
    body = _FENCE_RE.sub(lambda m: _consume_fence(m, parts, default_lang), md)
    body = _extract_markdown_tables(body, parts.tables)
    inlines: list[str] = []

    def _mask_inline(match: re.Match[str]) -> str:
        inlines.append(match.group(0))
        return f"@@INLINECODE{len(inlines) - 1}@@"

    body = _INLINE_CODE_RE.sub(_mask_inline, body)
    body = _MATH_BLOCK_RE.sub(lambda m: (parts.formulas.append(m.group(1).strip()), "\n")[1], body)
    body = _MATH_INLINE_RE.sub(lambda m: (parts.formulas.append(m.group(1).strip()), " ")[1], body)
    for idx, tok in enumerate(inlines):
        body = body.replace(f"@@INLINECODE{idx}@@", tok)
    parts.text = re.sub(r"\n{3,}", "\n\n", body).strip()
    return parts


def extract_anchors(text: str) -> list[str]:
    """워터마크와 상하단 러닝 헤더/푸터를 제외한 고신뢰 어휘·숫자 앵커를 순서대로 추출한다."""
    raw_lines = text.splitlines()
    total_lines = len(raw_lines)
    body = WATERMARK_RE.sub(
        " ",
        "\n".join(ln for i, ln in enumerate(raw_lines) if not is_running_header_or_footer(ln, i, total_lines)),
    )
    anchors: list[str] = []
    seen: set[str] = set()
    for match in _ANCHOR_RE.finditer(body):
        token = match.group(0)
        low = token.lower()
        if low not in seen:
            seen.add(low)
            anchors.append(token)
    return anchors


def select_stratified_anchors(anchors: Sequence[str], max_count: int = 45) -> list[str]:
    """문서 상·중·하 구간에서 균등 간격으로 최대 `max_count`개의 앵커를 표집한다."""
    total = len(anchors)
    if total <= max_count:
        return list(anchors)
    stride = total / max_count
    return [anchors[min(total - 1, int(i * stride))] for i in range(max_count)]


def has_repetition_loop(text: str) -> bool:
    """동일 줄 또는 구절이 4회 이상 연속 반복되는 VLM 환각 루프를 검출한다."""
    streak = 0
    prev = ""
    non_sep: list[str] = []
    separators = frozenset("-|:=#*_.·•…")
    for line in text.splitlines():
        compact = norm_compact(re.sub(r"[.·•…]{4,}", " ", line))
        if not compact or set(compact) <= separators:
            continue
        non_sep.append(compact)
        if len(compact) < 12:
            continue
        streak = streak + 1 if compact == prev else 1
        prev = compact
        if streak >= 4:
            return True
    body = "".join(non_sep)
    return bool(re.search(r"(.{24,80}?)\1{3,}", body))


def _is_escaped(text: str, pos: int) -> bool:
    backslashes = 0
    cursor = pos - 1
    while cursor >= 0 and text[cursor] == "\\":
        backslashes += 1
        cursor -= 1
    return (backslashes % 2) == 1


def _check_formula_braces(formula_str: str) -> str:
    depth = 0
    for idx, ch in enumerate(formula_str):
        if _is_escaped(formula_str, idx):
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return f"닫는 중괄호 '}}' 초과 (pos={idx})"
    return f"중괄호 '{{' {depth}개 미닫힘" if depth != 0 else ""


def _check_formula_left_right(formula_str: str) -> str:
    depth = 0
    for match in re.finditer(r"\\(left|right)(?![A-Za-z])", formula_str):
        depth += 1 if match.group(1) == "left" else -1
        if depth < 0:
            return f"\\right가 \\left보다 먼저 출현 (pos={match.start()})"
    return f"\\left ~ \\right 짝 불일치 (잔여={depth})" if depth != 0 else ""


def _check_matrix_columns(env_name: str, env_body: str) -> str:
    cleaned = re.sub(r"^\s*\{[^{}]*\}", "", env_body, count=1) if env_name == "array" else env_body
    rows = [r.strip() for r in re.split(r"\\\\", cleaned) if r.strip()]
    if len(rows) >= 2 and env_name not in {"aligned", "align"}:
        counts = [len(re.findall(r"(?<!\\)&", r)) for r in rows]
        if len(set(counts)) > 1:
            return f"행렬 환경({env_name}) 행별 열 구분자('&') 개수 불일치: {counts}"
    return ""


def _check_formula_envs(formula_str: str) -> str:
    stack: list[tuple[str, int]] = []
    for match in re.finditer(r"\\(begin|end)\{([^}]+)\}", formula_str):
        kind, name = match.group(1), match.group(2).strip()
        if kind == "begin":
            stack.append((name, match.end()))
            continue
        if not stack or stack[-1][0] != name:
            return f"LaTeX 환경 불일치: \\end{{{name}}}"
        _, start = stack.pop()
        if name in _MATRIX_ENVS and not stack:
            err = _check_matrix_columns(name, formula_str[start : match.start()])
            if err:
                return err
    return f"LaTeX 환경 미닫힘: \\begin{{{stack[-1][0]}}}" if stack else ""


def _advance_braced_arg(formula_str: str, cursor: int) -> int:
    depth = 0
    limit = len(formula_str) - 1
    while cursor < limit:
        if formula_str[cursor] in "{}" and not _is_escaped(formula_str, cursor):
            depth += 1 if formula_str[cursor] == "{" else -1
            if depth == 0:
                return cursor + 1
        cursor += 1
    return len(formula_str)


def _advance_latex_arg(formula_str: str, cursor: int) -> tuple[bool, int]:
    while cursor < len(formula_str) and formula_str[cursor].isspace():
        cursor += 1
    if cursor >= len(formula_str):
        return False, cursor
    if formula_str[cursor] == "{":
        return True, _advance_braced_arg(formula_str, cursor)
    cmd = re.match(r"^\\[A-Za-z]+", formula_str[cursor:])
    return True, cursor + (len(cmd.group(0)) if cmd else 1)


def _check_single_binary_op(formula_str: str, op: str, pos: int) -> str:
    while pos < len(formula_str) and formula_str[pos].isspace():
        pos += 1
    if pos < len(formula_str) and re.match(r"^\d{2}", formula_str[pos:]):
        return ""
    ok1, pos = _advance_latex_arg(formula_str, pos)
    ok2, pos2 = _advance_latex_arg(formula_str, pos)
    if not ok1 or not ok2:
        return f"{op} 연산자 인자 누락"
    arg2_slice = formula_str[pos:pos2].lstrip()
    if arg2_slice and not arg2_slice.startswith(("{", "\\")):
        return f"{op} 두 번째 중괄호 '{{' 누락"
    return ""


def _check_formula_binary_ops(formula_str: str) -> str:
    for op in _BINARY_LATEX_OPS:
        for match in re.finditer(re.escape(op) + r"(?![A-Za-z])", formula_str):
            err = _check_single_binary_op(formula_str, op, match.end())
            if err:
                return err
    if re.search(r"\\(?:frac|dfrac|tfrac|binom|sqrt|sum_|int_)\s*$", formula_str):
        return "수식 말미 미완성 LaTeX 명령어"
    if re.search(r"(?<!\\)\^[A-Za-z0-9]\s*\^|(?<!\\)_[A-Za-z0-9]\s*_", formula_str):
        return "중괄호 없는 이중 위첨자/아래첨자 구문 오류"
    return ""


def diagnose_formula_syntax(formula: str) -> tuple[bool, str]:
    """LaTeX 수식의 중괄호·LIFO `\\left~\\right`·`\\begin~\\end`·이항 연산자를 진단한다."""
    formula_str = formula.strip()
    if not formula_str:
        return False, "빈 수식"
    for checker in (
        _check_formula_braces,
        _check_formula_left_right,
        _check_formula_envs,
        _check_formula_binary_ops,
    ):
        err = checker(formula_str)
        if err:
            return False, err
    return True, "정상"


def formula_syntax_ok(formula: str) -> bool:
    """LaTeX 수식의 구문 정합성 여부를 불리언으로 반환한다."""
    valid, _ = diagnose_formula_syntax(formula)
    return valid


def parse_figure_fields(block: str) -> dict[str, str]:
    """```figure 블록 내 YAML 키-값 필드를 다중 행까지 파싱한다."""
    parsed: dict[str, str] = {}
    last_key = ""
    for raw_line in block.splitlines():
        line = re.sub(r"^\s*>+\s?", "", raw_line)
        if ":" in line and not line.lstrip().startswith("-"):
            raw_key, _, raw_val = line.partition(":")
            clean_key = re.sub(r"^[-*\s#`]+|[*_`]+$", "", raw_key.strip()).lower()
            if len(line) - len(line.lstrip(" ")) <= 2 or clean_key in _KNOWN_FIG_KEYS:
                parsed[clean_key] = raw_val.strip()
                last_key = clean_key
                continue
        if last_key and line.strip():
            item = re.sub(r"^\s*[-*]\s*", "", line).strip()
            if item:
                parsed[last_key] = (parsed[last_key] + " " + item).strip()
    return parsed


def _is_non_placeholder(val: str) -> bool:
    stripped = val.strip()
    return bool(stripped and not (stripped.startswith("<") and stripped.endswith(">")))


def figure_schema_ok(block: str) -> tuple[bool, str]:
    """```figure (또는 mermaid) 블록이 필수 시각 앵커와 설명 필드를 갖췄는지 검사한다."""
    if re.search(r"\b(?:flowchart|graph\s+(?:TD|LR|TB|BT)|sequenceDiagram|classDiagram|stateDiagram)\b", block):
        return True, "figure"
    fields = parse_figure_fields(block)
    fig_type = fields.get("type", fields.get("유형", "")).split("|")[0].split("(")[0].strip().lower()
    if fig_type not in {"figure", "graphic", "chart", "graph"}:
        fig_type = "figure"
    has_type = _is_non_placeholder(fields.get("type", "")) or _is_non_placeholder(fields.get("유형", ""))
    has_desc = any(_is_non_placeholder(fields.get(k, "")) for k in ("description", "summary", "설명", "핵심 내용", "핵심내용"))
    has_anchor = any(
        _is_non_placeholder(fields.get(k, ""))
        for k in ("caption", "labels", "data", "x_axis", "y_axis", "legend", "캡션", "라벨", "요소")
    )
    return bool(has_type and has_desc and (has_anchor or fig_type == "graphic")), fig_type


def deplot_rnss(cand_numbers: Sequence[float], ref_numbers: Sequence[float]) -> dict[str, float]:
    """수치 집합 유사도 RNSS 및 5% 오차 허용 적중률 RA@5%를 계산한다."""
    if not ref_numbers and not cand_numbers:
        return {"rnss": 1.0, "ra_5pct": 1.0}
    if not ref_numbers or not cand_numbers:
        return {"rnss": 0.0, "ra_5pct": 0.0}
    used: set[int] = set()
    sim_sum = 0.0
    hits_5pct = 0
    for ref in ref_numbers:
        best_idx, best_err = _closest_number_index(ref, cand_numbers, used)
        if best_idx >= 0:
            used.add(best_idx)
            rel_err = best_err / max(abs(ref), 1e-6)
            sim_sum += max(0.0, 1.0 - min(1.0, rel_err))
            hits_5pct += int(rel_err <= 0.05)
    denom = max(len(cand_numbers), len(ref_numbers))
    return {"rnss": round(sim_sum / denom, 4), "ra_5pct": round(hits_5pct / len(ref_numbers), 4)}


def _closest_number_index(ref: float, cands: Sequence[float], used: set[int]) -> tuple[int, float]:
    best_idx = -1
    best_err = float("inf")
    for idx, val in enumerate(cands):
        if idx in used:
            continue
        err = abs(val - ref)
        if err < best_err:
            best_idx, best_err = idx, err
    return best_idx, best_err


def extract_page_figure_captions(text: str) -> list[str]:
    """본문 또는 OCR에서 독립된 그림·차트 캡션 줄을 추출한다."""
    return [m.group(0).strip() for m in _CAPTION_LINE_RE.finditer(text)]


def _count_order_pairs(positions: Sequence[int]) -> tuple[int, int, int]:
    concordant = discordant = tied = 0
    for i in range(len(positions)):
        for j in range(i + 1, len(positions)):
            diff = positions[j] - positions[i]
            if abs(diff) <= 15:
                tied += 1
                concordant += 1
            elif diff > 15:
                concordant += 1
            else:
                discordant += 1
    return concordant, discordant, tied


def compute_reading_order_metrics(found_positions: Sequence[int]) -> dict[str, float]:
    """앵커 위치 수열로부터 NID, Kendall τ_b, LIS, Footrule, ARD, Block Coherence를 계산한다."""
    n = len(found_positions)
    if n < 2:
        return {"nid": 1.0, "kendall_tau_b": 1.0, "lis_score": 1.0, "footrule_sim": 1.0, "ard_sim": 1.0, "block_coherence": 1.0}
    conc, disc, tied = _count_order_pairs(found_positions)
    total = n * (n - 1) // 2
    nid = conc / total
    tau_b = max(0.0, min(1.0, ((((conc - tied) - disc) / max(1, total - tied)) + 1.0) / 2.0))

    tails: list[int] = []
    for pos in found_positions:
        ins = bisect.bisect_right(tails, pos + 15)
        if ins == len(tails):
            tails.append(pos)
        else:
            tails[ins] = pos

    ranks = [0] * n
    for r, (_, orig) in enumerate(sorted((p, i) for i, p in enumerate(found_positions))):
        ranks[orig] = r
    footrule = max(0.0, 1.0 - sum(abs(i - ranks[i]) for i in range(n)) / max(1, (n * n) // 2))
    ard = max(0.0, 1.0 - 2.0 * (sum(abs(i - ranks[i]) / n for i in range(n)) / n))
    coherence = sum(1 for i in range(n - 1) if ranks[i + 1] >= ranks[i] - 1) / (n - 1)
    return {
        "nid": round(nid, 4),
        "kendall_tau_b": round(tau_b, 4),
        "lis_score": round(len(tails) / n, 4),
        "footrule_sim": round(footrule, 4),
        "ard_sim": round(ard, 4),
        "block_coherence": round(coherence, 4),
    }


def _homoglyph_norm(ident: str) -> str:
    return ident.replace("1", "l").replace("0", "o").replace("rn", "m").replace("vv", "w").lower()


def _check_lib_attribute_typos(ast_tree: ast.AST) -> str:
    for node in ast.walk(ast_tree):
        if not (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)):
            continue
        known = _KNOWN_LIB_ATTRS.get(node.value.id)
        if not known or node.attr in known:
            continue
        for candidate in known:
            same_len = abs(len(node.attr) - len(candidate)) <= 1 and edit_distance(node.attr, candidate) == 1
            if _homoglyph_norm(node.attr) == _homoglyph_norm(candidate) or same_len:
                return f"라이브러리 속성 OCR 오타 의심: '{node.value.id}.{node.attr}' (기대: '{node.value.id}.{candidate}')"
    return ""


def _check_scope_homoglyphs(
    scope: symtable.SymbolTable,
    module_defined: frozenset[str] = frozenset(),
) -> str:
    defined = {s.get_name() for s in scope.get_symbols() if s.is_parameter() or s.is_assigned()}
    known_outer = _PY_BUILTINS | module_defined
    free_refs = [
        s.get_name()
        for s in scope.get_symbols()
        if s.is_referenced()
        and not (s.is_parameter() or s.is_assigned() or s.is_imported())
        and s.get_name() not in known_outer
    ]
    for ref in free_refs:
        for dfn in defined:
            if (
                len(dfn) < 3
                or ref in (dfn, dfn + "s")
                or dfn == ref + "s"
                or (ref[:1].isupper() and ref.lower() == dfn)
            ):
                continue
            if _homoglyph_norm(ref) == _homoglyph_norm(dfn) or edit_distance(ref, dfn) == 1:
                return f"함수 '{scope.get_name()}' 내부 OCR 식별자 오타: '{ref}' (정의: '{dfn}')"
    return ""


def verify_python_static_semantics(code: str) -> tuple[bool, str]:
    """파이썬 코드의 `ast` 속성 오타 및 `symtable` 함수 로컬 호모글리프 오타를 검사한다."""
    cleaned = "\n".join(_dedent(_strip_repl(code).splitlines()))
    if not cleaned.strip():
        return True, "빈 블록"
    try:
        tree = ast.parse(cleaned)
        root_sym = symtable.symtable(cleaned, "<block>", "exec")
    except (SyntaxError, ValueError):
        return True, "fragment"
    lib_err = _check_lib_attribute_typos(tree)
    if lib_err:
        return False, lib_err
    module_defined = frozenset(
        s.get_name() for s in root_sym.get_symbols() if s.is_assigned() or s.is_imported() or s.is_parameter()
    )
    for child in root_sym.get_children():
        if child.get_type() == "function":
            scope_err = _check_scope_homoglyphs(child, module_defined)
            if scope_err:
                return False, scope_err
    return True, "정상"


def _build_fragment_candidates(cleaned: str) -> list[str]:
    non_empty = [ln for ln in cleaned.splitlines() if ln.strip()]
    candidates = [cleaned]
    if re.sub(r"#.*$", "", non_empty[-1]).rstrip().endswith(":"):
        pad = len(non_empty[-1]) - len(non_empty[-1].lstrip(" ")) + 4
        candidates.append(cleaned + "\n" + (" " * pad) + "pass")
    indent0 = len(non_empty[0]) - len(non_empty[0].lstrip(" "))
    if indent0 > 0:
        step = 4 if indent0 % 4 == 0 else indent0
        hdr = "".join((" " * lv) + "if True:\n" for lv in range(0, indent0, step))
        candidates.extend(hdr + c for c in list(candidates))
    return candidates


def code_parses_python(code: str, *, allow_fragment: bool = False) -> bool:
    """파이썬 코드(REPL/부분 발췌 포함)가 `ast.parse`를 통과하는지 검사한다."""
    cleaned = "\n".join(_dedent(_strip_repl(code).splitlines()))
    if not cleaned.strip():
        return True
    try:
        ast.parse(cleaned)
        return True
    except (SyntaxError, ValueError):
        if not allow_fragment:
            return False
    for cand in _build_fragment_candidates(cleaned):
        ind = "\n".join("        " + ln for ln in cand.splitlines())
        for wrapped in (cand, f"def _f():\n    for _ in (1,):\n{ind}\n", f"class _C:\n{ind}\n"):
            try:
                ast.parse(wrapped)
                return True
            except (SyntaxError, ValueError):
                continue
    return False


def diagnose_python_block(code: str) -> str:
    """파이썬 코드 블록 R6 실패 시 줄/열/오타 위치를 구체적으로 진단한다."""
    for typo in _OCR_CODE_TYPOS:
        if typo in code:
            return f"OCR 코드 오타 검출: '{typo}'"
    sem_ok, sem_msg = verify_python_static_semantics(code)
    if not sem_ok:
        return sem_msg
    cleaned = "\n".join(_dedent(_strip_repl(code).splitlines()))
    try:
        ast.parse(cleaned)
        return "정상"
    except SyntaxError as exc:
        if code_parses_python(cleaned, allow_fragment=True):
            return "정상"
        err_ln = (exc.text or "").rstrip("\n")
        return f"SyntaxError (L{exc.lineno or 1}:C{exc.offset or 1}): {exc.msg} -> `{err_ln}`"


def _skip_cpp_raw_string(code: str, pos: int) -> tuple[int, str] | None:
    if pos > 0 and (code[pos - 1].isalnum() or code[pos - 1] == "_"):
        return None
    m_raw = _RAW_CPP_STR_RE.match(code, pos)
    if not m_raw:
        return None
    end_marker = f'){m_raw.group(1)}"'
    end_pos = code.find(end_marker, m_raw.end())
    if end_pos < 0:
        return len(code), '닫히지 않은 문자열 리터럴 (raw")'
    return end_pos + len(end_marker), ""


def _skip_quoted_literal(code: str, pos: int) -> tuple[int, str]:
    quote = code[pos]
    idx, n = pos + 1, len(code)
    while idx < n:
        ch = code[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == quote:
            return idx + 1, ""
        idx += 1
    return n, f"닫히지 않은 문자열 리터럴 ({quote})"


def _is_cpp_digit_separator(code: str, pos: int, line_comment: str) -> bool:
    return (
        line_comment == "//"
        and code[pos] == "'"
        and 0 < pos < len(code) - 1
        and code[pos - 1] in _HEX_DIGIT_CHARS
        and code[pos + 1] in _HEX_DIGIT_CHARS
    )


def _advance_delimiter_token(code: str, pos: int, line_comment: str) -> tuple[int, str] | None:
    if code.startswith(line_comment, pos):
        nl = code.find("\n", pos)
        return (nl if nl >= 0 else len(code)), ""
    if code.startswith("/*", pos):
        end = code.find("*/", pos + 2)
        return (end + 2 if end >= 0 else len(code)), ""
    if line_comment == "//" and code.startswith('R"', pos):
        raw = _skip_cpp_raw_string(code, pos)
        if raw is not None:
            return raw
    if _is_cpp_digit_separator(code, pos, line_comment):
        return pos + 1, ""
    if code[pos] in ('"', "'"):
        return _skip_quoted_literal(code, pos)
    return None


def _validate_balanced_delimiters(
    code: str,
    *,
    line_comment: str,
    pairs: str = "()[]{}",
) -> tuple[bool, str]:
    open_to_close = {pairs[i]: pairs[i + 1] for i in range(0, len(pairs), 2)}
    close_to_open = {v: k for k, v in open_to_close.items()}
    stack: list[str] = []
    pos, n = 0, len(code)
    while pos < n:
        skipped = _advance_delimiter_token(code, pos, line_comment)
        if skipped is not None:
            pos, err = skipped
            if err:
                return False, err
            continue
        ch = code[pos]
        if ch in open_to_close:
            stack.append(ch)
        elif ch in close_to_open and (not stack or stack.pop() != close_to_open[ch]):
            return False, f"짝이 맞지 않는 구분자 '{ch}'"
        pos += 1
    return (False, f"닫히지 않은 구분자 '{stack[-1]}'") if stack else (True, "구분자 균형 정상")


def _validate_python_block(code: str, *, allow_fragment: bool) -> tuple[bool, str]:
    if not code.strip():
        return False, "빈 파이썬 코드 블록"
    if any(t in code for t in _OCR_CODE_TYPOS):
        return False, diagnose_python_block(code)
    sem_ok, sem_msg = verify_python_static_semantics(code)
    if not sem_ok:
        return False, sem_msg
    if code_parses_python(code, allow_fragment=allow_fragment):
        return True, "ast+semantics"
    return False, diagnose_python_block(code)


def _validate_sql_block(code: str, *, allow_fragment: bool) -> tuple[bool, str]:
    del allow_fragment
    if not code.strip():
        return False, "빈 SQL 코드 블록"
    return _validate_balanced_delimiters(code, line_comment="--", pairs="()")


def _validate_c_like_block(code: str, *, allow_fragment: bool) -> tuple[bool, str]:
    del allow_fragment
    if not code.strip():
        return False, "빈 코드 블록"
    return _validate_balanced_delimiters(code, line_comment="//", pairs="()[]{}")


def _validate_json_block(code: str, *, allow_fragment: bool) -> tuple[bool, str]:
    del allow_fragment
    try:
        json.loads(code)
        return True, "json"
    except json.JSONDecodeError as exc:
        return False, f"JSON 파싱 오류: {exc}"


_LANG_VALIDATORS: Final[MappingProxyType[str, Callable[..., tuple[bool, str]]]] = MappingProxyType(
    {
        **dict.fromkeys(_PYTHON_LANGS, _validate_python_block),
        **dict.fromkeys(_SQL_LANGS, _validate_sql_block),
        **dict.fromkeys(_C_LIKE_LANGS, _validate_c_like_block),
        "json": _validate_json_block,
    }
)


def validate_code_syntax(
    code: str,
    lang: str = "python",
    *,
    allow_fragment: bool = True,
) -> tuple[bool, str]:
    """대상 언어(`python`/`cpp`/`c`/`java`/`ts`/`sql`/`json`)에 맞는 구문 검증기를 디스패치한다."""
    norm_lang = normalize_nfc(lang).strip().lower()
    validator = _LANG_VALIDATORS.get(norm_lang)
    if validator is None:
        return (True, f"skip:{norm_lang or 'text'}") if code.strip() else (False, "빈 코드 블록")
    return validator(code, allow_fragment=allow_fragment)


def _check_r1_r2_gold(ctx: _PageContext) -> None:
    if ctx.opts.gold_text.strip():
        anchors = select_stratified_anchors(extract_anchors(ctx.opts.gold_text), max_count=30)
        if anchors:
            hits = [norm_compact(a) in ctx.cand_compact for a in anchors]
            ctx.metrics["gold_anchor_recall"] = round(sum(hits) / len(hits), 4)
            allowed = max(1, int(len(anchors) * (1.0 - ctx.opts.pass_threshold))) if len(anchors) >= 5 else 0
            ctx.rules["R1_gold_text"] = sum(hits) >= len(anchors) - allowed
            ctx.tests.extend(UnitTest("R1_gold_text", f"gold_{i}", h, a) for i, (a, h) in enumerate(zip(anchors, hits, strict=True)))

    if ctx.opts.gold_codes and ctx.parts.code:
        sims: list[float] = []
        for idx, blk in enumerate(ctx.parts.code):
            c_blk = norm_compact(_strip_repl(blk))
            best = max((1.0 if c_blk in norm_compact(g) else similarity(c_blk, norm_compact(g)) for g in ctx.opts.gold_codes), default=0.0)
            if best >= 0.50:
                sims.append(best)
                ctx.tests.append(UnitTest("R2_gold_code", f"gold_code_{idx}", best >= ctx.opts.pass_threshold, f"sim={best:.3f}"))
        if sims:
            ctx.metrics["gold_code_sim"] = round(sum(sims) / len(sims), 4)
            ctx.rules["R2_gold_code"] = all(s >= ctx.opts.pass_threshold for s in sims)


def _anchor_matches(anchor: str, cand_compact: str, cand_words: Sequence[str]) -> bool:
    comp = norm_compact(anchor)
    if comp in cand_compact:
        return True
    if re.fullmatch(r"\d+(?:\.\d+)?", anchor.strip()):
        return False
    a_homo = _homoglyph_norm(comp.replace("_", "")).replace("i", "l")
    if len(a_homo) >= 4 and a_homo in _homoglyph_norm(cand_compact.replace("_", "")).replace("i", "l"):
        return True
    if len(comp) >= 3:
        ac = comp.replace("_", "")
        return any(
            abs(len(ac) - len(w.replace("_", ""))) <= 2
            and (edit_distance(ac, w.replace("_", "")) <= 1 or (len(ac) >= 5 and similarity(ac, w.replace("_", "")) >= 0.75))
            for w in cand_words
        )
    return False


def _check_r3_r4_r5_perception(ctx: _PageContext) -> None:
    anchors = extract_anchors(ctx.ocr_text)
    if ctx.cons_compact:
        cons = [a for a in anchors if norm_compact(a) in ctx.cons_compact]
        if len(cons) >= 5:
            anchors = cons
    if anchors:
        sampled = select_stratified_anchors(anchors, max_count=45)
        words = [norm_compact(t) for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}|[가-힣]{3,}", ctx.candidate)]
        hits = [_anchor_matches(a, ctx.cand_compact, words) for a in sampled]
        ctx.metrics["anchor_retention"] = round(sum(hits) / len(hits), 4)
        allowed = (max(1, int(len(sampled) * (0.05 if ctx.cons_compact else 0.18))) if len(sampled) >= 5 else 0)
        ctx.rules["R3_anchor_retention"] = sum(hits) >= len(sampled) - allowed
        ctx.tests.extend(UnitTest("R3_anchor_retention", f"anchor_{i}", h, a) for i, (a, h) in enumerate(zip(sampled, hits, strict=True)))

    positions = [ctx.cand_compact.find(norm_compact(a)) for a in select_stratified_anchors(anchors, 35) if len(norm_compact(a)) >= 4 and ctx.cand_compact.count(norm_compact(a)) == 1]
    if len(positions) >= 4:
        ro = compute_reading_order_metrics(positions)
        ctx.metrics.update({f"reading_order_{k}": v for k, v in ro.items()})
        ctx.metrics["reading_order"] = ro["nid"]
        thresh = 0.70 if len(re.findall(r"[①-⑳❶-❿]", ctx.candidate)) >= 3 else 0.85
        ok = ro["nid"] >= thresh
        ctx.rules["R4_reading_order"] = ok
        ctx.tests.append(UnitTest("R4_reading_order", "reading_order_monotonic", ok, f"nid={ro['nid']:.3f}"))

    no_wm = not bool(WATERMARK_RE.search(ctx.candidate))
    no_loop = not has_repetition_loop(ctx.candidate) and len(ctx.cand_compact) >= 10
    ctx.rules["R5_no_watermark_or_loop"] = no_wm and no_loop
    ctx.tests.append(UnitTest("R5_no_watermark_or_loop", "watermark_removed", no_wm))
    ctx.tests.append(UnitTest("R5_no_watermark_or_loop", "no_repetition_loop", no_loop))


def _has_unclosed_fence(candidate: str) -> bool:
    fences = re.findall(r"^[ \t>]*```", candidate, re.MULTILINE)
    if len(fences) >= 3 and (len(fences) % 2) == 1 and re.search(r"\n[ \t>]*```$", candidate.rstrip()):
        fences = fences[:-1]
    return (len(fences) % 2) != 0


def _check_r6_code(ctx: _PageContext, unclosed_fence: bool) -> None:
    all_blocks = [*((("python", c)) for c in ctx.parts.code), *ctx.parts.other_code]
    if all_blocks:
        all_ok = not unclosed_fence
        for idx, (lang, blk) in enumerate(all_blocks):
            ok, msg = validate_code_syntax(blk, lang, allow_fragment=True)
            passed = ok and not unclosed_fence
            all_ok = all_ok and passed
            ctx.tests.append(UnitTest("R6_code_syntax", f"code_block_{idx}", passed, msg))
        ctx.rules["R6_code_syntax"] = all_ok
        return

    explicit_py = sum(1 for ln in strip_code_line_numbers(ctx.ocr_text).splitlines() if _EXPLICIT_PY_OCR_LINE_RE.match(ln))
    if unclosed_fence or (ctx.opts.target_lang in _PYTHON_LANGS and explicit_py >= 2):
        ctx.rules["R6_code_syntax"] = False
        ctx.tests.append(UnitTest("R6_code_syntax", "missing_or_unclosed_code_fence", False, "코드 펜스 미닫힘 또는 코드 마크업 누락"))


def _check_single_table(idx: int, rows: list[list[str]], ctx: _PageContext) -> bool:
    cols = len(rows[0])
    rect = cols >= 2 and all(len(r) == cols for r in rows)
    non_blank = sum(1 for r in rows for c in r if c.strip()) >= len(rows)
    cell_tokens = [norm_compact(c) for r in rows for c in r if len(norm_compact(c)) >= 2]
    if ctx.ocr_compact and cell_tokens:
        grounded = sum(1 for tok in cell_tokens if tok in ctx.ocr_compact) / len(cell_tokens)
        ctx.metrics["table_ocr_grounding"] = round(grounded, 4)
    passed = rect and non_blank
    ctx.tests.append(UnitTest("R7_table_integrity", f"table_{idx}", passed, f"rows={len(rows)},cols={cols}"))
    return passed


def _check_r7_tables(ctx: _PageContext) -> None:
    if not ctx.parts.tables:
        return
    all_tbl = True
    for idx, rows in enumerate(ctx.parts.tables):
        all_tbl = all_tbl and _check_single_table(idx, rows, ctx)
    ctx.rules["R7_table_integrity"] = all_tbl


def _check_r8_formulas(ctx: _PageContext) -> None:
    prose = _INLINE_CODE_RE.sub("", _FENCE_RE.sub("", ctx.candidate))
    unclosed_math = (prose.count("$$") % 2) != 0
    if not ctx.parts.formulas and not unclosed_math:
        return
    all_math = not unclosed_math
    if unclosed_math:
        ctx.tests.append(UnitTest("R8_formula_integrity", "unclosed_math_block", False, "$$ 수식 블록 미닫힘"))
    for idx, fml in enumerate(ctx.parts.formulas):
        ok, diag = diagnose_formula_syntax(fml)
        passed = ok and not unclosed_math
        all_math = all_math and passed
        ctx.tests.append(UnitTest("R8_formula_integrity", f"formula_{idx}", passed, diag))
    ctx.rules["R8_formula_integrity"] = all_math


def _check_r9_figures(ctx: _PageContext, unclosed_fence: bool) -> None:
    if not ctx.parts.figures:
        return
    all_fig = not unclosed_fence
    for idx, fig in enumerate(ctx.parts.figures):
        ok, fig_type = figure_schema_ok(fig)
        passed = ok and not unclosed_fence
        all_fig = all_fig and passed
        if fig_type not in ctx.elements:
            ctx.elements.append(fig_type)
        ctx.tests.append(UnitTest("R9_figure_schema", f"figure_{idx}", passed, fig_type))
    ctx.rules["R9_figure_schema"] = all_fig


def _check_r7_r8_r9_elements(ctx: _PageContext, unclosed_fence: bool) -> None:
    _check_r7_tables(ctx)
    _check_r8_formulas(ctx)
    _check_r9_figures(ctx, unclosed_fence)


def _detect_elements(parts: ParsedPageParts) -> list[str]:
    elements = ["text"] if parts.text else []
    if parts.code or parts.other_code:
        elements.append("code")
    if parts.tables:
        elements.append("table")
    if parts.formulas:
        elements.append("formula")
    return elements


def auto_verify_page(
    candidate: str,
    ocr_text: str,
    *,
    options: PageVerifyOptions | None = None,
) -> AutoPageVerdict:
    """9대 규칙(또는 `perception_only=True` 시 R1~R5 지각 규칙만)으로 페이지 품질을 판정한다."""
    opts = options or PageVerifyOptions()
    parts = split_page_parts(candidate, default_lang=opts.target_lang)
    ctx = _PageContext(
        candidate=candidate,
        ocr_text=ocr_text,
        parts=parts,
        cand_compact=norm_compact(candidate),
        ocr_compact=norm_compact(ocr_text),
        cons_compact=norm_compact(opts.consensus_text) if opts.consensus_text.strip() else "",
        opts=opts,
        elements=_detect_elements(parts),
    )
    _check_r1_r2_gold(ctx)
    _check_r3_r4_r5_perception(ctx)
    if not opts.perception_only:
        unclosed = _has_unclosed_fence(candidate)
        _check_r6_code(ctx, unclosed)
        _check_r7_r8_r9_elements(ctx, unclosed)

    unit_total = len(ctx.tests)
    unit_passed = sum(t.passed for t in ctx.tests)
    return AutoPageVerdict(
        engine=opts.engine,
        page_passed=bool(ctx.rules) and all(ctx.rules.values()),
        unit_passed=unit_passed,
        unit_total=unit_total,
        unit_pass_rate=round(unit_passed / unit_total if unit_total else 0.0, 4),
        rules=ctx.rules,
        metrics=ctx.metrics,
        elements=ctx.elements,
        tests=ctx.tests,
    )


def validate_ir_items(
    items: Sequence[dict[str, object]],
    *,
    target_lang: str = "python",
) -> tuple[IRValidationIssue, ...]:
    """섹션 IR / 레거시 모듈 항목 목록의 필수 필드와 대상 언어 코드 구문을 검증한다."""
    issues: list[IRValidationIssue] = []
    for idx, item in enumerate(items):
        title = str(item.get("title") or "").strip() or f"Item #{idx}"
        for req_key in ("title", "concept"):
            val = item.get(req_key)
            if not isinstance(val, str) or not val.strip():
                issues.append(IRValidationIssue(idx, title, req_key, f"필수 문자열 필드 누락/비어 있음: {req_key}"))
        raw_code = item.get("target_code")
        if isinstance(raw_code, str) and raw_code.strip():
            engine = str(item.get("engine") or "").strip().lower()
            default_lang = (
                "js"
                if engine == "mongo"
                else ("bash" if raw_code.lstrip().startswith(("#!/bin/", "#!/usr/bin/env bash")) else target_lang)
            )
            item_lang = str(item.get("lang") or default_lang)
            ok, msg = validate_code_syntax(raw_code, item_lang, allow_fragment=False)
            if not ok:
                issues.append(IRValidationIssue(idx, title, "target_code", f"[{item_lang}] {msg}"))
    return tuple(issues)
