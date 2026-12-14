# ---
# title: section_ir
# description: 통합 섹션형 .txt IR 코덱 및 레거시 .py(ITEMS/ITEM/ENGINE/SCHEMA_FIXTURES/SECTIONS) 마이그레이션 엔진
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-12'
# ---
# [왜] 섹션형 .txt IR 파서·직렬화기에서 CRLF/CR 개행 호환성, 레거시 .py 모듈 로드 시
#   sys.modules 전역 누수 방지, 명확한 변수명 가독성을 보장한다.
#   참고: 『리팩터링 2판』 함수 분해, 『읽기 쉬운 코드』 명명, 『Code Complete 2』 리소스 해제,
#   『굳코드 배드코드』 Ch.2(안전한 기본값), RFC 2046 텍스트 개행 정규화,
#   NIST SP 800-218 SSDF PW.5/PW.7 (https://csrc.nist.gov/publications/detail/sp/800-218/final),
#   CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   CWE-94 (https://cwe.mitre.org/data/definitions/94.html).
# [동작] 입력: 섹션형 .txt IR 문자열 또는 레거시 .py 모듈 → 처리: CRLF/CR->LF 정규화·이스케이프 왕복 파싱,
#   임시 모듈 로드 후 finally sys.modules 정리 → 출력: 항목 딕셔너리 목록 또는 IRMigrationReport.
# [확인] pytest tests/pipeline/test_section_ir.py (CRLF/LF Metamorphic·sys.modules 무누수·Hypothesis 왕복).
# [한계] 레거시 .py 마이그레이션은 로컬 신뢰 데이터 모듈을 대상으로 하며 비신뢰 임의 코드 샌드박스는 제공하지 않는다.
"""통합 섹션형 `.txt` IR 파서·직렬화기 및 레거시 `.py` 데이터 모듈 마이그레이션 엔진 (`doctree migrate`)."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import Any, Final

from doctree.runtime_env.atomic_io import atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc

__all__ = [
    "NON_DATA_TXT_NAMES",
    "IRMigrationReport",
    "discover_data_files",
    "discover_ir_book_dirs",
    "format_items_txt",
    "load_book_items",
    "load_raw_items",
    "migrate_data_directory",
    "migrate_legacy_module",
    "parse_item_filename",
    "parse_items_txt",
]

NON_DATA_TXT_NAMES: Final[frozenset[str]] = frozenset(
    {"book.txt", "audit_report.txt", "README.txt", "NOTES.txt"}
)

_SCALAR_META_KEYS: Final[tuple[str, ...]] = (
    "section_dir",
    "section_title",
    "chapter_dir",
    "chapter_title",
    "chapter_num",
    "track_dir",
    "book_title",
    "num",
    "slug",
    "section_slug",
    "title",
    "page",
    "line",
    "original_lang",
    "lang",
    "engine",
    "part",
)

_TEXT_FIELD_TAGS: Final[tuple[tuple[str, str], ...]] = (
    ("concept", "CONCEPT"),
    ("problem", "PROBLEM"),
    ("target_code", "TARGET_CODE"),
    ("expected_output", "EXPECTED_OUTPUT"),
    ("test_code", "TEST_CODE"),
    ("original_code", "ORIGINAL_CODE"),
    ("r_code", "R_CODE"),
    ("schema_fixtures", "SCHEMA_FIXTURES"),
    ("section_dir", "SECTION_DIR"),
    ("section_title", "SECTION_TITLE"),
    ("chapter_dir", "CHAPTER_DIR"),
    ("chapter_title", "CHAPTER_TITLE"),
    ("chapter_num", "CHAPTER_NUM"),
    ("track_dir", "TRACK_DIR"),
    ("book_title", "BOOK_TITLE"),
    ("num", "NUM"),
    ("slug", "SLUG"),
    ("section_slug", "SECTION_SLUG"),
    ("title", "TITLE"),
    ("page", "PAGE"),
    ("line", "LINE"),
    ("original_lang", "ORIGINAL_LANG"),
    ("lang", "LANG"),
    ("engine", "ENGINE"),
    ("part", "PART"),
)

_LIST_FIELD_TAGS: Final[tuple[tuple[str, str, str], ...]] = (
    ("steps", "STEP", "STEPS_EMPTY"),
    ("pitfalls", "PITFALL", "PITFALLS_EMPTY"),
    ("source_files", "SOURCE_FILE", "SOURCE_FILES_EMPTY"),
    ("formulas", "FORMULA", "FORMULAS_EMPTY"),
    ("tables", "TABLE", "TABLES_EMPTY"),
    ("figures", "FIGURE", "FIGURES_EMPTY"),
)

_JSON_FIELD_TAGS: Final[tuple[tuple[str, str], ...]] = (
    ("refs", "REFS_JSON"),
    ("advice", "ADVICE_JSON"),
    ("cases", "CASES_JSON"),
    ("extra_files", "EXTRA_FILES_JSON"),
)

_TEXT_TAG_BY_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(dict(_TEXT_FIELD_TAGS))
_TAG_TO_TEXT_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {tag: key for key, tag in _TEXT_FIELD_TAGS}
)
_TAG_TO_LIST_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {item_tag: key for key, item_tag, _ in _LIST_FIELD_TAGS}
)
_EMPTY_TAG_TO_LIST_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {empty_tag: key for key, _, empty_tag in _LIST_FIELD_TAGS}
)
_TAG_TO_JSON_FIELD: Final[MappingProxyType[str, str]] = MappingProxyType(
    {tag: key for key, tag in _JSON_FIELD_TAGS}
)
_ALL_SECTION_TAGS: Final[frozenset[str]] = frozenset(
    set(_TAG_TO_TEXT_FIELD)
    | set(_TAG_TO_LIST_FIELD)
    | set(_EMPTY_TAG_TO_LIST_FIELD)
    | set(_TAG_TO_JSON_FIELD)
    | {"EXTRA_META_JSON", "NEXT_ITEM"}
)

_SECTION_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"^=== ([A-Z][A-Z0-9_]*) ===$")
_STUFFED_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"^(\\+)=== ([A-Z][A-Z0-9_]*) ===$")
_SCALAR_KV_RE: Final[re.Pattern[str]] = re.compile(r"^([a-z_]+): (.*)$")
_ITEM_FILENAME_RE: Final[re.Pattern[str]] = re.compile(r"^(.+)_(\d+)_(\d+)\.(?:txt|py)$")


@dataclass(frozen=True, slots=True)
class IRMigrationReport:
    """레거시 `.py` -> 섹션형 `.txt` IR 디렉터리 일괄 변환 결과."""

    source_dir: Path
    target_dir: Path
    converted_files: tuple[Path, ...]
    skipped_files: tuple[Path, ...]
    total_items: int


@dataclass(slots=True)
class _IRParseState:
    items: list[dict[str, Any]] = field(default_factory=list)
    current: dict[str, Any] = field(default_factory=dict)
    current_tag: str | None = None
    section_lines_buffer: list[str] = field(default_factory=list)


def parse_item_filename(filename: str) -> tuple[str, int, int] | None:
    """`<도서명>_<페이지>_<순번>.(txt|py)` 파일명에서 `(도서명, page, line)`을 추출한다."""
    match = _ITEM_FILENAME_RE.match(normalize_nfc(filename))
    if not match:
        return None
    return match.group(1), int(match.group(2)), int(match.group(3))


def _escape_ir_lines(text: str) -> list[str]:
    out: list[str] = []
    for line in text.split("\n"):
        header_match = _SECTION_HEADER_RE.match(line)
        stuffed_match = _STUFFED_HEADER_RE.match(line)
        is_reserved = (header_match and header_match.group(1) in _ALL_SECTION_TAGS) or (
            stuffed_match and stuffed_match.group(2) in _ALL_SECTION_TAGS
        )
        out.append("\\" + line if is_reserved else line)
    return out


def _unescape_ir_lines(lines: Sequence[str]) -> str:
    out: list[str] = []
    for line in lines:
        stuffed_match = _STUFFED_HEADER_RE.match(line)
        out.append(line[1:] if stuffed_match and stuffed_match.group(2) in _ALL_SECTION_TAGS else line)
    return "\n".join(out)


def _append_text_section(lines: list[str], tag: str, text: str) -> None:
    lines.append(f"=== {tag} ===")
    lines.extend(_escape_ir_lines(text))


def _collect_scalar_header(
    item: dict[str, Any],
    lines: list[str],
    extra_meta: dict[str, Any],
) -> None:
    fallback_text: list[tuple[str, str]] = []
    for key in _SCALAR_META_KEYS:
        if key not in item:
            continue
        field_value = item[key]
        if isinstance(field_value, str) and "\n" not in field_value and "\r" not in field_value and field_value == field_value.strip(" \t"):
            lines.append(f"{key}: {field_value}")
        elif isinstance(field_value, str):
            fallback_text.append((key, field_value))
        else:
            extra_meta[key] = field_value
    for key, text_value in fallback_text:
        _append_text_section(lines, _TEXT_TAG_BY_FIELD[key], text_value)


def _collect_text_sections(
    item: dict[str, Any],
    lines: list[str],
    extra_meta: dict[str, Any],
    handled: set[str],
) -> None:
    for key, tag in _TEXT_FIELD_TAGS:
        if key in handled:
            continue
        handled.add(key)
        if key not in item:
            continue
        field_value = item[key]
        if isinstance(field_value, str):
            _append_text_section(lines, tag, field_value)
        else:
            extra_meta[key] = field_value


def _collect_list_sections(
    item: dict[str, Any],
    lines: list[str],
    extra_meta: dict[str, Any],
    handled: set[str],
) -> None:
    for key, item_tag, empty_tag in _LIST_FIELD_TAGS:
        handled.add(key)
        if key not in item:
            continue
        field_value = item[key]
        if isinstance(field_value, (list, tuple)) and all(isinstance(el, str) for el in field_value):
            _emit_string_list(lines, item_tag, empty_tag, field_value)
        else:
            extra_meta[key] = field_value


def _emit_string_list(lines: list[str], item_tag: str, empty_tag: str, values: Sequence[str]) -> None:
    if not values:
        lines.append(f"=== {empty_tag} ===")
        return
    for element in values:
        _append_text_section(lines, item_tag, element)


def _format_single_item_txt(item: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    extra_meta: dict[str, Any] = {}
    _collect_scalar_header(item, lines, extra_meta)
    handled = set(_SCALAR_META_KEYS)
    _collect_text_sections(item, lines, extra_meta, handled)
    _collect_list_sections(item, lines, extra_meta, handled)

    for key, tag in _JSON_FIELD_TAGS:
        handled.add(key)
        if key in item:
            _append_text_section(lines, tag, json.dumps(item[key], ensure_ascii=False, indent=2))

    extra_meta.update({key: val for key, val in item.items() if key not in handled})

    if extra_meta:
        _append_text_section(lines, "EXTRA_META_JSON", json.dumps(extra_meta, ensure_ascii=False, indent=2))
    return lines


def format_items_txt(items: Sequence[dict[str, Any]], *, header_comment: str = "") -> str:
    """실습 항목 리스트를 섹션형 `.txt` IR 문자열로 직렬화한다."""
    out_lines: list[str] = []
    if header_comment:
        out_lines.extend(
            comment_line if comment_line.startswith("#") else f"# {comment_line}"
            for comment_line in header_comment.strip().splitlines()
        )
    for item_index, item in enumerate(items):
        if item_index > 0:
            out_lines.append("=== NEXT_ITEM ===")
        out_lines.extend(_format_single_item_txt(item))
    return "\n".join(out_lines) + "\n"


def _parse_json_section(tag: str, body: str, source_label: str) -> Any:
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise ClassificationError(f"{source_label}: {tag} JSON 파싱 실패: {exc}") from exc


def _assign_parsed_section(tag: str, body: str, current: dict[str, Any], source_label: str) -> None:
    if tag in _TAG_TO_TEXT_FIELD:
        current[_TAG_TO_TEXT_FIELD[tag]] = body
    elif tag in _TAG_TO_LIST_FIELD:
        key = _TAG_TO_LIST_FIELD[tag]
        bucket = current.setdefault(key, [])
        bucket.append(body)
    elif tag in _EMPTY_TAG_TO_LIST_FIELD:
        current[_EMPTY_TAG_TO_LIST_FIELD[tag]] = []
    elif tag in _TAG_TO_JSON_FIELD:
        current[_TAG_TO_JSON_FIELD[tag]] = _parse_json_section(tag, body, source_label)
    else:
        extra = _parse_json_section(tag, body, source_label)
        if isinstance(extra, dict):
            current.update(extra)


def _flush_ir_buffer(state: _IRParseState, source_label: str) -> None:
    if state.current_tag is None:
        return
    body = _unescape_ir_lines(state.section_lines_buffer)
    _assign_parsed_section(state.current_tag, body, state.current, source_label)
    state.current_tag = None
    state.section_lines_buffer.clear()


def _handle_header_line(raw_line: str, state: _IRParseState, source_label: str) -> None:
    if not raw_line.strip() or raw_line.lstrip().startswith("#"):
        return
    key_value_match = _SCALAR_KV_RE.match(raw_line)
    if key_value_match and key_value_match.group(1) in _SCALAR_META_KEYS:
        state.current[key_value_match.group(1)] = key_value_match.group(2)
        return
    raise ClassificationError(f"{source_label}: 인식할 수 없는 메타데이터 줄: {raw_line!r}")


def _process_ir_line(raw_line: str, state: _IRParseState, source_label: str) -> None:
    section_match = _SECTION_HEADER_RE.match(raw_line)
    if section_match and section_match.group(1) in _ALL_SECTION_TAGS:
        tag = section_match.group(1)
        _flush_ir_buffer(state, source_label)
        if tag == "NEXT_ITEM":
            state.items.append(state.current)
            state.current = {}
        else:
            state.current_tag = tag
        return

    if state.current_tag is not None:
        state.section_lines_buffer.append(raw_line)
    else:
        _handle_header_line(raw_line, state, source_label)


def parse_items_txt(raw_text: str, source_path: PathLike | None = None) -> list[dict[str, Any]]:
    """섹션형 `.txt` IR 텍스트(LF/CRLF/CR)를 파싱하여 딕셔너리 항목 리스트로 복원한다."""
    source_label = str(source_path or "<txt>")
    normalized_text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    state = _IRParseState()
    for raw_line in lines:
        _process_ir_line(raw_line, state, source_label)
    _flush_ir_buffer(state, source_label)
    if state.current:
        state.items.append(state.current)
    return state.items


def _assert_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ClassificationError(f"심볼릭 링크 {label} 경로는 허용되지 않습니다: {path}")


def _collect_by_stem(book_dir: Path, pattern: str, excluded: frozenset[str], target: dict[str, Path]) -> None:
    for path in sorted(book_dir.glob(pattern), key=lambda p: normalize_nfc(p.name)):
        if path.name.startswith(("_", ".")) or path.name in excluded:
            continue
        _assert_not_symlink(path, "데이터 파일")
        target[normalize_nfc(path.stem)] = path


def discover_data_files(book_dir: PathLike) -> list[Path]:
    """도서 디렉터리에서 데이터 파일(`*.txt` 우선, 동일 이름 `.py` 폴백)을 심링크 차단 후 파일명 순으로 반환한다."""
    root = Path(book_dir)
    _assert_not_symlink(root, "도서 디렉터리")
    if not root.is_dir():
        return []
    by_stem: dict[str, Path] = {}
    _collect_by_stem(root, "*.py", frozenset(), by_stem)
    _collect_by_stem(root, "*.txt", NON_DATA_TXT_NAMES, by_stem)
    return [by_stem[stem] for stem in sorted(by_stem)]


def discover_ir_book_dirs(target: PathLike) -> list[Path]:
    """`content_data/` 하위에서 섹션 IR(`.txt`/`.py`)을 포함한 도서 디렉터리 목록을 반환한다."""
    root = Path(target)
    _assert_not_symlink(root, "대상 디렉터리")
    content_data_dir = root / "content_data"
    _assert_not_symlink(content_data_dir, "content_data 디렉터리")
    base = content_data_dir if content_data_dir.is_dir() else root
    if not base.is_dir():
        return []
    if discover_data_files(base) and not (base / "index.json").is_file():
        return [base]
    return sorted(
        entry
        for entry in base.iterdir()
        if not entry.is_symlink()
        and not entry.name.lower().endswith(".bak")
        and entry.is_dir()
        and not (entry / "index.json").is_file()
        and discover_data_files(entry)
    )


def _extract_static_assignment(statement: ast.stmt, path: Path) -> tuple[str, ast.expr] | None:
    if (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    ):
        return None
    if isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name):
        return statement.targets[0].id, statement.value
    if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name) and statement.value is not None:
        return statement.target.id, statement.value
    raise ClassificationError(
        f"{path}: 정적 리터럴 데이터 외 Python 코드 실행은 차단됩니다 (allow_unsafe_py_exec=True 명시 필요)"
    )


def _load_static_python_namespace(path: Path) -> dict[str, Any]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, UnicodeError, SyntaxError) as exc:
        raise ClassificationError(f"{path}: 모듈 실행 실패: {exc}") from exc
    namespace: dict[str, Any] = {}
    for statement in tree.body:
        extracted = _extract_static_assignment(statement, path)
        if extracted is None:
            continue
        target_name, value_node = extracted
        try:
            namespace[target_name] = ast.literal_eval(value_node)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError) as exc:
            raise ClassificationError(
                f"{path}: 정적 리터럴 데이터 외 Python 표현식은 차단됩니다 ({target_name}): {exc}"
            ) from exc
    return namespace


def _ensure_parent_package(path: Path) -> tuple[str, bool]:
    parent = path.parent.resolve()
    if path.stem == "__init__" or not (parent / "__init__.py").is_file():
        return "", False
    pkg_digest = hashlib.sha1(str(parent).encode("utf-8")).hexdigest()[:12]
    pkg_name = f"_doctree_pkg_{pkg_digest}"
    if pkg_name in sys.modules:
        return pkg_name, False
    pkg = ModuleType(pkg_name)
    pkg.__dict__["__path__"] = [str(parent)]
    sys.modules[pkg_name] = pkg
    return pkg_name, True


def _cleanup_synthetic_package(pkg_name: str) -> None:
    prefix = f"{pkg_name}."
    for loaded_name in [name for name in sys.modules if name == pkg_name or name.startswith(prefix)]:
        sys.modules.pop(loaded_name, None)


def _load_python_module(path: Path) -> ModuleType:
    digest = hashlib.sha1(str(path.resolve()).encode("utf-8")).hexdigest()[:12]
    pkg_name, created_pkg = _ensure_parent_package(path)
    module_name = f"{pkg_name}.{path.stem}" if pkg_name else f"_doctree_data_{digest}"
    try:
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:
            raise ClassificationError(f"모듈을 로드할 수 없습니다: {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            raise ClassificationError(f"{path}: 모듈 실행 실패: {exc}") from exc
        return module
    finally:
        sys.modules.pop(module_name, None)
        if created_pkg:
            _cleanup_synthetic_package(pkg_name)


def _convert_legacy_sections(sections: Any, path: Path) -> list[dict[str, Any]]:
    if not isinstance(sections, list):
        raise ClassificationError(f"{path}: SECTIONS는 list여야 합니다.")
    items: list[dict[str, Any]] = []
    for entry in sections:
        if not isinstance(entry, tuple) or len(entry) < 6:
            raise ClassificationError(f"{path}: SECTIONS 튜플 형식이 올바르지 않습니다.")
        ch_num, ch_dir, sec_slug, sec_title, concept, target_code = entry[:6]
        test_code = entry[6] if len(entry) >= 7 else ""
        items.append(
            {
                "chapter_num": str(ch_num),
                "chapter_dir": str(ch_dir),
                "section_slug": str(sec_slug),
                "title": str(sec_title),
                "concept": str(concept),
                "target_code": str(target_code),
                "test_code": str(test_code),
            }
        )
    return items


def _extract_python_items(namespace: Mapping[str, Any], path: Path) -> list[Any]:
    items_list = namespace.get("ITEMS")
    if items_list is not None:
        if not isinstance(items_list, list):
            raise ClassificationError(f"{path}: ITEMS는 list여야 합니다 (현재: {type(items_list).__name__})")
        return list(items_list)

    single_item = namespace.get("ITEM")
    if single_item is not None:
        if not isinstance(single_item, dict):
            raise ClassificationError(f"{path}: ITEM은 dict여야 합니다 (현재: {type(single_item).__name__})")
        return [single_item]

    sections = namespace.get("SECTIONS")
    if sections is not None:
        return _convert_legacy_sections(sections, path)
    return []


def _enrich_module_metadata(item: dict[str, Any], namespace: Mapping[str, Any] | None, path: Path) -> None:
    if namespace is not None:
        for mod_attr, item_key in (("ENGINE", "engine"), ("SCHEMA_FIXTURES", "schema_fixtures"), ("PART", "part")):
            module_value = namespace.get(mod_attr)
            if module_value and item_key not in item:
                item[item_key] = module_value
    parsed_filename = parse_item_filename(path.name)
    if parsed_filename:
        _, page, line = parsed_filename
        item.setdefault("page", f"p.{page}")
        item.setdefault("line", str(line))


def load_raw_items(path: PathLike, *, allow_unsafe_py_exec: bool = False) -> list[dict[str, Any]]:
    """데이터 모듈(`.txt` IR 또는 레거시 `.py` 정적 리터럴)의 항목 목록을 반환한다 (동적 실행은 명시적 opt-in 필요)."""
    target = Path(path)
    _assert_not_symlink(target, "데이터 파일")
    if target.suffix.lower() == ".txt":
        raw_items: list[Any] = parse_items_txt(target.read_text(encoding="utf-8"), source_path=target)
        namespace: Mapping[str, Any] | None = None
    else:
        namespace = vars(_load_python_module(target)) if allow_unsafe_py_exec else _load_static_python_namespace(target)
        raw_items = _extract_python_items(namespace, target)

    normalized: list[dict[str, Any]] = []
    for raw in raw_items:
        if isinstance(raw, dict):
            item = dict(raw)
            _enrich_module_metadata(item, namespace, target)
            normalized.append(item)
    return normalized


def load_book_items(book_dir: PathLike, *, allow_unsafe_py_exec: bool = False) -> list[dict[str, Any]]:
    """도서 데이터 디렉터리 내 모든 `.txt`/`.py` 모듈 항목을 순서대로 합쳐 반환한다."""
    items: list[dict[str, Any]] = []
    for data_file in discover_data_files(book_dir):
        items.extend(load_raw_items(data_file, allow_unsafe_py_exec=allow_unsafe_py_exec))
    return items


def migrate_legacy_module(
    py_path: PathLike,
    output_txt: PathLike | None = None,
    *,
    header_comment: str = "",
    allow_unsafe_py_exec: bool = False,
) -> tuple[Path, int]:
    """단일 레거시 `.py` 데이터 모듈을 통합 섹션형 `.txt` IR 파일로 변환한다."""
    raw_src = Path(py_path)
    _assert_not_symlink(raw_src, "마이그레이션 소스 파일")
    src = raw_src.resolve()
    items = load_raw_items(src, allow_unsafe_py_exec=allow_unsafe_py_exec)
    dst = Path(output_txt).resolve() if output_txt is not None else src.with_suffix(".txt")
    comment = header_comment or f"migrated from {src.name}"
    atomic_write_text(dst, format_items_txt(items, header_comment=comment))
    return dst, len(items)


def migrate_data_directory(
    source_dir: PathLike,
    target_dir: PathLike | None = None,
    *,
    overwrite: bool = False,
    allow_unsafe_py_exec: bool = False,
) -> IRMigrationReport:
    """디렉터리 트리 아래 레거시 `*.py` 데이터 모듈을 섹션형 `.txt` IR로 일괄 변환한다."""
    raw_source = Path(source_dir)
    _assert_not_symlink(raw_source, "마이그레이션 소스 디렉터리")
    src_root = raw_source.resolve()
    if not src_root.is_dir():
        raise ClassificationError(f"마이그레이션 대상 디렉터리를 찾을 수 없습니다: {src_root}")
    dst_root = Path(target_dir).resolve() if target_dir is not None else src_root

    converted: list[Path] = []
    skipped: list[Path] = []
    total_items = 0
    for py_path in sorted(src_root.rglob("*.py"), key=lambda p: normalize_nfc(p.as_posix())):
        if py_path.name.startswith(("_", ".")):
            continue
        _assert_not_symlink(py_path, "마이그레이션 소스 파일")
        rel = py_path.relative_to(src_root)
        dst_txt = (dst_root / rel).with_suffix(".txt")
        if (dst_txt.exists() and not overwrite) or not load_raw_items(
            py_path, allow_unsafe_py_exec=allow_unsafe_py_exec
        ):
            skipped.append(py_path)
            continue
        _, count = migrate_legacy_module(py_path, dst_txt, allow_unsafe_py_exec=allow_unsafe_py_exec)
        converted.append(dst_txt)
        total_items += count

    return IRMigrationReport(
        source_dir=src_root,
        target_dir=dst_root,
        converted_files=tuple(converted),
        skipped_files=tuple(skipped),
        total_items=total_items,
    )
