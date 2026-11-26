# ---
# title: section_ir
# description: 통합 섹션형 .txt IR 코덱 및 레거시 .py(ITEMS/ITEM/ENGINE/SCHEMA_FIXTURES/SECTIONS) 마이그레이션 엔진
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-11-22'
# ---
"""통합 섹션형 `.txt` IR 파서·직렬화기 및 레거시 `.py` 데이터 모듈 마이그레이션 엔진 (`doctree migrate`)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import Any, Final

from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import PathLike, atomic_write_text, normalize_nfc

__all__ = [
    "NON_DATA_TXT_NAMES",
    "IRMigrationReport",
    "discover_data_files",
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
    buf: list[str] = field(default_factory=list)


def parse_item_filename(filename: str) -> tuple[str, int, int] | None:
    """`<도서명>_<페이지>_<순번>.(txt|py)` 파일명에서 `(도서명, page, line)`을 추출한다."""
    match = _ITEM_FILENAME_RE.match(normalize_nfc(filename))
    if not match:
        return None
    return match.group(1), int(match.group(2)), int(match.group(3))


def _escape_ir_lines(text: str) -> list[str]:
    out: list[str] = []
    for line in text.split("\n"):
        m_hdr = _SECTION_HEADER_RE.match(line)
        m_stuffed = _STUFFED_HEADER_RE.match(line)
        is_reserved = (m_hdr and m_hdr.group(1) in _ALL_SECTION_TAGS) or (
            m_stuffed and m_stuffed.group(2) in _ALL_SECTION_TAGS
        )
        out.append("\\" + line if is_reserved else line)
    return out


def _unescape_ir_lines(lines: Sequence[str]) -> str:
    out: list[str] = []
    for line in lines:
        m_stuffed = _STUFFED_HEADER_RE.match(line)
        out.append(line[1:] if m_stuffed and m_stuffed.group(2) in _ALL_SECTION_TAGS else line)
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
        val = item[key]
        if isinstance(val, str) and "\n" not in val and "\r" not in val and val == val.strip(" \t"):
            lines.append(f"{key}: {val}")
        elif isinstance(val, str):
            fallback_text.append((key, val))
        else:
            extra_meta[key] = val
    for key, val in fallback_text:
        _append_text_section(lines, _TEXT_TAG_BY_FIELD[key], val)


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
        val = item[key]
        if isinstance(val, str):
            _append_text_section(lines, tag, val)
        else:
            extra_meta[key] = val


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
        val = item[key]
        if isinstance(val, (list, tuple)) and all(isinstance(el, str) for el in val):
            _emit_string_list(lines, item_tag, empty_tag, val)
        else:
            extra_meta[key] = val


def _emit_string_list(lines: list[str], item_tag: str, empty_tag: str, val: Sequence[str]) -> None:
    if not val:
        lines.append(f"=== {empty_tag} ===")
        return
    for element in val:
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
    for idx, item in enumerate(items):
        if idx > 0:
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
    body = _unescape_ir_lines(state.buf)
    _assign_parsed_section(state.current_tag, body, state.current, source_label)
    state.current_tag = None
    state.buf.clear()


def _handle_header_line(raw_line: str, state: _IRParseState, source_label: str) -> None:
    if not raw_line.strip() or raw_line.lstrip().startswith("#"):
        return
    m_kv = _SCALAR_KV_RE.match(raw_line)
    if m_kv and m_kv.group(1) in _SCALAR_META_KEYS:
        state.current[m_kv.group(1)] = m_kv.group(2)
        return
    raise ClassificationError(f"{source_label}: 인식할 수 없는 메타데이터 줄: {raw_line!r}")


def _process_ir_line(raw_line: str, state: _IRParseState, source_label: str) -> None:
    m_sec = _SECTION_HEADER_RE.match(raw_line)
    if m_sec and m_sec.group(1) in _ALL_SECTION_TAGS:
        tag = m_sec.group(1)
        _flush_ir_buffer(state, source_label)
        if tag == "NEXT_ITEM":
            state.items.append(state.current)
            state.current = {}
        else:
            state.current_tag = tag
        return

    if state.current_tag is not None:
        state.buf.append(raw_line)
    else:
        _handle_header_line(raw_line, state, source_label)


def parse_items_txt(raw_text: str, source_path: PathLike | None = None) -> list[dict[str, Any]]:
    """섹션형 `.txt` IR 텍스트를 파싱하여 딕셔너리 항목 리스트로 복원한다."""
    source_label = str(source_path or "<txt>")
    lines = raw_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    state = _IRParseState()
    for raw_line in lines:
        _process_ir_line(raw_line, state, source_label)
    _flush_ir_buffer(state, source_label)
    if state.current:
        state.items.append(state.current)
    return state.items


def _collect_by_stem(book_dir: Path, pattern: str, excluded: frozenset[str], target: dict[str, Path]) -> None:
    for path in sorted(book_dir.glob(pattern), key=lambda p: normalize_nfc(p.name)):
        if path.name.startswith(("_", ".")) or path.name in excluded:
            continue
        target[normalize_nfc(path.stem)] = path


def discover_data_files(book_dir: PathLike) -> list[Path]:
    """도서 디렉터리에서 데이터 파일(`*.txt` 우선, 동일 이름 `.py` 폴백)을 파일명 순으로 반환한다."""
    root = Path(book_dir)
    if not root.is_dir():
        return []
    by_stem: dict[str, Path] = {}
    _collect_by_stem(root, "*.py", frozenset(), by_stem)
    _collect_by_stem(root, "*.txt", NON_DATA_TXT_NAMES, by_stem)
    return [by_stem[stem] for stem in sorted(by_stem)]


def _ensure_parent_package(path: Path) -> str:
    parent = path.parent.resolve()
    if path.stem == "__init__" or not (parent / "__init__.py").is_file():
        return ""
    pkg_digest = hashlib.sha1(str(parent).encode("utf-8")).hexdigest()[:12]
    pkg_name = f"_doctree_pkg_{pkg_digest}"
    if pkg_name not in sys.modules:
        pkg = ModuleType(pkg_name)
        pkg.__dict__["__path__"] = [str(parent)]
        sys.modules[pkg_name] = pkg
    return pkg_name


def _load_python_module(path: Path) -> ModuleType:
    digest = hashlib.sha1(str(path.resolve()).encode("utf-8")).hexdigest()[:12]
    pkg_name = _ensure_parent_package(path)
    module_name = f"{pkg_name}.{path.stem}" if pkg_name else f"_doctree_data_{digest}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ClassificationError(f"모듈을 로드할 수 없습니다: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        sys.modules.pop(module_name, None)
        raise ClassificationError(f"{path}: 모듈 실행 실패: {exc}") from exc
    return module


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


def _extract_python_items(module: ModuleType, path: Path) -> list[Any]:
    items_list = getattr(module, "ITEMS", None)
    if items_list is not None:
        if not isinstance(items_list, list):
            raise ClassificationError(f"{path}: ITEMS는 list여야 합니다 (현재: {type(items_list).__name__})")
        return list(items_list)

    single_item = getattr(module, "ITEM", None)
    if single_item is not None:
        if not isinstance(single_item, dict):
            raise ClassificationError(f"{path}: ITEM은 dict여야 합니다 (현재: {type(single_item).__name__})")
        return [single_item]

    sections = getattr(module, "SECTIONS", None)
    if sections is not None:
        return _convert_legacy_sections(sections, path)
    return []


def _enrich_module_metadata(item: dict[str, Any], module: ModuleType | None, path: Path) -> None:
    if module is not None:
        for mod_attr, item_key in (("ENGINE", "engine"), ("SCHEMA_FIXTURES", "schema_fixtures"), ("PART", "part")):
            mod_val = getattr(module, mod_attr, None)
            if mod_val and item_key not in item:
                item[item_key] = mod_val
    parsed_fn = parse_item_filename(path.name)
    if parsed_fn:
        _, page, line = parsed_fn
        item.setdefault("page", f"p.{page}")
        item.setdefault("line", str(line))


def load_raw_items(path: PathLike) -> list[dict[str, Any]]:
    """데이터 모듈(`.txt` IR 또는 레거시 `.py` `ITEMS`/`ITEM`/`SECTIONS`)의 항목 목록을 반환한다."""
    target = Path(path)
    if target.suffix.lower() == ".txt":
        raw_items: list[Any] = parse_items_txt(target.read_text(encoding="utf-8"), source_path=target)
        module = None
    else:
        module = _load_python_module(target)
        raw_items = _extract_python_items(module, target)

    normalized: list[dict[str, Any]] = []
    for raw in raw_items:
        if isinstance(raw, dict):
            item = dict(raw)
            _enrich_module_metadata(item, module, target)
            normalized.append(item)
    return normalized


def load_book_items(book_dir: PathLike) -> list[dict[str, Any]]:
    """도서 데이터 디렉터리 내 모든 `.txt`/`.py` 모듈 항목을 순서대로 합쳐 반환한다."""
    items: list[dict[str, Any]] = []
    for data_file in discover_data_files(book_dir):
        items.extend(load_raw_items(data_file))
    return items


def migrate_legacy_module(
    py_path: PathLike,
    output_txt: PathLike | None = None,
    *,
    header_comment: str = "",
) -> tuple[Path, int]:
    """단일 레거시 `.py` 데이터 모듈을 통합 섹션형 `.txt` IR 파일로 변환한다."""
    src = Path(py_path).resolve()
    items = load_raw_items(src)
    dst = Path(output_txt).resolve() if output_txt is not None else src.with_suffix(".txt")
    comment = header_comment or f"migrated from {src.name}"
    atomic_write_text(dst, format_items_txt(items, header_comment=comment))
    return dst, len(items)


def migrate_data_directory(
    source_dir: PathLike,
    target_dir: PathLike | None = None,
    *,
    overwrite: bool = False,
) -> IRMigrationReport:
    """디렉터리 트리 아래 레거시 `*.py` 데이터 모듈을 섹션형 `.txt` IR로 일괄 변환한다."""
    src_root = Path(source_dir).resolve()
    if not src_root.is_dir():
        raise ClassificationError(f"마이그레이션 대상 디렉터리를 찾을 수 없습니다: {src_root}")
    dst_root = Path(target_dir).resolve() if target_dir is not None else src_root

    converted: list[Path] = []
    skipped: list[Path] = []
    total_items = 0
    for py_path in sorted(src_root.rglob("*.py"), key=lambda p: normalize_nfc(p.as_posix())):
        if py_path.name.startswith(("_", ".")):
            continue
        rel = py_path.relative_to(src_root)
        dst_txt = (dst_root / rel).with_suffix(".txt")
        if (dst_txt.exists() and not overwrite) or not load_raw_items(py_path):
            skipped.append(py_path)
            continue
        _, count = migrate_legacy_module(py_path, dst_txt)
        converted.append(dst_txt)
        total_items += count

    return IRMigrationReport(
        source_dir=src_root,
        target_dir=dst_root,
        converted_files=tuple(converted),
        skipped_files=tuple(skipped),
        total_items=total_items,
    )
