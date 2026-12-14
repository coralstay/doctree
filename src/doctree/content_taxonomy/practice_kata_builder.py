# ---
# title: practice_kata_builder
# description: content_data 중간 결과물에서 실습·테스트 프레임워크(practice/)를 생성한다
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] content_data IR 또는 index.json에서 언어별 실습 과제(practice/) 패키지를 일관되게 생성하고,
#   심볼릭 링크 탈출 읽기·쓰기(CWE-22/CWE-59), 개행·템플릿 코드 인젝션(CWE-94), 항목별 언어(item_lang) PITFALLS.md 불일치를 차단한다.
#   참고: 『굳코드 배드코드』 Ch.3-4, 『리팩터링 2판』 함수 분해, 『읽기 쉬운 코드』 축약 변수 제거,
#   『Code Complete 2』 불변 컨텍스트 객체, OWASP ASVS v5.0 V5.3.2,
#   MITRE CWE-22/CWE-59/CWE-94 (https://cwe.mitre.org/data/definitions/94.html).
# [동작] 입력: content_data 디렉터리 또는 IR 항목 목록 → 처리: 안전한 마크다운 읽기,
#   장·절 그룹화, DOT SVG 렌더링, 읽기전용 README/PITFALLS/.skeleton 생성 → 출력: PracticeBuildResult.
# [확인] pytest tests/content_taxonomy/test_practice_kata_builder.py (심링크 탈출 차단·항목 언어 반영·백필/검증).
# [한계] Graphviz dot 바이너리가 미설치된 환경에서는 SVG 대신 플레이스홀더 SVG 폴백에 의존한다.
"""중간 결과물(content_data/<도서명>/*page.txt)을 장·절·주제별로 묶어 실습·테스트 프레임워크(practice/)를 생성하는 빌더 (Step 4: doctree practice)."""
from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from doctree.runtime_env.atomic_io import atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.dot_renderer import render_dot_to_svg, sanitize_dot_label
from doctree.runtime_env.pdf_primitives import DEFAULT_TOC_CHAPTER, build_default_toc_entry
from doctree.runtime_env.track_manifest import load_track_manifest
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc

__all__ = [
    "SUPPORTED_LANG_MAP",
    "PracticeBuildResult",
    "backfill_practice_pitfalls",
    "build_practice_katas",
    "build_practice_katas_from_items",
    "resolve_language_extension",
    "verify_practice_katas",
]

SUPPORTED_LANG_MAP: Final[Mapping[str, str]] = MappingProxyType(
    {
        "py": "py",
        "python": "py",
        "cpp": "cpp",
        "c++": "cpp",
        "c": "cpp",
        "java": "java",
        "sql": "sql",
        "ts": "ts",
        "typescript": "ts",
    }
)

_DOT_BLOCK_RE = re.compile(r"```dot\n(.*?)```", re.DOTALL)
_CODE_BLOCK_RE = re.compile(r"```(python|py|cpp|c\+\+|c|java|sql)\n(.*?)```", re.DOTALL)
_UNSAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9가-힣\-]+")
_NUMBERED_SLUG_RE = re.compile(r"^[0-9]{2,}_[A-Za-z0-9가-힣]")
_DOT_ID_UNSAFE_RE = re.compile(r"[^A-Za-z0-9_]+")
_PITFALL_LINE_RE = re.compile(r"^(?:[-*]\s+)?(?:PITFALL|CAVEAT):\s*(.+)$", re.IGNORECASE)


def _slugify(text: str, index: int) -> str:
    cleaned = _UNSAFE_SLUG_RE.sub("_", normalize_nfc(text).strip()).strip("_-")
    if not cleaned:
        cleaned = f"section_{index:02d}"
    if _NUMBERED_SLUG_RE.match(cleaned):
        return cleaned
    return f"{index:02d}_{cleaned}"


@dataclass(frozen=True, slots=True)
class PracticeBuildResult:
    """콘텐츠 1건의 practice/ 실습 프레임워크 생성 결과."""

    content_name: str
    practice_content_dir: Path
    lang_ext: str
    chapters_count: int
    kata_dirs: tuple[Path, ...]

    @property
    def katas_count(self) -> int:
        """생성된 실습(Kata) 과제 디렉터리 개수 (kata_dirs 단일 진실 원천에서 파생)."""
        return len(self.kata_dirs)


_PATH_KEYWORD_LANG_RULES: Final[tuple[tuple[str, str], ...]] = (
    ("cpp", "cpp"),
    ("java", "java"),
    ("databases", "sql"),
    ("sql", "sql"),
)


def _resolve_track_manifest_lang(content_data_dir: Path) -> str | None:
    resolved = content_data_dir.resolve()
    for ancestor in (resolved, *resolved.parents):
        manifest = load_track_manifest(ancestor)
        if manifest is not None and manifest.target_lang in SUPPORTED_LANG_MAP:
            return SUPPORTED_LANG_MAP[manifest.target_lang]
    return None


def resolve_language_extension(
    content_data_dir: Path,
    explicit_lang: str | None = None,
) -> str:
    """명시적 언어 옵션, `.doctree-track.yaml` 또는 경로명에서 실습 확장자(`py`/`cpp`/`java`/`sql`/`ts`)를 결정한다."""
    if explicit_lang is not None:
        key = explicit_lang.strip().lower()
        if key not in SUPPORTED_LANG_MAP:
            raise ClassificationError(
                f"지원하지 않는 실습 언어입니다: {explicit_lang!r} (지원: py, cpp, java, sql, ts)"
            )
        return SUPPORTED_LANG_MAP[key]

    track_lang = _resolve_track_manifest_lang(content_data_dir)
    if track_lang is not None:
        return track_lang

    parts_lower = "/".join(part.lower() for part in content_data_dir.parts)
    for keyword, ext in _PATH_KEYWORD_LANG_RULES:
        if keyword in parts_lower:
            return ext
    return "py"


_DEFAULT_REF_CODE_BY_LANG: Final[Mapping[str, str]] = MappingProxyType(
    {
        "cpp": (
            "#include <iostream>\n\n"
            "int solve_kata() {\n"
            "    return 42;\n"
            "}\n\n"
            "int main() {\n"
            "    std::cout << solve_kata() << std::endl;\n"
            "    return 0;\n"
            "}"
        ),
        "java": (
            "public class Main {\n"
            "    public static int solveKata() {\n"
            "        return 42;\n"
            "    }\n"
            "    public static void main(String[] args) {\n"
            "        System.out.println(solveKata());\n"
            "    }\n"
            "}"
        ),
        "sql": "SELECT 42 AS kata_result;",
        "ts": "export function solveKata(): number {\n  return 42;\n}\n",
        "py": (
            "def solve_kata() -> int:\n"
            "    return 42\n\n\n"
            'if __name__ == "__main__":\n'
            "    print(solve_kata())"
        ),
    }
)

_COMMENT_PREFIX_BY_LANG: Final[Mapping[str, str]] = MappingProxyType(
    {
        "cpp": "//",
        "java": "//",
        "sql": "--",
        "ts": "//",
        "py": "#",
    }
)

_TEST_TEMPLATE_BY_LANG: Final[Mapping[str, str]] = MappingProxyType(
    {
        "cpp": (
            "// Unit test: {header}\n"
            "#include <cassert>\n"
            "#include <iostream>\n\n"
            "int main() {\n"
            '    std::cout << "PASS: {section_slug_lit}" << std::endl;\n'
            "    return 0;\n"
            "}\n"
        ),
        "java": (
            "// Unit test: {header}\n"
            "public class Test {\n"
            "    public static void main(String[] args) {\n"
            '        System.out.println("PASS: {section_slug_lit}");\n'
            "    }\n"
            "}\n"
        ),
        "sql": "-- Unit test: {header}\nEXPLAIN {ref_code}\n",
        "ts": '// Unit test: {header}\nconsole.log("PASS: {section_slug_lit}");\n',
        "py": (
            "# Unit test: {header}\n"
            "import pathlib\n\n"
            'if __name__ == "__main__":\n'
            '    main_file = pathlib.Path(__file__).with_name("main.py")\n'
            "    assert main_file.is_file()\n"
            '    print("PASS: {section_slug_lit}")\n'
        ),
    }
)

_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f\u0085\u2028\u2029]+")
_KATA_TEMPLATE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\{(?:header|section_slug_lit|ref_code)\}")


def _sanitize_single_line_meta(raw_text: str) -> str:
    cleaned = _CONTROL_CHARS_RE.sub(" ", normalize_nfc(raw_text))
    return " ".join(cleaned.split())


def _escape_double_quoted_literal(single_line_text: str) -> str:
    return single_line_text.replace("\\", "\\\\").replace('"', '\\"')


def _default_main_and_test_templates(
    content_name: str,
    chapter_dir: str,
    section_slug: str,
    pages_label: str,
    target_code: str,
    lang_ext: str,
) -> tuple[str, str, str]:
    """언어별(py/cpp/java/sql/ts) 목표 코드, 스켈레톤 main.<ext>, 단위 테스트 test.<ext>를 반환한다."""
    safe_content = _sanitize_single_line_meta(content_name)
    safe_chapter = _sanitize_single_line_meta(chapter_dir)
    safe_section = _sanitize_single_line_meta(section_slug)
    safe_pages = _sanitize_single_line_meta(pages_label)
    header = f"content={safe_content} | chapter={safe_chapter} | section={safe_section} | pages={safe_pages}"
    comment = _COMMENT_PREFIX_BY_LANG[lang_ext]
    ref_code = target_code or _DEFAULT_REF_CODE_BY_LANG[lang_ext]
    main_code = f"{comment} @snippet {safe_section}\n{comment} {header}\n{ref_code}\n"
    replacements = {
        "{header}": header,
        "{section_slug_lit}": _escape_double_quoted_literal(safe_section),
        "{ref_code}": ref_code,
    }
    test_code = _KATA_TEMPLATE_TOKEN_RE.sub(
        lambda match: replacements[match.group(0)],
        _TEST_TEMPLATE_BY_LANG[lang_ext],
    )
    return ref_code, main_code, test_code


def _parse_page_number(raw_page: Any, default: int = 1) -> int:
    """페이지 번호 필드를 1 이상의 정수로 안전하게 파싱한다."""
    if type(raw_page) is int and raw_page >= 1:
        return raw_page
    if isinstance(raw_page, str) and (stripped := raw_page.strip().lstrip("pP.")).isascii() and stripped.isdigit():
        return max(1, int(stripped))
    return default


def _is_dict_list(value: Any, *, nonempty: bool = False) -> bool:
    if not isinstance(value, list):
        return False
    if nonempty and not value:
        return False
    return all(isinstance(entry, dict) for entry in value)


def _load_content_index(content_dir: Path) -> dict[str, Any]:  # ---- 1
    index_path = content_dir / "index.json"
    if not content_dir.is_dir() or not index_path.is_file():
        raise ClassificationError(
            f"유효한 content_data 도서 디렉터리(index.json 포함)가 아닙니다: {content_dir}"
        )
    try:
        index_data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ClassificationError(f"{index_path}: index.json을 읽을 수 없습니다: {exc}") from exc

    if not isinstance(index_data, dict) or not _is_dict_list(index_data.get("pages"), nonempty=True):
        raise ClassificationError(f"{index_path}: 유효한 pages 목록이 없습니다.")
    raw_toc = index_data.get("toc")
    if raw_toc is not None and not _is_dict_list(raw_toc):
        raise ClassificationError(f"{index_path}: toc 필드는 객체 목록이어야 합니다.")
    return index_data


def _assert_no_symlink_chain(resolved_root: Path, target_path: Path) -> None:
    current = resolved_root
    for part in target_path.relative_to(resolved_root).parts:
        current = current / part
        if current.is_symlink():
            raise ClassificationError(f"심볼릭 링크 출력 경로는 허용되지 않습니다: {current}")


def _resolve_practice_dir(content_data_dir: Path, content_name: str, practice_root: PathLike | None) -> Path:
    content_data_root = next((p for p in content_data_dir.parents if p.name == "content_data"), None)
    rel_subpath = (
        Path(*(normalize_nfc(part) for part in content_data_dir.relative_to(content_data_root).parts))
        if content_data_root is not None
        else Path(content_name)
    )
    if practice_root is not None:
        practice_base = Path(practice_root)
    else:
        base_parent = content_data_root.parent if content_data_root is not None else content_data_dir.parent
        practice_base = base_parent / "practice"
    if practice_base.is_symlink():
        raise ClassificationError(f"심볼릭 링크 practice/ 디렉터리는 허용되지 않습니다: {practice_base}")
    resolved_base = practice_base.resolve()
    practice_dir = resolved_base / rel_subpath
    _assert_no_symlink_chain(resolved_base, practice_dir)
    return practice_dir


def _resolve_toc_entries(index_data: dict[str, Any], content_name: str) -> list[dict[str, Any]]:
    raw_toc = index_data.get("toc")
    if isinstance(raw_toc, list) and raw_toc:
        return raw_toc
    return [
        build_default_toc_entry(
            content_name,
            _parse_page_number(p.get("page"), default=idx + 1),
            default_section_suffix="페이지_실습",
            md_file=p.get("md_file"),
        )
        for idx, p in enumerate(index_data["pages"])
    ]


def _group_toc_by_chapter_and_section(
    index_data: dict[str, Any],
    content_name: str,
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    toc_entries = _resolve_toc_entries(index_data, content_name)
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    chapter_order: dict[str, int] = {}
    section_order: dict[tuple[str, str], int] = {}
    chapter_sec_counts: dict[str, int] = {}

    for entry in toc_entries:
        page_num = _parse_page_number(entry.get("page"), default=1)
        raw_ch = normalize_nfc(str(entry.get("chapter") or "")).strip() or DEFAULT_TOC_CHAPTER
        raw_sec = (
            normalize_nfc(str(entry.get("section") or "")).strip()
            or f"{page_num:02d}_페이지_실습"
        )
        if raw_ch not in chapter_order:
            chapter_order[raw_ch] = len(chapter_order) + 1
        chapter_slug = _slugify(raw_ch, chapter_order[raw_ch])

        sec_key = (chapter_slug, raw_sec)
        if sec_key not in section_order:
            chapter_sec_counts[chapter_slug] = chapter_sec_counts.get(chapter_slug, 0) + 1
            section_order[sec_key] = chapter_sec_counts[chapter_slug]
        section_slug = _slugify(raw_sec, section_order[sec_key])

        grouped.setdefault((chapter_slug, section_slug), []).append(entry)
    return grouped


def _read_confined_text(content_data_dir: Path, candidate: Path) -> str | None:
    if not candidate.is_file():
        return None
    if not candidate.resolve().is_relative_to(content_data_dir.resolve()):
        return None
    return candidate.read_text(encoding="utf-8")


def _read_safe_markdown_file(content_data_dir: Path, md_name: str) -> str | None:  # ---- 2
    """content_data_dir 내부의 안전한 중간 결과물(.txt 우선, 레거시 .md 호환)이면 본문을 반환하고, 경로·심링크 탈출 시 None을 반환한다."""
    norm_md = normalize_nfc(md_name)
    safe_name = Path(norm_md).name if norm_md.isprintable() and "\\" not in norm_md else ""
    if not safe_name or safe_name != norm_md or safe_name in (".", ".."):
        return None
    md_path = content_data_dir / safe_name
    text = _read_confined_text(content_data_dir, md_path)
    if text is not None:
        return text
    # index.json과 실제 파일 확장자(.txt <-> .md) 간 과도기 호환 폴백
    alt_suffix = ".md" if md_path.suffix == ".txt" else ".txt"
    return _read_confined_text(content_data_dir, md_path.with_suffix(alt_suffix))


def _extract_markdown_highlights(
    content_data_dir: Path,
    md_files: tuple[str, ...],
) -> tuple[list[str], str, str]:
    body_snippets: list[str] = []
    extracted_dot = ""
    extracted_code = ""

    for md_name in md_files:
        md_text = _read_safe_markdown_file(content_data_dir, md_name)
        if md_text is None:
            continue
        if not extracted_dot and (dot_m := _DOT_BLOCK_RE.search(md_text)):
            extracted_dot = dot_m.group(1).strip()
        if not extracted_code and (code_m := _CODE_BLOCK_RE.search(md_text)):
            extracted_code = code_m.group(2).strip()
        body_snippets.extend(
            s
            for line in md_text.splitlines()
            if (s := line.strip()) and not s.startswith(("#", "!", "<!--", "```", ">"))
        )
    return body_snippets, extracted_dot, extracted_code


def _split_concepts_and_pitfalls(body_snippets: Sequence[str]) -> tuple[list[str], list[str]]:
    """본문 스니펫 목록을 일반 핵심 개념 문장과 PITFALL:/CAVEAT: 주의사항 항목으로 분리한다."""
    concepts: list[str] = []
    pitfalls: list[str] = []
    for line in body_snippets:
        if match := _PITFALL_LINE_RE.match(line):
            pitfalls.append(match.group(1).strip())
        else:
            concepts.append(line)
    return concepts, pitfalls


@dataclass(frozen=True, slots=True)
class _KataBuildContext:
    """단일 도서 콘텐츠의 실습(Kata) 패키지 생성을 위한 읽기 전용 빌드 컨텍스트."""

    content_dir: Path
    practice_content_dir: Path
    content_name: str
    lang_ext: str
    overwrite: bool
    dot_bin: str


def _build_kata_dot_code(
    content_name: str,
    chapter_slug: str,
    section_slug: str,
    pages: tuple[int, ...],
    extracted_dot: str,
) -> str:
    graph_id = f"Kata_{_DOT_ID_UNSAFE_RE.sub('_', section_slug).strip('_') or 'Section'}"
    safe_content_name = sanitize_dot_label(content_name)
    safe_chapter_slug = sanitize_dot_label(chapter_slug)
    safe_section_slug = sanitize_dot_label(section_slug)
    return extracted_dot or (
        f"digraph {graph_id} {{\n"
        f'    rankdir=LR;\n'
        f'    node [shape=record, fontname="Menlo", fontsize=11];\n'
        f'    concept [label="{{{safe_content_name} | {safe_chapter_slug}}}"];\n'
        f'    kata [label="{{{safe_section_slug} | Pages {pages[0]}..{pages[-1]}}}"];\n'
        f"    concept -> kata;\n"
        f"}}"
    )


def _build_pitfalls_markdown(
    build_context: _KataBuildContext,
    chapter_slug: str,
    section_slug: str,
    pages_label: str,
    pitfall_notes: Sequence[str],
) -> str:
    """실습 과제의 실패 조건·오답 패턴·성능/환경 유의사항·디버깅 체크리스트를 담은 PITFALLS.md를 생성한다."""
    failure_items = (
        "\n".join(f"- {note}" for note in pitfall_notes)
        if pitfall_notes
        else (
            "- 빈 입력(Empty Input), 경계값(0, 음수, 최댓값), NULL/None 참조가 주어질 때의 예외 및 반환값을 확인하세요.\n"
            "- 전제 조건(Precondition)이나 불변식(Invariant)이 깨지는 입력에서 조기 실패(Fail-Fast)하는지 점검하세요."
        )
    )
    return (
        f"# ⚠️ {build_context.content_name} — {chapter_slug} / {section_slug} Pitfalls ({pages_label})\n\n"
        f"## 1. 언제 제대로 동작하지 않는가 (Failure Modes & Edge Cases)\n\n"
        f"{failure_items}\n\n"
        f"## 2. 자주 하는 실수 (Common Mistakes & Anti-Patterns)\n\n"
        f"- 원문({pages_label})의 핵심 제약 조건을 생략하고 해피 패스(Happy Path)만 구현하는 실수를 피하세요.\n"
        f"- 타입 변환, 오프셋 계산(Off-by-one), 리소스 해제 누락 여부를 함께 확인하세요.\n\n"
        f"## 3. 성능·메모리·환경 유의사항 (Performance & Environment Caveats)\n\n"
        f"- 대상 언어(`.{build_context.lang_ext}`) 컴파일러/런타임 버전 및 운영체제·커널 환경에 따른 동작 차이를 점검하세요.\n"
        f"- 불필요한 복사, 대용량 입력 시 시간·공간 복잡도 급증 구간이 없는지 확인하세요.\n\n"
        f"## 4. 디버깅 체크리스트 (Verification Checklist)\n\n"
        f"- [ ] `main.{build_context.lang_ext}` 실행 결과가 `README.md`의 목표 출력과 정확히 일치하는가?\n"
        f"- [ ] `test.{build_context.lang_ext}` 단위 테스트에 경계값·예외 케이스를 추가해 통과했는가?\n"
        f"- [ ] 원문({pages_label})의 수식·다이어그램·코드 제약을 모두 반영했는가?\n"
    )


def _write_kata_files(
    build_context: _KataBuildContext,
    kata_dir: Path,
    texts: tuple[str, str],
    codes: tuple[str, str],
) -> Path:
    readme_text, pitfalls_text = texts
    main_code, test_code = codes
    for file_path, file_content, is_readonly in (
        (kata_dir / "README.md", readme_text, True),
        (kata_dir / "PITFALLS.md", pitfalls_text, True),
        (kata_dir / ".skeleton" / f"main.{build_context.lang_ext}", main_code, True),
        (kata_dir / ".skeleton" / f"test.{build_context.lang_ext}", test_code, True),
        (kata_dir / f"main.{build_context.lang_ext}", main_code, False),
        (kata_dir / f"test.{build_context.lang_ext}", test_code, False),
    ):
        _assert_no_symlink_chain(build_context.practice_content_dir, file_path)
        if build_context.overwrite or not file_path.is_file():
            atomic_write_text(file_path, file_content, readonly=is_readonly)
    return kata_dir


def _build_single_kata_package(  # ---- 3
    build_context: _KataBuildContext,
    chapter_slug: str,
    section_slug: str,
    entries: list[dict[str, Any]],
) -> Path:
    pages = tuple(_parse_page_number(e.get("page"), default=1) for e in entries)
    md_files = tuple(
        normalize_nfc(str(e.get("md_file") or "")).strip() or f"{build_context.content_name}-{p}page.txt"
        for e, p in zip(entries, pages, strict=True)
    )
    body_snippets, extracted_dot, extracted_code = _extract_markdown_highlights(
        build_context.content_dir, md_files
    )
    concept_lines, pitfall_notes = _split_concepts_and_pitfalls(body_snippets)

    concept_summary = (
        "\n".join(concept_lines[:6])
        if concept_lines
        else f"{build_context.content_name} {chapter_slug} {section_slug} 핵심 개념 요약"
    )
    dot_code = _build_kata_dot_code(build_context.content_name, chapter_slug, section_slug, pages, extracted_dot)

    kata_dir = build_context.practice_content_dir / chapter_slug / section_slug
    svg_filename = f"{section_slug}-diag1.svg"
    svg_path = kata_dir / "assets" / svg_filename
    _assert_no_symlink_chain(build_context.practice_content_dir, svg_path)
    render_dot_to_svg(dot_code, svg_path, dot_bin=build_context.dot_bin)

    pages_label = f"{pages[0]}p" if len(pages) == 1 else f"{pages[0]}p ~ {pages[-1]}p"
    ref_code, main_code, test_code = _default_main_and_test_templates(
        build_context.content_name, chapter_slug, section_slug, pages_label, extracted_code, build_context.lang_ext
    )

    page_links = "\n".join(
        f"- [{md_f}]({Path(os.path.relpath(build_context.content_dir / md_f, kata_dir)).as_posix()})"
        for md_f in md_files
    )
    readme_text = (
        f"# {build_context.content_name} — {chapter_slug} / {section_slug}\n\n"
        f"## 1. 원문 페이지 링크 ({pages_label})\n\n{page_links}\n\n"
        f"## 2. 핵심 개념 요약 및 DOT 다이어그램\n\n{concept_summary}\n\n"
        f"![DOT 다이어그램](assets/{svg_filename})\n\n```dot\n{dot_code}\n```\n\n"
        f"## 3. 따라 칠 목표 코드 및 예상 출력\n\n"
        f"```{build_context.lang_ext}\n{ref_code}\n```\n\n```text\nPASS: {section_slug}\n```\n"
    )
    pitfalls_text = _build_pitfalls_markdown(build_context, chapter_slug, section_slug, pages_label, pitfall_notes)
    return _write_kata_files(build_context, kata_dir, (readme_text, pitfalls_text), (main_code, test_code))


def _first_item_str(item: Mapping[str, Any], keys: tuple[str, ...], default: str) -> str:
    for key in keys:
        value = item.get(key)
        if value is not None:
            text = str(value).strip()
            if text:
                return text
    return default


def _extract_item_pitfalls(item: Mapping[str, Any]) -> list[str]:
    raw_pitfalls = item.get("pitfalls")
    if isinstance(raw_pitfalls, (list, tuple)):
        return [str(entry) for entry in raw_pitfalls]
    return []


def _build_kata_from_ir_item(
    build_context: _KataBuildContext,
    index: int,
    item: Mapping[str, Any],
) -> tuple[str, Path]:
    chapter_slug = _slugify(_first_item_str(item, ("section_dir", "chapter_dir"), DEFAULT_TOC_CHAPTER), 1)
    section_slug = _slugify(_first_item_str(item, ("section_slug", "slug", "title"), f"item_{index}"), index)
    page_num = _parse_page_number(item.get("page"), default=1)
    pages_label = f"{page_num}p"
    kata_dir = build_context.practice_content_dir / chapter_slug / section_slug

    dot_code = _build_kata_dot_code(build_context.content_name, chapter_slug, section_slug, (page_num,), "")
    svg_filename = f"{section_slug}-diag1.svg"
    svg_path = kata_dir / "assets" / svg_filename
    _assert_no_symlink_chain(build_context.practice_content_dir, svg_path)
    render_dot_to_svg(dot_code, svg_path, dot_bin=build_context.dot_bin)

    raw_lang = _first_item_str(item, ("lang",), "").lower()
    item_lang = SUPPORTED_LANG_MAP.get(raw_lang, build_context.lang_ext)
    item_context = _KataBuildContext(
        build_context.content_dir,
        build_context.practice_content_dir,
        build_context.content_name,
        item_lang,
        build_context.overwrite,
        build_context.dot_bin,
    )
    raw_target = _first_item_str(item, ("target_code",), "")
    ref_code, default_main, default_test = _default_main_and_test_templates(
        item_context.content_name, chapter_slug, section_slug, pages_label, raw_target, item_lang
    )
    custom_test = _first_item_str(item, ("test_code",), default_test)
    expected_out = _first_item_str(item, ("expected_output",), f"PASS: {section_slug}")
    concept_text = _first_item_str(item, ("concept",), f"{item_context.content_name} {section_slug} 핵심 개념")
    heading_title = _first_item_str(item, ("title",), section_slug)
    pitfalls = _extract_item_pitfalls(item)

    readme_text = (
        f"# {item_context.content_name} — {heading_title} ({pages_label})\n\n"
        f"## 1. 핵심 개념 및 원리\n\n{concept_text}\n\n"
        f"![DOT 다이어그램](assets/{svg_filename})\n\n"
        f"## 2. 따라 칠 목표 코드 및 예상 출력\n\n"
        f"```{item_lang}\n{ref_code}\n```\n\n```text\n{expected_out}\n```\n"
    )
    pitfalls_text = _build_pitfalls_markdown(item_context, chapter_slug, section_slug, pages_label, pitfalls)
    return chapter_slug, _write_kata_files(item_context, kata_dir, (readme_text, pitfalls_text), (default_main, custom_test))


def build_practice_katas_from_items(
    content_data_dir: PathLike,
    items: Sequence[Mapping[str, Any]],
    *,
    practice_root: PathLike | None = None,
    lang: str | None = None,
    overwrite: bool = False,
    dot_bin: str = "dot",
) -> PracticeBuildResult:
    """통합 섹션형 `.txt` IR(또는 레거시 `ITEMS`) 항목 목록으로 `practice/<도서>/<장>/<절>/` 패키지를 생성한다."""
    resolved_content_dir = Path(content_data_dir).resolve()
    content_name = normalize_nfc(resolved_content_dir.name)
    if not items:
        raise ClassificationError(f"{resolved_content_dir}: 생성할 실습 IR 항목이 비어 있습니다.")
    build_context = _KataBuildContext(
        content_dir=resolved_content_dir,
        practice_content_dir=_resolve_practice_dir(resolved_content_dir, content_name, practice_root),
        content_name=content_name,
        lang_ext=resolve_language_extension(resolved_content_dir, explicit_lang=lang),
        overwrite=overwrite,
        dot_bin=dot_bin,
    )
    kata_dirs: list[Path] = []
    chapters_seen: set[str] = set()
    for item_index, item in enumerate(items, 1):
        chapter_slug, kata_dir = _build_kata_from_ir_item(build_context, item_index, item)
        chapters_seen.add(chapter_slug)
        kata_dirs.append(kata_dir)
    return PracticeBuildResult(
        content_name=build_context.content_name,
        practice_content_dir=build_context.practice_content_dir,
        lang_ext=build_context.lang_ext,
        chapters_count=len(chapters_seen),
        kata_dirs=tuple(kata_dirs),
    )


def build_practice_katas(  # ---- 4
    content_data_dir: PathLike,
    *,
    practice_root: PathLike | None = None,
    lang: str | None = None,
    overwrite: bool = False,
    dot_bin: str = "dot",
) -> PracticeBuildResult:
    """content_data/<콘텐츠명>/ 중간 결과물을 읽어 practice/<콘텐츠명>/<장>/<절>/ 실습 패키지를 생성한다."""
    resolved_content_dir = Path(content_data_dir).resolve()
    index_data = _load_content_index(resolved_content_dir)
    content_name = normalize_nfc(resolved_content_dir.name)
    build_context = _KataBuildContext(
        content_dir=resolved_content_dir,
        practice_content_dir=_resolve_practice_dir(resolved_content_dir, content_name, practice_root),
        content_name=content_name,
        lang_ext=resolve_language_extension(resolved_content_dir, explicit_lang=lang),
        overwrite=overwrite,
        dot_bin=dot_bin,
    )
    grouped = _group_toc_by_chapter_and_section(index_data, content_name)

    kata_dirs: list[Path] = []
    chapters_seen: set[str] = set()
    for (chapter_slug, section_slug), entries in grouped.items():
        chapters_seen.add(chapter_slug)
        kata_dirs.append(_build_single_kata_package(build_context, chapter_slug, section_slug, entries))

    return PracticeBuildResult(
        content_name=build_context.content_name,
        practice_content_dir=build_context.practice_content_dir,
        lang_ext=build_context.lang_ext,
        chapters_count=len(chapters_seen),
        kata_dirs=tuple(kata_dirs),
    )


_KATA_LANG_EXTS: Final[tuple[str, ...]] = (
    "py",
    "cpp",
    "c",
    "java",
    "sql",
    "js",
    "ts",
    "sh",
    "go",
    "rs",
)
_IGNORED_KATA_DIR_NAMES: Final[frozenset[str]] = frozenset(
    {"assets", "build", "bin", "node_modules"}
)


def _is_valid_kata_subpath(practice_root: Path, candidate: Path) -> bool:
    if not candidate.is_dir() or candidate.is_symlink():
        return False
    parts = candidate.relative_to(practice_root).parts
    return not any(p.startswith((".", "__")) or p in _IGNORED_KATA_DIR_NAMES for p in parts)


def _has_kata_code_or_pitfalls(candidate: Path) -> bool:
    if (candidate / "PITFALLS.md").is_file():
        return True
    return any(
        (candidate / f"main.{ext}").is_file() or (candidate / f"test.{ext}").is_file()
        for ext in _KATA_LANG_EXTS
    )


def _collect_valid_kata_dirs(practice_root: Path) -> list[Path]:
    return [
        practice_root,
        *(
            candidate
            for candidate in sorted(practice_root.rglob("*"))
            if _is_valid_kata_subpath(practice_root, candidate)
        ),
    ]


def _prune_nested_kata_dirs(all_dirs: list[Path]) -> list[Path]:
    marked = {directory for directory in all_dirs if _has_kata_code_or_pitfalls(directory)}
    return [directory for directory in all_dirs if not any(parent in marked for parent in directory.parents)]


def _discover_leaf_kata_dirs(practice_root: Path) -> list[Path]:
    """practice_root 하위의 모든 리프 실습(Kata) 디렉터리를 정렬하여 반환한다."""
    if not practice_root.is_dir():
        return []
    pruned = _prune_nested_kata_dirs(_collect_valid_kata_dirs(practice_root))
    if pruned == [practice_root]:
        return [practice_root] if any(practice_root.iterdir()) else []
    parent_dirs = {directory.parent for directory in pruned if directory != practice_root}
    return [directory for directory in pruned if directory not in parent_dirs]


def _infer_kata_slugs_and_lang(
    kata_dir: Path,
    practice_root: Path,
    explicit_lang: str | None,
) -> tuple[str, str, str, str]:
    parts = (
        kata_dir.relative_to(practice_root).parts
        if kata_dir != practice_root
        else (kata_dir.name,)
    )
    section_slug = normalize_nfc(parts[-1])
    chapter_slug = normalize_nfc(parts[-2]) if len(parts) >= 2 else "01_Chapter"
    content_name = normalize_nfc(parts[-3]) if len(parts) >= 3 else normalize_nfc(practice_root.name)
    detected_ext = next(
        (ext for ext in _KATA_LANG_EXTS if (kata_dir / f"main.{ext}").is_file()),
        None,
    )
    lang_ext = detected_ext or resolve_language_extension(kata_dir, explicit_lang=explicit_lang)
    return content_name, chapter_slug, section_slug, lang_ext


def _resolve_existing_kata_code(
    kata_dir: Path,
    stem: str,
    fallback: str,
    overwrite: bool,
) -> tuple[bool, str]:
    found = next((kata_dir / f"{stem}.{ext}" for ext in _KATA_LANG_EXTS if (kata_dir / f"{stem}.{ext}").is_file()), None)
    if found is None:
        return False, fallback
    text = fallback if overwrite else found.read_text(encoding="utf-8", errors="replace")
    return True, text


def _backfill_single_kata_dir(
    kata_dir: Path,
    practice_root: Path,
    explicit_lang: str | None,
    overwrite: bool,
) -> bool:
    content_name, chapter_slug, section_slug, lang_ext = _infer_kata_slugs_and_lang(
        kata_dir, practice_root, explicit_lang
    )
    build_context = _KataBuildContext(
        content_dir=kata_dir,
        practice_content_dir=kata_dir.parent,
        content_name=content_name,
        lang_ext=lang_ext,
        overwrite=overwrite,
        dot_bin="dot",
    )
    template_language = (
        lang_ext
        if lang_ext in _COMMENT_PREFIX_BY_LANG
        else resolve_language_extension(kata_dir, explicit_lang=explicit_lang)
    )
    ref_code, main_code, test_code = _default_main_and_test_templates(
        content_name, chapter_slug, section_slug, "실습 과제", "", template_language
    )
    readme_text = (
        f"# {content_name} — {chapter_slug} / {section_slug}\n\n"
        f"## 1. 핵심 개념 요약\n\n{content_name} `{chapter_slug}/{section_slug}` 실습 과제입니다.\n\n"
        f"## 2. 따라 칠 목표 코드 및 예상 출력\n\n"
        f"```{lang_ext}\n{ref_code}\n```\n\n```text\nPASS: {section_slug}\n```\n"
    )
    pitfalls_text = _build_pitfalls_markdown(build_context, chapter_slug, section_slug, "실습 과제", ())
    has_main, skel_main = _resolve_existing_kata_code(kata_dir, "main", main_code, overwrite)
    has_test, skel_test = _resolve_existing_kata_code(kata_dir, "test", test_code, overwrite)
    skel_dir = kata_dir / ".skeleton"
    has_skeleton_main = any((skel_dir / f"main.{ext}").is_file() for ext in _KATA_LANG_EXTS)
    has_skeleton_test = any((skel_dir / f"test.{ext}").is_file() for ext in _KATA_LANG_EXTS)

    candidates = (
        (kata_dir / "README.md", readme_text, (kata_dir / "README.md").is_file(), True),
        (kata_dir / "PITFALLS.md", pitfalls_text, (kata_dir / "PITFALLS.md").is_file(), True),
        (skel_dir / f"main.{lang_ext}", skel_main, has_skeleton_main, True),
        (skel_dir / f"test.{lang_ext}", skel_test, has_skeleton_test, True),
        (kata_dir / f"main.{lang_ext}", main_code, has_main, False),
        (kata_dir / f"test.{lang_ext}", test_code, has_test, False),
    )
    wrote_any = False
    for file_path, content, exists, is_readonly in candidates:
        if overwrite or not exists:
            atomic_write_text(file_path, content, readonly=is_readonly)
            wrote_any = True
    return wrote_any


def backfill_practice_pitfalls(  # ---- 5
    target_dir: PathLike,
    *,
    lang: str | None = None,
    overwrite: bool = False,
) -> tuple[Path, ...]:
    """기존 practice/ 하위 리프 실습 폴더들에 누락된 4대 표준 파일(PITFALLS.md 등)을 일괄 보강한다."""
    root = Path(target_dir).resolve()
    practice_candidate = root / "practice"
    if practice_candidate.is_symlink():
        raise ClassificationError(f"심볼릭 링크 practice/ 디렉터리는 허용되지 않습니다: {practice_candidate}")
    practice_root = practice_candidate if practice_candidate.is_dir() else root
    kata_dirs = [
        candidate_dir
        for candidate_dir in _discover_leaf_kata_dirs(practice_root)
        if (candidate_dir / "README.md").is_file() or _has_kata_code_or_pitfalls(candidate_dir)
    ]
    return tuple(
        kata_dir
        for kata_dir in kata_dirs
        if _backfill_single_kata_dir(kata_dir, practice_root, lang, overwrite)
    )


def _check_single_kata_dir(kata_dir: Path, practice_root: Path) -> list[str]:
    """단일 리프 실습 폴더에 4대 표준 파일(README.md, PITFALLS.md, main.<ext>, test.<ext>)이 모두 있는지 검사한다."""
    rel = kata_dir.relative_to(practice_root).as_posix()
    prefix = "" if rel == "." else f"{normalize_nfc(rel)}/"
    missing = [
        f"{prefix}{doc_name}"
        for doc_name in ("README.md", "PITFALLS.md")
        if not (kata_dir / doc_name).is_file()
    ]
    if not any((kata_dir / f"main.{ext}").is_file() for ext in _KATA_LANG_EXTS):
        missing.append(f"{prefix}main.<ext>")
    if not any((kata_dir / f"test.{ext}").is_file() for ext in _KATA_LANG_EXTS):
        missing.append(f"{prefix}test.<ext>")
    return missing


def verify_practice_katas(target_dir: PathLike) -> tuple[bool, tuple[str, ...]]:  # ---- 6
    """practice/ 하위 모든 실습(Kata) 폴더가 4대 표준 파일(README.md, PITFALLS.md, main.*, test.*)을 갖췄는지 검증한다."""
    root = Path(target_dir).resolve()
    practice_root = root / "practice" if (root / "practice").is_dir() else root
    kata_dirs = _discover_leaf_kata_dirs(practice_root)
    if not kata_dirs:
        return False, (f"practice_dir:{practice_root}",)

    missing: list[str] = []
    for kata_dir in kata_dirs:
        missing.extend(_check_single_kata_dir(kata_dir, practice_root))
    return len(missing) == 0, tuple(missing)



# ======== 노트 ========
# 1 content_data 색인 검증
#   설명: index.json의 pages(비어 있지 않은 객체 목록)와 toc(있으면 객체 목록)를 확인한다. content_data는 폐기된 PDF->Markdown 변환의 산출물이다.
#   관련: backlog/decisions/decision-1 - 이 모듈은 폐기된 PDF 파이프라인의 실습(practice) 단계에 속하며(backlog/decisions/decision-1) 제거될 수 있다.
# 2 경로 탈출 방지 읽기
#   설명: 파일명이 디렉터리 부분을 가지거나 '.', '..'면 None을 돌려 content_dir 밖을 읽지 못하게 한다.
#   개념: path traversal
# 3 kata 패키지 하나 생성
#   설명: 한 절(section)의 페이지 마크다운에서 개념·함정(PITFALL/CAVEAT)·DOT·코드 블록을 뽑아 DOT 다이어그램(SVG)과 main/test 템플릿을 만든다.
#   관련: backlog/decisions/decision-1 - 이 모듈은 폐기된 PDF 파이프라인의 실습(practice) 단계에 속하며(backlog/decisions/decision-1) 제거될 수 있다.
# 4 practice 생성 진입점
#   설명: content_data/<도서>/index.json의 목차를 장/절로 묶어 practice/<도서>/<장>/<절>/ 패키지를 만든다. `doctree practice` 명령이 부른다.
#   관련: src/doctree/doctree_cli/command_dispatcher.py (cmd_practice), backlog/decisions/decision-1 - 이 모듈은 폐기된 PDF 파이프라인의 실습(practice) 단계에 속하며(backlog/decisions/decision-1) 제거될 수 있다.
# 5 함정 노트 보충
#   설명: 이미 만들어진 practice의 말단 kata 폴더를 찾아 빠진 pitfalls를 다시 채운다(overwrite 옵션이 있다).
#   관련: backlog/decisions/decision-1 - 이 모듈은 폐기된 PDF 파이프라인의 실습(practice) 단계에 속하며(backlog/decisions/decision-1) 제거될 수 있다.
# 6 practice 검증(--check)
#   설명: 표준 실습 파일의 존재 여부만 검사해 누락 목록을 돌려준다. kata 폴더가 하나도 없으면 실패다.
#   관련: backlog/decisions/decision-1 - 이 모듈은 폐기된 PDF 파이프라인의 실습(practice) 단계에 속하며(backlog/decisions/decision-1) 제거될 수 있다.
