# ---
# title: vision_ocr
# description: Apple Vision OCR(ocr_pdf.swift) 빌드·실행·텍스트 정제·검색·상태 집계 통합 엔진
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-22'
# updated_date: '2026-12-14'
# ---
# [왜] Apple Vision OCR 바이너리 빌드 시 동시 실행에 의한 바이너리 파손(부분 쓰기)을
#   PID+난수 임시 산출물 컴파일 후 os.replace 원자 교체로 차단하고, XDG_CACHE_HOME 규격과 손상 toc.json 방어를 강화한다.
#   참고: 『굳코드 배드코드』 Ch.4(Fail Loudly & 입력 경계 검증)·Ch.8, 『읽기 쉬운 코드』 명명, 『Code Complete 2』 예외 방어,
#   XDG Base Directory Specification (https://specifications.freedesktop.org/basedir-spec/latest/),
#   CLIG.dev (https://clig.dev/), POSIX rename(2), OWASP ASVS v5.0 V5.3.2 (https://github.com/OWASP/ASVS),
#   CWE-22 (https://cwe.mitre.org/data/definitions/22.html),
#   CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   CWE-1333 (https://cwe.mitre.org/data/definitions/1333.html).
# [동작] 입력: 프로젝트 디렉터리·도서 질의·옵션 → 처리: 원자적 swiftc 컴파일, OCR 실행·텍스트 정제·
#   우선순위 페이지 해석·검색·마크다운 내보내기 → 출력: OcrRunResult/OcrBookStatus/OcrSearchHit/Path.
# [확인] pytest tests/pipeline/test_vision_ocr.py (원자적 빌드 교체·우선순위 해석·검색·내보내기).
# [한계] 실제 Apple Vision OCR 실행은 macOS swiftc 및 Vision 프레임워크가 설치된 환경에서만 가능하다.
"""Stage 1 Apple Vision 광학 OCR 빌드·실행·텍스트 정제·검색·내보내기 공용 엔진 (`doctree ocr`)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final

from doctree.runtime_env.atomic_io import atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError, SnapshotStorageError
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc
from doctree.runtime_env.yaml_schema import validate_safe_relative_path

__all__ = [
    "DEFAULT_OCR_SCALE",
    "OCR_SWIFT_FILENAME",
    "RUNNING_HEADER_RE",
    "WATERMARK_RE",
    "OcrBookStatus",
    "OcrRunOptions",
    "OcrRunResult",
    "OcrSearchHit",
    "OcrSearchOptions",
    "build_ocr_binary",
    "clean_ocr_text",
    "default_ocr_cache_dir",
    "export_ocr_markdown",
    "format_ocr_status_report",
    "get_ocr_status",
    "is_running_header_or_footer",
    "ocr_output_dir",
    "resolve_book_pdf",
    "resolve_ocr_text_path",
    "resolve_page_files",
    "run_vision_ocr",
    "search_ocr_text",
    "strip_code_line_numbers",
]

OCR_SWIFT_FILENAME: Final[str] = "ocr_pdf.swift"
DEFAULT_OCR_SCALE: Final[float] = 2.5

WATERMARK_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"^[ \t]*===[ \t]*PAGE[ \t]+\d+[^\n]*===[ \t]*$"
    r"|^[ \t]*(?:1080|691|Bcel|Ecod|Eee|rel|KYOB[O0G6L!]{0,6}|62년)[ \t]*$"
    r"|(?<![ \t])[ \t]{3,}(?:1080|691|6221|83731)[ \t]*$"
    r"|(?:[8mI(cCkK]?[ \t]{0,2}Y[ \t]{0,2}[O0Qo][ \t]{0,2}[B8R][ \t]{0,2}[O06GcdebL!o0]{0,6}|cvoBo\w{0,16}|KYOD\w{0,16}|KiroBo|KroBo|K1080|1080[ \t]{0,2}년[ \t]{0,2}E|[cCeE][B8E][oO0][cCeEkl0drA]{1,12}|\bEook\b|역\.[ \t]{0,2}300\w{0,12}|일보한\d{0,6}기)(?:[ \t:&._,-]{0,4}[eEcC]?[B8b]?[oO0]{0,2}[kKaldtn0-9]{0,8})?"
    r"|(?:[*:)(\t ]{0,4})\b(?:62210583731|[013568]?2210[356]\d{0,8}|6221\d{1,7}|\d{0,8}05[68]37\d{0,8}|\d{0,8}58373[17]|83731|13731|22731)\b:?"
    r"|\b(?:(?:20\d{2}|16|26)[.,]\d{2}[.,]\d{1,2}|(?:16|26)[.,]0912|2609[.,]\d{2}|26[.,]09|09[.,]1[12]|3,\.20|2077-92-12)\b[)/]?"
    r")",
    re.MULTILINE,
)

RUNNING_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:"
    r"\d{1,4}"
    r"|\d{1,4}\s+(?:PART\b|CHAPTER\b|\d+\s*[장부편절]|\||\S.*)"
    r"|.*(?:PART\s*\d+|제\s*\d+\s*회\s*[^\n]*모의고사|제\s*\d+\s*회\s*복원문제|\d+\s*장[_\s]|\d+\s*단계\s+|\d+\.\d+\s+)\S.*\s+\d{1,4}"
    r"|(?:PART\s*\d+|\d+\s*[장부편절]|부록\s*[A-Z]|\bPart\s+\d+)\b.*"
    r")$"
)

_CODE_LINE_NUM_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:l|\d{1,3})\s*:[ \t]?")
_CODE_SPACE_LINE_NUM_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\d{1,3}(?:[ \t]|$)")
_CODE_KEYWORD_LINE_NUM_RE: Final[re.Pattern[str]] = re.compile(
    r"^\s*\d{1,3}[ \t]+(?=(?:from|import|def|class|return|if|elif|else|for|while|try|except|with|async|await|print|#)\b)"
)
_CODE_CALLOUT_RE: Final[re.Pattern[str]] = re.compile(r"[ \t]*[\u2460-\u2473\u2776-\u2793\u3251-\u32bf]+\s*$")

_LEGACY_OCR_TXT_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.txt$")
_NEW_OCR_TXT_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.ocr\.txt$")
_VLM_PLAIN_TXT_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.vlm\.txt$")
_VLM_FAILED_TXT_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.vlm\.failed\.txt$")
_MD_PAGE_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.md$")
_MD_FAILED_RE: Final[re.Pattern[str]] = re.compile(r"^page_0*(\d+)\.failed\.md$")


@dataclass(frozen=True, slots=True)
class OcrRunOptions:
    """`run_vision_ocr` 실행 옵션 묶음."""

    start: int | None = None
    end: int | None = None
    mode: str = "ocr"
    force: bool = False
    scale: float = DEFAULT_OCR_SCALE
    workers: int | None = None


@dataclass(frozen=True, slots=True)
class OcrSearchOptions:
    """`search_ocr_text` 검색 옵션 묶음."""

    case_sensitive: bool = False
    context: int = 2
    max_results: int = 50


@dataclass(frozen=True, slots=True)
class OcrRunResult:
    """단일 도서 Apple Vision OCR 실행 결과."""

    book_rel: str
    pdf_path: Path
    ocr_dir: Path
    returncode: int


@dataclass(frozen=True, slots=True)
class OcrBookStatus:
    """도서별 OCR 및 VLM 정제 진행 현황 요약."""

    book_rel: str
    pdf_path: Path
    ocr_dir: Path
    total_pages: int
    extracted_pages: int
    verified_vlm_pages: int
    verified_md_pages: int
    quarantined_pages: int
    has_toc: bool

    @property
    def percentage(self) -> int:
        if self.total_pages == 0:
            return 0
        return int((self.extracted_pages * 100) / self.total_pages)


@dataclass(frozen=True, slots=True)
class OcrSearchHit:
    """OCR/VLM 페이지 검색 단일 일치 항목."""

    page: int
    line: int
    matched_text: str
    context_lines: tuple[str, ...]


def is_running_header_or_footer(line: str, line_index: int, total_lines: int) -> bool:
    """페이지 첫 2줄 또는 마지막 2줄의 쪽번호·러닝 헤더/푸터 여부를 판별한다."""
    if 1 < line_index < total_lines - 2:
        return False
    stripped = line.strip()
    if not stripped or len(stripped) > 65:
        return False
    return bool(RUNNING_HEADER_RE.match(stripped))


def _collapse_blank_lines(lines: Iterable[str]) -> str:
    cleaned: list[str] = []
    prev_blank = False
    for line in lines:
        if line:
            cleaned.append(line)
            prev_blank = False
        elif not prev_blank:
            cleaned.append("")
            prev_blank = True
    return "\n".join(cleaned).strip()


def clean_ocr_text(raw_text: str) -> str:
    """OCR 결과에서 DRM 워터마크, 날짜 스탬프 및 비표준 따옴표를 정제한다."""
    text = WATERMARK_RE.sub("", raw_text)
    text = text.replace("‘", "'").replace("’", "'").replace("“", '"').replace("”", '"').replace("`", "'")
    return _collapse_blank_lines(line.rstrip() for line in text.splitlines())


def _has_space_numbered_block(non_empty: Sequence[str]) -> bool:
    if len(non_empty) < 2 or not re.match(r"^\s*0?1[ \t]+\S", non_empty[0]):
        return False
    matches = sum(1 for line in non_empty if _CODE_SPACE_LINE_NUM_RE.match(line))
    return matches >= max(2, int(len(non_empty) * 0.7))


def strip_code_line_numbers(code: str) -> str:
    """코드 블록의 행 번호 접두어와 줄 끝 원문자 콜아웃(❶~❿)을 제거한다."""
    raw_lines = code.splitlines()
    non_empty = [line for line in raw_lines if line.strip()]
    line_num_re = _CODE_SPACE_LINE_NUM_RE if _has_space_numbered_block(non_empty) else _CODE_KEYWORD_LINE_NUM_RE
    cleaned: list[str] = []
    for line in raw_lines:
        stripped = _CODE_LINE_NUM_RE.sub("", line)
        stripped = line_num_re.sub("", stripped)
        cleaned.append(_CODE_CALLOUT_RE.sub("", stripped))
    return "\n".join(cleaned)


def resolve_ocr_text_path(ocr_dir: Path, page_number: int) -> Path | None:
    """광학 OCR 입력 파일을 `page_NNNN.ocr.txt` 우선 -> 구형 `page_NNNN.txt` 순으로 찾는다."""
    for filename in (f"page_{page_number:04d}.ocr.txt", f"page_{page_number:04d}.txt"):
        candidate = ocr_dir / filename
        if candidate.is_file() and candidate.stat().st_size > 0:
            return candidate
    return None


def _collect_quarantined_pages(files: Sequence[Path]) -> set[int]:
    quarantined: set[int] = set()
    for path in files:
        match = _MD_FAILED_RE.match(path.name) or _VLM_FAILED_TXT_RE.match(path.name)
        if match:
            quarantined.add(int(match.group(1)))
    return quarantined


def _apply_page_tier(
    files: Sequence[Path],
    pattern: re.Pattern[str],
    files_by_page: dict[int, Path],
    quarantined: set[int],
    *,
    clear_quarantine: bool = False,
) -> None:
    for path in files:
        match = pattern.match(path.name)
        if not match or path.stat().st_size <= 0:
            continue
        page_number = int(match.group(1))
        if clear_quarantine:
            quarantined.discard(page_number)
            files_by_page[page_number] = path
        elif page_number not in quarantined:
            files_by_page[page_number] = path


def resolve_page_files(ocr_dir: Path) -> list[tuple[int, Path]]:
    """우선순위(`md` > `vlm.txt` > `ocr.txt` > `txt`)에 따라 유효한 페이지 파일 목록을 반환한다."""
    if not ocr_dir.is_dir():
        return []
    files = sorted(ocr_dir.iterdir())
    quarantined = _collect_quarantined_pages(files)
    files_by_page: dict[int, Path] = {}
    for pattern in (_LEGACY_OCR_TXT_RE, _NEW_OCR_TXT_RE, _VLM_PLAIN_TXT_RE):
        _apply_page_tier(files, pattern, files_by_page, quarantined)
    _apply_page_tier(files, _MD_PAGE_RE, files_by_page, quarantined, clear_quarantine=True)
    return sorted(files_by_page.items())


def _assert_confined_non_symlink(candidate: Path, root_resolved: Path, label: str) -> None:
    if candidate.is_symlink():
        raise ClassificationError(f"심볼릭 링크 경로는 허용되지 않습니다 ({label}): {candidate}")
    if not candidate.resolve().is_relative_to(root_resolved):
        raise ClassificationError(f"경로가 허용 루트를 벗어납니다 ({label}): {candidate}")


def ocr_output_dir(contents_dir: Path, book_rel: str, pdf_path: Path) -> Path:
    """도서의 `.ocr/<PDF명>/` 산출물 디렉터리 경로를 경계 검증 후 계산한다."""
    safe_book_rel = validate_safe_relative_path(book_rel, "book_rel")
    contents_resolved = contents_dir.resolve()
    rel_parts = PurePosixPath(safe_book_rel).parts
    computed_dir = contents_dir.joinpath(*rel_parts, ".ocr", normalize_nfc(pdf_path.stem))
    _assert_confined_non_symlink(computed_dir, contents_resolved, "ocr_dir")
    return computed_dir


def _require_contents_dir(project_dir: PathLike) -> Path:
    root = Path(project_dir).resolve()
    contents_dir = root / "contents"
    if contents_dir.is_symlink() or not contents_dir.is_dir():
        raise ClassificationError(f"contents/ 디렉터리를 찾을 수 없습니다: {contents_dir}")
    return contents_dir


def _iter_book_pdfs(contents_dir: Path) -> list[tuple[str, Path]]:
    discovered: list[tuple[str, Path]] = []
    for pdf_path in sorted(contents_dir.rglob("*.pdf"), key=lambda p: normalize_nfc(p.as_posix())):
        if pdf_path.is_symlink():
            continue
        posix = normalize_nfc(pdf_path.as_posix())
        if "/sample/" in posix or "/.ocr/" in posix:
            continue
        book_rel = (
            pdf_path.stem
            if pdf_path.parent == contents_dir
            else pdf_path.relative_to(contents_dir).parent.as_posix()
        )
        discovered.append((normalize_nfc(book_rel), pdf_path))
    return discovered


def _normalize_book_query(book_query: str) -> str:
    raw = normalize_nfc(book_query).strip()
    if not raw:
        raise ClassificationError("도서 검색어가 비어 있습니다.")
    if Path(raw).is_absolute():
        raise ClassificationError(f"절대 경로 도서 검색어는 허용되지 않습니다: {book_query!r}")
    cleaned = raw.rstrip("/")
    for prefix in ("contents/", "content_data/", "practice/"):
        cleaned = cleaned.removeprefix(prefix)
    return validate_safe_relative_path(cleaned, "book_query")


def resolve_book_pdf(contents_dir: Path, book_query: str) -> tuple[str, Path]:
    """도서명 또는 부분 검색어를 받아 `(book_rel, pdf_path)`를 contents/ 내부 경계 검증 후 찾는다."""
    if contents_dir.is_symlink():
        raise ClassificationError(f"심볼릭 링크 contents/ 디렉터리는 허용되지 않습니다: {contents_dir}")
    contents_resolved = contents_dir.resolve()
    query = _normalize_book_query(book_query)

    exact_dir = contents_dir / query
    if exact_dir.is_symlink() or exact_dir.is_dir():
        _assert_confined_non_symlink(exact_dir, contents_resolved, "exact_dir")
        pdfs = sorted(pdf for pdf in exact_dir.glob("*.pdf") if not pdf.is_symlink())
        if pdfs:
            return query, pdfs[0]

    flat_pdf = contents_dir / f"{query}.pdf"
    if flat_pdf.is_symlink() or flat_pdf.is_file():
        _assert_confined_non_symlink(flat_pdf, contents_resolved, "flat_pdf")
        return query, flat_pdf

    lowered = query.lower()
    for book_rel, pdf_path in _iter_book_pdfs(contents_dir):
        if lowered in f"{book_rel} {normalize_nfc(pdf_path.stem)}".lower():
            return book_rel, pdf_path

    raise ClassificationError(f"'{book_query}'에 해당하는 PDF를 {contents_dir} 에서 찾을 수 없습니다.")


def default_ocr_cache_dir() -> Path:
    """컴파일된 `ocr_pdf` 바이너리의 기본 사용자 캐시 디렉터리를 반환한다 (XDG_CACHE_HOME 준수)."""
    xdg_cache_home = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache_home and Path(xdg_cache_home).is_absolute():
        return Path(xdg_cache_home) / "doctree"
    return Path.home() / ".cache" / "doctree"


def _ocr_binary_is_fresh(binary: Path, stamp: Path, source_digest: str) -> bool:
    return binary.is_file() and stamp.is_file() and stamp.read_text(encoding="utf-8").strip() == source_digest


def _compile_ocr_binary(swiftc: str, source: Path, binary: Path, stamp: Path, source_digest: str) -> Path:
    binary.parent.mkdir(parents=True, exist_ok=True)
    temp_binary = binary.parent / f".ocr_pdf.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        completed = subprocess.run([swiftc, "-O", str(source), "-o", str(temp_binary)], capture_output=True, text=True)
        if completed.returncode != 0:
            temp_binary.unlink(missing_ok=True)
            raise SnapshotStorageError(f"ocr_pdf.swift 빌드 실패: {completed.stderr.strip()}")
        temp_binary.replace(binary)
        atomic_write_text(stamp, source_digest + "\n")
    except BaseException:
        temp_binary.unlink(missing_ok=True)
        raise
    return binary


def build_ocr_binary(
    cache_dir: PathLike | None = None,
    *,
    swift_source: PathLike | None = None,
) -> Path:
    """번들된 `ocr_pdf.swift`의 SHA-256을 대조해 변경 시에만 `swiftc -O`로 컴파일하고 경로를 반환한다."""
    source = Path(swift_source) if swift_source is not None else Path(__file__).with_name(OCR_SWIFT_FILENAME)
    if not source.is_file():
        raise SnapshotStorageError(f"OCR Swift 소스를 찾을 수 없습니다: {source}")

    target_dir = Path(cache_dir) if cache_dir is not None else default_ocr_cache_dir()
    binary = target_dir / "ocr_pdf"
    stamp = target_dir / "ocr_pdf.sha256"
    source_digest = hashlib.sha256(source.read_bytes()).hexdigest()
    if _ocr_binary_is_fresh(binary, stamp, source_digest):
        return binary

    swiftc = shutil.which("swiftc")
    if swiftc is None:
        raise SnapshotStorageError("swiftc를 찾을 수 없습니다 (macOS Xcode Command Line Tools 필요).")
    return _compile_ocr_binary(swiftc, source, binary, stamp, source_digest)


def _build_ocr_cli_args(pdf_path: Path, out_dir: Path, binary: Path, opts: OcrRunOptions) -> list[str]:
    command = [str(binary), str(pdf_path), str(out_dir), "--mode", opts.mode]
    if opts.start is not None:
        command.extend(["--start", str(opts.start)])
    if opts.end is not None:
        command.extend(["--end", str(opts.end)])
    if opts.force:
        command.append("--force")
    if opts.scale != DEFAULT_OCR_SCALE:
        command.extend(["--scale", str(opts.scale)])
    if opts.workers is not None:
        command.extend(["--workers", str(opts.workers)])
    return command


def run_vision_ocr(
    project_dir: PathLike,
    book_query: str,
    *,
    options: OcrRunOptions | None = None,
    cache_dir: PathLike | None = None,
    binary_path: PathLike | None = None,
) -> OcrRunResult:
    """대상 프로젝트의 도서 PDF에 대해 Apple Vision OCR을 실행하고 결과 디렉터리를 반환한다."""
    contents_dir = _require_contents_dir(project_dir)
    book_rel, pdf_path = resolve_book_pdf(contents_dir, book_query)
    binary = Path(binary_path) if binary_path is not None else build_ocr_binary(cache_dir)
    out_dir = ocr_output_dir(contents_dir, book_rel, pdf_path)
    opts = options or OcrRunOptions()
    command_args = _build_ocr_cli_args(pdf_path, out_dir, binary, opts)
    completed = subprocess.run(command_args)
    if completed.returncode != 0:
        raise SnapshotStorageError(f"OCR 실행 실패 (exit {completed.returncode}): {pdf_path.name}")
    return OcrRunResult(book_rel=book_rel, pdf_path=pdf_path, ocr_dir=out_dir, returncode=completed.returncode)


def _count_matching_nonempty(files: Sequence[Path], pattern: re.Pattern[str]) -> int:
    return sum(1 for f in files if pattern.match(f.name) and f.stat().st_size > 0)


def _summarize_book_ocr(contents_dir: Path, book_rel: str, pdf_path: Path) -> OcrBookStatus:
    out_dir = ocr_output_dir(contents_dir, book_rel, pdf_path)
    resolved = resolve_page_files(out_dir)
    pages_done = len(resolved)
    if out_dir.is_dir():
        entries = list(out_dir.iterdir())
        verified_vlm = _count_matching_nonempty(entries, _VLM_PLAIN_TXT_RE)
        verified_md = _count_matching_nonempty(entries, _MD_PAGE_RE)
        quarantined = sum(
            1 for f in entries if _MD_FAILED_RE.match(f.name) or _VLM_FAILED_TXT_RE.match(f.name)
        )
        has_toc = (out_dir / "toc.json").is_file()
    else:
        verified_vlm, verified_md, quarantined, has_toc = 0, 0, 0, False

    total_pages = max((page_number for page_number, _ in resolved), default=pages_done)
    return OcrBookStatus(
        book_rel=book_rel,
        pdf_path=pdf_path,
        ocr_dir=out_dir,
        total_pages=total_pages,
        extracted_pages=pages_done,
        verified_vlm_pages=verified_vlm,
        verified_md_pages=verified_md,
        quarantined_pages=quarantined,
        has_toc=has_toc,
    )


def get_ocr_status(project_dir: PathLike, *, book_query: str | None = None) -> list[OcrBookStatus]:
    """프로젝트 `contents/` 내 도서별 OCR 및 VLM 정제 진행 현황을 집계한다."""
    contents_dir = _require_contents_dir(project_dir)
    lowered = normalize_nfc(book_query).lower() if book_query else ""
    statuses: list[OcrBookStatus] = []
    for book_rel, pdf_path in _iter_book_pdfs(contents_dir):
        if lowered and lowered not in f"{book_rel} {normalize_nfc(pdf_path.name)}".lower():
            continue
        statuses.append(_summarize_book_ocr(contents_dir, book_rel, pdf_path))
    return statuses


def _scan_page_for_hits(
    page_num: int,
    page_file: Path,
    query: str,
    opts: OcrSearchOptions,
    hits: list[OcrSearchHit],
) -> bool:
    raw_lines = page_file.read_text(encoding="utf-8", errors="replace").splitlines()
    for line_number, line in enumerate(raw_lines, 1):
        haystack = line if opts.case_sensitive else line.lower()
        if query not in haystack:
            continue
        start = max(0, line_number - 1 - opts.context)
        end = min(len(raw_lines), line_number + opts.context)
        hits.append(
            OcrSearchHit(
                page=page_num,
                line=line_number,
                matched_text=line.strip(),
                context_lines=tuple(raw_lines[start:end]),
            )
        )
        if len(hits) >= opts.max_results:
            return True
    return False


def search_ocr_text(
    project_dir: PathLike,
    book_query: str,
    keyword: str,
    *,
    options: OcrSearchOptions | None = None,
) -> list[OcrSearchHit]:
    """추출된 페이지(`md` > `vlm.txt` > `ocr.txt` > `txt`)에서 키워드를 검색한다."""
    contents_dir = _require_contents_dir(project_dir)
    book_rel, pdf_path = resolve_book_pdf(contents_dir, book_query)
    out_dir = ocr_output_dir(contents_dir, book_rel, pdf_path)
    if not out_dir.is_dir():
        raise ClassificationError(f"OCR 결과가 없습니다: {out_dir}")

    opts = options or OcrSearchOptions()
    query = keyword if opts.case_sensitive else keyword.lower()
    hits: list[OcrSearchHit] = []
    for page_num, page_file in resolve_page_files(out_dir):
        if _scan_page_for_hits(page_num, page_file, query, opts, hits):
            break
    return hits


def _format_toc_section(toc_file: Path) -> str:
    if not toc_file.is_file():
        return ""
    try:
        toc_data: Any = json.loads(toc_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(toc_data, list):
        return ""
    lines = ["## 목차 (Table of Contents)\n\n"]
    for item in toc_data:
        if not isinstance(item, dict) or "title" not in item or "page" not in item:
            continue
        indent = "  " * max(0, int(item.get("level", 1)) - 1)
        lines.append(f"{indent}- [{item['title']}](#page-{item['page']}) (p. {item['page']})\n")
    lines.append("\n---\n\n")
    return "".join(lines)


def export_ocr_markdown(
    project_dir: PathLike,
    book_query: str,
    *,
    output_file: PathLike | None = None,
) -> Path:
    """추출된 전체 페이지를 목차·페이지 앵커가 포함된 단일 마크다운 파일로 내보낸다."""
    contents_dir = _require_contents_dir(project_dir)
    book_rel, pdf_path = resolve_book_pdf(contents_dir, book_query)
    out_dir = ocr_output_dir(contents_dir, book_rel, pdf_path)
    page_files = resolve_page_files(out_dir)
    if not page_files:
        raise ClassificationError(f"추출된 페이지가 없습니다: {out_dir}")

    target_md = Path(output_file) if output_file is not None else (out_dir.parent / f"{pdf_path.stem}_FULL.md")
    chunks = [f"# 《{pdf_path.stem}》 원문 OCR 텍스트\n\n", _format_toc_section(out_dir / "toc.json")]
    for page_num, page_file in page_files:
        raw_text = page_file.read_text(encoding="utf-8", errors="replace")
        body = raw_text.strip() if page_file.suffix == ".md" else clean_ocr_text(raw_text)
        chunks.append(f'<a id="page-{page_num}"></a>\n## Page {page_num}\n\n{body}\n\n---\n\n')
    atomic_write_text(target_md, "".join(chunks))
    return target_md


def format_ocr_status_report(project_name: str, statuses: Sequence[OcrBookStatus]) -> str:
    """도서별 OCR/VLM 현황 목록을 사람이 읽기 좋은 보고서 문자열로 포맷한다."""
    if not statuses:
        return f"📄 {project_name}: 대상 PDF가 없습니다.\n"
    lines = [f"📄 {project_name}: 도서 {len(statuses)}권 OCR 현황"]
    for item in statuses:
        toc_mark = "TOC✓" if item.has_toc else "TOC-"
        lines.append(
            f"- {item.book_rel}: {item.extracted_pages}/{item.total_pages}p ({item.percentage}%) "
            f"[VLM:{item.verified_vlm_pages}, MD:{item.verified_md_pages}, 격리:{item.quarantined_pages}, {toc_mark}]"
        )
    return "\n".join(lines) + "\n"
