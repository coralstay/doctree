# ---
# title: pdf_primitives
# description: 로컬 PDF 프레이밍(%PDF-/%%EOF) 검사, 권한·심링크 감지 PDF 탐색 및 기본 TOC 엔트리 생성기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] workspace_settings.py에서 PDF 프레이밍(%PDF-/%%EOF)·디렉터리 탐색·TOC 원시 함수를 분리해
#   도메인 응집도를 높이고, pdf_byte_inspector·workspace_tree_auditor·pdf_page_ingestor가 동일한 O(1) 프레이밍 규격을 공유한다.
#   참고: 『클린 소프트웨어』 SRP/CRP, 『소프트웨어 아키텍처 The Hard Parts』 Ch.2(CoA 제거),
#   『굳코드 배드코드』 Ch.4(Fail Loudly), ISO 32000-1 §7.5.5(https://pdfa.org/resource/iso-32000-pdf/).
# [동작] 입력: PDF 파일 경로 또는 디렉터리 루트 목록 → 처리: 1KiB 헤더/64KiB EOF 검사, os.walk(onerror) +
#   깨진 심링크 감지 기반 중복 없는 정렬 수집, 기본 TOC 사전 생성 → 출력: (bool, bool) 또는 Path 목록.
# [확인] tests/runtime_env/test_pdf_primitives.py 단위·권한거부(FI-2)·순환심링크(FI-5) 테스트 통과.
# [한계] check_pdf_framing은 헤더/EOF 구조만 검사하며 내부 위험 태그 스캔은 pdf_byte_inspector가 담당한다.
"""로컬 PDF 프레이밍(%PDF-/%%EOF), 권한·심링크 감지 PDF 탐색 및 기본 TOC 엔트리 원시 유틸리티."""
from __future__ import annotations

import errno
import os
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Final

from doctree.runtime_env.boundary_errors import SnapshotStorageError
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc

__all__ = [
    "DEFAULT_TOC_CHAPTER",
    "build_default_toc_entry",
    "check_pdf_framing",
    "discover_local_pdfs",
]

DEFAULT_TOC_CHAPTER: Final[str] = "01_기본_개념"
_MIN_PDF_BYTE_SIZE: Final[int] = 8
_PDF_HEADER_SCAN_BYTES: Final[int] = 1024
_PDF_TAIL_SCAN_BYTES: Final[int] = 65536


def check_pdf_framing(path: PathLike) -> tuple[bool, bool]:  # ---- 1
    """ISO 32000-1 기준으로 로컬 PDF 앞 1KiB의 %PDF- 헤더와 뒤 64KiB의 %%EOF 마커를 단일 규격으로 검사한다."""
    pdf_path = Path(path)
    if not pdf_path.is_file():
        return False, False
    file_size = pdf_path.stat().st_size
    if file_size < _MIN_PDF_BYTE_SIZE:
        return False, False
    with pdf_path.open("rb") as pdf_stream:
        valid_header = b"%PDF-" in pdf_stream.read(_PDF_HEADER_SCAN_BYTES)
        tail_length = min(file_size, _PDF_TAIL_SCAN_BYTES)
        pdf_stream.seek(file_size - tail_length)
        valid_eof = b"%%EOF" in pdf_stream.read(tail_length)
    return valid_header, valid_eof


def _handle_walk_error(
    error: OSError,
    on_error: Callable[[OSError], None] | None,
    raise_on_error: bool,
) -> None:
    if on_error is not None:
        on_error(error)
    elif raise_on_error:
        raise SnapshotStorageError(f"PDF 디렉터리 탐색 실패 ({error.filename or ''}): {error}") from error


def _collect_pdfs_in_directory(
    base_dir: Path,
    *,
    on_error: Callable[[OSError], None] | None,
    raise_on_error: bool,
) -> list[Path]:
    discovered: list[Path] = []
    for current_root, dir_names, file_names in os.walk(
        base_dir,
        onerror=lambda exc: _handle_walk_error(exc, on_error, raise_on_error),
    ):
        dir_names.sort()
        root_path = Path(current_root)
        for file_name in sorted(file_names):
            candidate = root_path / file_name
            if candidate.suffix.lower() != ".pdf":
                continue
            if candidate.is_symlink() and not candidate.exists():
                broken_err = OSError(errno.ELOOP, "깨졌거나 순환하는 PDF 심볼릭 링크", str(candidate))
                _handle_walk_error(broken_err, on_error, raise_on_error)
                continue
            if candidate.is_file():
                discovered.append(candidate)
    return discovered


def _collect_candidates_for_root(
    base: Path,
    *,
    on_error: Callable[[OSError], None] | None,
    raise_on_error: bool,
) -> list[Path]:
    if base.is_symlink() and not base.exists():
        broken_err = OSError(errno.ELOOP, "깨졌거나 순환하는 PDF 심볼릭 링크", str(base))
        _handle_walk_error(broken_err, on_error, raise_on_error)
        return []
    if not base.exists():
        return []
    if base.is_file():
        return [base] if base.suffix.lower() == ".pdf" else []
    return _collect_pdfs_in_directory(base, on_error=on_error, raise_on_error=raise_on_error)


def discover_local_pdfs(  # ---- 2
    roots: Iterable[PathLike],
    *,
    on_error: Callable[[OSError], None] | None = None,
    raise_on_error: bool = True,
) -> list[Path]:
    """지정된 루트에서 권한 오류·순환 심링크를 감지하면서 중복 없이 모든 로컬 PDF를 정렬해 반환한다."""
    pdfs: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        candidates = _collect_candidates_for_root(
            Path(root),
            on_error=on_error,
            raise_on_error=raise_on_error,
        )
        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                pdfs.append(candidate)
    return pdfs


def build_default_toc_entry(
    content_name: str,
    page_number: int,
    *,
    chapter_title: str = "",
    section_title: str = "",
    default_section_suffix: str = "페이지_핵심",
    md_file: str | None = None,
) -> dict[str, Any]:
    """페이지 메타데이터로부터 표준 TOC 엔트리 사전을 생성한다."""
    return {
        "page": page_number,
        "chapter": normalize_nfc(chapter_title).strip() or DEFAULT_TOC_CHAPTER,
        "section": normalize_nfc(section_title).strip() or f"{page_number:02d}_{default_section_suffix}",
        "md_file": normalize_nfc(md_file).strip() or f"{content_name}-{page_number}page.txt",
    }


# ======== 노트 ========
# 1 단일 PDF 프레이밍 검사(SSOT)
#   설명: 앞 1KiB %PDF- 헤더와 뒤 64KiB %%EOF 마커를 O(1)로 검사해 전체 바이트 스캔 없이 구조 유효성을 확인한다.
#   참고: ISO 32000-1 §7.5.5 (https://pdfa.org/resource/iso-32000-pdf/)
# 2 권한 오류·순환 심링크 감지 PDF 탐색
#   설명: Path.rglob()의 PermissionError 무음 누락을 없애기 위해 os.walk(onerror=...)와 깨진 심링크 검사를 사용한다.
#   참고: 『굳코드 배드코드』 Ch.4, POSIX opendir(3) EACCES/ELOOP
