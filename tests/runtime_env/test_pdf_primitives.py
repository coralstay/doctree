# ---
# title: test_pdf_primitives
# description: PDF 프레이밍(%PDF-/%%EOF) 검사, 권한·심링크 감지 PDF 탐색 및 기본 TOC 엔트리 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] pdf_primitives 분리 후 %PDF-/%%EOF 정확 바이트 경계(8B/1KiB/64KiB), 권한 오류/깨진 심링크 탐지,
#   유효 심링크 보존 및 비-일반파일(.pdf FIFO) 제외 계약을 변이·분기 100%로 검증한다.
#   참고: ISO 32000-1 §7.5.5, ISO/IEC/IEEE 29119-4 Clause 5.2.3, Papadakis et al. (2019, arXiv:1808.05969),
#   ISTQB CTFL v4.0.1 §4.3, 『굳코드 배드코드』 Ch.4(Fail Loudly), 『유닛 테스팅 단위 테스트』 Ch.4.
# [동작] 정상/손상/정확 바이트 경계 PDF 프레이밍, 격리된 디렉터리/루트 탐색(on_error·raise_on_error·유효 심링크·FIFO), TOC 기본값을 단언한다.
# [확인] pytest tests/runtime_env/test_pdf_primitives.py --cov=doctree.runtime_env.pdf_primitives --cov-branch 100% 및 mut-audit >= 85% 통과.
# [한계] root 권한 실행 시 chmod 000 권한 거부 분기는 생략된다.
"""PDF 프레이밍·탐색·TOC 원시 유틸리티(doctree.runtime_env.pdf_primitives) 단위 테스트."""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from doctree.runtime_env.boundary_errors import SnapshotStorageError
from doctree.runtime_env.pdf_primitives import (
    DEFAULT_TOC_CHAPTER,
    build_default_toc_entry,
    check_pdf_framing,
    discover_local_pdfs,
)


def test_check_pdf_framing_cases(tmp_path: Path) -> None:
    """정상 PDF, 헤더/EOF 누락 및 정확 바이트 경계(7B/8B, 1024B 헤더, 65536B EOF)를 정확히 판정한다."""
    assert check_pdf_framing(tmp_path / "missing.pdf") == (False, False)

    seven_bytes = tmp_path / "seven.pdf"
    seven_bytes.write_bytes(b"%PDF-14")
    assert len(seven_bytes.read_bytes()) == 7
    assert check_pdf_framing(seven_bytes) == (False, False)

    eight_bytes = tmp_path / "eight.pdf"
    eight_bytes.write_bytes(b"%PDF-1.4")
    assert len(eight_bytes.read_bytes()) == 8
    assert check_pdf_framing(eight_bytes) == (True, False)

    hdr_at_1024 = tmp_path / "hdr_1024.pdf"
    hdr_at_1024.write_bytes((b"A" * 1019) + b"%PDF-\n%%EOF")
    assert check_pdf_framing(hdr_at_1024) == (True, True)

    hdr_past_1024 = tmp_path / "hdr_1025.pdf"
    hdr_past_1024.write_bytes((b"A" * 1020) + b"%PDF-\n%%EOF")
    assert check_pdf_framing(hdr_past_1024) == (False, True)

    eof_at_64k = tmp_path / "eof_64k.pdf"
    eof_at_64k.write_bytes(b"%PDF-1.7\n%%EOF" + (b"B" * (65536 - 5)))
    assert check_pdf_framing(eof_at_64k) == (True, True)

    eof_past_64k = tmp_path / "eof_64k_plus1.pdf"
    eof_past_64k.write_bytes(b"%PDF-1.7\n%%EOF" + (b"B" * (65536 - 4)))
    assert check_pdf_framing(eof_past_64k) == (True, False)


def test_discover_local_pdfs_isolated_walk_symlinks_fifo_and_toc(tmp_path: Path) -> None:
    """격리 디렉터리 탐색(유효 심링크·깨진 심링크·FIFO), 직접 루트 오류 메시지 및 TOC 엔트리를 검증한다."""
    ext_target = tmp_path / "external_valid.pdf"
    ext_target.write_bytes(b"%PDF-1.7\n%%EOF\n")

    walk_dir = tmp_path / "walk_only"
    walk_dir.mkdir()
    regular_pdf = walk_dir / "book.pdf"
    regular_pdf.write_bytes(b"%PDF-1.7\n%%EOF\n")
    (walk_dir / "notes.txt").write_text("hi", encoding="utf-8")
    valid_link_in_dir = walk_dir / "linked_ext.pdf"
    valid_link_in_dir.symlink_to(ext_target)
    broken_in_dir = walk_dir / "broken_in_dir.pdf"
    broken_in_dir.symlink_to(tmp_path / "missing_inside.pdf")
    fifo_pdf = walk_dir / "stream.pdf"
    os.mkfifo(fifo_pdf)

    walk_errors: list[OSError] = []
    found_in_dir = discover_local_pdfs([walk_dir], on_error=walk_errors.append)
    assert found_in_dir == [regular_pdf, valid_link_in_dir]
    assert len(walk_errors) == 1
    assert walk_errors[0].filename == str(broken_in_dir)

    with pytest.raises(SnapshotStorageError, match=re.escape(str(broken_in_dir))):
        discover_local_pdfs([walk_dir], raise_on_error=True)

    # 직접 파일·심링크 루트 탐색 및 중복 제거(외부 파일 + 디렉터리 중복)
    direct_link = tmp_path / "direct_valid_link.pdf"
    direct_link.symlink_to(ext_target)
    broken_root = tmp_path / "broken_root.pdf"
    broken_root.symlink_to(tmp_path / "missing_root.pdf")
    non_pdf = tmp_path / "plain.txt"
    non_pdf.write_text("txt", encoding="utf-8")

    root_errors: list[OSError] = []
    found_direct = discover_local_pdfs(
        [tmp_path / "absent", non_pdf, direct_link, ext_target, broken_root],
        on_error=root_errors.append,
    )
    assert found_direct == [direct_link]
    assert len(root_errors) == 1
    assert root_errors[0].filename == str(broken_root)

    assert discover_local_pdfs([broken_root], raise_on_error=False) == []
    with pytest.raises(SnapshotStorageError, match=re.escape(f"({broken_root})")):
        discover_local_pdfs([broken_root], raise_on_error=True)

    if os.geteuid() != 0:
        locked = tmp_path / "locked"
        locked.mkdir()
        (locked / "a.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
        locked.chmod(0o000)
        try:
            with pytest.raises(SnapshotStorageError, match=re.escape(str(locked))):
                discover_local_pdfs([locked])
        finally:
            locked.chmod(0o755)

    entry = build_default_toc_entry("MyBook", 3)
    assert entry == {
        "page": 3,
        "chapter": DEFAULT_TOC_CHAPTER,
        "section": "03_페이지_핵심",
        "md_file": "MyBook-3page.txt",
    }
