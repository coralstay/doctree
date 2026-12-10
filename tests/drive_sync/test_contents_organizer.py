# ---
# title: test_contents_organizer
# description: doctree organize (contents/*.pdf 자동 폴더 정리) 단위·보안 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-21'
# updated_date: '2026-11-21'
# ---
"""`contents_organizer.py`의 경로 검증·미리보기·원자적 이동·캐시 갱신 테스트."""
from __future__ import annotations

import io
import json
import unicodedata
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.drive_sync.contents_organizer import (
    apply_contents_relocation,
    format_relocation_plan,
    plan_contents_relocation,
    resolve_project_dir,
)
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import discover_local_pdfs, normalize_nfc


def test_resolve_project_dir_validation_and_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """절대 경로, 워크스페이스 상대 경로, CWD 상대 경로 및 탈출 차단을 검증한다."""
    ws = tmp_path / "ws"
    ws.mkdir()
    proj = ws / "handcrafted-python"
    (proj / "contents").mkdir(parents=True)

    assert resolve_project_dir(proj, workspace_dir=ws) == proj.resolve()
    assert resolve_project_dir("handcrafted-python", workspace_dir=ws) == proj.resolve()

    local_cwd_proj = tmp_path / "cwd_proj"
    (local_cwd_proj / "contents").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    assert resolve_project_dir("cwd_proj", workspace_dir=ws) == local_cwd_proj.resolve()

    outside = tmp_path / "outside"
    outside.mkdir()
    escape_link = ws / "escape_link"
    escape_link.symlink_to(outside)

    for bad_input in ("", "bad\\path", "bad\x00path", "../escape", "escape_link"):
        with pytest.raises(ClassificationError):
            resolve_project_dir(bad_input, workspace_dir=ws)


def test_plan_and_apply_contents_relocation(tmp_path: Path) -> None:
    """충돌 없는 PDF만 이동하고 충돌/비-PDF/하위 디렉토리는 보존하며 캐시를 갱신한다."""
    ws = tmp_path / "ws"
    ws.mkdir()
    missing_contents = ws / "no_contents"
    missing_contents.mkdir()
    with pytest.raises(ClassificationError, match="contents/"):
        plan_contents_relocation("no_contents", workspace_dir=ws)

    proj = ws / "handcrafted-python"
    contents = proj / "contents"
    contents.mkdir(parents=True)

    nfd_name = unicodedata.normalize("NFD", "파이썬책.pdf")
    (contents / nfd_name).write_bytes(b"%PDF-1.4\n%BookA\n")
    (contents / "notes.txt").write_text("ignore", encoding="utf-8")
    (contents / "BookC").mkdir()

    # BookB는 이미 대상 파일이 존재하므로 충돌 처리
    (contents / "BookB.pdf").write_bytes(b"%PDF-1.4\n%RootConflict\n")
    (contents / "BookB").mkdir()
    (contents / "BookB" / "BookB.pdf").write_bytes(b"%PDF-1.4\n%Existing\n")

    plan = plan_contents_relocation(proj, workspace_dir=ws)
    assert len(plan.moves) == 1
    assert len(plan.conflicts) == 1
    preview = format_relocation_plan(plan, applied=False)
    assert "옮길 PDF 1개 · 충돌 1개" in preview
    assert "--apply" in preview
    assert "⚠️ 충돌 건너뜀" in preview

    cache_path = tmp_path / "local_contents.json"
    applied = apply_contents_relocation(proj, workspace_dir=ws, cache_path=cache_path)
    assert len(applied.moves) == 1
    assert not (contents / nfd_name).exists()
    nfc_stem = unicodedata.normalize("NFC", "파이썬책")
    assert (contents / nfc_stem / f"{nfc_stem}.pdf").is_file()
    # 충돌 파일은 건드리지 않고, 캐시는 갱신됨
    assert (contents / "BookB.pdf").is_file()
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    assert f"handcrafted-python/contents/{nfc_stem}/{nfc_stem}.pdf" in cached

    done_report = format_relocation_plan(applied, applied=True)
    assert "이동 완료 1개 · 충돌 1개" in done_report
    assert "--apply" not in done_report

    # 다시 실행 시 이동할 항목 0개 → cache_path 미재작성 분기도 커버
    cache_path.unlink()
    second = apply_contents_relocation(proj, workspace_dir=ws, cache_path=cache_path)
    assert len(second.moves) == 0
    assert not cache_path.exists()
    empty_preview = format_relocation_plan(second, applied=False)
    assert "--apply" not in empty_preview


def test_flatten_nested_nfd_symlinks_and_preserve_non_pdf_dirs(tmp_path: Path) -> None:
    """--flatten 모드는 다단계 중첩·NFD 폴더/파일·깨진 심볼릭링크·.DS_Store를 정준화하고 비-PDF 폴더는 보존한다."""
    ws = tmp_path / "ws"
    contents = ws / "handcrafted-cpp" / "contents"
    (contents / ".ocr").mkdir(parents=True)
    (contents / ".ocr" / "Hidden.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")

    # 1) 다단계 중첩 + .DS_Store + 깨진 심볼릭 링크가 될 대상
    (contents / "BPF-tooling").mkdir(parents=True)
    nfd_bpf = unicodedata.normalize("NFD", "BPF-성능-분석.pdf")
    (contents / "BPF-tooling" / nfd_bpf).write_bytes(b"%PDF-1.4\nBPF\n%%EOF\n")
    (contents / "BPF-tooling" / ".DS_Store").write_bytes(b"junk")

    (contents / "linux" / "01_tlpi" / "man-pages").mkdir(parents=True)
    (contents / "linux" / "01_tlpi" / "man-pages" / "README.txt").write_text("keep", encoding="utf-8")
    (contents / "linux" / "01_tlpi" / "TLPI-1.pdf").write_bytes(b"%PDF-1.4\nTLPI\n%%EOF\n")
    (contents / "linux" / "03_bpf_link").symlink_to("../BPF-tooling")

    # 2) 이미 1단계이나 폴더명이 NFD인 항목 + 이미 빈 NFC 폴더가 미리 존재하는 항목 + 중복 이름 충돌
    nfd_kor_dir = contents / unicodedata.normalize("NFD", "한글교재")
    nfd_kor_dir.mkdir()
    (nfd_kor_dir / unicodedata.normalize("NFD", "한글교재.pdf")).write_bytes(b"%PDF-1.4\nKOR\n%%EOF\n")

    (contents / "PreExist").mkdir()
    (contents / "c-and-cpp" / "01").mkdir(parents=True)
    (contents / "c-and-cpp" / "01" / "PreExist.pdf").write_bytes(b"%PDF-1.4\nPRE\n%%EOF\n")
    (contents / "dup1").mkdir()
    (contents / "dup1" / "SameName.pdf").write_bytes(b"%PDF-1.4\n1\n%%EOF\n")
    (contents / "dup2").mkdir()
    (contents / "dup2" / "SameName.pdf").write_bytes(b"%PDF-1.4\n2\n%%EOF\n")

    applied = apply_contents_relocation("handcrafted-cpp", workspace_dir=ws, flatten_nested=True)
    assert len(applied.moves) == 5
    assert len(applied.conflicts) == 1

    assert not (contents / "BPF-tooling").exists()
    assert not (contents / "c-and-cpp").exists()
    assert not (contents / "linux" / "03_bpf_link").is_symlink()
    assert (contents / "linux" / "01_tlpi" / "man-pages" / "README.txt").is_file()

    disk_dirs = {p.name for p in contents.iterdir() if p.is_dir()}
    assert unicodedata.normalize("NFC", "한글교재") in disk_dirs
    assert unicodedata.normalize("NFC", "BPF-성능-분석") in disk_dirs

    second = plan_contents_relocation("handcrafted-cpp", workspace_dir=ws, flatten_nested=True)
    assert len(second.moves) == 0
    assert len(second.conflicts) == 1


def test_cli_organize_flatten_and_apply(tmp_path: Path) -> None:
    """CLI `doctree organize <proj> --flatten [--apply]` 동작을 검증한다."""
    ws = tmp_path / "ws"
    nested = ws / "handcrafted-cpp" / "contents" / "sub"
    nested.mkdir(parents=True)
    (nested / "Tour.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    cache_file = tmp_path / "cache.json"

    buf = io.StringIO()
    test_console = Console(file=buf, width=120, force_terminal=False, color_system=None)
    with patch.object(cli, "console", test_console):
        rc1 = cli.main(["organize", "handcrafted-cpp", "--flatten", "--workspace-dir", str(ws)])
        assert rc1 == 0
        assert "옮길 PDF 1개" in buf.getvalue()
        assert (nested / "Tour.pdf").is_file()

        buf.truncate(0)
        buf.seek(0)
        rc2 = cli.main(
            [
                "organize",
                "handcrafted-cpp",
                "--flatten",
                "--apply",
                "--workspace-dir",
                str(ws),
                "--cache-file",
                str(cache_file),
            ]
        )
        assert rc2 == 0
        assert "이동 완료 1개" in buf.getvalue()
        assert (ws / "handcrafted-cpp" / "contents" / "Tour" / "Tour.pdf").is_file()
        assert not nested.exists()


@settings(max_examples=25, deadline=None)
@given(
    stems=st.lists(
        st.from_regex(r"[A-Za-z가-힣0-9][A-Za-z가-힣0-9_-]{0,10}", fullmatch=True),
        min_size=1,
        max_size=4,
        unique_by=lambda s: normalize_nfc(s).lower(),
    )
)
def test_property_fuzz_flatten_idempotence(stems: list[str], tmp_path_factory: pytest.TempPathFactory) -> None:
    """임의 중첩·NFD 한글 도서명에 대해 --flatten 적용 후 모든 PDF는 1단계 NFC 정준 경로에 위치하며 재실행 시 멱등하다."""
    ws = tmp_path_factory.mktemp("fuzz_org")
    contents = ws / "proj" / "contents"
    contents.mkdir(parents=True)
    for idx, stem in enumerate(stems):
        nfd_stem = unicodedata.normalize("NFD", stem)
        folder = contents / f"depth_{idx}" / "nested"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{nfd_stem}.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")

    apply_contents_relocation("proj", workspace_dir=ws, flatten_nested=True)
    for pdf in discover_local_pdfs([contents]):
        parts = pdf.relative_to(contents).parts
        expected = normalize_nfc(pdf.stem)
        assert parts == (expected, f"{expected}.pdf")
    rerun = apply_contents_relocation("proj", workspace_dir=ws, flatten_nested=True)
    assert rerun.moves == ()
    assert rerun.conflicts == ()

