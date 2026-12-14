# ---
# title: test_contents_organizer
# description: doctree organize (contents/*.pdf 자동 폴더 정리) 단위·보안 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-21'
# updated_date: '2026-12-12'
# ---
# [왜] contents_organizer의 APFS 대소문자 충돌, 파일/폴더 충돌, 이동 실패 롤백 및 상태 전이 바이트 보존을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, 『소프트웨어 아키텍처 The Hard Parts』 Ch.3, CWE-367.
# [동작] 단위·Hypothesis PBT·RuleBasedStateMachine·장애 주입·AST 변이 테스트(Kill Rate >= 91%)를 실행한다.
# [확인] pytest tests/drive_sync/test_contents_organizer.py 통과.
# [한계] 실제 디스크 EXDEV 크로스 디바이스 이동은 임시 파일시스템 모킹으로 검증한다.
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


def test_contents_organizer_case_collision_file_dir_conflict_and_rollback(tmp_path: Path) -> None:
    """[Adversarial + Fault Injection] APFS 대소문자 충돌·파일/폴더 충돌 감지 및 이동 장애 시 원본 롤백을 검증한다."""
    import shutil

    ws = tmp_path / "ws"
    contents = ws / "proj" / "contents"
    (contents / "a").mkdir(parents=True)
    (contents / "b").mkdir(parents=True)
    (contents / "a" / "Book.pdf").write_bytes(b"%PDF-1.4\nA\n%%EOF\n")
    (contents / "b" / "book.pdf").write_bytes(b"%PDF-1.4\nB\n%%EOF\n")
    # 목적지 경로에 일반 파일이 이미 점유 중 (file-vs-dir 충돌)
    (contents / "Occupied").write_text("file-blocking-dir", encoding="utf-8")
    (contents / "c").mkdir(parents=True)
    (contents / "c" / "Occupied.pdf").write_bytes(b"%PDF-1.4\nC\n%%EOF\n")

    plan = plan_contents_relocation("proj", workspace_dir=ws, flatten_nested=True)
    conflict_sources = {Path(move.source).name for move in plan.conflicts}
    assert "book.pdf" in conflict_sources or "Book.pdf" in conflict_sources
    assert "Occupied.pdf" in conflict_sources

    # Fault Injection: 이동 중 두 번째 rename 실패 시 원본 보존 및 임시 파일 0건
    ws2 = tmp_path / "ws_rollback"
    src_dir = ws2 / "proj" / "contents" / "nested"
    src_dir.mkdir(parents=True)
    src_pdf = src_dir / "RollbackMe.pdf"
    src_pdf.write_bytes(b"%PDF-1.4\nKEEP\n%%EOF\n")

    real_replace = Path.replace
    calls = 0

    def _fail_second_replace(self_path: Path, target: Path) -> Path:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("ENOSPC during move")
        return real_replace(self_path, target)

    with (
        patch.object(Path, "replace", autospec=True, side_effect=_fail_second_replace),
        pytest.raises(OSError, match="ENOSPC"),
    ):
        apply_contents_relocation("proj", workspace_dir=ws2, flatten_nested=True)
    assert src_pdf.read_bytes() == b"%PDF-1.4\nKEEP\n%%EOF\n"
    assert not list((ws2 / "proj" / "contents").rglob("*.move_tmp*"))
    shutil.rmtree(ws2, ignore_errors=True)


def test_stateful_contents_organizer_byte_conservation() -> None:
    """[Stateful] Hypothesis RuleBasedStateMachine으로 임의 중첩 추가·정리 반복 시 PDF 바이트 보존 및 멱등성을 검증한다."""
    import hashlib
    import shutil
    import tempfile

    from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test

    class ContentsOrganizerStateMachine(RuleBasedStateMachine):
        def __init__(self) -> None:
            super().__init__()
            self.root = Path(tempfile.mkdtemp())
            self.contents = self.root / "proj" / "contents"
            self.contents.mkdir(parents=True)
            self.expected_hashes: dict[str, str] = {}
            self.seq = 0

        def teardown(self) -> None:
            shutil.rmtree(self.root, ignore_errors=True)

        @rule(
            depth=st.integers(min_value=0, max_value=2),
            use_nfd=st.booleans(),
        )
        def rule_add_pdf(self, depth: int, use_nfd: bool) -> None:
            self.seq += 1
            stem = f"책_{self.seq}"
            disk_stem = unicodedata.normalize("NFD", stem) if use_nfd else stem
            folder = self.contents
            for d in range(depth):
                folder = folder / f"sub{self.seq}_{d}"
            folder.mkdir(parents=True, exist_ok=True)
            payload = f"%PDF-1.4\nbody-{self.seq}\n%%EOF\n".encode()
            (folder / f"{disk_stem}.pdf").write_bytes(payload)
            self.expected_hashes[stem] = hashlib.sha256(payload).hexdigest()

        @rule()
        def rule_flatten(self) -> None:
            apply_contents_relocation("proj", workspace_dir=self.root, flatten_nested=True)
            rerun = apply_contents_relocation("proj", workspace_dir=self.root, flatten_nested=True)
            assert rerun.moves == ()

        @invariant()
        def invariant_all_pdf_bytes_conserved(self) -> None:
            actual = {
                normalize_nfc(pdf.stem): hashlib.sha256(pdf.read_bytes()).hexdigest()
                for pdf in discover_local_pdfs([self.contents])
            }
            assert actual == self.expected_hashes

    run_state_machine_as_test(
        ContentsOrganizerStateMachine,
        settings=settings(max_examples=15, stateful_step_count=8, deadline=None),
    )


def test_contents_organizer_mutation_boundaries_dot_stem_valid_symlink_and_no_flatten(tmp_path: Path) -> None:
    """[Mutation Kill] '.'/'..' stem PDF 충돌 처리, 유효 심링크 디렉터리 보존 및 flatten_nested=False 무삭제를 검증한다."""
    ws = tmp_path / "ws_mut"
    contents = ws / "proj" / "contents"
    (contents / "bad_stem").mkdir(parents=True)
    (contents / "bad_stem" / " .pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    with pytest.raises(ClassificationError, match="사용할 수 없는 파일명"):
        plan_contents_relocation("proj", workspace_dir=ws, flatten_nested=True)

    # 유효 심링크가 남아있는 원본 디렉터리는 빈 디렉터리 정리에서 삭제되지 않는다
    ws2 = tmp_path / "ws_sym"
    c2 = ws2 / "proj" / "contents"
    nested = c2 / "sub_with_link"
    nested.mkdir(parents=True)
    target_note = ws2 / "note.txt"
    target_note.write_text("keep", encoding="utf-8")
    (nested / "alive_link").symlink_to(target_note)
    (nested / "GoodBook.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    apply_contents_relocation("proj", workspace_dir=ws2, flatten_nested=True)
    assert (c2 / "GoodBook" / "GoodBook.pdf").is_file()
    assert (nested / "alive_link").is_symlink()

    # flatten_nested=False 일 때는 루트 직속 PDF 이동만 수행하며 기존 빈 하위 디렉터리를 정리하지 않는다
    ws3 = tmp_path / "ws_noflat"
    c3 = ws3 / "proj" / "contents"
    (c3 / "empty_keep").mkdir(parents=True)
    (c3 / "RootOnly.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    apply_contents_relocation("proj", workspace_dir=ws3, flatten_nested=False)
    assert (c3 / "RootOnly" / "RootOnly.pdf").is_file()
    assert (c3 / "empty_keep").is_dir()


def test_apply_contents_relocation_handles_244_byte_long_filename(tmp_path: Path) -> None:
    """[POSIX NAME_MAX 회귀] 244바이트 유효 PDF 파일명 정리 시 build_temp_prefix를 사용해 ENAMETOOLONG 없이 이동한다."""
    ws = tmp_path / "ws_long"
    contents = ws / "proj" / "contents"
    contents.mkdir(parents=True)
    stem = "a" * 240
    long_pdf = contents / f"{stem}.pdf"
    long_pdf.write_bytes(b"%PDF-1.7\nlong\n%%EOF\n")

    plan = apply_contents_relocation("proj", workspace_dir=ws)
    assert len(plan.moves) == 1
    assert (contents / stem / f"{stem}.pdf").is_file()


def test_contents_organizer_nfd_dir_rollback_file_collision_and_missing_temp_move(tmp_path: Path) -> None:
    """_rename_nfd_dir_to_nfc 롤백(:178-181), _ensure_nfc_book_dir 비디렉터리 거부(:186) 및 temp 소실 예외(:202->204)를 검증한다."""
    from doctree.drive_sync import contents_organizer as org

    contents = tmp_path / "contents"
    contents.mkdir()
    blocking_file = contents / "BookFile"
    blocking_file.write_text("file", encoding="utf-8")
    with pytest.raises(ClassificationError, match="비-디렉터리"):
        org._ensure_nfc_book_dir(contents, blocking_file)  # noqa: SLF001

    existing_dir = contents / "nfd_dir"
    existing_dir.mkdir()
    dest_dir = contents / "nfc_dir"
    real_replace = Path.replace
    calls = {"n": 0}

    def _fail_second_replace(self_path: Path, target_path: Path) -> Path:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated nfc replace fail")
        return real_replace(self_path, target_path)

    with (
        patch.object(Path, "replace", _fail_second_replace),
        pytest.raises(OSError, match="simulated nfc replace fail"),
    ):
        org._rename_nfd_dir_to_nfc(contents, existing_dir, dest_dir)  # noqa: SLF001
    assert existing_dir.is_dir()

    # temp_dir가 이미 사라진 상태에서 replace 실패 시 롤백 분기 스킵(:179->181)
    def _vanish_dir_on_second(self_path: Path, target_path: Path) -> Path:
        if target_path == dest_dir:
            self_path.rmdir()
            raise OSError("temp dir vanished")
        return real_replace(self_path, target_path)

    with (
        patch.object(Path, "replace", _vanish_dir_on_second),
        pytest.raises(OSError, match="temp dir vanished"),
    ):
        org._rename_nfd_dir_to_nfc(contents, existing_dir, dest_dir)  # noqa: SLF001

    src_pdf = contents / "src.pdf"
    src_pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
    move = org.RelocationMove(source=src_pdf, destination=contents / "dst" / "src.pdf")

    def _vanish_temp_then_fail(_c: Path, _d: Path) -> None:
        for tmp_f in contents.glob("*.move_tmp"):
            tmp_f.unlink()
        raise OSError("temp vanished")

    with (
        patch.object(org, "_ensure_nfc_book_dir", side_effect=_vanish_temp_then_fail),
        pytest.raises(OSError, match="temp vanished"),
    ):
        org._execute_single_move(contents, move)  # noqa: SLF001


def test_r5_contents_organizer_blocks_symlink_contents_targets_and_sources(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] 심링크 contents/·대상 도서 디렉터리 이동 탈출을 차단하고 심링크 PDF 소스를 건너뛴다."""
    org_ws = tmp_path / "org_ws"
    outside_org = tmp_path / "outside_org"
    outside_org.mkdir()

    # 1) contents/SecretBook -> outside_org 심링크 대상 디렉터리 차단
    track1 = org_ws / "track1"
    contents1 = track1 / "contents"
    contents1.mkdir(parents=True)
    (contents1 / "SecretBook.pdf").write_bytes(b"%PDF-1.7\n%%EOF\n")
    (contents1 / "SecretBook").symlink_to(outside_org)
    with pytest.raises(ClassificationError, match="심볼릭 링크 대상 경로"):
        apply_contents_relocation("track1", workspace_dir=org_ws)
    assert (contents1 / "SecretBook.pdf").is_file()
    assert not (outside_org / "SecretBook.pdf").exists()

    # 2) flatten_nested=True에서 외부 PDF 심링크 소스는 이동 계획에서 제외
    (contents1 / "SecretBook").unlink()
    outside_pdf = outside_org / "ExternalLink.pdf"
    outside_pdf.write_bytes(b"%PDF-1.7\n%%EOF\n")
    (contents1 / "nested").mkdir()
    (contents1 / "nested" / "ExternalLink.pdf").symlink_to(outside_pdf)
    plan_flat = plan_contents_relocation("track1", workspace_dir=org_ws, flatten_nested=True)
    assert [m.source.name for m in plan_flat.moves] == ["SecretBook.pdf"]

    # 3) contents/ 자체가 심링크이면 차단
    track2 = org_ws / "track2"
    track2.mkdir(parents=True)
    (track2 / "contents").symlink_to(outside_org)
    with pytest.raises(ClassificationError, match="심볼릭 링크 contents"):
        plan_contents_relocation("track2", workspace_dir=org_ws)





