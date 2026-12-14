# ---
# title: test_project_resetter
# description: 프로젝트 뼈대 초기화(project_resetter.py) 및 doctree scaffold --reset 명령 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-30'
# updated_date: '2026-12-11'
# ---
# [왜] doctree scaffold --reset이 파생 산출물만 정리하고 contents 원본, .opensource/.book-sources 심볼릭 링크를 멱등하게 보존함을 검증한다.
# [동작] 오염된 트랙 픽스처, 보호 경로 차단, 서브프로세스 E2E 및 Hypothesis 임의 심볼릭 링크 보존·2회 실행 멱등성을 단언한다.
# [확인] pytest tests/runtime_env/test_project_resetter.py --cov=doctree.runtime_env.project_resetter --cov-branch 100% 통과.
# [한계] 실제 워크스페이스 트랙에 대한 파괴적 --apply는 실행하지 않고 격리된 임시 디렉토리에서만 수행한다.
"""프로젝트 뼈대 초기화(`project_resetter.py` 및 `doctree scaffold --reset`) 단위·통합·E2E 테스트."""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test
from rich.console import Console

from doctree import runtime_env
from doctree.doctree_cli import command_dispatcher as cli
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.project_resetter import (
    ScaffoldResetOptions,
    _unlink_or_rmtree,
    apply_scaffold_reset,
    format_scaffold_reset_plan,
    plan_scaffold_reset,
)
from doctree.runtime_env.project_scaffolder import verify_project_scaffold
from doctree.runtime_env.workspace_settings import BASE_DIR


def _build_dirty_handcrafted_track(track_dir: Path, ext_lib_target: Path) -> None:
    """다양한 파생 산출물·구형 설정·원본 데이터가 뒤섞인 테스트용 트랙을 구성한다."""
    (track_dir / ".git").mkdir(parents=True)
    (track_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (track_dir / "LICENSE").write_text("AGPL-3.0-only\n", encoding="utf-8")
    (track_dir / ".doctree-track.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "track": "sample-track",
                "target_lang": "cpp",
                "content_langs": ["cpp", "c"],
                "cli_entrypoint": "scripts/old_cli.py",
                "docs_in_readme": True,
                "gitignore_entries": ["/legacy_cache/"],
                "runner": {
                    "compile_check": ["clang++", "-fsyntax-only", "{file}"],
                    "run": ["clang++", "{main}"],
                    "test": ["ctest", "{dir}"],
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    (track_dir / "CMakeLists.txt").write_text("project(old)\n", encoding="utf-8")
    for idx in range(16):
        extra = track_dir / f"legacy_dir_{idx:02d}"
        extra.mkdir()
        (extra / "junk.txt").write_text("junk\n", encoding="utf-8")

    # 파생 폴더 및 스크립트 잔재
    (track_dir / "content_data" / "BookA").mkdir(parents=True)
    (track_dir / "content_data" / "BookA" / "chap01.txt").write_text("ir\n", encoding="utf-8")
    (track_dir / "practice" / "BookA").mkdir(parents=True)
    (track_dir / "tips").mkdir(parents=True)
    (track_dir / "tips" / "snippets.md").write_text("# old\n", encoding="utf-8")
    (track_dir / "scripts").mkdir(parents=True)
    (track_dir / "scripts" / "old_cli.py").write_text("print(1)\n", encoding="utf-8")
    (track_dir / "scripts" / "run.sh").write_text("#!/usr/bin/env bash\necho old\n", encoding="utf-8")

    # .opensource & .book-sources: 심볼릭 링크는 보존, 일반 파일은 삭제 대상
    oss = track_dir / ".opensource"
    oss.mkdir()
    os.symlink(ext_lib_target, oss / "googletest")
    (oss / "stray_note.txt").write_text("remove me\n", encoding="utf-8")

    books = track_dir / ".book-sources"
    books.mkdir()
    os.symlink(ext_lib_target, books / "Pro-Spring-7")
    (books / "stray_book_note.txt").write_text("remove me\n", encoding="utf-8")

    # contents/: (1) PDF+파생 .md, (2) 법령 텍스트 원문, (3) 하위 폴더만 있는 레퍼런스, (4) 빈 폴더, (5) 루트 파일/매니페스트, (6) 중첩 .ocr
    cdir = track_dir / "contents"
    (cdir / ".ocr-cache" / "sub" / ".DS_Store").mkdir(parents=True)
    (cdir / "_packs_manifest.json").write_text("{}\n", encoding="utf-8")
    (cdir / "raw_web_crawl.md").write_text("# Official Docs\n", encoding="utf-8")

    book_bin = cdir / "BookBin"
    (book_bin / ".ocr").mkdir(parents=True)
    (book_bin / ".ocr" / "page_0001.ocr.txt").write_text("ocr\n", encoding="utf-8")
    (book_bin / "BookBin.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    (book_bin / "BookBin.md").write_text("# extracted\n", encoding="utf-8")
    (book_bin / "metadata.json").write_text("{}\n", encoding="utf-8")

    law_raw = cdir / "LawStatute"
    law_raw.mkdir()
    (law_raw / "LawStatute.md").write_text("# 제1조(목적)\n", encoding="utf-8")
    (law_raw / "metadata.json").write_text('{"source":"law.go.kr"}\n', encoding="utf-8")

    nested_ref = cdir / "CppRefHtml"
    (nested_ref / "html").mkdir(parents=True)
    (nested_ref / "html" / "index.html").write_text("<html/>\n", encoding="utf-8")

    (cdir / "EmptyBookDir").mkdir()


def _assert_clean_handcrafted_skeleton(track: Path) -> None:
    ok, missing = verify_project_scaffold("handcrafted", track)
    assert ok is True and missing == ()
    assert (track / ".git" / "HEAD").is_file()
    assert (track / "LICENSE").is_file()
    assert (track / ".opensource" / "googletest").is_symlink()
    assert not (track / ".opensource" / "stray_note.txt").exists()
    assert (track / ".book-sources" / "Pro-Spring-7").is_symlink()
    assert not (track / ".book-sources" / "stray_book_note.txt").exists()
    assert not (track / "CMakeLists.txt").exists()
    assert list((track / "content_data").iterdir()) == []
    assert list((track / "practice").iterdir()) == []
    assert list((track / "tips").iterdir()) == []
    assert len(list((track / "scripts").iterdir())) == 6
    assert (track / "contents" / "BookBin" / "BookBin.pdf").is_file()
    assert not (track / "contents" / "BookBin" / "BookBin.md").exists()
    assert not (track / "contents" / "BookBin" / ".ocr").exists()
    assert (track / "contents" / "LawStatute" / "LawStatute.md").is_file()
    assert (track / "contents" / "CppRefHtml" / "html" / "index.html").is_file()
    assert (track / "contents" / "raw_web_crawl.md").is_file()
    assert not (track / "contents" / "EmptyBookDir").exists()


@pytest.mark.unit
def test_plan_and_apply_scaffold_reset_preserves_raw_and_git(tmp_path: Path) -> None:
    """Dry-run은 파일을 보존하고, apply_scaffold_reset은 순수 뼈대 + contents 원본 + .git/LICENSE만 남긴다."""
    assert runtime_env.apply_scaffold_reset is apply_scaffold_reset
    ws = tmp_path / "ws"
    ws.mkdir()
    ext_lib = tmp_path / "ext_gtest"
    ext_lib.mkdir()
    track = ws / "handcrafted-cpp"
    _build_dirty_handcrafted_track(track, ext_lib)

    opts = ScaffoldResetOptions(workspace_dir=ws)
    dry_plan = plan_scaffold_reset("handcrafted", track, options=opts)
    assert dry_plan.track_lang == "cpp"
    assert {"CMakeLists.txt", "contents/BookBin/BookBin.md", "contents/EmptyBookDir"} <= set(dry_plan.removed_paths)
    assert {"contents/BookBin/BookBin.pdf", "contents/LawStatute", "contents/CppRefHtml"} <= set(dry_plan.preserved_raw_items)
    assert ".opensource/googletest" not in dry_plan.removed_paths
    assert ".book-sources" not in dry_plan.removed_paths
    assert ".book-sources/Pro-Spring-7" not in dry_plan.removed_paths
    assert ".book-sources/stray_book_note.txt" in dry_plan.removed_paths
    assert (track / "CMakeLists.txt").is_file()
    assert "... 외 " in format_scaffold_reset_plan(dry_plan, applied=False)

    applied_plan = apply_scaffold_reset("handcrafted", track, options=opts)
    assert "적용 완료" in format_scaffold_reset_plan(applied_plan, applied=True)
    _assert_clean_handcrafted_skeleton(track)

    manifest = yaml.safe_load((track / ".doctree-track.yaml").read_text(encoding="utf-8"))
    assert manifest["track"] == "sample-track"
    assert manifest["content_langs"] == ["cpp", "c"]
    assert "cli_entrypoint" not in manifest
    assert manifest["runner"]["compile_check"] == ["clang++", "-fsyntax-only", "{file}"]


@pytest.mark.unit
def test_reset_new_or_minimal_dirs_and_guard_rails(tmp_path: Path) -> None:
    """빈/미존재 폴더 초기화, --lang 지정, 부분 runner, toolchain 프로필 및 보호 경로 차단 분기를 검증한다."""
    ws = tmp_path / "ws"
    ws.mkdir()

    # 1) 보호 경로(워크스페이스 루트, BASE_DIR, 심볼릭 링크) 차단
    with pytest.raises(ClassificationError, match="보호된 컨트롤러·워크스페이스"):
        plan_scaffold_reset("handcrafted", ws, options=ScaffoldResetOptions(workspace_dir=ws))
    with pytest.raises(ClassificationError, match="보호된 컨트롤러·워크스페이스"):
        plan_scaffold_reset("handcrafted", BASE_DIR, options=ScaffoldResetOptions(workspace_dir=ws))

    sym_track = ws / "dev-toolchain"
    os.symlink(ws, sym_track)
    with pytest.raises(ClassificationError, match="심볼릭 링크 디렉토리"):
        plan_scaffold_reset("toolchain", sym_track, options=ScaffoldResetOptions(workspace_dir=ws))

    # 2) 빈 --lang 거부
    with pytest.raises(ClassificationError, match="--lang 값은 비어 있을 수 없습니다"):
        plan_scaffold_reset("handcrafted", ws / "new-track", options=ScaffoldResetOptions(target_lang="   ", workspace_dir=ws))

    # 3) 아직 생성되지 않은 신규 디렉토리에 기본 언어(python)로 --reset --apply 실행
    fresh = ws / "brand-new"
    plan_fresh = apply_scaffold_reset("handcrafted", fresh, options=ScaffoldResetOptions(workspace_dir=ws))
    assert plan_fresh.removed_paths == ()
    assert plan_fresh.track_lang == "python"
    assert verify_project_scaffold("handcrafted", fresh) == (True, ())
    short_report = format_scaffold_reset_plan(plan_fresh, applied=True)
    assert "... 외 " not in short_report

    # 4) 기존 매니페스트의 언어 변경(--lang ts) 및 compile_check만 있는 부분 runner 분기
    partial = ws / "partial-runner"
    partial.mkdir()
    (partial / ".doctree-track.yaml").write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "track": "partial-runner",
                "target_lang": "js",
                "runner": {"compile_check": ["tsc", "--noEmit", "{file}"]},
            }
        ),
        encoding="utf-8",
    )
    apply_scaffold_reset("handcrafted", partial, options=ScaffoldResetOptions(target_lang="ts", workspace_dir=ws))
    updated_m = yaml.safe_load((partial / ".doctree-track.yaml").read_text(encoding="utf-8"))
    assert updated_m["target_lang"] == "ts"
    assert updated_m["content_langs"] == ["ts"]
    assert updated_m["runner"] == {"compile_check": ["tsc", "--noEmit", "{file}"]}

    # 5) toolchain 프로필(track_lang=None), runner 미지정 매니페스트 및 이미 사라진 경로 _unlink_or_rmtree 안전 무시
    no_runner = ws / "no-runner"
    no_runner.mkdir()
    (no_runner / ".doctree-track.yaml").write_text(
        yaml.safe_dump({"schema_version": 1, "track": "no-runner", "target_lang": "python"}),
        encoding="utf-8",
    )
    apply_scaffold_reset("handcrafted", no_runner, options=ScaffoldResetOptions(workspace_dir=ws))
    assert "runner" not in yaml.safe_load((no_runner / ".doctree-track.yaml").read_text(encoding="utf-8"))

    tc_dir = ws / "my-tc"
    tc_dir.mkdir()
    plan_tc = apply_scaffold_reset("toolchain", tc_dir, options=ScaffoldResetOptions(workspace_dir=ws))
    assert plan_tc.track_lang is None
    assert verify_project_scaffold("toolchain", tc_dir) == (True, ())
    _unlink_or_rmtree(tmp_path / "nonexistent_ghost_path")


@pytest.mark.e2e
def test_cli_scaffold_reset_flags_and_subprocess_e2e(tmp_path: Path) -> None:
    """CLI `doctree scaffold --reset [--apply]` 플래그 검증 및 실제 서브프로세스 E2E 실행을 확인한다."""
    ws = tmp_path / "ws"
    ws.mkdir()
    proj = ws / "law-demo"
    (proj / "contents" / "K-IFRS-1117").mkdir(parents=True)
    (proj / "contents" / "K-IFRS-1117" / "K-IFRS-1117.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    (proj / "contents" / "K-IFRS-1117" / "K-IFRS-1117.md").write_text("# derived\n", encoding="utf-8")
    (proj / "bundles").mkdir()

    buf = io.StringIO()
    test_console = Console(file=buf, width=120, force_terminal=False, color_system=None)
    with patch.object(cli, "console", test_console), patch.object(cli, "error_console", test_console):
        # 상호 배타 플래그 오류 검증
        assert cli.main(["scaffold", "handcrafted", str(proj), "--check", "--reset"]) == 1
        assert "--check와 --reset은 함께 사용할 수 없습니다" in buf.getvalue()

        buf.truncate(0)
        buf.seek(0)
        assert cli.main(["scaffold", "handcrafted", str(proj), "--apply"]) == 1
        assert "--apply는 --reset 모드에서만" in buf.getvalue()

        # Dry-run CLI 호출
        buf.truncate(0)
        buf.seek(0)
        assert cli.main(["scaffold", "handcrafted", str(proj), "--reset", "--workspace-dir", str(ws)]) == 0
        assert "미리보기(Dry-run" in buf.getvalue()
        assert (proj / "bundles").is_dir()

        # In-process --reset --apply 호출 후 파생 폴더 재생성하여 subprocess E2E도 연속 검증
        buf.truncate(0)
        buf.seek(0)
        assert cli.main(["scaffold", "handcrafted", str(proj), "--reset", "--apply", "--workspace-dir", str(ws)]) == 0
        assert "적용 완료" in buf.getvalue()
        assert not (proj / "bundles").exists()
        (proj / "bundles").mkdir()
        (proj / "contents" / "K-IFRS-1117" / "K-IFRS-1117.md").write_text("# derived\n", encoding="utf-8")

    # 실제 CLI 서브프로세스 E2E (--reset --apply + --check)
    res_apply = subprocess.run(
        [
            sys.executable,
            "-m",
            "doctree.doctree_cli.command_dispatcher",
            "scaffold",
            "handcrafted",
            str(proj),
            "--reset",
            "--apply",
            "--lang",
            "python",
            "--workspace-dir",
            str(ws),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_apply.returncode == 0, res_apply.stderr
    assert "적용 완료" in res_apply.stdout
    assert not (proj / "bundles").exists()
    assert (proj / "contents" / "K-IFRS-1117" / "K-IFRS-1117.pdf").is_file()
    assert not (proj / "contents" / "K-IFRS-1117" / "K-IFRS-1117.md").exists()

    res_check = subprocess.run(
        [
            sys.executable,
            "-m",
            "doctree.doctree_cli.command_dispatcher",
            "scaffold",
            "handcrafted",
            str(proj),
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_check.returncode == 0, res_check.stderr
    assert "✅ 프로젝트 레이아웃 검증 통과" in res_check.stdout


_SYMLINK_NAME = st.from_regex(r"[A-Za-z0-9가-힣][A-Za-z0-9가-힣 _-]{0,16}", fullmatch=True).filter(
    lambda s: s.strip() == s
)


def _snapshot_tree(root: Path) -> dict[str, tuple[str, bytes | str]]:
    snap: dict[str, tuple[str, bytes | str]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            snap[rel] = ("symlink", os.readlink(p))
        elif p.is_file():
            snap[rel] = ("file", p.read_bytes())
        elif p.is_dir():
            snap[rel] = ("dir", "")
    return snap


@pytest.mark.unit
@settings(max_examples=30, deadline=None)
@given(
    book_links=st.lists(_SYMLINK_NAME, min_size=1, max_size=4, unique=True),
    oss_links=st.lists(_SYMLINK_NAME, min_size=1, max_size=4, unique=True),
)
def test_property_resetter_preserves_book_and_oss_symlinks_and_is_idempotent(
    book_links: list[str],
    oss_links: list[str],
) -> None:
    """임의 .book-sources/* 및 .opensource/* 심볼릭 링크는 절대 삭제되지 않으며 2회 --reset --apply는 완전 멱등이다."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        ws = base / "ws"
        target_pool = base / "targets"
        track = ws / "demo-track"
        (track / ".book-sources").mkdir(parents=True)
        (track / ".opensource").mkdir(parents=True)
        target_pool.mkdir(parents=True)

        for name in book_links:
            dst = target_pool / f"book_{name}"
            dst.mkdir(exist_ok=True)
            os.symlink(dst, track / ".book-sources" / name)
        for name in oss_links:
            dst = target_pool / f"oss_{name}"
            dst.mkdir(exist_ok=True)
            os.symlink(dst, track / ".opensource" / name)
        (track / ".book-sources" / "stray.txt").write_text("junk\n", encoding="utf-8")
        (track / ".opensource" / "stray.txt").write_text("junk\n", encoding="utf-8")
        (track / "unexpected_root.tmp").write_text("junk\n", encoding="utf-8")

        opts = ScaffoldResetOptions(workspace_dir=ws)
        plan0 = plan_scaffold_reset("handcrafted", track, options=opts)
        assert ".book-sources" not in plan0.removed_paths
        assert ".opensource" not in plan0.removed_paths
        for name in book_links:
            assert f".book-sources/{name}" not in plan0.removed_paths
        for name in oss_links:
            assert f".opensource/{name}" not in plan0.removed_paths

        apply_scaffold_reset("handcrafted", track, options=opts)
        state_after_1 = _snapshot_tree(track)
        for name in book_links:
            assert (track / ".book-sources" / name).is_symlink()
        for name in oss_links:
            assert (track / ".opensource" / name).is_symlink()
        assert not (track / ".book-sources" / "stray.txt").exists()
        assert not (track / ".opensource" / "stray.txt").exists()

        plan2 = apply_scaffold_reset("handcrafted", track, options=opts)
        assert plan2.removed_paths == ()
        assert _snapshot_tree(track) == state_after_1


class _ProjectScaffoldResetStateMachine(RuleBasedStateMachine):
    def __init__(self) -> None:
        super().__init__()
        self.root = Path(tempfile.mkdtemp())
        self.ws = self.root / "ws"
        self.track = self.ws / "demo-track"
        self.track.mkdir(parents=True)
        self.expected_pdfs: dict[str, str] = {}
        self.seq = 0
        apply_scaffold_reset("handcrafted", self.track, options=ScaffoldResetOptions(workspace_dir=self.ws))

    def teardown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    @rule()
    def rule_add_original_pdf(self) -> None:
        self.seq += 1
        book = f"Book_{self.seq}"
        pdf_dir = self.track / "contents" / book
        pdf_dir.mkdir(parents=True, exist_ok=True)
        payload = f"%PDF-1.4\ncontent-{self.seq}\n%%EOF\n".encode()
        (pdf_dir / f"{book}.pdf").write_bytes(payload)
        self.expected_pdfs[f"{book}/{book}.pdf"] = hashlib.sha256(payload).hexdigest()

    @rule(junk_kind=st.sampled_from(["derived_md", "bundle_dir", "stray_root"]))
    def rule_dirty_workspace(self, junk_kind: str) -> None:
        self.seq += 1
        if junk_kind == "derived_md":
            d = self.track / "contents" / f"Derived_{self.seq}"
            d.mkdir(parents=True, exist_ok=True)
            (d / "notes.md").write_text("# derived\n", encoding="utf-8")
        elif junk_kind == "bundle_dir":
            (self.track / "bundles").mkdir(exist_ok=True)
            (self.track / "bundles" / f"b_{self.seq}.txt").write_text("x", encoding="utf-8")
        else:
            (self.track / f"stray_{self.seq}.tmp").write_text("junk", encoding="utf-8")

    @rule()
    def rule_reset(self) -> None:
        apply_scaffold_reset("handcrafted", self.track, options=ScaffoldResetOptions(workspace_dir=self.ws))
        assert verify_project_scaffold("handcrafted", self.track) == (True, ())
        assert not (self.track / "bundles").exists()

    @invariant()
    def invariant_original_pdfs_preserved_byte_for_byte(self) -> None:
        contents_root = self.track / "contents"
        actual = {
            p.relative_to(contents_root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(contents_root.rglob("*.pdf"))
            if p.is_file()
        }
        assert actual == self.expected_pdfs


@pytest.mark.unit
def test_stateful_project_scaffold_reset_machine() -> None:
    """[Stateful] RuleBasedStateMachine으로 임의 원본 PDF·파생 잡파일 추가 및 --reset --apply 반복 시 원본 보존을 검증한다."""
    run_state_machine_as_test(
        _ProjectScaffoldResetStateMachine,
        settings=settings(max_examples=15, stateful_step_count=8, deadline=None),
    )


@pytest.mark.unit
def test_resetter_mutation_boundaries_symlink_ancestor_transients_and_report_truncation(tmp_path: Path) -> None:
    """[Mutation Kill] 중간 심링크 조상 차단, .DS_Store/.ocr/_*.json 정리 경계, 빈 부모 정리 및 15/17건 리포트 경계를 검증한다."""
    ws = tmp_path / "ws"
    real_parent = tmp_path / "real_parent"
    (real_parent / "child_track").mkdir(parents=True)
    ws.mkdir()
    os.symlink(real_parent, ws / "sym_parent")

    # 1) 워크스페이스 하위 중간 조상이 심볼릭 링크인 경로 차단 (Mutation L85/L86/L94 kill)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        plan_scaffold_reset("handcrafted", ws / "sym_parent" / "child_track", options=ScaffoldResetOptions(workspace_dir=ws))

    # 2) contents/ 직속 _*.json, .DS_Store, .ocr/ 및 PDF 도서 폴더의 파생 .md는 삭제, keep.json·_keep.pdf·로컬 마크다운 코퍼스는 보존
    track = ws / "mut-track"
    book_dir = track / "contents" / "Book"
    local_corpus = track / "contents" / "LocalCorpus"
    book_dir.mkdir(parents=True)
    local_corpus.mkdir(parents=True)
    (track / "contents" / ".DS_Store").write_text("mac", encoding="utf-8")
    (track / "contents" / ".ocr").mkdir()
    (track / "contents" / ".ocr" / "page1.txt").write_text("ocr", encoding="utf-8")
    (track / "contents" / "_ocr_cache.json").write_text("{}", encoding="utf-8")
    (track / "contents" / "keep.json").write_text("{}", encoding="utf-8")
    (track / "contents" / "_keep.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    (book_dir / "Book.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
    (book_dir / "derived.md").write_text("# derived\n", encoding="utf-8")
    (local_corpus / "note.md").write_text("# local corpus\n", encoding="utf-8")

    apply_scaffold_reset("handcrafted", track, options=ScaffoldResetOptions(workspace_dir=ws))
    assert not (track / "contents" / ".DS_Store").exists()
    assert not (track / "contents" / ".ocr").exists()
    assert not (track / "contents" / "_ocr_cache.json").exists()
    assert not (book_dir / "derived.md").exists()
    assert (track / "contents" / "keep.json").is_file()
    assert (track / "contents" / "_keep.pdf").is_file()
    assert (book_dir / "Book.pdf").is_file()
    assert (local_corpus / "note.md").is_file()
    assert (track / "contents").is_dir()

    # 2b) TOCTOU 삭제 상위 심링크 변조 차단 (_unlink_or_rmtree boundary_root guard — Mutation L255/L262 kill)
    outside_dir = tmp_path / "outside_victim_dir"
    outside_dir.mkdir()
    victim = outside_dir / "precious.txt"
    victim.write_text("do-not-delete", encoding="utf-8")
    tampered = track / "tampered_link"
    os.symlink(outside_dir, tampered)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        _unlink_or_rmtree(tampered / "precious.txt", boundary_root=track)
    assert victim.read_text(encoding="utf-8") == "do-not-delete"
    tampered.unlink()

    # 3) 리포트 15건 정확 경계(절단 없음) vs 17건("... 외 2건") 검증 (Mutation L334/L335 kill)
    for idx in range(15):
        (track / f"junk_{idx:02d}.tmp").write_text("x", encoding="utf-8")
    plan_15 = plan_scaffold_reset("handcrafted", track, options=ScaffoldResetOptions(workspace_dir=ws))
    assert len(plan_15.removed_paths) == 15
    assert "... 외 " not in format_scaffold_reset_plan(plan_15, applied=False)

    for idx in range(15, 17):
        (track / f"junk_{idx:02d}.tmp").write_text("x", encoding="utf-8")
    plan_17 = plan_scaffold_reset("handcrafted", track, options=ScaffoldResetOptions(workspace_dir=ws))
    assert len(plan_17.removed_paths) == 17
    assert "... 외 2개" in format_scaffold_reset_plan(plan_17, applied=False)


@pytest.mark.unit
def test_r5_resetter_relative_cwd_symlink_ancestor_and_contents_symlink_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[Round 5 보안 회귀] 상대경로 심링크 CWD 조상 우회와 contents/ 심링크 외부 순회·노출을 차단한다."""
    ws = tmp_path / "reset_ws"
    ws.mkdir()
    outside = tmp_path / "reset_outside"
    (outside / "sub_proj").mkdir(parents=True)
    link_dir = ws / "link_dir"
    link_dir.symlink_to(outside)

    # 1) 논리 PWD가 심링크 CWD(reset_ws/link_dir)인 상대경로 호출 차단
    monkeypatch.chdir(link_dir)
    monkeypatch.setenv("PWD", str(link_dir))
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        plan_scaffold_reset("handcrafted", "sub_proj", options=ScaffoldResetOptions(workspace_dir=ws))

    # 2) PWD가 현재 CWD와 불일치하거나 존재하지 않을 때도 os.path.abspath 폴백이 정상 동작한다
    safe_dir = ws / "safe_parent"
    (safe_dir / "ok_proj").mkdir(parents=True)
    monkeypatch.chdir(safe_dir)
    monkeypatch.setenv("PWD", str(ws / "nonexistent_pwd_dir"))
    assert plan_scaffold_reset("handcrafted", "ok_proj", options=ScaffoldResetOptions(workspace_dir=ws)).target_dir == (
        safe_dir / "ok_proj"
    ).resolve()
    monkeypatch.setenv("PWD", str(outside))
    assert plan_scaffold_reset("handcrafted", "ok_proj", options=ScaffoldResetOptions(workspace_dir=ws)).target_dir == (
        safe_dir / "ok_proj"
    ).resolve()
    monkeypatch.delenv("PWD", raising=False)
    assert plan_scaffold_reset("handcrafted", "ok_proj", options=ScaffoldResetOptions(workspace_dir=ws)).target_dir == (
        safe_dir / "ok_proj"
    ).resolve()

    # 3) contents/ 자체가 심링크인 프로젝트는 외부 파일을 순회하거나 계획에 노출하지 않는다
    ext_contents = tmp_path / "ext_contents_secret"
    (ext_contents / "SecretBook").mkdir(parents=True)
    (ext_contents / "SecretBook" / "SecretBook.pdf").write_bytes(b"%PDF-1.7\n%%EOF\n")
    (ext_contents / "SecretBook" / "derived.txt").write_text("KEEP_OUTSIDE\n", encoding="utf-8")
    proj2 = ws / "proj2"
    proj2.mkdir()
    (proj2 / "contents").symlink_to(ext_contents)
    plan2 = plan_scaffold_reset("handcrafted", proj2, options=ScaffoldResetOptions(workspace_dir=ws))
    assert plan2.removed_paths == ()
    assert plan2.preserved_raw_items == ()



