# ---
# title: test_project_scaffolder
# description: 프로젝트 스캐폴더와 doctree scaffold 명령의 테스트 (폐기된 파이프라인)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-11'
# ---
# [왜] 프로젝트 스캐폴더의 7대 표준 디렉토리 생성·보존·검증, 생성된 scripts/*.sh의 임시 폴더 누수 방지 및 공백·유니코드 경로 멱등성을 검증한다.
# [동작] handcrafted/toolchain 스캐폴딩, Hypothesis NFD/NFC 정규화, 실제 bash 실행(run/test/reset/locate/snippets/help)을 단언한다.
# [확인] pytest tests/runtime_env/test_project_scaffolder.py --cov=doctree.runtime_env.project_scaffolder --cov-branch 100% 통과.
# [한계] C++ 컴파일 경로(run.sh/test.sh)는 시스템 clang++가 있을 때 실제 컴파일·실행까지 검증한다.
"""프로젝트 구조 스캐폴딩 생성기(project_scaffolder.py) 및 `doctree scaffold` CLI 단위·통합 테스트."""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import unicodedata
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.runtime_env.project_scaffolder import (
    _ensure_gitignore_entries,
    _gitignore_entry_equivalents,
    _render_scaffold_file,
    scaffold_project,
    verify_project_scaffold,
)


def test_scaffold_handcrafted_research_toolchain_and_idempotency(tmp_path: Path):
    """handcrafted, research, toolchain 프로필 스캐폴딩 생성·보존·덮어쓰기 및 검증을 확인한다."""
    proj = tmp_path / "handcrafted-demo"

    # 1) 최초 스캐폴딩 전에는 verify 실패
    ok_before, missing_before = verify_project_scaffold("handcrafted", proj)
    assert ok_before is False
    assert {"dir:contents", "file:README.md", "gitignore:/contents/"} <= set(missing_before)

    # 2) 최초 스캐폴딩 실행
    res1 = scaffold_project("handcrafted", proj)
    assert res1.profile == "handcrafted"
    expected_dirs = {"content_data", "contents", "practice", "scripts", "tips", ".opensource", ".book-sources"}
    assert set(res1.created_dirs) == expected_dirs
    assert res1.existing_dirs == ()
    assert ".gitignore" in res1.created_files
    assert "scripts/run.sh" in res1.created_files
    assert "scripts/reset.sh" in res1.created_files
    assert (proj / "scripts" / "run.sh").stat().st_mode & 0o111
    assert (proj / "scripts" / "reset.sh").stat().st_mode & 0o111

    ok_after, missing_after = verify_project_scaffold("handcrafted", proj)
    assert ok_after is True
    assert missing_after == ()

    # 3) 기존 파일 수정 및 실행 권한 제거 후 재실행(overwrite=False): 기존 파일 보존 및 .sh 실행 권한 복구
    readme_path = proj / "README.md"
    readme_path.write_text("# Custom Handcrafted Readme\n", encoding="utf-8")
    run_sh = proj / "scripts" / "run.sh"
    run_sh.chmod(0o644)

    res2 = scaffold_project("handcrafted", proj, overwrite=False)
    assert res2.created_dirs == ()
    assert set(res2.existing_dirs) == expected_dirs
    assert "README.md" in res2.preserved_files
    assert ".gitignore" in res2.preserved_files
    assert readme_path.read_text(encoding="utf-8") == "# Custom Handcrafted Readme\n"
    assert run_sh.stat().st_mode & 0o111

    # 3b) overwrite=True 중 디스크 쓰기 장애(OSError) 발생 시 기존 README.md 보존 및 .tmp 정리 확인
    with (
        patch.object(Path, "replace", side_effect=OSError("simulated scaffold disk full")),
        pytest.raises(OSError, match="simulated scaffold disk full"),
    ):
        scaffold_project("handcrafted", proj, overwrite=True)
    assert readme_path.read_text(encoding="utf-8") == "# Custom Handcrafted Readme\n"
    assert not list(proj.glob(".*.tmp"))

    # 4) overwrite=True로 재실행 시 필수 파일 재생성
    res3 = scaffold_project("handcrafted", proj, overwrite=True)
    assert "README.md" in res3.created_files
    readme_rendered = readme_path.read_text(encoding="utf-8")
    assert "freeride (`handcrafted` 프로필)" in readme_rendered
    assert "assets/*.{png,svg}" in readme_rendered
    assert "PITFALLS.md" in readme_rendered
    assert "<도서명>/<장>/<절>" in readme_rendered and "트랙_또는_분류" not in readme_rendered
    structure_rendered = (proj / "PROJECT_STRUCTURE.md").read_text(encoding="utf-8")
    assert "PITFALLS.md" in structure_rendered
    assert "practice/<도서명>/<장>/<절>/" in structure_rendered
    guide_rendered = (proj / "PRACTICE_GUIDE.md").read_text(encoding="utf-8")
    assert "PITFALLS.md" in guide_rendered
    assert "-maxdepth 4" in (proj / "scripts" / "locate.sh").read_text(encoding="utf-8")
    assert 'exec doctree snippet "$@"' in (proj / "scripts" / "snippets.sh").read_text(encoding="utf-8")
    assert "practice/<도서명>/<장>/<절>" in (proj / "scripts" / "help.sh").read_text(encoding="utf-8")

    # 5) toolchain 프로필 스캐폴딩
    res_toolchain = scaffold_project("toolchain", tmp_path / "toolchain-demo")
    assert "install.sh" in res_toolchain.created_files


def test_handcrafted_profile_creates_only_six_dirs_and_leaves_extra_dirs_untouched(tmp_path: Path):
    """handcrafted 프로필은 7개 최상위 디렉토리만 생성하고, 그 외 기존 디렉토리는 생성·삭제·변경하지 않는다."""
    proj = tmp_path / "handcrafted-extra"
    extra_top = proj / "cmake-build-debug"
    extra_nested = proj / "content_data" / "ml"
    extra_top.mkdir(parents=True)
    extra_nested.mkdir(parents=True)
    (extra_top / "keep.txt").write_text("keep\n", encoding="utf-8")

    res = scaffold_project("handcrafted", proj)

    expected = {"content_data", "contents", "practice", "scripts", "tips", ".opensource", ".book-sources"}
    assert set(res.created_dirs) | set(res.existing_dirs) == expected
    top_level_dirs = {p.name for p in proj.iterdir() if p.is_dir()}
    assert top_level_dirs == expected | {"cmake-build-debug"}
    assert (extra_top / "keep.txt").read_text(encoding="utf-8") == "keep\n"
    assert extra_nested.is_dir()
    assert verify_project_scaffold("handcrafted", proj) == (True, ())
    readme_text = (proj / "README.md").read_text(encoding="utf-8")
    assert "`.opensource/`" in readme_text
    assert "`.book-sources/`" in readme_text


def test_ensure_gitignore_entries_edge_cases(tmp_path: Path):
    """.gitignore가 이미 일부 항목만 가진 경우 및 빈 요구사항 분기를 검증한다."""
    gi = tmp_path / ".gitignore"
    gi.write_text("# existing comment\n", encoding="utf-8")
    created, added = _ensure_gitignore_entries(gi, ["/contents/", "/practice/"])
    assert created is False
    assert added == ("/contents/", "/practice/")
    assert gi.read_text(encoding="utf-8") == "# existing comment\n/contents/\n/practice/\n"

    # 빈 파일이 아직 없을 때 빈 required_entries 전달 분기
    gi_empty = tmp_path / "empty_dir" / ".gitignore"
    created_empty, added_empty = _ensure_gitignore_entries(gi_empty, [])
    assert created_empty is True
    assert added_empty == ()
    assert gi_empty.read_text(encoding="utf-8") == ""


def test_cli_scaffold_subcommand(tmp_path: Path):
    """CLI `doctree scaffold` 명령(--check 포함)의 성공(0) 및 실패(1) 분기를 검증한다."""
    target = tmp_path / "my-proj"
    buf = io.StringIO()
    test_console = Console(file=buf, width=120, force_terminal=False, color_system=None)

    with patch.object(cli, "console", test_console):
        # 1) 스캐폴딩 전 --check 실행 시 누락 항목 오류(1)
        assert cli.main(["scaffold", "handcrafted", str(target), "--check"]) == 1
        assert "레이아웃 누락 항목" in buf.getvalue()

        # 2) 스캐폴딩 실행(0)
        buf.truncate(0)
        buf.seek(0)
        assert cli.main(["scaffold", "handcrafted", str(target)]) == 0
        assert "🏗️ 프로젝트 스캐폴딩 완료:" in buf.getvalue()

        # 3) 스캐폴딩 후 --check 실행 시 통과(0)
        buf.truncate(0)
        buf.seek(0)
        assert cli.main(["scaffold", "handcrafted", str(target), "--check"]) == 0
        assert "✅ 프로젝트 레이아웃 검증 통과:" in buf.getvalue()

        # 4) 알 수 없는 프로필 지정 시 종료 코드 1
        assert cli.main(["scaffold", "unknown_profile", str(target)]) == 1


@settings(max_examples=80, deadline=None)
@given(
    entry=st.text(min_size=1, max_size=40),
    project_name=st.text(min_size=1, max_size=40),
    profile=st.sampled_from(["handcrafted", "toolchain"]),
)
@example(entry="/\u1100\u1161_contents/", project_name="my-{profile}-proj", profile="handcrafted")
def test_property_fuzz_gitignore_equivalents_and_render_scaffold_file(
    entry: str,
    project_name: str,
    profile: str,
) -> None:
    """_gitignore_entry_equivalents의 NFD/NFC 동치성과 _render_scaffold_file의 플레이스홀더 비오염을 검증한다."""
    eq_nfc = _gitignore_entry_equivalents(unicodedata.normalize("NFC", entry))
    eq_nfd = _gitignore_entry_equivalents(unicodedata.normalize("NFD", entry))
    assert eq_nfc == eq_nfd
    assert all(unicodedata.is_normalized("NFC", item) for item in eq_nfc)

    rendered = _render_scaffold_file("README.md", project_name, profile)
    assert rendered.startswith(f"# {project_name}\n")
    assert f"(`{profile}` 프로필)" in rendered


def test_scaffold_and_verify_respects_doctree_track_manifest(tmp_path: Path) -> None:
    """`.doctree-track.yaml`의 docs_in_readme, cli_entrypoint, gitignore_entries 오버라이드를 반영한다."""
    proj = tmp_path / "handcrafted-python"
    proj.mkdir()
    (proj / ".doctree-track.yaml").write_text(
        "schema_version: 1\n"
        "track: python\n"
        "target_lang: python\n"
        "cli_entrypoint: scripts/hc\n"
        "docs_in_readme: true\n"
        "gitignore_entries:\n"
        "  - /practice/*/\n",
        encoding="utf-8",
    )

    res = scaffold_project("handcrafted", proj)
    assert "README.md" in res.created_files
    assert "scripts/hc" in res.created_files
    assert "PROJECT_STRUCTURE.md" not in res.created_files
    assert "PRACTICE_GUIDE.md" not in res.created_files
    assert "scripts/run.sh" not in res.created_files
    assert (proj / "README.md").is_file()
    assert (proj / "scripts" / "hc").is_file()
    assert "/practice/*/" in (proj / ".gitignore").read_text(encoding="utf-8")

    ok, missing = verify_project_scaffold("handcrafted", proj)
    assert ok is True
    assert missing == ()

    # docs_in_readme=false & cli_entrypoint 미지정 트랙은 기본 필수 파일 + 추가 gitignore를 검사한다.
    vanilla = tmp_path / "vanilla-track"
    vanilla.mkdir()
    (vanilla / ".doctree-track.yaml").write_text(
        "schema_version: 1\ntrack: custom\ntarget_lang: sql\ngitignore_entries:\n  - /tmp_custom/\n",
        encoding="utf-8",
    )
    scaffold_project("handcrafted", vanilla)
    ok_vanilla, missing_vanilla = verify_project_scaffold("handcrafted", vanilla)
    assert ok_vanilla is True
    assert missing_vanilla == ()
    assert (vanilla / "PROJECT_STRUCTURE.md").is_file()
    assert (vanilla / "scripts" / "run.sh").is_file()


def _run_track_script(proj: Path, script: str, args: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(proj / "scripts" / script), *args],
        cwd=proj,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_scaffolded_track_scripts_execution_no_tmp_leak_and_space_path_idempotency(tmp_path: Path) -> None:
    """스캐폴딩된 scripts/*.sh 6종의 실제 실행, C++ mktemp 누수 없음 및 공백·유니코드 경로 reset.sh 2회 멱등성을 검증한다."""
    proj = tmp_path / "track demo"
    scaffold_project("handcrafted", proj)
    isolated_tmp = tmp_path / "isolated_tmp"
    isolated_tmp.mkdir()
    env = {**os.environ, "TMPDIR": str(isolated_tmp)}

    assert _run_track_script(proj, "help.sh", [], env=env).returncode == 0
    assert _run_track_script(proj, "locate.sh", ["--tree"], env=env).returncode == 0
    assert _run_track_script(proj, "locate.sh", ["-n"], env=env).returncode == 0
    assert _run_track_script(proj, "snippets.sh", ["-n"], env={**env, "PATH": "/usr/bin:/bin"}).returncode == 0

    kata_dir = proj / "practice" / "나의 도서 (2판)" / "01 장" / "01 절"
    skel_dir = kata_dir / ".skeleton"
    skel_dir.mkdir(parents=True)
    (skel_dir / "main.py").write_text('print("clean_py")\n', encoding="utf-8")
    (skel_dir / "test.py").write_text("assert 1 + 1 == 2\n", encoding="utf-8")
    (kata_dir / "main.py").write_text('print("dirty")\n', encoding="utf-8")
    (kata_dir / "test.py").write_text("assert False\n", encoding="utf-8")

    # reset.sh 2회 연속 실행: 공백·유니코드 하위 경로 복원 및 완전 멱등성
    r1 = _run_track_script(proj, "reset.sh", ["practice"], env=env)
    assert r1.returncode == 0, r1.stderr
    assert (kata_dir / "main.py").read_text(encoding="utf-8") == 'print("clean_py")\n'
    snap1 = (kata_dir / "main.py").read_bytes(), (kata_dir / "test.py").read_bytes()
    r2 = _run_track_script(proj, "reset.sh", ["practice"], env=env)
    assert r2.returncode == 0, r2.stderr
    assert ((kata_dir / "main.py").read_bytes(), (kata_dir / "test.py").read_bytes()) == snap1

    # Python run.sh / test.sh 실행 확인
    run_py = _run_track_script(proj, "run.sh", [str(kata_dir.relative_to(proj))], env=env)
    assert run_py.returncode == 0 and "clean_py" in run_py.stdout
    assert _run_track_script(proj, "test.sh", [str(kata_dir.relative_to(proj))], env=env).returncode == 0

    # C++ run.sh / test.sh 실행 시 성공·실패 모두 TMPDIR 임시 디렉토리 누수 0건
    if shutil.which("clang++"):
        cpp_ok = proj / "practice" / "cpp ok"
        cpp_ok.mkdir(parents=True)
        (cpp_ok / "main.cpp").write_text('#include <iostream>\nint main(){std::cout<<"ok\\n";return 0;}\n', encoding="utf-8")
        (cpp_ok / "test.cpp").write_text("int main(){return 0;}\n", encoding="utf-8")
        assert _run_track_script(proj, "run.sh", [str(cpp_ok.relative_to(proj))], env=env).returncode == 0
        assert list(isolated_tmp.iterdir()) == []
        assert _run_track_script(proj, "test.sh", [str(cpp_ok.relative_to(proj))], env=env).returncode == 0
        assert list(isolated_tmp.iterdir()) == []

        cpp_fail = proj / "practice" / "cpp fail"
        cpp_fail.mkdir(parents=True)
        (cpp_fail / "main.cpp").write_text("int main(){return 7;}\n", encoding="utf-8")
        res_fail = _run_track_script(proj, "run.sh", [str(cpp_fail.relative_to(proj))], env=env)
        assert res_fail.returncode == 7
        assert list(isolated_tmp.iterdir()) == []

