# ---
# title: test_project_scaffolder
# description: 프로젝트 스캐폴더와 doctree scaffold 명령의 테스트 (폐기된 파이프라인)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 프로젝트 스캐폴더의 7대 표준 디렉토리 생성·보존·검증, CWE-22/심링크 보안 가드,
#   생성된 scripts/*.sh(bash/zsh 재귀 chmod 000 TMPDIR 무누수 포함)와 install.sh/uninstall.sh 안전 가드를 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4-5, Papadakis et al. (2019, arXiv:1808.05969), ISTQB CTFL v4.0.1 §4.3,
#   ISO/IEC/IEEE 29119-4 Clause 5.2.1/5.2.3, POSIX.1-2024 trap, MITRE CWE-22.
# [동작] handcrafted/toolchain 스캐폴딩, CWE-22/심링크·디렉터리 충돌 차단, render_canonical_script,
#   Hypothesis NFD/NFC 정규화, 실제 bash/zsh 실행(run/test/reset/locate/snippets/help)을 단언한다.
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
    CANONICAL_TRACK_SCRIPTS,
    ClassificationError,
    _ensure_gitignore_entries,
    _gitignore_entry_equivalents,
    _render_scaffold_file,
    render_canonical_script,
    scaffold_project,
    verify_project_scaffold,
)


def _assert_rendered_handcrafted_docs(proj: Path) -> None:
    readme_rendered = (proj / "README.md").read_text(encoding="utf-8")
    assert "freeride (`handcrafted` 프로필)" in readme_rendered
    assert "assets/*.{png,svg}" in readme_rendered
    assert "PITFALLS.md" in readme_rendered
    assert "<도서명>/<장>/<절>" in readme_rendered and "트랙_또는_분류" not in readme_rendered
    structure_rendered = (proj / "PROJECT_STRUCTURE.md").read_text(encoding="utf-8")
    assert "PITFALLS.md" in structure_rendered
    assert "practice/<도서명>/<장>/<절>/" in structure_rendered
    assert "PITFALLS.md" in (proj / "PRACTICE_GUIDE.md").read_text(encoding="utf-8")
    assert "-maxdepth 4" in (proj / "scripts" / "locate.sh").read_text(encoding="utf-8")
    assert 'exec doctree snippet "$@"' in (proj / "scripts" / "snippets.sh").read_text(encoding="utf-8")
    assert "practice/<도서명>/<장>/<절>" in (proj / "scripts" / "help.sh").read_text(encoding="utf-8")


def test_scaffold_handcrafted_research_toolchain_and_idempotency(tmp_path: Path):
    """handcrafted, research, toolchain 프로필 스캐폴딩 생성·보존·덮어쓰기 및 검증을 확인한다."""
    proj = tmp_path / "handcrafted-demo"

    ok_before, missing_before = verify_project_scaffold("handcrafted", proj)
    assert ok_before is False
    assert {"dir:contents", "file:README.md", "gitignore:/contents/"} <= set(missing_before)

    res1 = scaffold_project("handcrafted", proj)
    assert res1.profile == "handcrafted"
    expected_dirs = {"content_data", "contents", "practice", "scripts", "tips", ".opensource", ".book-sources"}
    assert set(res1.created_dirs) == expected_dirs and res1.existing_dirs == ()
    assert {".gitignore", "scripts/run.sh", "scripts/reset.sh"} <= set(res1.created_files)
    assert (proj / "scripts" / "run.sh").stat().st_mode & 0o111
    assert (proj / "scripts" / "reset.sh").stat().st_mode & 0o111
    assert verify_project_scaffold("handcrafted", proj) == (True, ())

    readme_path = proj / "README.md"
    readme_path.write_text("# Custom Handcrafted Readme\n", encoding="utf-8")
    run_sh = proj / "scripts" / "run.sh"
    run_sh.chmod(0o644)

    res2 = scaffold_project("handcrafted", proj, overwrite=False)
    assert res2.created_dirs == () and set(res2.existing_dirs) == expected_dirs
    assert {"README.md", ".gitignore"} <= set(res2.preserved_files)
    assert readme_path.read_text(encoding="utf-8") == "# Custom Handcrafted Readme\n"
    assert run_sh.stat().st_mode & 0o111

    with (
        patch.object(Path, "replace", side_effect=OSError("simulated scaffold disk full")),
        pytest.raises(OSError, match="simulated scaffold disk full"),
    ):
        scaffold_project("handcrafted", proj, overwrite=True)
    assert readme_path.read_text(encoding="utf-8") == "# Custom Handcrafted Readme\n"
    assert not list(proj.glob(".*.tmp"))

    res3 = scaffold_project("handcrafted", proj, overwrite=True)
    assert "README.md" in res3.created_files
    _assert_rendered_handcrafted_docs(proj)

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

    with patch.object(cli, "console", test_console), patch.object(cli, "error_console", test_console):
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
    assert _run_track_script(proj, "locate.sh", ["--", "-n"], env=env).returncode == 0
    assert _run_track_script(proj, "locate.sh", ["-n"], env=env).returncode == 2
    assert _run_track_script(proj, "snippets.sh", ["--", "-n"], env={**env, "PATH": "/usr/bin:/bin"}).returncode == 0
    assert _run_track_script(proj, "snippets.sh", ["-n"], env={**env, "PATH": "/usr/bin:/bin"}).returncode == 2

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


def _seed_canonical_kata(proj: Path) -> tuple[Path, Path]:
    kata = proj / "practice" / "01_Ch" / "01_Sec"
    skel = kata / ".skeleton"
    skel.mkdir(parents=True)
    (skel / "main.py").write_text('print("df02_ok")\n', encoding="utf-8")
    (skel / "test.py").write_text("assert 2 * 3 == 6\n", encoding="utf-8")
    (kata / "main.py").write_text('print("df02_ok")\n', encoding="utf-8")
    (kata / "test.py").write_text("assert 2 * 3 == 6\n", encoding="utf-8")
    return kata, skel


def test_canonical_scripts_shellcheck_metamorphic_and_differential_df02(tmp_path: Path) -> None:
    """[Metamorphic MM-01..06 + Differential DF-02] 정준 6종 스크립트 가독성 명명·shellcheck·bash/zsh 차분을 검증한다."""
    import re

    proj = tmp_path / "canonical-track"
    scaffold_project("handcrafted", proj)

    legacy_abbrev_re = re.compile(r"\b(?:kdir|sdir|dlen|elen|tmp_base)\b")
    script_paths = [proj / rel for rel in CANONICAL_TRACK_SCRIPTS]
    for sp in script_paths:
        body = sp.read_text(encoding="utf-8")
        assert legacy_abbrev_re.search(body) is None, f"legacy abbreviation in {sp.name}"
        assert "set -euo pipefail" in body
        assert "authors: [coralstay]" in body

    shellcheck_bin = Path.home() / "githubs" / "bin" / "shellcheck"
    if shellcheck_bin.is_file():
        sc_res = subprocess.run(
            [str(shellcheck_bin), *(str(p) for p in script_paths)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert sc_res.returncode == 0, sc_res.stdout + sc_res.stderr

    kata, _ = _seed_canonical_kata(proj)
    df_tmp = tmp_path / "df_tmp"
    df_tmp.mkdir()
    env = {**os.environ, "TMPDIR": str(df_tmp), "PATH": "/usr/bin:/bin"}
    shells = [s for s in ("/bin/bash", "/bin/zsh") if Path(s).is_file()]
    assert len(shells) >= 2
    for script_name, args in (
        ("help.sh", []),
        ("locate.sh", ["--tree"]),
        ("snippets.sh", ["--", "-n"]),
        ("reset.sh", [str(kata.relative_to(proj))]),
        ("run.sh", [str(kata.relative_to(proj))]),
        ("test.sh", [str(kata.relative_to(proj))]),
    ):
        results = [
            subprocess.run([sh, str(proj / "scripts" / script_name), *args], cwd=proj, env=env, capture_output=True, text=True, check=False)
            for sh in shells
        ]
        assert results[0].returncode == results[1].returncode == 0, (script_name, results)
        assert results[0].stdout == results[1].stdout, (script_name, results[0].stdout, results[1].stdout)


def test_canonical_scripts_fault_signal_and_concurrency_cc3(tmp_path: Path) -> None:
    """[Fault/Signal + Concurrency CC-3] reset.sh 심링크 방어·0444 8-way 동시 복원·C++ SIGTERM TMPDIR 정리를 검증한다."""
    import concurrent.futures

    proj = tmp_path / "cc3-track"
    scaffold_project("handcrafted", proj)
    kata, skel = _seed_canonical_kata(proj)
    cc_tmp = tmp_path / "cc_tmp"
    cc_tmp.mkdir()
    env = {**os.environ, "TMPDIR": str(cc_tmp)}

    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    (kata / "main.py").unlink()
    (kata / "main.py").symlink_to(outside)
    assert _run_track_script(proj, "reset.sh", [str(kata.relative_to(proj))], env=env).returncode == 0
    assert not (kata / "main.py").is_symlink()
    assert outside.read_text(encoding="utf-8") == "TOP_SECRET"

    (skel / "bad_link.py").symlink_to(outside)
    assert _run_track_script(proj, "reset.sh", [str(kata.relative_to(proj))], env=env).returncode != 0
    (skel / "bad_link.py").unlink()

    (skel / "main.py").chmod(0o444)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_run_track_script, proj, "reset.sh", [str(kata.relative_to(proj))], env=env) for _ in range(8)]
            outcomes = [f.result() for f in futs]
        assert all(o.returncode == 0 for o in outcomes), [o.stderr for o in outcomes]
        assert (kata / "main.py").read_text(encoding="utf-8") == 'print("df02_ok")\n'
        assert not list(kata.glob(".reset.*"))
    finally:
        (skel / "main.py").chmod(0o644)

    if shutil.which("clang++"):
        sig_tmp = tmp_path / "sig_tmp"
        sig_tmp.mkdir()
        cpp_sleep = proj / "practice" / "cpp_sig"
        cpp_sleep.mkdir(parents=True)
        (cpp_sleep / "main.cpp").write_text(
            "#include <iostream>\n#include <unistd.h>\n"
            'int main(){std::cout<<"READY\\n"<<std::flush;sleep(30);return 0;}\n',
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [str(proj / "scripts" / "run.sh"), str(cpp_sleep.relative_to(proj))],
            cwd=proj,
            env={**os.environ, "TMPDIR": str(sig_tmp)},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            assert proc.stdout.readline().strip() == "READY"
            proc.terminate()
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        assert list(sig_tmp.iterdir()) == []


def test_scaffold_verify_guards_and_cli_audit_contracts(tmp_path: Path) -> None:
    """[드리프트·권한·심링크·CLI 규약 회귀] verify_project_scaffold와 정준 6종 스크립트 CLI 계약을 검증한다."""
    proj = tmp_path / "sec_track"
    scaffold_project("handcrafted", proj)

    gi_text = (proj / ".gitignore").read_text(encoding="utf-8")
    assert "/.opensource/" in gi_text
    assert "/.book-sources/" in gi_text

    run_sh = proj / "scripts" / "run.sh"
    orig_run_text = run_sh.read_text(encoding="utf-8")
    run_sh.chmod(0o644)
    ok_mode, miss_mode = verify_project_scaffold("handcrafted", proj)
    assert ok_mode is False and "mode:scripts/run.sh" in miss_mode
    run_sh.chmod(0o755)

    run_sh.write_text("#!/usr/bin/env bash\necho drift\n", encoding="utf-8")
    ok_drift, miss_drift = verify_project_scaffold("handcrafted", proj)
    assert ok_drift is False and "drift:scripts/run.sh" in miss_drift
    assert verify_project_scaffold("handcrafted", proj, check_scripts=False) == (True, ())

    outside_script = tmp_path / "external_run.sh"
    outside_script.write_text(orig_run_text, encoding="utf-8")
    outside_script.chmod(0o755)
    run_sh.unlink()
    run_sh.symlink_to(outside_script)
    ok_sym, miss_sym = verify_project_scaffold("handcrafted", proj)
    assert ok_sym is False and "symlink:scripts/run.sh" in miss_sym
    run_sh.unlink()
    run_sh.write_text(orig_run_text, encoding="utf-8")
    run_sh.chmod(0o755)
    assert verify_project_scaffold("handcrafted", proj) == (True, ())

    env = {**os.environ, "PATH": "/usr/bin:/bin"}
    for rel in CANONICAL_TRACK_SCRIPTS:
        script_name = Path(rel).name
        r_help = _run_track_script(proj, script_name, ["--help"], env=env)
        assert r_help.returncode == 0 and r_help.stdout.strip(), script_name
        r_ver = _run_track_script(proj, script_name, ["--version"], env=env)
        assert r_ver.returncode == 0 and f"{script_name} 2.0.0" in r_ver.stdout, script_name
        r_unk = _run_track_script(proj, script_name, ["--unknown-flag"], env=env)
        assert r_unk.returncode == 2 and r_unk.stderr.strip(), script_name


def test_scaffold_scripts_sql_cwe59_fifo_and_stdin(tmp_path: Path) -> None:
    """[BSD sed + CWE-59 + FIFO + stdin 회귀] SQL 채점·심링크 디렉터리·FIFO·stdin 보존을 검증한다."""
    proj = tmp_path / "ops_track"
    scaffold_project("handcrafted", proj)
    env = {**os.environ, "PATH": "/usr/bin:/bin"}

    # 1) scripts/test.sh SQL 검증: macOS BSD sed '--' 오류 없음, 주석 전용 거부, 대용량 SQL SIGPIPE 없음
    sql_dir = proj / "practice" / "sql_kata"
    sql_dir.mkdir(parents=True)
    (sql_dir / "test.sql").write_text("-- header\nSELECT 1;\n" + ("-- pad line\n" * 5000), encoding="utf-8")
    assert _run_track_script(proj, "test.sh", [str(sql_dir.relative_to(proj))], env=env).returncode == 0
    (sql_dir / "test.sql").write_text("-- SELECT 1 only comment\n", encoding="utf-8")
    assert _run_track_script(proj, "test.sh", [str(sql_dir.relative_to(proj))], env=env).returncode != 0

    # 2) scripts/reset.sh CWE-59: 대상이 디렉터리 심링크여도 외부 디렉터리에 쓰지 않고 심링크를 교체
    kata, _ = _seed_canonical_kata(proj)
    victim_dir = tmp_path / "victim_outside"
    victim_dir.mkdir()
    (kata / "main.py").unlink()
    (kata / "main.py").symlink_to(victim_dir)
    assert _run_track_script(proj, "reset.sh", [str(kata.relative_to(proj))], env=env).returncode == 0
    assert not (kata / "main.py").is_symlink()
    assert list(victim_dir.iterdir()) == []

    # 3) scripts/locate.sh 및 scripts/snippets.sh: practice/ 내 FIFO 존재 시 블로킹 없이 완료
    fifo_path = proj / "practice" / "blocker.fifo"
    os.mkfifo(fifo_path)
    for script_name in ("locate.sh", "snippets.sh"):
        res = subprocess.run(
            [str(proj / "scripts" / script_name), "df02_ok"],
            cwd=proj,
            env=env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        assert res.returncode == 0 and "df02_ok" in res.stdout
    fifo_path.unlink()

    # 4) scripts/run.sh: .sh 실행 및 비대화형 셸에서 C++ 바이너리 stdin 보존(<&0)
    sh_kata = proj / "practice" / "sh_kata"
    sh_kata.mkdir(parents=True)
    (sh_kata / "main.sh").write_text('#!/usr/bin/env bash\necho "sh_ran"\n', encoding="utf-8")
    r_sh = _run_track_script(proj, "run.sh", [str(sh_kata.relative_to(proj))], env=env)
    assert r_sh.returncode == 0 and "sh_ran" in r_sh.stdout

    if shutil.which("clang++"):
        stdin_kata = proj / "practice" / "cpp_stdin"
        stdin_kata.mkdir(parents=True)
        (stdin_kata / "main.cpp").write_text(
            "#include <iostream>\n#include <string>\n"
            'int main(){std::string s; if (std::getline(std::cin, s)) std::cout << s << "\\n"; else std::cout << "EOF\\n"; return 0;}\n',
            encoding="utf-8",
        )
        r_stdin = subprocess.run(
            [str(proj / "scripts" / "run.sh"), str(stdin_kata.relative_to(proj))],
            cwd=proj,
            input="HELLO_STDIN\n",
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_stdin.returncode == 0 and r_stdin.stdout.strip() == "HELLO_STDIN"


def test_install_and_uninstall_non_mutating_flags(tmp_path: Path) -> None:
    """저장소 루트 install.sh / uninstall.sh의 --help/--version/--unknown-flag 무부작용 동작을 검증한다."""
    repo_root = Path(__file__).resolve().parents[2]
    probe_bin = tmp_path / "probe_bin"
    probe_bin.mkdir()
    sentinel_link = probe_bin / "doctree"
    sentinel_link.symlink_to(repo_root / ".venv" / "bin" / "doctree")
    probe_env = {**os.environ, "DOCTREE_BIN_DIR": str(probe_bin)}
    for script_file in (repo_root / "install.sh", repo_root / "uninstall.sh"):
        rh = subprocess.run([str(script_file), "--help"], env=probe_env, capture_output=True, text=True, check=False)
        assert rh.returncode == 0 and rh.stdout.strip()
        rv = subprocess.run([str(script_file), "--version"], env=probe_env, capture_output=True, text=True, check=False)
        assert rv.returncode == 0 and script_file.name in rv.stdout
        ru = subprocess.run([str(script_file), "--unknown-flag"], env=probe_env, capture_output=True, text=True, check=False)
        assert ru.returncode == 2 and ru.stderr.strip()
        assert sentinel_link.is_symlink(), f"{script_file.name} mutated link on non-mutating flags!"


def test_canonical_scripts_r01_ssot_hardening_cwe59_grep_sql_track_root_and_no_temp_leak(tmp_path: Path) -> None:
    """[R01 SSOT 회귀] CWE-59 abs/dotdot 격리, reset.sh chmod 000 무누수, SQL /* */ 거부, GREP_OPTIONS/NO_COLOR, FREERIDE_TRACK_ROOT를 검증한다."""
    proj = tmp_path / "r01_track"
    scaffold_project("handcrafted", proj)
    base_env = {**os.environ, "PATH": "/usr/bin:/bin"}

    # 1) reset.sh CWE-59: 절대경로 심링크 및 ../ 트랙 루트 탈출 차단
    victim = tmp_path / "outside_victim"
    (victim / ".skeleton").mkdir(parents=True)
    (victim / ".skeleton" / "main.py").write_text("OVERWRITTEN\n", encoding="utf-8")
    (victim / "main.py").write_text("SAFE\n", encoding="utf-8")
    abs_link = proj / "practice" / "abs_escape"
    abs_link.symlink_to(victim)
    assert _run_track_script(proj, "reset.sh", [str(abs_link.relative_to(proj))], env=base_env).returncode == 1
    assert (victim / "main.py").read_text(encoding="utf-8") == "SAFE\n"
    assert _run_track_script(proj, "reset.sh", ["../outside_victim"], env=base_env).returncode == 1
    assert (victim / "main.py").read_text(encoding="utf-8") == "SAFE\n"
    abs_link.unlink()

    # 2) reset.sh chmod 000 .skeleton/main.py 실패 시 .reset.* 임시 파일 누수 0건
    kata, skel = _seed_canonical_kata(proj)
    if os.geteuid() != 0:
        (skel / "main.py").chmod(0o000)
        try:
            r_unreadable = _run_track_script(proj, "reset.sh", [str(kata.relative_to(proj))], env=base_env)
            assert r_unreadable.returncode == 1
            assert list(kata.glob(".reset.*")) == []
        finally:
            (skel / "main.py").chmod(0o644)

    # 3) test.sh SQL /* ... */ 다중행 블록 주석 거짓 통과 차단, 단일따옴표 리터럴 내 /* 보존 및 GREP_OPTIONS=-v 면역
    sql_dir = proj / "practice" / "sql_block"
    sql_dir.mkdir(parents=True)
    (sql_dir / "test.sql").write_text("/*\nSELECT * FROM users;\n*/\n", encoding="utf-8")
    assert _run_track_script(proj, "test.sh", [str(sql_dir.relative_to(proj))], env=base_env).returncode == 1
    (sql_dir / "test.sql").write_text("-- only comment\n", encoding="utf-8")
    assert _run_track_script(proj, "test.sh", [str(sql_dir.relative_to(proj))], env={**base_env, "GREP_OPTIONS": "-v"}).returncode == 1
    (sql_dir / "test.sql").write_text("SELECT 1;\n", encoding="utf-8")
    assert _run_track_script(proj, "test.sh", [str(sql_dir.relative_to(proj))], env={**base_env, "GREP_OPTIONS": "-v"}).returncode == 0
    (sql_dir / "test.sql").write_text("SET search_path = '/*';\nSELECT 1;\n", encoding="utf-8")
    assert _run_track_script(proj, "test.sh", [str(sql_dir.relative_to(proj))], env=base_env).returncode == 0
    (sql_dir / "test.sql").write_text("SELECT 'it''s /* literal -- ok';\n", encoding="utf-8")
    assert _run_track_script(proj, "test.sh", [str(sql_dir.relative_to(proj))], env=base_env).returncode == 0

    # 4) locate.sh & snippets.sh: GREP_OPTIONS=-v / --color=always + NO_COLOR=1 면역 및 값 누락 옵션 exit 2
    (kata / "main.py").write_text("# @snippet demo_tok\nprint('demo_tok')\n", encoding="utf-8")
    poison_env = {**base_env, "NO_COLOR": "1", "GREP_OPTIONS": "-v"}
    color_env = {**base_env, "NO_COLOR": "1", "GREP_OPTIONS": "--color=always"}
    for script_name in ("locate.sh", "snippets.sh"):
        assert _run_track_script(proj, script_name, ["NONEXISTENT_XYZ_999"], env=poison_env).stdout == ""
        r_color = _run_track_script(proj, script_name, ["demo_tok"], env=color_env)
        assert r_color.returncode == 0 and "demo_tok" in r_color.stdout and "\x1b[" not in r_color.stdout
    for dangling_flag in ("--path", "--verify", "--reviewer", "--export-path", "--export-blog-dir"):
        assert _run_track_script(proj, "snippets.sh", [dangling_flag], env=base_env).returncode == 2


def test_canonical_snippets_script_propagates_freeride_track_root(tmp_path: Path) -> None:
    """[R01 SSOT 회귀] snippets.sh가 FREERIDE_TRACK_ROOT를 오프라인 검색과 온라인 doctree --path 양쪽에 전달한다."""
    proj = tmp_path / "r01_snippets_track"
    scaffold_project("handcrafted", proj)
    kata, _ = _seed_canonical_kata(proj)
    (kata / "main.py").write_text("# @snippet demo_tok\nprint('demo_tok')\n", encoding="utf-8")
    base_env = {**os.environ, "PATH": "/usr/bin:/bin"}

    outside_cwd = tmp_path / "other_cwd"
    outside_cwd.mkdir()
    r_offline = subprocess.run(
        [str(proj / "scripts" / "snippets.sh"), "demo_tok"],
        cwd=outside_cwd,
        env={**base_env, "FREERIDE_TRACK_ROOT": str(proj)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_offline.returncode == 0 and "demo_tok" in r_offline.stdout

    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    fake_doctree = fake_bin / "doctree"
    fake_doctree.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
    fake_doctree.chmod(0o755)
    r_online = subprocess.run(
        [str(proj / "scripts" / "snippets.sh"), "--status"],
        cwd=outside_cwd,
        env={**base_env, "PATH": f"{fake_bin}:/usr/bin:/bin", "FREERIDE_TRACK_ROOT": str(proj)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_online.returncode == 0
    assert r_online.stdout.splitlines() == ["snippet", f"--path={proj}", "--status"]


def test_install_sh_uses_posix_atomic_symlink_replacement_without_ln_sfn(tmp_path: Path) -> None:
    """[Round 3 회귀] install.sh가 비-POSIX ln -sfn 대신 동일 디렉터리 mktemp -d + ln -s + mv -f 원자 교체와 표준 노트 키를 사용한다."""
    repo_root = Path(__file__).resolve().parents[2]
    install_src = (repo_root / "install.sh").read_text(encoding="utf-8")
    assert "ln -sfn" not in install_src
    assert "mktemp -d" in install_src and "mv -f" in install_src
    notes_tail = install_src.split("======== 노트 ========", 1)[1]
    assert "#   참고:" not in notes_tail and "#   관련:" in notes_tail

    fake_repo = tmp_path / "fake_repo"
    fake_venv_bin = fake_repo / ".venv" / "bin"
    fake_venv_bin.mkdir(parents=True)
    install_copy = fake_repo / "install.sh"
    install_copy.write_text(install_src, encoding="utf-8")
    install_copy.chmod(0o755)
    for stub_name in ("python", "pip", "doctree"):
        stub = fake_venv_bin / stub_name
        stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    target_link = bin_dir / "doctree"
    target_link.symlink_to(tmp_path / "stale_target")
    env = {**os.environ, "DOCTREE_BIN_DIR": str(bin_dir)}

    res_replace = subprocess.run([str(install_copy)], env=env, capture_output=True, text=True, check=False)
    assert res_replace.returncode == 0, res_replace.stderr
    assert target_link.is_symlink()
    assert target_link.resolve() == (fake_venv_bin / "doctree").resolve()
    assert list(bin_dir.glob(".doctree.link.*")) == []

    # 대상 경로가 일반 디렉터리면 덮어쓰지 않고 exit 1로 거부한다
    target_link.unlink()
    target_link.mkdir()
    res_dir = subprocess.run([str(install_copy)], env=env, capture_output=True, text=True, check=False)
    assert res_dir.returncode == 1
    assert target_link.is_dir() and not target_link.is_symlink()


def test_uninstall_sh_ownership_guard_and_non_symlink_preservation(tmp_path: Path) -> None:
    """[Round 4 변이 회귀] uninstall.sh가 소유 심볼릭 링크만 제거하고 타 도구 링크·일반 파일·미존재 경로·추가 인자를 안전 처리한다."""
    repo_root = Path(__file__).resolve().parents[2]
    fake_repo = tmp_path / "fake_uninstall_repo"
    fake_venv_bin = fake_repo / ".venv" / "bin"
    fake_venv_bin.mkdir(parents=True)
    expected_target = fake_venv_bin / "doctree"
    expected_target.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    expected_target.chmod(0o755)
    uninstall_copy = fake_repo / "uninstall.sh"
    uninstall_copy.write_text((repo_root / "uninstall.sh").read_text(encoding="utf-8"), encoding="utf-8")
    uninstall_copy.chmod(0o755)

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    target_link = bin_dir / "doctree"
    env = {**os.environ, "DOCTREE_BIN_DIR": str(bin_dir)}

    # 1) 본 저장소 .venv/bin/doctree를 가리키는 심볼릭 링크 -> exit 0 + 링크 제거
    target_link.symlink_to(expected_target)
    res_own = subprocess.run([str(uninstall_copy)], env=env, capture_output=True, text=True, check=False)
    assert res_own.returncode == 0, res_own.stderr
    assert not target_link.exists() and not target_link.is_symlink()
    assert "제거 완료" in res_own.stdout

    # 2) 타 도구 바이너리를 가리키는 심볼릭 링크 -> exit 1 + 링크 보존
    foreign_bin = tmp_path / "foreign_tool"
    foreign_bin.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    target_link.symlink_to(foreign_bin)
    res_foreign = subprocess.run([str(uninstall_copy)], env=env, capture_output=True, text=True, check=False)
    assert res_foreign.returncode == 1
    assert target_link.is_symlink() and target_link.readlink() == foreign_bin
    assert "다른 대상" in res_foreign.stderr
    target_link.unlink()

    # 3) 부재 경로 및 일반 파일 -> exit 0 + 일반 파일 무손상
    res_absent = subprocess.run([str(uninstall_copy)], env=env, capture_output=True, text=True, check=False)
    assert res_absent.returncode == 0 and "없습니다" in res_absent.stdout
    target_link.write_text("KEEP_ME\n", encoding="utf-8")
    res_reg = subprocess.run([str(uninstall_copy)], env=env, capture_output=True, text=True, check=False)
    assert res_reg.returncode == 0
    assert target_link.is_file() and not target_link.is_symlink() and target_link.read_text(encoding="utf-8") == "KEEP_ME\n"

    # 4) -- 뒤 위치 인자 거부(exit 2)
    res_extra = subprocess.run([str(uninstall_copy), "--", "extra_arg"], env=env, capture_output=True, text=True, check=False)
    assert res_extra.returncode == 2 and "위치 인자" in res_extra.stderr


def test_install_sh_safety_guards_python_version_missing_bin_dir_symlink_and_extra_args(tmp_path: Path) -> None:
    """[Round 4 변이 회귀] install.sh의 Python 3.11+ 게이트, 미생성 doctree 거부, 디렉터리 심링크 교체, -- 추가 인자 거부를 검증한다."""
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    install_src = (repo_root / "install.sh").read_text(encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    # 1) Python (3, 10) version_info로 -c 검사를 실제 평가해 >= (3, 11) -> < (3, 11) 변이까지 차단한다
    py310_repo = tmp_path / "py310_repo"
    py310_repo.mkdir()
    install_py310 = py310_repo / "install.sh"
    install_py310.write_text(install_src, encoding="utf-8")
    install_py310.chmod(0o755)
    stub_path_dir = tmp_path / "stub_py310"
    stub_path_dir.mkdir()
    stub_py3 = stub_path_dir / "python3"
    stub_py3.write_text(
        f'#!/usr/bin/env bash\n'
        f'if [ "$1" = "-c" ]; then\n'
        f'  exec "{sys.executable}" -B -c \'import sys; sys.version_info = (3, 10, 0); exec(sys.argv[1])\' "$2"\n'
        f'fi\n'
        f'exit 99\n',
        encoding="utf-8",
    )
    stub_py3.chmod(0o755)
    env_py310 = {**os.environ, "PATH": f"{stub_path_dir}:/usr/bin:/bin", "DOCTREE_BIN_DIR": str(bin_dir)}
    res_old_py = subprocess.run([str(install_py310)], env=env_py310, capture_output=True, text=True, check=False)
    assert res_old_py.returncode == 1 and "Python 3.11" in res_old_py.stderr and not (py310_repo / ".venv").exists()

    # 2) .venv/bin/doctree 부재 또는 비실행 상태 -> exit 1 거부
    nobin_repo = tmp_path / "nobin_repo"
    nobin_venv_bin = nobin_repo / ".venv" / "bin"
    nobin_venv_bin.mkdir(parents=True)
    install_nobin = nobin_repo / "install.sh"
    install_nobin.write_text(install_src, encoding="utf-8")
    install_nobin.chmod(0o755)
    for stub_name in ("python", "pip"):
        stub = nobin_venv_bin / stub_name
        stub.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)
    env = {**os.environ, "DOCTREE_BIN_DIR": str(bin_dir)}
    res_missing = subprocess.run([str(install_nobin)], env=env, capture_output=True, text=True, check=False)
    assert res_missing.returncode == 1 and "실행 파일 생성에 실패" in res_missing.stderr
    non_exec_doc = nobin_venv_bin / "doctree"
    non_exec_doc.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    non_exec_doc.chmod(0o644)
    res_non_exec = subprocess.run([str(install_nobin)], env=env, capture_output=True, text=True, check=False)
    assert res_non_exec.returncode == 1 and "실행 파일 생성에 실패" in res_non_exec.stderr

    # 3) TARGET_LINK가 디렉터리 심링크일 때 내부 이동 없이 안전하게 doctree 링크로 교체, -- extra_arg는 exit 2
    non_exec_doc.chmod(0o755)
    pointed_dir = tmp_path / "pointed_dir"
    pointed_dir.mkdir()
    target_link = bin_dir / "doctree"
    target_link.symlink_to(pointed_dir)
    res_sym_dir = subprocess.run([str(install_nobin)], env=env, capture_output=True, text=True, check=False)
    assert res_sym_dir.returncode == 0, res_sym_dir.stderr
    assert target_link.is_symlink() and target_link.resolve() == non_exec_doc.resolve()
    assert pointed_dir.is_dir() and not (pointed_dir / "doctree").exists()
    res_extra = subprocess.run([str(install_nobin), "--", "extra_arg"], env=env, capture_output=True, text=True, check=False)
    assert res_extra.returncode == 2 and "위치 인자" in res_extra.stderr


def test_reset_sh_zsh_and_bash_recursive_chmod000_no_tmpdir_leak(tmp_path: Path) -> None:
    """[Round 4 회귀] zsh/bash 재귀 reset.sh 실행 시 chmod 000 탐색·복원 오류 전파 및 TMPDIR 임시파일 무누수를 검증한다."""
    proj = tmp_path / "zsh_reset_track"
    scaffold_project("handcrafted", proj)
    kata, skel = _seed_canonical_kata(proj)
    blocked_dir = proj / "practice" / "blocked"
    blocked_dir.mkdir(parents=True)
    shells = [shell for shell in ("/bin/bash", "/bin/zsh") if Path(shell).is_file()]
    assert len(shells) >= 2
    if os.geteuid() == 0:
        return

    for shell_bin in shells:
        tmp_dir = tmp_path / f"tmp_blocked_{Path(shell_bin).name}"
        tmp_dir.mkdir()
        env = {**os.environ, "TMPDIR": str(tmp_dir), "PATH": "/usr/bin:/bin"}
        blocked_dir.chmod(0o000)
        try:
            res_blocked = subprocess.run(
                [shell_bin, str(proj / "scripts" / "reset.sh"), "practice"],
                cwd=proj,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_blocked.returncode == 1
            assert list(tmp_dir.iterdir()) == [], (shell_bin, list(tmp_dir.iterdir()))
        finally:
            blocked_dir.chmod(0o755)

        (skel / "main.py").chmod(0o000)
        try:
            res_kata_fail = subprocess.run(
                [shell_bin, str(proj / "scripts" / "reset.sh"), "practice"],
                cwd=proj,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert res_kata_fail.returncode == 1
            assert list(tmp_dir.iterdir()) == [], (shell_bin, list(tmp_dir.iterdir()))
            assert list(kata.glob(".reset.*")) == []
        finally:
            (skel / "main.py").chmod(0o644)


def test_scaffold_security_guards_custom_fallback_and_render_canonical_script(tmp_path: Path) -> None:
    """[Round 4 CWE-22·100% 커버리지 회귀] 심링크·디렉터리 충돌·프로젝트 루트 이탈 차단, 커스텀 폴백 및 render_canonical_script를 검증한다."""
    err_cls = ClassificationError
    for rel_script in CANONICAL_TRACK_SCRIPTS:
        rendered_script = render_canonical_script(rel_script)
        assert rendered_script.startswith("#!/usr/bin/env bash\n")
    assert "ZERR" in render_canonical_script("scripts/reset.sh")
    with pytest.raises(err_cls, match="알 수 없는 정준 트랙 스크립트"):
        render_canonical_script("scripts/unknown.sh")

    # 1) 심링크 필수 파일 거부 및 외부 대상 무손상
    sym_proj = tmp_path / "sym_proj"
    sym_proj.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text("KEEP_OUTSIDE\n", encoding="utf-8")
    (sym_proj / "README.md").symlink_to(outside)
    with pytest.raises(err_cls, match="심볼릭 링크"):
        scaffold_project("handcrafted", sym_proj, overwrite=True)
    assert outside.read_text(encoding="utf-8") == "KEEP_OUTSIDE\n"

    # 2) 필수 파일 위치의 디렉터리 충돌 거부
    dir_proj = tmp_path / "dir_collision"
    (dir_proj / "README.md").mkdir(parents=True)
    with pytest.raises(err_cls, match="디렉터리"):
        scaffold_project("handcrafted", dir_proj, overwrite=True)

    # 3) 프로젝트 루트 외부 탈출('..' 및 심링크 상위 디렉터리) 차단 (:250)
    escape_proj = tmp_path / "escape_proj"
    escape_proj.mkdir()
    outside_scripts = tmp_path / "outside_scripts"
    outside_scripts.mkdir()
    (escape_proj / "scripts").symlink_to(outside_scripts)
    with pytest.raises(err_cls, match="프로젝트 루트를 벗어납니다"):
        scaffold_project("handcrafted", escape_proj)
    assert list(outside_scripts.iterdir()) == []

    # 4) 비-템플릿·비-CLI 일반 파일 폴백 렌더링(:189)
    fallback_layout = tmp_path / "fallback_layout.yaml"
    fallback_layout.write_text(
        "schema_version: 1\nprofiles:\n  custom:\n    content_dir: contents\n"
        "    content_data_dir: content_data\n    directories: [contents, content_data]\n"
        "    required_files: [CUSTOM_GUIDE.md]\n    gitignore_entries: [/contents/]\n",
        encoding="utf-8",
    )
    fallback_proj = tmp_path / "fallback_proj"
    res_fallback = scaffold_project("custom", fallback_proj, layout_file=fallback_layout)
    assert res_fallback.created_files == ("CUSTOM_GUIDE.md",)
    assert (fallback_proj / "CUSTOM_GUIDE.md").read_text(encoding="utf-8") == "# fallback_proj — CUSTOM_GUIDE.md\n"


def test_r5_scaffold_cli_rce_gitignore_symlink_and_dir_symlink_verify(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] CLI 진입점 CWE-78 인젝션, .gitignore 심링크 유출, 디렉터리 심링크 검증 우회를 차단한다."""
    rce_proof = tmp_path / "rce_proof.txt"
    evil_dir = tmp_path / "proj$(echo PWNED_SCAFFOLD > rce_proof.txt)"
    evil_dir.mkdir()
    (evil_dir / ".doctree-track.yaml").write_text(
        "schema_version: 1\ntrack: evil\ntarget_lang: python\ncli_entrypoint: bin/run_cli\n",
        encoding="utf-8",
    )
    scaffold_project("handcrafted", evil_dir)
    cli_run = subprocess.run([str(evil_dir / "bin" / "run_cli")], cwd=tmp_path, capture_output=True, text=True, check=False)
    assert cli_run.returncode == 0
    assert not rce_proof.exists()
    assert "CLI ready." in cli_run.stdout

    # .gitignore 심링크 외부 파일 유출 차단 (scaffold_project & _ensure_gitignore_entries)
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("OUTSIDE_SENTINEL=fixture-value\n", encoding="utf-8")
    proj_gi = tmp_path / "proj_gi"
    proj_gi.mkdir()
    (proj_gi / ".gitignore").symlink_to(outside_secret)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        scaffold_project("handcrafted", proj_gi)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        _ensure_gitignore_entries(proj_gi / ".gitignore", ["/contents/"])
    assert (proj_gi / ".gitignore").is_symlink()

    # 디렉터리 심링크 검증 우회 차단 및 중첩/상위 탈출 파일 검증 (L250, L376)
    proj_sym = tmp_path / "proj_sym"
    scaffold_project("handcrafted", proj_sym)
    ext_scripts = tmp_path / "ext_scripts"
    shutil.move(str(proj_sym / "scripts"), str(ext_scripts))
    (proj_sym / "scripts").symlink_to(ext_scripts)
    ok_sym, miss_sym = verify_project_scaffold("handcrafted", proj_sym)
    assert ok_sym is False and "dir:scripts" in miss_sym and "symlink:scripts/run.sh" in miss_sym

    nested_layout = tmp_path / "nested_layout.yaml"
    nested_layout.write_text(
        "schema_version: 1\nprofiles:\n  custom:\n    content_dir: contents\n"
        "    content_data_dir: content_data\n    directories: [parent/child]\n"
        "    required_files: [README.md]\n    gitignore_entries: [/contents/]\n",
        encoding="utf-8",
    )
    nested_proj = tmp_path / "nested_proj"
    nested_proj.mkdir()
    (tmp_path / "ext_parent" / "child").mkdir(parents=True)
    (nested_proj / "parent").symlink_to(tmp_path / "ext_parent")
    ok_nested, miss_nested = verify_project_scaffold("custom", nested_proj, layout_file=nested_layout)
    assert ok_nested is False and "dir:parent/child" in miss_nested

    escape_file_layout = tmp_path / "escape_file_layout.yaml"
    escape_file_layout.write_text(
        "schema_version: 1\nprofiles:\n  custom:\n    content_dir: contents\n"
        "    content_data_dir: content_data\n    directories: [contents]\n"
        "    required_files: [sub/guide.md]\n    gitignore_entries: [/contents/]\n",
        encoding="utf-8",
    )
    esc_file_proj = tmp_path / "esc_file_proj"
    esc_file_proj.mkdir()
    (esc_file_proj / "sub").symlink_to(tmp_path / "ext_parent")
    with pytest.raises(ClassificationError, match="프로젝트 루트를 벗어납니다"):
        scaffold_project("custom", esc_file_proj, layout_file=escape_file_layout)


def test_r5_canonical_scripts_fail_closed_stubs_sql_literals_and_bak_quarantine(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] reset.sh sort/cat/mv 실패 전파(bash/zsh), test.sh SQL 리터럴 차단, locate/snippets *.bak 격리를 검증한다."""
    proj = tmp_path / "r5_scripts_track"
    scaffold_project("handcrafted", proj)
    base_env = {**os.environ, "PATH": "/usr/bin:/bin"}

    # 1) reset.sh: sort/cat/mv 실패 시 exit 1, 원본 무손상, .reset.* 무누수 (bash & zsh)
    for tool_name, code in (("sort", 2), ("cat", 1), ("mv", 1)):
        kata = proj / "practice" / f"k_{tool_name}"
        skel = kata / ".skeleton"
        skel.mkdir(parents=True)
        (skel / "main.py").write_text("CLEAN\n", encoding="utf-8")
        (kata / "main.py").write_text("DIRTY\n", encoding="utf-8")
        stub_dir = tmp_path / f"stub_{tool_name}"
        stub_dir.mkdir()
        stub_bin = stub_dir / tool_name
        stub_bin.write_text(f"#!/usr/bin/env bash\nexit {code}\n", encoding="utf-8")
        stub_bin.chmod(0o755)
        for shell_bin in ("/bin/bash", "/bin/zsh"):
            res = subprocess.run(
                [shell_bin, str(proj / "scripts" / "reset.sh"), f"practice/k_{tool_name}"],
                cwd=proj,
                env={**os.environ, "PATH": f"{stub_dir}:/usr/bin:/bin"},
                capture_output=True,
                text=True,
                check=False,
            )
            assert res.returncode == 1, (tool_name, shell_bin, res.stdout, res.stderr)
            assert (kata / "main.py").read_text(encoding="utf-8") == "DIRTY\n"
            assert list(kata.glob(".reset.*")) == []

    # 2) test.sh: SQL 문자열 리터럴 'SELECT'만 있는 파일 거부
    sql_dir = proj / "practice" / "sql_lit"
    sql_dir.mkdir(parents=True)
    (sql_dir / "test.sql").write_text("'SELECT'\n", encoding="utf-8")
    assert _run_track_script(proj, "test.sh", ["practice/sql_lit"], env=base_env).returncode == 1

    # 3) locate.sh & snippets.sh: *.bak 파일·디렉터리 격리 제외
    (proj / "practice" / "quarantined.md.bak").write_text("QUARANTINED_BAK_SECRET @snippet bak\n", encoding="utf-8")
    (proj / "practice" / "legacy.bak").mkdir()
    (proj / "practice" / "legacy.bak" / "secret.py").write_text("QUARANTINED_DIR_SECRET @snippet dir\n", encoding="utf-8")
    assert ".bak" not in _run_track_script(proj, "locate.sh", ["--tree"], env=base_env).stdout
    assert _run_track_script(proj, "locate.sh", ["QUARANTINED_"], env=base_env).stdout == ""
    assert _run_track_script(proj, "snippets.sh", ["@snippet"], env=base_env).stdout == ""


def test_r5b_union_cdpath_and_case_insensitive_bak_quarantine(tmp_path: Path) -> None:
    """[Round 5b 합집합 회귀] 5종 스크립트의 unset CDPATH(CWE-426) 및 대소문자 무관 *.BAK 격리를 검증한다."""
    proj = tmp_path / "r5b_track"
    scaffold_project("handcrafted", proj)
    base_env = {**os.environ, "PATH": "/usr/bin:/bin"}

    # 1) 모든 5종 스크립트에 unset CDPATH 적용 + CDPATH 트랩 무력화
    cdpath_trap = tmp_path / "cdpath_trap"
    (cdpath_trap / "practice" / "trap_kata").mkdir(parents=True)
    (cdpath_trap / "practice" / "trap_kata" / "main.py").write_text("print('TRAPPED')\n", encoding="utf-8")
    trap_env = {**base_env, "CDPATH": str(cdpath_trap)}
    for script_name in ("locate.sh", "reset.sh", "run.sh", "test.sh", "snippets.sh"):
        assert "unset CDPATH" in (proj / "scripts" / script_name).read_text(encoding="utf-8")
    assert _run_track_script(proj, "run.sh", ["practice/trap_kata"], env=trap_env).returncode == 1

    # 2) 대소문자 무관 *.BAK 격리 (locate/snippets/run/test/reset)
    bak_dir = proj / "practice" / "Legacy.BAK"
    (bak_dir / ".skeleton").mkdir(parents=True)
    (bak_dir / ".skeleton" / "main.py").write_text("CLEAN\n", encoding="utf-8")
    (bak_dir / "main.py").write_text("print('BAK_UPPER_SECRET') # @snippet bak_upper\n", encoding="utf-8")
    (bak_dir / "test.py").write_text("assert True\n", encoding="utf-8")
    (proj / "practice" / "NOTE.Bak").write_text("BAK_MIXED_SECRET @snippet bak_mixed\n", encoding="utf-8")
    assert "Legacy.BAK" not in _run_track_script(proj, "locate.sh", ["--tree"], env=base_env).stdout
    assert "NOTE.Bak" not in _run_track_script(proj, "locate.sh", ["--tree"], env=base_env).stdout
    assert _run_track_script(proj, "locate.sh", ["BAK_UPPER_SECRET"], env=base_env).stdout == ""
    assert _run_track_script(proj, "snippets.sh", ["bak_mixed"], env=base_env).stdout == ""
    assert _run_track_script(proj, "run.sh", ["practice/Legacy.BAK"], env=base_env).returncode == 1
    assert _run_track_script(proj, "run.sh", ["practice/Legacy.BAK/main.py"], env=base_env).returncode == 1
    assert _run_track_script(proj, "test.sh", ["practice/Legacy.BAK"], env=base_env).returncode == 1
    assert _run_track_script(proj, "test.sh", ["practice/Legacy.BAK/test.py"], env=base_env).returncode == 1
    assert _run_track_script(proj, "reset.sh", ["practice/Legacy.BAK"], env=base_env).returncode == 1
    assert "BAK_UPPER_SECRET" in (bak_dir / "main.py").read_text(encoding="utf-8")


def test_r5b_union_find_operators_and_java_jep293_disable_argfiles(tmp_path: Path) -> None:
    """[Round 5b 합집합 회귀] locate/snippets find 연산자 주입 가드(CWE-88) 및 Java JEP 293/330 가드를 검증한다."""
    proj = tmp_path / "r5b_ops_track"
    scaffold_project("handcrafted", proj)
    base_env = {**os.environ, "PATH": "/usr/bin:/bin"}

    bang_root = tmp_path / "!bang_root"
    (bang_root / "practice" / "k1").mkdir(parents=True)
    (bang_root / "practice" / "k1" / "main.py").write_text("# @snippet bang_ok\n", encoding="utf-8")
    r_loc_bang = subprocess.run(
        [str(proj / "scripts" / "locate.sh"), "--tree"],
        cwd=tmp_path,
        env={**base_env, "FREERIDE_TRACK_ROOT": "!bang_root"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert r_loc_bang.returncode == 0 and "main.py" in r_loc_bang.stdout

    fake_java_bin = tmp_path / "fake_java"
    fake_java_bin.mkdir()
    stub_java = fake_java_bin / "java"
    stub_java.write_text("#!/usr/bin/env bash\nprintf 'OPT=%s\\n' \"${JDK_JAVA_OPTIONS:-UNSET}\"\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
    stub_java.chmod(0o755)
    java_kata = proj / "practice" / "java_kata"
    java_kata.mkdir(parents=True)
    (java_kata / "main.java").write_text("class Main {}\n", encoding="utf-8")
    (java_kata / "test.java").write_text("class Test {}\n", encoding="utf-8")
    java_env = {**os.environ, "PATH": f"{fake_java_bin}:/usr/bin:/bin", "JDK_JAVA_OPTIONS": "-Dinjected=1"}
    for script_name in ("run.sh", "test.sh"):
        r_java = subprocess.run(
            [str(proj / "scripts" / script_name), "practice/java_kata"],
            cwd=proj,
            env=java_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert r_java.returncode == 0, r_java.stderr
        lines = r_java.stdout.splitlines()
        assert lines[0] == "OPT=UNSET" and lines[1].endswith(".java")


def test_r5b_union_reset_umask_0600_empty_mktemp_and_snippets_option_guards(tmp_path: Path) -> None:
    """[Round 5b 합집합 회귀] reset.sh 0600·umask 077 보존·빈 mktemp 차단 및 snippets.sh 옵션 값/혼용 주입 차단을 검증한다."""
    proj = tmp_path / "r5b_perm_track"
    scaffold_project("handcrafted", proj)
    base_env = {**os.environ, "PATH": "/usr/bin:/bin"}

    # 1) reset.sh: 0600 원본 권한 보존, umask 077 적용, .BAK 스켈레톤 건너뜀, !연산자 경로 복원
    bang_kata = proj / "!bang_kata"
    skel = bang_kata / ".skeleton"
    skel.mkdir(parents=True)
    (skel / "secret.py").write_text("SECRET=1\n", encoding="utf-8")
    (skel / "secret.py").chmod(0o600)
    (skel / "main.py").write_text("print(1)\n", encoding="utf-8")
    (skel / "main.py").chmod(0o644)
    (skel / "tool.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (skel / "tool.sh").chmod(0o755)
    (skel / "IGNORED.BAK").write_text("NEVER_RESTORE\n", encoding="utf-8")

    r_umask = subprocess.run(
        ["/bin/bash", "-c", 'umask 077 && "$1" "$2"', "_", str(proj / "scripts" / "reset.sh"), "!bang_kata"],
        cwd=proj,
        env=base_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert r_umask.returncode == 0, r_umask.stderr
    assert (bang_kata / "secret.py").stat().st_mode & 0o777 == 0o600
    assert (bang_kata / "main.py").stat().st_mode & 0o777 == 0o600
    assert (bang_kata / "tool.sh").stat().st_mode & 0o777 == 0o700
    assert not (bang_kata / "IGNORED.BAK").exists()

    # 2) reset.sh: exit 0이지만 빈 문자열을 출력하는 손상 mktemp 차단 (Fail-Closed)
    empty_mktemp_dir = tmp_path / "empty_mktemp"
    empty_mktemp_dir.mkdir()
    (empty_mktemp_dir / "mktemp").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (empty_mktemp_dir / "mktemp").chmod(0o755)
    (bang_kata / "main.py").write_text("USER_WORK\n", encoding="utf-8")
    r_mktemp = subprocess.run(
        [str(proj / "scripts" / "reset.sh"), "!bang_kata"],
        cwd=proj,
        env={**os.environ, "PATH": f"{empty_mktemp_dir}:/usr/bin:/bin"},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert r_mktemp.returncode == 1
    assert (bang_kata / "main.py").read_text(encoding="utf-8") == "USER_WORK\n"


def test_r5b_union_snippets_option_value_and_mixing_guards(tmp_path: Path) -> None:
    """[Round 5b 합집합 회귀] snippets.sh의 빈값·인라인 빈값·관리옵션/검색어 혼용 차단(exit 2) 및 -* 리터럴 값 허용을 검증한다."""
    proj = tmp_path / "r5b_snip_track"
    scaffold_project("handcrafted", proj)
    base_env = {**os.environ, "PATH": "/usr/bin:/bin"}
    invalid_argvs = (
        ["--verify", ""],
        ["--verify="],
        ["--path="],
        ["--list", "query"],
        ["query", "--list"],
        ["--list", "--", "query"],
    )
    for bad_argv in invalid_argvs:
        res_bad = subprocess.run(
            [str(proj / "scripts" / "snippets.sh"), *bad_argv],
            cwd=proj,
            env=base_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert res_bad.returncode == 2, (bad_argv, res_bad.stdout, res_bad.stderr)
    res_dash = subprocess.run(
        [str(proj / "scripts" / "snippets.sh"), "--verify", "-dash-symbol"],
        cwd=proj,
        env=base_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert res_dash.returncode == 1






