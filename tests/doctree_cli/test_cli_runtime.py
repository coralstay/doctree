# ---
# title: test_cli_runtime
# description: doctree CLI 공통 런타임(NO_COLOR PTY ANSI 0건·stderr 오류 분리·SIGPIPE·경계 데코레이터) 검증
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] NO_COLOR=1·TERM=dumb 환경의 실제 PTY 및 TTY Console 동적 다운그레이드, 오류의 stderr 분리,
#   BrokenPipeError/SIGPIPE 트레이스백 없는 0 종료, 컨텍스트/시계 DI 및 경계 데코레이터 계약을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, 『레거시코드활용전략』 Ch.4, ISTQB CTFL v4.0.1 §4.3,
#   Papadakis et al. (2019), NO_COLOR (https://no-color.org/), CLIG.dev (https://clig.dev/), CPython SIGPIPE 가이드.
# [동작] 입력: PTY 서브프로세스·SIGPIPE 파이프·예외 주입 → 처리: ANSI 정규식·stdout/stderr 스트림 분리·종료 코드 검사
#   → 출력: 모든 CLI 계약 단언 통과.
# [확인] pytest tests/doctree_cli/test_cli_runtime.py 통과.
# [한계] PTY 테스트는 POSIX pty 모듈을 사용하므로 Unix/macOS 환경에서 실행한다.
"""`cli_runtime.py` NO_COLOR PTY, stderr 오류 분리, SIGPIPE 및 경계 데코레이터 테스트."""
from __future__ import annotations

import argparse
import io
import os
import pty
import re
import select
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    DoctreeHelpFormatter,
    active_console,
    active_error_console,
    boundary_guarded,
    current_cli_context,
    render_boundary_error,
    resolve_cache_file,
    run_with_clean_sigpipe,
    use_cli_context,
)
from doctree.runtime_env.boundary_errors import SNAPSHOT_PRESERVED_NOTICE, BoundaryKind, ClassificationError

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_SRC_ROOT = Path(__file__).resolve().parents[2] / "src"


def _cli_subprocess_env(**extra: str) -> dict[str, str]:
    existing_py = os.environ.get("PYTHONPATH", "")
    merged_py = f"{_SRC_ROOT}:{existing_py}" if existing_py else str(_SRC_ROOT)
    return {
        **os.environ,
        "PYTHONPATH": merged_py,
        "PYTHONDONTWRITEBYTECODE": "1",
        **extra,
    }


def _run_in_real_pty(args: list[str], env: dict[str, str]) -> tuple[int, str]:
    master_fd, slave_fd = pty.openpty()
    try:
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "doctree.doctree_cli.command_dispatcher", *args],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
        )
    finally:
        os.close(slave_fd)

    chunks: list[bytes] = []
    try:
        while True:
            ready, _, _ = select.select([master_fd], [], [], 0.2)
            if ready:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
            elif proc.poll() is not None:
                break
        rc = proc.wait(timeout=10)
    finally:
        os.close(master_fd)
    return rc, b"".join(chunks).decode("utf-8", errors="replace")


def test_no_color_and_dumb_term_emit_zero_ansi_in_real_pty(tmp_path: Path) -> None:
    """실제 PTY 환경에서도 NO_COLOR=1 또는 TERM=dumb이면 ANSI 이스케이프 시퀀스를 0바이트만 출력한다."""
    missing_cred = str(tmp_path / "missing_credentials.json")
    for env_override in ({"NO_COLOR": "1", "TERM": "xterm-256color"}, {"NO_COLOR": "", "TERM": "dumb"}):
        env = _cli_subprocess_env(
            GOOGLE_SERVICE_ACCOUNT_FILE=missing_cred,
            **env_override,
        )
        rc_help, out_help = _run_in_real_pty(["help"], env)
        assert rc_help == 0
        assert not _ANSI_ESCAPE_RE.search(out_help), f"ANSI leaked in help: {out_help!r}"

        rc_err, out_err = _run_in_real_pty(["status"], env)
        assert rc_err == 1
        assert "❌" in out_err
        assert not _ANSI_ESCAPE_RE.search(out_err), f"ANSI leaked in error: {out_err!r}"


def test_boundary_errors_written_exclusively_to_stderr_and_sigpipe_clean(tmp_path: Path) -> None:
    """경계 오류는 stderr에만 출력되고 stdout은 깨끗하며, SIGPIPE 조기 종료 시 exit 0·stderr 비어 있다."""
    env = _cli_subprocess_env(
        NO_COLOR="1",
        GOOGLE_SERVICE_ACCOUNT_FILE=str(tmp_path / "missing_credentials.json"),
    )
    proc_err = subprocess.run(
        [sys.executable, "-B", "-m", "doctree.doctree_cli.command_dispatcher", "help", "no_such_cmd"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_err.returncode == 1
    assert proc_err.stdout == ""
    assert "❌" in proc_err.stderr
    assert "알 수 없는 명령어" in proc_err.stderr

    # SIGPIPE Fault Injection: stdout 파이프를 1줄만 읽고 닫아도 트레이스백 없이 종료 코드 0
    proc_pipe = subprocess.Popen(
        [sys.executable, "-B", "-m", "doctree.doctree_cli.command_dispatcher", "--help"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc_pipe.stdout is not None
    assert proc_pipe.stderr is not None
    first_line = proc_pipe.stdout.readline()
    assert first_line
    proc_pipe.stdout.close()
    stderr_bytes = proc_pipe.stderr.read()
    rc = proc_pipe.wait(timeout=10)
    assert rc in (0, -13, 141)
    assert b"Traceback" not in stderr_bytes
    assert b"BrokenPipeError" not in stderr_bytes


def test_boundary_guarded_reraises_broken_pipe_and_handles_keyboard_interrupt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """boundary_guarded는 BrokenPipeError를 OSError로 삼키지 않고 상위로 넘기며 Ctrl+C는 130을 반환한다."""
    @boundary_guarded(BoundaryKind.TAXONOMY)
    def _pipe_func(_args: argparse.Namespace) -> int:
        raise BrokenPipeError("pipe closed")

    @boundary_guarded(BoundaryKind.TAXONOMY)
    def _value_err_func(_args: argparse.Namespace) -> int:
        raise ValueError("bad arg")

    assert getattr(_pipe_func, "is_boundary_guarded", False) is True
    with pytest.raises(BrokenPipeError):
        _pipe_func(argparse.Namespace())
    assert run_with_clean_sigpipe(lambda: _pipe_func(argparse.Namespace())) == 0

    err_buf = io.StringIO()
    err_ctx = CliRuntimeContext(error_console=Console(file=err_buf, color_system=None, force_terminal=False))
    with use_cli_context(err_ctx):
        assert _value_err_func(argparse.Namespace()) == 1
        assert "bad arg" in err_buf.getvalue()

        err_buf.truncate(0)
        err_buf.seek(0)
        assert render_boundary_error(ClassificationError("boom"), preserve_snapshot=True) == 1
        assert "boom" in err_buf.getvalue()
        assert SNAPSHOT_PRESERVED_NOTICE in err_buf.getvalue()

        err_buf.truncate(0)
        err_buf.seek(0)
        assert render_boundary_error(ClassificationError("no-preserve"), preserve_snapshot=False) == 1
        assert "no-preserve" in err_buf.getvalue()
        assert SNAPSHOT_PRESERVED_NOTICE not in err_buf.getvalue()

        err_buf.truncate(0)
        err_buf.seek(0)
        assert run_with_clean_sigpipe(lambda: (_ for _ in ()).throw(KeyboardInterrupt())) == 130
        assert "중단되었습니다" in err_buf.getvalue()

    # 컬러 TTY 콘솔을 패치해 NO_COLOR/TERM=dumb 설정 시에만 color_system=None으로 동적 강등됨을 비항진 검증
    from unittest.mock import patch

    from doctree.doctree_cli import terminal_tree_renderer as ttr

    tty_out = Console(file=io.StringIO(), color_system="truecolor", force_terminal=True)
    tty_err = Console(file=io.StringIO(), stderr=True, color_system="truecolor", force_terminal=True)
    with patch.object(ttr, "console", tty_out), patch.object(ttr, "error_console", tty_err):
        monkeypatch.delenv("NO_COLOR", raising=False)
        monkeypatch.setenv("TERM", "xterm-256color")
        assert active_console() is tty_out and active_console().color_system == "truecolor"
        assert active_error_console() is tty_err and active_error_console().color_system == "truecolor"

        monkeypatch.setenv("NO_COLOR", "1")
        downgraded_out = active_console()
        downgraded_err = active_error_console()
        assert downgraded_out is not tty_out and downgraded_out.color_system is None and downgraded_out.stderr is False
        assert downgraded_err is not tty_err and downgraded_err.color_system is None and downgraded_err.stderr is True

        monkeypatch.setenv("NO_COLOR", "")
        monkeypatch.setenv("TERM", "dumb")
        assert active_console().color_system is None and active_error_console().color_system is None


def test_resolve_cache_file_and_help_formatter(tmp_path: Path) -> None:
    """캐시 파일 해석 우선순위(--cache-file > --snapshots-dir > --snapshot > 기본값)와 도움말 포매터를 검증한다."""
    explicit = tmp_path / "explicit.json"
    snaps = tmp_path / "snaps"
    snap_file = tmp_path / "custom" / "2026-12-12.json"
    assert resolve_cache_file(argparse.Namespace(cache_file=explicit, snapshots_dir=snaps, snapshot=snap_file), snaps) == explicit
    assert resolve_cache_file(argparse.Namespace(cache_file=None, snapshots_dir=snaps, snapshot=snap_file), snaps) == snaps / ".local_contents_cache.json"
    assert resolve_cache_file(argparse.Namespace(cache_file=None, snapshots_dir=None, snapshot=snap_file), snaps) == snap_file.parent / ".local_contents_cache.json"

    parser = argparse.ArgumentParser(prog="doctree", formatter_class=DoctreeHelpFormatter)
    assert "이 도움말 메시지를 출력하고 종료" in parser.format_help()


def test_boundary_guarded_catches_tar_and_http_exceptions_and_lazy_cli_startup() -> None:
    """[TarError/HTTPException 경계 + PEP 562 지연 기동 회귀] 경계 예외 포착과 --help/--version 시 무거운 모듈 미로드를 검증한다."""
    import http.client
    import tarfile

    @boundary_guarded(BoundaryKind.FILESYSTEM)
    def _tar_boom(_args: argparse.Namespace) -> int:
        raise tarfile.ReadError("bad tar")

    @boundary_guarded(BoundaryKind.FILESYSTEM)
    def _http_boom(_args: argparse.Namespace) -> int:
        raise http.client.IncompleteRead(b"part")

    @boundary_guarded(BoundaryKind.FILESYSTEM)
    def _unhandled_boom(_args: argparse.Namespace) -> int:
        raise RuntimeError("unexpected bug")

    err_buf = io.StringIO()
    err_ctx = CliRuntimeContext(error_console=Console(file=err_buf, color_system=None, force_terminal=False))
    with use_cli_context(err_ctx):
        assert _tar_boom(argparse.Namespace()) == 1
        assert "bad tar" in err_buf.getvalue()

        err_buf.truncate(0)
        err_buf.seek(0)
        assert _http_boom(argparse.Namespace()) == 1
        assert "IncompleteRead" in err_buf.getvalue()

    with pytest.raises(RuntimeError, match="unexpected bug"):
        _unhandled_boom(argparse.Namespace())

    with pytest.raises(AttributeError):
        _ = cli.no_such_lazy_export_xyz

    # command_dispatcher + build_parser() 임포트 시 Google SDK·Rich·PyYAML·tarfile이 로드되지 않는다
    probe = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            (
                "import sys; "
                "from doctree.doctree_cli.command_dispatcher import build_parser; "
                "build_parser(); "
                "heavy = [m for m in ('googleapiclient', 'google', 'rich', 'yaml', 'tarfile') if m in sys.modules]; "
                "print(','.join(heavy))"
            ),
        ],
        env=_cli_subprocess_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    assert probe.stdout.strip() == "", f"Heavy modules eagerly imported: {probe.stdout}"


def test_no_sys_modules_facade_backdoor_and_non_caching_facade_getattr() -> None:
    """[ADP + DIP 회귀] cli_runtime에 command_dispatcher sys.modules 역참조가 없고 파사드 읽기가 vars()를 오염시키지 않는다."""
    from doctree.doctree_cli import cli_runtime

    assert not hasattr(cli_runtime, "resolve_cli_symbol")
    runtime_src = Path(cli_runtime.__file__).read_text(encoding="utf-8")
    assert 'sys.modules.get("doctree.doctree_cli.command_dispatcher")' not in runtime_src

    assert current_cli_context() is None
    custom_ctx = CliRuntimeContext(overrides={"SNAPSHOTS_DIR": "/tmp/custom-snaps"})
    with use_cli_context(custom_ctx) as bound_ctx:
        assert bound_ctx is custom_ctx
        assert current_cli_context() is custom_ctx
        assert custom_ctx.resolve("SNAPSHOTS_DIR", "/fallback") == "/tmp/custom-snaps"
    assert current_cli_context() is None

    # command_dispatcher.__getattr__ 읽기가 globals()에 캐시를 남기지 않는다
    for lazy_name in ("SNAPSHOTS_DIR", "CATEGORY_TREE_FILE", "WORKSPACE_DIR", "cmd_classify", "cmd_oss_find"):
        _ = getattr(cli, lazy_name)
        assert lazy_name not in vars(cli), f"Facade __getattr__ unexpectedly cached {lazy_name}"


def test_cli_runtime_direct_context_extraction_now_fn_and_console_di() -> None:
    """[Round 4 변이·GD-23 회귀] args 부착 컨텍스트 추출, 0-인자 핸들러 폴백, now_fn DI 및 active_console 우선순위를 검증한다."""
    from datetime import UTC, datetime

    from doctree.doctree_cli.cli_runtime import resolve_handler_context

    # 1) CliRuntimeContext.resolve_now: now_fn > overrides['now_kst'] > 기본 now_kst()
    dt_fn = datetime(2026, 12, 12, 10, 0, 0, tzinfo=UTC)
    dt_ov = datetime(2026, 12, 12, 11, 0, 0, tzinfo=UTC)
    assert CliRuntimeContext(now_fn=lambda: dt_fn, overrides={"now_kst": lambda: dt_ov}).resolve_now() == dt_fn
    assert CliRuntimeContext(overrides={"now_kst": lambda: dt_ov}).resolve_now() == dt_ov
    assert CliRuntimeContext().resolve_now().tzinfo is not None

    # 2) resolve_handler_context & active_console(explicit_ctx) (활성 스코프 없이)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    out_con = Console(file=out_buf, color_system=None, force_terminal=False)
    err_con = Console(file=err_buf, color_system=None, force_terminal=False)
    attached_ctx = CliRuntimeContext(console=out_con, error_console=err_con)
    assert resolve_handler_context(argparse.Namespace(cli_runtime_context=attached_ctx)) is attached_ctx
    assert resolve_handler_context(argparse.Namespace(cli_runtime_context="invalid")) == CliRuntimeContext()
    assert active_console(attached_ctx) is out_con
    assert active_error_console(attached_ctx) is err_con

    # 3) @boundary_guarded 직접 호출: use_cli_context 없이 args.cli_runtime_context 사용 + 빈 인자/비-Namespace 폴백
    @boundary_guarded(BoundaryKind.FILESYSTEM)
    def _direct_fail(*_args: object) -> int:
        raise ValueError("direct-ctx-boom")

    assert _direct_fail(argparse.Namespace(cli_runtime_context=attached_ctx)) == 1
    assert "direct-ctx-boom" in err_buf.getvalue()

    err_buf2 = io.StringIO()
    scope_ctx = CliRuntimeContext(error_console=Console(file=err_buf2, color_system=None, force_terminal=False))
    with use_cli_context(scope_ctx):
        assert _direct_fail() == 1
        assert "direct-ctx-boom" in err_buf2.getvalue()
        err_buf2.truncate(0)
        err_buf2.seek(0)
        assert _direct_fail("not-namespace") == 1
        assert "direct-ctx-boom" in err_buf2.getvalue()
        assert resolve_handler_context(argparse.Namespace()) is scope_ctx


def test_cli_context_scope_double_exit_and_devnull_stdout_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """_CliContextScope 중복 __exit__ 무부작용(:148->exit) 및 _redirect_stdout_to_devnull BrokenPipe/OSError 분기(:336-347)를 검증한다."""
    from doctree.doctree_cli.cli_runtime import _redirect_stdout_to_devnull

    scope = use_cli_context(CliRuntimeContext())
    scope.__enter__()
    scope.__exit__(None, None, None)
    scope.__exit__(None, None, None)

    class _FlushBrokenStdout:
        def flush(self) -> None:
            raise BrokenPipeError("broken pipe")

        def fileno(self) -> int:
            return 999

    class _FlushValueErrStdout:
        def flush(self) -> None:
            raise ValueError("closed stream")

    dup_calls: list[tuple[int, int]] = []
    with monkeypatch.context() as mp:
        mp.setattr(sys, "stdout", _FlushBrokenStdout())
        mp.setattr(os, "dup2", lambda src_fd, dst_fd: dup_calls.append((src_fd, dst_fd)))
        _redirect_stdout_to_devnull()
    assert len(dup_calls) == 1

    def _fail_dup2(_src_fd: int, _dst_fd: int) -> None:
        raise OSError("bad fd")

    with monkeypatch.context() as mp:
        mp.setattr(sys, "stdout", _FlushBrokenStdout())
        mp.setattr(os, "dup2", _fail_dup2)
        _redirect_stdout_to_devnull()

    with monkeypatch.context() as mp:
        mp.setattr(sys, "stdout", _FlushValueErrStdout())
        _redirect_stdout_to_devnull()


def test_cli_runtime_round5_build_drive_and_secret_key_file_permissions(tmp_path: Path) -> None:
    """[Round 5 CWE-732 회귀] build_drive의 credentials/token 0644 자동 강화 및 read_secret_key_file 경계를 검증한다."""
    from doctree.doctree_cli.cli_runtime import build_drive, read_secret_key_file

    creds = tmp_path / "credentials.json"
    tok = tmp_path / "token.json"
    creds.write_text("{}", encoding="utf-8")
    tok.write_text("{}", encoding="utf-8")
    creds.chmod(0o644)
    tok.chmod(0o644)

    class _StubDrive:
        def __init__(self, *, service_account_file: str | None, folder_id: str | None) -> None:
            self.service_account_file = service_account_file
            self.folder_id = folder_id

    ctx = CliRuntimeContext(
        overrides={
            "GoogleDriveManager": _StubDrive,
            "GOOGLE_SERVICE_ACCOUNT_FILE": str(creds),
            "GOOGLE_DRIVE_FOLDER_ID": "fid",
        }
    )
    built = build_drive(ctx)
    assert built.service_account_file == str(creds)
    assert (creds.stat().st_mode & 0o777) == 0o600
    assert (tok.stat().st_mode & 0o777) == 0o600

    # service_file 비어 있을 때도 안전하게 통과
    ctx_empty = CliRuntimeContext(
        overrides={
            "GoogleDriveManager": _StubDrive,
            "GOOGLE_SERVICE_ACCOUNT_FILE": "",
            "GOOGLE_DRIVE_FOLDER_ID": "",
        }
    )
    assert build_drive(ctx_empty).service_account_file == ""

    # read_secret_key_file: 미존재·디렉터리·빈 파일 거부 및 0600 정상 읽기
    with pytest.raises(ClassificationError, match="찾을 수 없습니다"):
        read_secret_key_file(tmp_path / "missing.key")
    dir_key = tmp_path / "dir_key"
    dir_key.mkdir()
    with pytest.raises(ClassificationError, match="일반 파일"):
        read_secret_key_file(dir_key)
    empty_key = tmp_path / "empty.key"
    empty_key.write_text("   \n", encoding="utf-8")
    empty_key.chmod(0o600)
    with pytest.raises(ClassificationError, match="비어 있습니다"):
        read_secret_key_file(empty_key)
    good_key = tmp_path / "good.key"
    good_key.write_text("  my-key  \n", encoding="utf-8")
    good_key.chmod(0o600)
    assert read_secret_key_file(good_key) == "my-key"


def test_cli_runtime_r5b_settings_resolution_snapshot_records_and_formatter(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] WorkspaceSettings 해석·override 콘솔·resolve_snapshot_records·포매터 치수를 검증한다."""
    import json

    from doctree.doctree_cli.cli_runtime import _extract_context_from_call, resolve_snapshot_records
    from doctree.runtime_env.workspace_settings import WorkspaceSettings

    # 1) CliRuntimeContext.resolve/resolve_path (WorkspaceSettings 및 알 수 없는 심볼 폴백)
    ws_settings = WorkspaceSettings.from_env(
        env={"DOCTREE_SNAPSHOTS_DIR": str(tmp_path / "env_snaps")},
        base_dir=tmp_path,
    )
    ctx_ws = CliRuntimeContext(settings=ws_settings)
    assert ctx_ws.resolve("SNAPSHOTS_DIR", "/fallback") == ws_settings.snapshots_dir
    assert ctx_ws.resolve("UNKNOWN_SYMBOL_XYZ", "fallback_val") == "fallback_val"
    assert ctx_ws.resolve_path(tmp_path / "explicit", "SNAPSHOTS_DIR", "/fb") == tmp_path / "explicit"
    assert ctx_ws.resolve_path(None, "SNAPSHOTS_DIR", "/fb") == Path(ws_settings.snapshots_dir)

    # 2) overrides['console'/'error_console'] 및 _extract_context_from_call 다중 인자/활성 스코프 폴백
    ov_out = Console(file=io.StringIO(), color_system=None, force_terminal=False)
    ov_err = Console(file=io.StringIO(), color_system=None, force_terminal=False)
    ctx_ov = CliRuntimeContext(overrides={"console": ov_out, "error_console": ov_err})
    assert active_console(ctx_ov) is ov_out
    assert active_error_console(ctx_ov) is ov_err
    ns_with_ctx = argparse.Namespace(cli_runtime_context=ctx_ov)
    assert _extract_context_from_call((ns_with_ctx, "trailing_non_ns")) is ctx_ov
    with use_cli_context(ctx_ov):
        assert _extract_context_from_call(()) is ctx_ov

    # 3) resolve_snapshot_records (명시 snapshot / 최신 존재 / 부재 required=False / 부재 required=True)
    snaps_dir = tmp_path / "snaps"
    snaps_dir.mkdir()
    assert resolve_snapshot_records(None, snaps_dir, required=False) == []
    with pytest.raises(ClassificationError, match="저장된 스냅샷이 없습니다"):
        resolve_snapshot_records(None, snaps_dir, required=True)
    snap_file = snaps_dir / "2026-12-12.json"
    snap_file.write_text(json.dumps({"count": 1, "records": [{"id": "1", "name": "a.pdf"}]}), encoding="utf-8")
    assert resolve_snapshot_records(None, snaps_dir) == [{"id": "1", "name": "a.pdf"}]
    assert resolve_snapshot_records(snap_file, tmp_path / "unused") == [{"id": "1", "name": "a.pdf"}]

    # 4) resolve_cache_file 기본 컨텍스트 폴백 & DoctreeHelpFormatter 정렬 폭(34, 108)
    fallback_cache = tmp_path / "fb_cache.json"
    ctx_cache = CliRuntimeContext(overrides={"LOCAL_CONTENTS_CACHE_FILE": fallback_cache})
    ns_empty = argparse.Namespace(cache_file=None, snapshots_dir=None, snapshot=None)
    assert resolve_cache_file(ns_empty, snaps_dir, runtime_context=ctx_cache) == fallback_cache
    fmt = DoctreeHelpFormatter("doctree")
    assert fmt._max_help_position == 34  # noqa: SLF001
    assert fmt._width == 108  # noqa: SLF001



