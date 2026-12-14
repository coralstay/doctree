# ---
# title: cli_runtime
# description: doctree CLI 공통 런타임(단방향 컨텍스트 주입·경계 예외·stderr 출력·SIGPIPE 안전 종료·도움말 포매터)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] command_dispatcher에서 공통 CLI 런타임(경계 예외 처리·stderr 출력·NO_COLOR 동적 대응·SIGPIPE 종료·
#   Drive/스냅샷/캐시 해석)을 분리하되, sys.modules 역참조 백도어 없이 불변 CliRuntimeContext를 단방향(DIP)으로
#   주입해 6모듈 숨은 순환 의존과 파사드 패치 섀도잉을 원천 제거한다.
#   참고: 『클린 소프트웨어』 ADP(비순환 의존성 원칙), 『만들면서 배우는 클린아키텍처』 DIP,
#   『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-04), 『Code Complete 2』 Ch.8,
#   CLIG.dev (https://clig.dev/#errors), CPython SIGPIPE 가이드 (https://docs.python.org/3/library/signal.html#note-on-sigpipe).
# [동작] 입력: CliRuntimeContext·CLI 인자·경계 예외 → 처리: 컨텍스트 스코프/오버라이드 해석 후 경계 예외를
#   stderr에 포맷 출력(종료 코드 1)하고 BrokenPipeError 시 stdout fd를 /dev/null로 전환(종료 코드 0) → 출력: 종료 코드·경로·레코드.
# [확인] pytest tests/doctree_cli/test_cli_runtime.py (NO_COLOR PTY·stderr 분리·SIGPIPE·컨텍스트 주입·0 사이클).
# [한계] stdout이 비-OS fd(StringIO 등)인 테스트 환경에서는 fd dup2를 생략하고 즉시 0을 반환한다.
"""doctree CLI 공통 런타임: 단방향 CliRuntimeContext, 경계 예외 데코레이터, SIGPIPE 정리, 도움말 포매터."""
from __future__ import annotations

import argparse
import functools
import os
import sys
from collections.abc import Callable, Mapping
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from doctree.runtime_env.atomic_io import enforce_secret_file_permissions
from doctree.runtime_env.boundary_errors import (
    SNAPSHOT_PRESERVED_NOTICE,
    BoundaryKind,
    ClassificationError,
    DoctreeBoundaryError,
    coerce_boundary_error,
)
from doctree.runtime_env.workspace_settings import (
    GOOGLE_DRIVE_FOLDER_ID,
    GOOGLE_SERVICE_ACCOUNT_FILE,
    KST,
    LOCAL_CONTENTS_CACHE_FILE,
    WorkspaceSettings,
)

__all__ = [
    "CliRuntimeContext",
    "DoctreeHelpFormatter",
    "active_console",
    "active_error_console",
    "boundary_guarded",
    "build_drive",
    "current_cli_context",
    "now_kst",
    "read_secret_key_file",
    "render_boundary_error",
    "resolve_cache_file",
    "resolve_handler_context",
    "resolve_snapshot_records",
    "run_with_clean_sigpipe",
    "use_cli_context",
]

_CLI_CAUGHT_ERRORS = (
    DoctreeBoundaryError,
    ValueError,
    KeyError,
    OSError,
    UnicodeError,
)

_SETTINGS_FIELD_BY_SYMBOL: tuple[tuple[str, str], ...] = (
    ("CATEGORY_TREE_FILE", "category_tree_file"),
    ("CONTENT_CATEGORY_MAP_FILE", "content_category_map_file"),
    ("GOOGLE_DRIVE_FOLDER_ID", "google_drive_folder_id"),
    ("GOOGLE_SERVICE_ACCOUNT_FILE", "google_service_account_file"),
    ("LOCAL_CONTENTS_CACHE_FILE", "local_contents_cache_file"),
    ("LOCAL_CORPUS_MAP_FILE", "local_corpus_map_file"),
    ("PROJECT_LAYOUT_PROFILES_FILE", "project_layout_profiles_file"),
    ("SNAPSHOTS_DIR", "snapshots_dir"),
    ("VIRUSTOTAL_API_KEY", "virustotal_api_key"),
    ("VT_CACHE_FILE", "vt_cache_file"),
    ("WORKSPACE_DIR", "workspace_dir"),
)


def _lookup_settings_field(symbol_name: str) -> str | None:
    for key, attr in _SETTINGS_FIELD_BY_SYMBOL:
        if key == symbol_name:
            return attr
    return None


@dataclass(frozen=True, slots=True)
class CliRuntimeContext:  # ---- 1
    """CLI 실행 시점 설정·콘솔·시계·테스트 오버라이드를 단방향으로 주입하는 불변 컨텍스트."""

    settings: WorkspaceSettings | None = None
    console: Any = None
    error_console: Any = None
    now_fn: Callable[[], datetime] | None = None
    overrides: Mapping[str, Any] | None = None

    def resolve(self, name: str, fallback: Any) -> Any:
        """명시적 오버라이드 > 주입된 WorkspaceSettings > 호출자 기본값 순으로 심볼을 해석한다."""
        if self.overrides is not None and name in self.overrides:
            return self.overrides[name]
        if self.settings is not None:
            settings_attr = _lookup_settings_field(name)
            if settings_attr is not None:
                return getattr(self.settings, settings_attr)
        return fallback

    def resolve_path(self, explicit: Path | str | None, name: str, fallback: Path | str) -> Path:
        """CLI 인자 명시값 > 컨텍스트 설정/오버라이드 > 모듈 기본값 순으로 경로를 해석한다."""
        if explicit is not None:
            return Path(explicit)
        return Path(self.resolve(name, fallback))

    def resolve_now(self) -> datetime:
        """주입된 시계 함수 > 오버라이드 now_kst > 기본 now_kst() 순으로 KST 시각을 반환한다."""
        if self.now_fn is not None:
            return self.now_fn()
        if self.overrides is not None and "now_kst" in self.overrides:
            return self.overrides["now_kst"]()
        return now_kst()


_ACTIVE_CLI_CONTEXT: ContextVar[CliRuntimeContext | None] = ContextVar("_ACTIVE_CLI_CONTEXT", default=None)


class _CliContextScope:
    """단방향 CliRuntimeContext의 ContextVar 바인딩 수명을 관리한다."""

    __slots__ = ("_context", "_token")

    def __init__(self, runtime_context: CliRuntimeContext) -> None:
        self._context = runtime_context
        self._token: Token[CliRuntimeContext | None] | None = None

    def __enter__(self) -> CliRuntimeContext:
        self._token = _ACTIVE_CLI_CONTEXT.set(self._context)
        return self._context

    def __exit__(self, *_exc_info: object) -> None:
        if self._token is not None:
            _ACTIVE_CLI_CONTEXT.reset(self._token)
            self._token = None


def use_cli_context(runtime_context: CliRuntimeContext) -> _CliContextScope:
    """블록 실행 동안 활성 CliRuntimeContext를 바인딩하는 컨텍스트 매니저를 반환한다."""
    return _CliContextScope(runtime_context)


def current_cli_context() -> CliRuntimeContext | None:
    """현재 실행 스코프에 바인딩된 CliRuntimeContext를 반환한다."""
    return _ACTIVE_CLI_CONTEXT.get()


def resolve_handler_context(args: argparse.Namespace) -> CliRuntimeContext:
    """argparse.Namespace에 부착된 컨텍스트 또는 활성 스코프 컨텍스트를 반환한다."""
    attached = getattr(args, "cli_runtime_context", None)
    if isinstance(attached, CliRuntimeContext):
        return attached
    active = _ACTIVE_CLI_CONTEXT.get()
    if active is not None:
        return active
    return CliRuntimeContext()


def active_console(runtime_context: CliRuntimeContext | None = None) -> Any:
    """표준출력용 활성 Console을 반환한다 (컨텍스트 주입 및 동적 NO_COLOR 반영)."""
    effective = runtime_context or _ACTIVE_CLI_CONTEXT.get()
    if effective is not None:
        if effective.console is not None:
            return effective.console
        if effective.overrides is not None and "console" in effective.overrides:
            return effective.overrides["console"]
    from doctree.doctree_cli.terminal_tree_renderer import build_console, console, should_disable_color

    if should_disable_color() and console.color_system is not None:
        return build_console(stderr=False)
    return console


def active_error_console(runtime_context: CliRuntimeContext | None = None) -> Any:  # ---- 2
    """표준오류(stderr)용 활성 Console을 반환한다 (컨텍스트 주입 및 동적 NO_COLOR 반영)."""
    effective = runtime_context or _ACTIVE_CLI_CONTEXT.get()
    if effective is not None:
        if effective.error_console is not None:
            return effective.error_console
        if effective.overrides is not None and "error_console" in effective.overrides:
            return effective.overrides["error_console"]
    from doctree.doctree_cli.terminal_tree_renderer import build_console, error_console, should_disable_color

    if should_disable_color() and error_console.color_system is not None:
        return build_console(stderr=True)
    return error_console


def read_secret_key_file(key_file: Path) -> str:
    """0600 권한을 강제(CWE-732)한 뒤 비밀 키 파일의 공백 제거 문자열을 반환한다."""
    if not key_file.exists() and not key_file.is_symlink():
        raise ClassificationError(f"비밀 키 파일을 찾을 수 없습니다: {key_file}")
    enforce_secret_file_permissions(key_file, reject_insecure=True)
    if not key_file.is_file():
        raise ClassificationError(f"비밀 키 파일이 일반 파일이 아닙니다: {key_file}")
    secret_value = key_file.read_text(encoding="utf-8").strip()
    if not secret_value:
        raise ClassificationError(f"비밀 키 파일이 비어 있습니다: {key_file}")
    return secret_value


def build_drive(runtime_context: CliRuntimeContext | None = None) -> Any:
    """기존 credentials.json / token.json 위치 그대로 Drive 클라이언트를 만든다 (재로그인 불필요)."""
    from doctree.drive_sync import GoogleDriveManager

    effective = runtime_context or _ACTIVE_CLI_CONTEXT.get() or CliRuntimeContext()
    drive_class = effective.resolve("GoogleDriveManager", GoogleDriveManager)
    service_file = effective.resolve("GOOGLE_SERVICE_ACCOUNT_FILE", GOOGLE_SERVICE_ACCOUNT_FILE)
    folder_id = effective.resolve("GOOGLE_DRIVE_FOLDER_ID", GOOGLE_DRIVE_FOLDER_ID)
    if service_file:
        secret_path = Path(service_file)
        enforce_secret_file_permissions(secret_path)
        enforce_secret_file_permissions(secret_path.parent / "token.json")
    return drive_class(service_account_file=service_file, folder_id=folder_id)


def now_kst() -> datetime:
    """한국 표준시(KST, UTC+9)가 붙은 현재 시각."""
    return datetime.now(KST)


def render_boundary_error(  # ---- 3
    error: BaseException,
    *,
    default_boundary: BoundaryKind = BoundaryKind.FILESYSTEM,
    preserve_snapshot: bool = False,
    runtime_context: CliRuntimeContext | None = None,
) -> int:
    """모든 CLI 경계 예외를 stderr(error_console)에 일관된 포맷과 종료 코드 1로 렌더링한다."""
    coerced = coerce_boundary_error(
        error,
        default_boundary=default_boundary,
        preserve_snapshot=preserve_snapshot,
    )
    error_out = active_error_console(runtime_context)
    error_out.print(f"❌ {coerced.format_error()}", style="red", markup=False, soft_wrap=True)
    if coerced.preserve_snapshot:
        error_out.print(f"[yellow]{SNAPSHOT_PRESERVED_NOTICE}[/yellow]", soft_wrap=True)
    return 1


def _is_extra_caught_error(error: BaseException) -> bool:
    tarfile_module = sys.modules.get("tarfile")
    if tarfile_module is not None and isinstance(error, tarfile_module.TarError):
        return True
    http_client_module = sys.modules.get("http.client")
    return http_client_module is not None and isinstance(error, http_client_module.HTTPException)


def _extract_context_from_call(args: tuple[Any, ...]) -> CliRuntimeContext | None:
    if args and isinstance(args[0], argparse.Namespace):
        attached = getattr(args[0], "cli_runtime_context", None)
        if isinstance(attached, CliRuntimeContext):
            return attached
    return _ACTIVE_CLI_CONTEXT.get()


def boundary_guarded(  # ---- 4
    default_boundary: BoundaryKind = BoundaryKind.FILESYSTEM,
    *,
    preserve_snapshot: bool = False,
) -> Callable[[Callable[..., int]], Callable[..., int]]:
    """CLI 커맨드 핸들러의 경계 예외를 포착해 stderr로 출력하고 BrokenPipeError는 상위로 재전파한다."""

    def decorator(func: Callable[..., int]) -> Callable[..., int]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> int:
            try:
                return func(*args, **kwargs)
            except BrokenPipeError:
                raise
            except _CLI_CAUGHT_ERRORS as error:
                return render_boundary_error(
                    error,
                    default_boundary=default_boundary,
                    preserve_snapshot=preserve_snapshot,
                    runtime_context=_extract_context_from_call(args),
                )
            except Exception as error:
                if _is_extra_caught_error(error):
                    return render_boundary_error(
                        error,
                        default_boundary=default_boundary,
                        preserve_snapshot=preserve_snapshot,
                        runtime_context=_extract_context_from_call(args),
                    )
                raise

        wrapper.is_boundary_guarded = True  # type: ignore[attr-defined]
        return wrapper

    return decorator


def resolve_snapshot_records(
    snapshot: Path | None,
    snapshots_dir: Path,
    *,
    required: bool = True,
) -> list[dict[str, Any]]:
    """--snapshot 또는 최신 스냅샷 파일에서 레코드 목록을 로드한다."""
    from doctree.drive_sync import load_latest_snapshot, load_snapshot_records

    if snapshot is not None:
        return load_snapshot_records(snapshot, error_cls=ClassificationError)
    latest = load_latest_snapshot(snapshots_dir)
    if latest is None:
        if not required:
            return []
        raise ClassificationError(
            "저장된 스냅샷이 없습니다. --snapshot을 지정하거나 `doctree update`를 먼저 실행하세요."
        )
    _, records = latest
    return records


def resolve_cache_file(
    args: argparse.Namespace,
    snapshots_dir: Path,
    *,
    runtime_context: CliRuntimeContext | None = None,
) -> Path:
    """CLI 인자에서 로컬 contents 해시 캐시 파일 경로를 결정한다."""
    if args.cache_file:
        return Path(args.cache_file)
    if args.snapshots_dir:
        return snapshots_dir / ".local_contents_cache.json"
    if args.snapshot:
        return Path(args.snapshot).parent / ".local_contents_cache.json"
    effective = runtime_context or resolve_handler_context(args)
    return effective.resolve_path(None, "LOCAL_CONTENTS_CACHE_FILE", LOCAL_CONTENTS_CACHE_FILE)


def _redirect_stdout_to_devnull() -> None:
    try:
        sys.stdout.flush()
        return
    except BrokenPipeError:
        pass
    except (OSError, ValueError, AttributeError):
        return
    try:
        devnull_descriptor = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull_descriptor, sys.stdout.fileno())
        finally:
            os.close(devnull_descriptor)
    except (OSError, ValueError, AttributeError):
        return


def run_with_clean_sigpipe(  # ---- 5
    runner: Callable[[], int],
    *,
    runtime_context: CliRuntimeContext | None = None,
) -> int:
    """KeyboardInterrupt(130)와 BrokenPipeError(0, 파이프 종료 시 트레이스백 억제)를 안전 처리한다."""
    try:
        return runner()
    except KeyboardInterrupt:
        active_error_console(runtime_context).print(
            "\n⚠️ 사용자에 의해 작업이 중단되었습니다 (Ctrl+C).",
            style="yellow",
            markup=False,
            soft_wrap=True,
        )
        return 130
    except BrokenPipeError:
        _redirect_stdout_to_devnull()
        return 0


class DoctreeHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """한글 명령어·옵션 설명이 줄바꿈으로 잘리지 않도록 정렬 폭을 넓힌 도움말 포매터."""

    __slots__ = ()

    def __init__(self, prog: str) -> None:
        super().__init__(prog, max_help_position=34, width=108)

    def add_argument(self, action: argparse.Action) -> None:
        """기본 `-h`/`--help` 옵션 설명을 한국어로 치환해 도움말에 등록한다."""
        if action.option_strings == ["-h", "--help"]:
            action.help = "이 도움말 메시지를 출력하고 종료"
        super().add_argument(action)


# ======== 노트 ========
# 1 단방향 CliRuntimeContext
#   설명: command_dispatcher를 sys.modules로 역참조하던 백도어를 제거하고 상위 진입점에서 하위 핸들러로 불변 컨텍스트를 단방향 주입한다.
#   관련: 『만들면서 배우는 클린아키텍처』 DIP, 『클린 소프트웨어』 ADP
# 2 stderr 전용 오류 콘솔
#   설명: 정상 데이터와 오류 출력을 스트림 차원에서 분리해 --json 파이프와 자동화 스크립트 안정성을 보장한다.
#   관련: CLIG.dev (https://clig.dev/#errors), NO_COLOR (https://no-color.org/)
# 3 경계 예외 렌더링
#   설명: 모든 경계 예외를 '❌ <경계 접두사>: <상세>' 포맷으로 stderr에 출력하고 종료 코드 1을 반환한다.
#   관련: src/doctree/runtime_env/boundary_errors.py
# 4 BrokenPipeError 우선 재전파
#   설명: BrokenPipeError는 OSError 하위 클래스이므로 OSError 포착 전에 먼저 재전파해 파이프 조기 종료를 오류(1)로 오인하지 않는다.
#   관련: CPython SIGPIPE 가이드 (https://docs.python.org/3/library/signal.html#note-on-sigpipe)
# 5 CPython SIGPIPE 안전 종료
#   설명: 파이프 종료(head 등) 시 stdout fd를 /dev/null로 전환해 인터프리터 종료 flush 시 'Exception ignored' stderr 소음을 제거한다.
#   관련: CPython SIGPIPE 가이드 (https://docs.python.org/3/library/signal.html#note-on-sigpipe)
