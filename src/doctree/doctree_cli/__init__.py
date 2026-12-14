# ---
# title: doctree_cli/__init__
# description: doctree_cli 도메인의 전체 공개 API를 PEP 562 지연 import로 노출하는 패키지 초기화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] doctree_cli 하위 9개 모듈의 모든 공개 심볼(__all__)을 누락 없이 PEP 562 지연 로딩으로 노출해
#   초기 로드 비용을 막으면서 패키지 파사드와 서브모듈 공개 계약 간 완전 일치를 보장한다.
#   참고: 『오브젝트』 Ch.6(일관된 인터페이스 계약), 『Fundamentals of Software Architecture』 Ch.3(모듈 경계),
#   PEP 562 (https://peps.python.org/pep-0562/).
# [동작] 입력: 패키지 속성 접근 → 처리: _EXPORTS 표 기반 resolve_lazy_attribute 지연 로드 → 출력: 심볼 객체.
# [확인] pytest tests/runtime_env/test_workspace_settings.py (__all__ 완전성 및 PEP 562 균일성 검증).
# [한계] 동적 __getattr__ 특성상 정적 도구는 __all__ 목록을 기준으로 공개 인터페이스를 판별한다.
"""doctree_cli 도메인: CLI 명령어 파사드, 책임별 서브핸들러 및 터미널 트리 렌더러."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any

from doctree.runtime_env.lazy_loader import resolve_lazy_attribute

_EXPORTS = MappingProxyType({  # ---- 1
    "CliRuntimeContext": "cli_runtime",
    "DoctreeHelpFormatter": "cli_runtime",
    "active_console": "cli_runtime",
    "active_error_console": "cli_runtime",
    "boundary_guarded": "cli_runtime",
    "build_drive": "cli_runtime",
    "current_cli_context": "cli_runtime",
    "now_kst": "cli_runtime",
    "read_secret_key_file": "cli_runtime",
    "render_boundary_error": "cli_runtime",
    "resolve_cache_file": "cli_runtime",
    "resolve_handler_context": "cli_runtime",
    "resolve_snapshot_records": "cli_runtime",
    "run_with_clean_sigpipe": "cli_runtime",
    "use_cli_context": "cli_runtime",
    "build_parser": "command_dispatcher",
    "cmd_help": "command_dispatcher",
    "main": "command_dispatcher",
    "cmd_audit": "audit_cli_handlers",
    "cmd_classify": "audit_cli_handlers",
    "register_audit_subparsers": "audit_cli_handlers",
    "cmd_auth": "drive_cli_handlers",
    "cmd_status": "drive_cli_handlers",
    "cmd_update": "drive_cli_handlers",
    "register_drive_subparsers": "drive_cli_handlers",
    "cmd_organize": "drive_sync_cli_handlers",
    "cmd_pull": "drive_sync_cli_handlers",
    "cmd_sync": "drive_sync_cli_handlers",
    "register_drive_sync_subparsers": "drive_sync_cli_handlers",
    "cmd_oss_check": "oss_cli_handlers",
    "cmd_oss_find": "oss_cli_handlers",
    "cmd_oss_render": "oss_cli_handlers",
    "cmd_oss_sync": "oss_cli_handlers",
    "handle_oss_check": "oss_cli_handlers",
    "handle_oss_find": "oss_cli_handlers",
    "handle_oss_render": "oss_cli_handlers",
    "handle_oss_sync": "oss_cli_handlers",
    "register_oss_subparser": "oss_cli_handlers",
    "cmd_layout": "workspace_cli_handlers",
    "cmd_practice": "workspace_cli_handlers",
    "cmd_scaffold": "workspace_cli_handlers",
    "cmd_snippet": "workspace_cli_handlers",
    "register_workspace_subparsers": "workspace_cli_handlers",
    "cmd_migrate": "pipeline_cli_handlers",
    "cmd_ocr": "pipeline_cli_handlers",
    "cmd_parse": "pipeline_cli_handlers",
    "cmd_validate": "pipeline_cli_handlers",
    "cmd_vlm": "pipeline_cli_handlers",
    "discover_ir_book_dirs": "pipeline_cli_handlers",
    "register_pipeline_subparsers": "pipeline_cli_handlers",
    "validate_project_ir_dirs": "pipeline_cli_handlers",
    "build_console": "terminal_tree_renderer",
    "console": "terminal_tree_renderer",
    "error_console": "terminal_tree_renderer",
    "format_classification_summary": "terminal_tree_renderer",
    "format_local_audit_reasons": "terminal_tree_renderer",
    "print_account_dashboard": "terminal_tree_renderer",
    "should_disable_color": "terminal_tree_renderer",
})

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    return resolve_lazy_attribute(__name__, globals(), _EXPORTS, name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


# ======== 노트 ========
# 1 지연 로딩 수출표
#   설명: 공개 이름 -> 하위 모듈 표. command_dispatcher 및 서브핸들러는 무거운 의존성(rich, google)을 끌어오므로 이름에 처음 접근할 때만 로드한다.
#   관련: src/doctree/runtime_env/lazy_loader.py (resolve_lazy_attribute)
#   개념: PEP 562
