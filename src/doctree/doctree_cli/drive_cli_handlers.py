# ---
# title: drive_cli_handlers
# description: doctree 드라이브 인증·계정 상태·스냅샷 갱신(auth·status·update) CLI 핸들러 및 파서 등록
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 740줄 drive_cli_handlers.py에서 감사(audit_cli_handlers)와 동기화·배치(drive_sync_cli_handlers)를
#   분리하고, 이 모듈은 Google Drive 인증·상태·일별 스냅샷 갱신 책임만 담당해 실결합(TRUE Ce <= 12)과
#   단방향 CliRuntimeContext 주입을 유지한다.
#   참고: 『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-06),
#   『Fundamentals of Software Architecture』 Ch.3(Ce/Ca/I) / 『클린 소프트웨어』, 『리팩터링 2판』 Extract Module,
#   『Code Complete 2』 Ch.7(§7.4 루틴 <=65줄)·Ch.8(방어적 프로그래밍), CLIG.dev (https://clig.dev/).
# [동작] 입력: argparse.Namespace → 처리: auth/status/update 실행(드라이브 조회·분류·린팅·VT 검사·스냅샷 저장)
#   → 출력: stdout 대시보드/요약, stderr 경계 오류, 종료 코드(0/1).
# [확인] pytest tests/doctree_cli/test_drive_cli_handlers.py (auth/status/update 경계·Rich markup 안전성·직접 패치).
# [한계] Google Drive 인증(auth) 및 실시간 조회(update)는 credentials.json/token.json과 네트워크가 필요하다.
"""doctree 구글 드라이브 계정·스냅샷 갱신 CLI 핸들러: auth, status, update."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    DoctreeHelpFormatter,
    active_console,
    active_error_console,
    boundary_guarded,
    build_drive,
    resolve_handler_context,
)
from doctree.runtime_env.boundary_errors import (
    AUTH_MISSING_MESSAGE,
    BoundaryKind,
    DriveAuthError,
    DriveListError,
    SecurityAuditError,
)
from doctree.runtime_env.workspace_settings import (
    CATEGORY_TREE_FILE,
    CONTENT_CATEGORY_MAP_FILE,
    SNAPSHOTS_DIR,
    VIRUSTOTAL_API_KEY,
    VT_CACHE_FILE,
)

__all__ = [
    "cmd_auth",
    "cmd_status",
    "cmd_update",
    "register_drive_subparsers",
]


def _build_active_drive(runtime_context: CliRuntimeContext) -> Any:  # ---- 1
    factory = runtime_context.resolve("build_drive", build_drive)
    if factory is build_drive:
        return build_drive(runtime_context=runtime_context)
    return factory()


def _print_account(drive: Any, runtime_context: CliRuntimeContext) -> int:
    if not drive.service:
        raise DriveAuthError(AUTH_MISSING_MESSAGE)
    from doctree.doctree_cli.terminal_tree_renderer import print_account_dashboard

    dashboard_renderer = runtime_context.resolve("print_account_dashboard", print_account_dashboard)
    account_info = drive.get_account_and_quota()
    if dashboard_renderer is print_account_dashboard:
        dashboard_renderer(account_info, target_console=active_console(runtime_context))
    else:
        dashboard_renderer(account_info)
    return 0


@boundary_guarded(BoundaryKind.DRIVE_API)
def cmd_auth(args: argparse.Namespace) -> int:
    """Google OAuth 2.0 인증(token.json 생성·갱신) 후 계정 대시보드를 출력한다."""
    runtime_context = resolve_handler_context(args)
    out = active_console(runtime_context)
    out.print("\n[bold cyan]🔑 Google Drive OAuth 2.0 인증[/bold cyan]", soft_wrap=True)
    code = _print_account(_build_active_drive(runtime_context), runtime_context)
    out.print("[bold green]✅ 구글 드라이브 연동 성공[/bold green]", soft_wrap=True)
    return code


@boundary_guarded(BoundaryKind.DRIVE_API)
def cmd_status(args: argparse.Namespace) -> int:
    """구글 드라이브 계정과 스토리지 용량을 출력한다."""
    runtime_context = resolve_handler_context(args)
    active_console(runtime_context).print("\n[bold cyan]📊 Google Drive 계정 상태[/bold cyan]", soft_wrap=True)
    return _print_account(_build_active_drive(runtime_context), runtime_context)


def _handle_update_vt_findings(
    vt_flagged: list[tuple[dict[str, Any], Any]],
    *,
    strict: bool,
    runtime_context: CliRuntimeContext,
) -> int:
    vt_threats = [item for item in vt_flagged if item[1].is_flagged]
    vt_errors = [item for item in vt_flagged if not item[1].is_flagged]
    if vt_threats and strict:
        flagged_names = ", ".join(record.get("name", record.get("id", "")) for record, _ in vt_threats)
        raise SecurityAuditError(
            f"VirusTotal 위협 감지 {len(vt_threats)}건: {flagged_names}",
            preserve_snapshot=True,
        )
    if vt_errors:
        err_names = ", ".join(record.get("name", record.get("id", "")) for record, _ in vt_errors)
        if strict:
            raise SecurityAuditError(
                f"VirusTotal 조회 오류 {len(vt_errors)}건(검증 미완료): {err_names}",
                preserve_snapshot=True,
            )
        active_error_console(runtime_context).print(
            f"⚠️ VirusTotal 조회 오류 {len(vt_errors)}건(검증 미완료): {err_names}",
            style="yellow",
            markup=False,
            soft_wrap=True,
        )
    return len(vt_threats)


def _print_update_summary(
    output_console: Any,
    run: Any,
    unclassified: int,
    warning_count: int,
    vt_summary: tuple[int, int],
) -> None:
    from doctree.drive_sync.snapshot_diff_tracker import change_summary

    vt_checked, vt_flagged_count = vt_summary
    output_console.print(
        f"[bold green]✅ 총 {run.total}권[/bold green] · 분류 {run.total - unclassified}권 · "
        f"미분류 {unclassified}권 · 경고 {warning_count}건",
        soft_wrap=True,
    )
    if vt_checked:
        output_console.print(
            f"🛡️ VirusTotal(SHA-256) 확인: {vt_checked}건 · 위협 {vt_flagged_count}건",
            markup=False,
            soft_wrap=True,
        )
    output_console.print(f"🔄 최근 변경: {change_summary(run)}", markup=False, soft_wrap=True)
    output_console.print(f"🗂️ 스냅샷: {run.snapshot_path}", markup=False, soft_wrap=True)


@boundary_guarded(BoundaryKind.FILESYSTEM, preserve_snapshot=True)
def cmd_update(args: argparse.Namespace) -> int:  # ---- 2
    """조회 → 분류 → 점검 → snapshots/YYYY-MM-DD.json 저장 및 터미널 요약 출력."""
    from doctree.content_taxonomy.category_classifier import classify_records, load_catalog
    from doctree.content_taxonomy.duplicate_and_naming_linter import run_checks
    from doctree.drive_sync.snapshot_diff_tracker import record_run
    from doctree.pdf_threat_audit.threat_intel_client import audit_drive_records

    runtime_context = resolve_handler_context(args)
    snapshots_dir = runtime_context.resolve_path(args.snapshots_dir, "SNAPSHOTS_DIR", SNAPSHOTS_DIR)
    category_tree_path = runtime_context.resolve_path(args.category_tree, "CATEGORY_TREE_FILE", CATEGORY_TREE_FILE)
    content_map_path = runtime_context.resolve_path(args.content_map, "CONTENT_CATEGORY_MAP_FILE", CONTENT_CATEGORY_MAP_FILE)
    out = active_console(runtime_context)
    out.print("\n[bold cyan]📚 콘텐츠 스냅샷 갱신[/bold cyan]", soft_wrap=True)

    drive = _build_active_drive(runtime_context)
    if not drive.service:
        raise DriveAuthError(AUTH_MISSING_MESSAGE, preserve_snapshot=True)
    records = drive.list_pdf_files()
    if not records:
        raise DriveListError(
            "드라이브에서 PDF를 0개 조회했습니다. 빈 스냅샷을 막기 위해 중단합니다 (폴더 ID·권한 확인).",
            preserve_snapshot=True,
        )

    catalog = load_catalog(category_tree_path, content_map_path)
    result = classify_records(records, catalog, strict=args.strict)
    warnings = run_checks(records)
    vt_checked, vt_flagged = audit_drive_records(
        records,
        api_key=runtime_context.resolve("VIRUSTOTAL_API_KEY", VIRUSTOTAL_API_KEY) or None,
        cache_path=runtime_context.resolve("VT_CACHE_FILE", VT_CACHE_FILE),
    )
    vt_threat_count = _handle_update_vt_findings(  # ---- 3
        vt_flagged,
        strict=args.strict,
        runtime_context=runtime_context,
    )

    run = record_run(records, snapshots_dir, runtime_context.resolve_now())
    _print_update_summary(out, run, len(result.unclassified), len(warnings), (vt_checked, vt_threat_count))
    return 0


def _register_auth_and_status_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    auth_parser = subparsers.add_parser(
        "auth",
        help="Google OAuth 2.0 로그인 및 token.json 생성",
        description="Google Drive OAuth 2.0(drive.readonly) 인증을 수행해 token.json을 생성·갱신하고 계정 대시보드를 출력합니다.",
        epilog=(
            "사용 예시:\n"
            "  doctree auth                  # 브라우저 OAuth 2.0 승인 또는 기존 토큰 갱신\n"
            "  rm token.json && doctree auth # 테스트 모드 refresh token(7일) 만료 시 재인증"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    auth_parser.set_defaults(func=cmd_auth)

    status_parser = subparsers.add_parser(
        "status",
        help="구글 드라이브 계정·스토리지 용량 출력",
        description="현재 연동된 Google Drive 계정 정보와 전체 스토리지 한도·사용량(GB 및 비율 게이지)을 출력합니다.",
        epilog="사용 예시:\n  doctree status                # 계정 이메일 및 스토리지 사용량 대시보드 출력",
        formatter_class=DoctreeHelpFormatter,
    )
    status_parser.set_defaults(func=cmd_status)
    return {("auth",): auth_parser, ("status",): status_parser}


def _register_update_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    update_parser = subparsers.add_parser(
        "update",
        help="드라이브 콘텐츠 목록을 조회해 snapshots/YYYY-MM-DD.json 갱신",
        description=(
            "Google Drive에서 전체 PDF 메타데이터(file_id, SHA-256, 폴더 경로, 용량)를 조회한 뒤,\n"
            "고정 분류 체계 검증 ➔ 중복·파일명 린팅 ➔ VirusTotal 해시 감사 ➔ 직전 스냅샷 대비 5종 Diff 계산을 거쳐\n"
            "오늘자 snapshots/YYYY-MM-DD.json에 원자적으로 저장합니다.\n"
            "검증 실패 또는 --strict 위반 시 기존 스냅샷은 수정하지 않고 그대로 보존합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree update                                       # 드라이브 조회 및 오늘자 스냅샷 갱신\n"
            "  doctree update --strict                              # 미분류 또는 VT 위협 감지 시 저장 중단 및 기존 스냅샷 보존\n"
            "  doctree update --snapshots-dir ./snapshots"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    update_parser.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 출력 디렉터리 (기본: settings.SNAPSHOTS_DIR)")
    update_parser.add_argument("--category-tree", "--categories", dest="category_tree", type=Path, default=None, help="고정 분류 트리 YAML")
    update_parser.add_argument("--content-map", "--assignments", dest="content_map", type=Path, default=None, help="Drive 파일 ID별 분류 배정 YAML")
    update_parser.add_argument("--strict", action="store_true", help="미분류 콘텐츠가 있으면 실패하고 스냅샷을 저장하지 않음")
    update_parser.set_defaults(func=cmd_update)
    return update_parser


def register_drive_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """auth·status·update 서브파서를 등록하고 토픽 사전을 반환한다."""
    return {
        **_register_auth_and_status_subparsers(subparsers),
        ("update",): _register_update_subparser(subparsers),
    }


# ======== 노트 ========
# 1 단방향 Drive 팩토리 주입
#   설명: sys.modules 역참조 없이 CliRuntimeContext.resolve('build_drive', build_drive)로만 테스트 대역을 해석해 순환 의존을 차단한다.
#   관련: src/doctree/doctree_cli/cli_runtime.py (CliRuntimeContext), 『만들면서 배우는 클린아키텍처』 DIP
# 2 기존 스냅샷 보존 가드(preserve_snapshot)
#   설명: 인증 실패·0건 조회·분류 검증 실패 시 preserve_snapshot=True 경계 예외로 기존 snapshots/YYYY-MM-DD.json 덮어쓰기를 막는다.
#   관련: src/doctree/runtime_env/boundary_errors.py, 『Code Complete 2』 Ch.8(방어적 프로그래밍)
# 3 엄격 모드 VirusTotal 차단 게이트
#   설명: --strict 실행 시 위협 판정(VtVerdict.is_flagged)이 1건이라도 있으면 record_run 호출 전에 SecurityAuditError로 중단한다.
#   관련: src/doctree/pdf_threat_audit/threat_intel_client.py (audit_drive_records)
