# ---
# title: command_dispatcher
# description: 'doctree CLI의 명령어 파서와 디스패처: 드라이브 스냅샷·분류·레이아웃·감사 명령을 실행한다'
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-11-06'
# ---
"""doctree: 구글 드라이브 콘텐츠(contents) PDF 스냅샷, 분류, 레이아웃 규격 및 보안 감사 관리 CLI."""
from __future__ import annotations

import argparse
import functools
import json
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from doctree import __version__
from doctree.content_taxonomy.category_classifier import (
    ClassificationError,
    classify_records,
    load_catalog,
)
from doctree.content_taxonomy.duplicate_and_naming_linter import run_checks
from doctree.content_taxonomy.practice_kata_builder import (
    backfill_practice_pitfalls,
    build_practice_katas,
    build_practice_katas_from_items,
    verify_practice_katas,
)
from doctree.content_taxonomy.snippet_registry import (
    export_snippets_blog_posts,
    export_snippets_markdown,
    format_snippets_report,
    sync_snippet_registry,
    verify_snippet,
)
from doctree.doctree_cli.oss_cli_handlers import register_oss_subparser
from doctree.doctree_cli.terminal_tree_renderer import (
    console,
    format_classification_summary,
    format_local_audit_reasons,
    print_account_dashboard,
)
from doctree.drive_sync.contents_organizer import (
    apply_contents_relocation,
    format_relocation_plan,
    plan_contents_relocation,
    resolve_project_dir,
)
from doctree.drive_sync.drive_pdf_fetcher import DriveListError, GoogleDriveManager
from doctree.drive_sync.local_corpus_auditor import discover_and_sync_local_corpus_map
from doctree.drive_sync.snapshot_diff_tracker import (
    KST,
    change_summary,
    load_latest_snapshot,
    load_snapshot_records,
    record_run,
)
from doctree.drive_sync.workspace_sync_engine import (
    compare_drive_and_local,
    discover_workspace_content_dirs,
    format_sync_report,
    pull_drive_pdf_to_project,
    scan_workspace_contents,
)
from doctree.drive_sync.workspace_tree_auditor import (
    ALL_HANDCRAFTED_TRACKS,
    MissingPullItem,
    MissingPullOptions,
    TreeAuditInputs,
    audit_workspace_book_tree,
    execute_missing_pulls,
    format_missing_pull_plan,
    format_self_check_report,
    format_toolcall_stamp,
    format_tree_audit_report,
    plan_missing_pulls,
    run_tree_auditor_self_check,
)
from doctree.pdf_threat_audit.pdf_page_ingestor import parse_pdf_to_content_data
from doctree.pdf_threat_audit.threat_intel_client import audit_drive_records, audit_local_pdfs
from doctree.pipeline.book_structurer import build_book_content_data
from doctree.pipeline.section_ir import discover_data_files, load_book_items, migrate_data_directory
from doctree.pipeline.two_stage_vlm import TwoStagePageOptions, run_two_stage_book
from doctree.pipeline.verify_rules import validate_ir_items
from doctree.pipeline.vision_ocr import (
    DEFAULT_OCR_SCALE,
    OcrRunOptions,
    OcrSearchOptions,
    export_ocr_markdown,
    format_ocr_status_report,
    get_ocr_status,
    run_vision_ocr,
    search_ocr_text,
)
from doctree.runtime_env.boundary_errors import (
    AUTH_MISSING_MESSAGE,
    SNAPSHOT_PRESERVED_NOTICE,
    BoundaryKind,
    DoctreeBoundaryError,
    DriveAuthError,
    SecurityAuditError,
    coerce_boundary_error,
)
from doctree.runtime_env.layout_profile_store import (
    OUTPUT_FORMATS,
    add_layout_items,
    format_layout_value,
    get_layout_value,
    load_layout_profiles,
    remove_layout_items,
    set_layout_field,
)
from doctree.runtime_env.project_resetter import (
    ScaffoldResetOptions,
    apply_scaffold_reset,
    format_scaffold_reset_plan,
    plan_scaffold_reset,
)
from doctree.runtime_env.project_scaffolder import scaffold_project, verify_project_scaffold
from doctree.runtime_env.track_manifest import load_track_manifest
from doctree.runtime_env.workspace_settings import (
    CATEGORY_TREE_FILE,
    CONTENT_CATEGORY_MAP_FILE,
    GOOGLE_DRIVE_FOLDER_ID,
    GOOGLE_SERVICE_ACCOUNT_FILE,
    LOCAL_CONTENTS_CACHE_FILE,
    LOCAL_CORPUS_MAP_FILE,
    PROJECT_LAYOUT_PROFILES_FILE,
    SNAPSHOTS_DIR,
    VIRUSTOTAL_API_KEY,
    VT_CACHE_FILE,
    WORKSPACE_DIR,
    discover_local_pdfs,
    normalize_nfc,
)

__all__ = [
    "DoctreeHelpFormatter",
    "build_drive",
    "build_parser",
    "cmd_audit",
    "cmd_auth",
    "cmd_classify",
    "cmd_help",
    "cmd_layout",
    "cmd_parse",
    "cmd_practice",
    "cmd_pull",
    "cmd_scaffold",
    "cmd_snippet",
    "cmd_status",
    "cmd_sync",
    "cmd_update",
    "main",
    "now_kst",
]


def build_drive() -> GoogleDriveManager:  # ---- 1
    """기존 credentials.json / token.json 위치 그대로 Drive 클라이언트를 만든다 (재로그인 불필요)."""
    return GoogleDriveManager(
        service_account_file=GOOGLE_SERVICE_ACCOUNT_FILE,
        folder_id=GOOGLE_DRIVE_FOLDER_ID,
    )


def _render_boundary_error(  # ---- 2
    error: BaseException,
    *,
    default_boundary: BoundaryKind = BoundaryKind.FILESYSTEM,
    preserve_snapshot: bool = False,
) -> int:
    """모든 CLI 경계 예외를 일관된 포맷(❌ <경계별 접두어>: <상세>)과 종료 코드 1로 렌더링한다."""
    coerced = coerce_boundary_error(
        error,
        default_boundary=default_boundary,
        preserve_snapshot=preserve_snapshot,
    )
    console.print(f"❌ {coerced.format_error()}", style="red", markup=False, soft_wrap=True)
    if coerced.preserve_snapshot:
        console.print(f"[yellow]{SNAPSHOT_PRESERVED_NOTICE}[/yellow]", soft_wrap=True)
    return 1


_CLI_CAUGHT_ERRORS = (DoctreeBoundaryError, OSError, UnicodeError, json.JSONDecodeError)


def _boundary_guarded(  # ---- 3
    default_boundary: BoundaryKind = BoundaryKind.FILESYSTEM,
    *,
    preserve_snapshot: bool = False,
) -> Callable[[Callable[[argparse.Namespace], int]], Callable[[argparse.Namespace], int]]:
    """CLI 커맨드 핸들러의 경계 예외를 일관되게 포착해 _render_boundary_error로 위임하는 데코레이터."""

    def decorator(func: Callable[[argparse.Namespace], int]) -> Callable[[argparse.Namespace], int]:
        @functools.wraps(func)
        def wrapper(args: argparse.Namespace) -> int:
            try:
                return func(args)
            except _CLI_CAUGHT_ERRORS as error:
                return _render_boundary_error(
                    error,
                    default_boundary=default_boundary,
                    preserve_snapshot=preserve_snapshot,
                )

        return wrapper

    return decorator


def _print_account(drive: GoogleDriveManager) -> int:
    if not drive.service:
        return _render_boundary_error(DriveAuthError(AUTH_MISSING_MESSAGE))
    print_account_dashboard(drive.get_account_and_quota())
    return 0


def cmd_auth(_args: argparse.Namespace) -> int:  # ---- 4
    """Google OAuth 2.0 인증(token.json 생성·갱신) 후 계정 대시보드를 출력한다."""
    console.print("\n[bold cyan]🔑 Google Drive OAuth 2.0 인증[/bold cyan]", soft_wrap=True)
    drive = build_drive()
    code = _print_account(drive)
    if code == 0:
        console.print("[bold green]✅ 구글 드라이브 연동 성공[/bold green]", soft_wrap=True)
    return code


def cmd_status(_args: argparse.Namespace) -> int:
    """구글 드라이브 계정과 스토리지 용량을 출력한다."""
    console.print("\n[bold cyan]📊 Google Drive 계정 상태[/bold cyan]", soft_wrap=True)
    return _print_account(build_drive())


def now_kst() -> datetime:  # ---- 5
    """한국 표준시(KST, UTC+9)가 붙은 현재 시각 (테스트에서 바꿔 끼운다)."""
    return datetime.now(KST)


def _resolve_snapshot_records(  # ---- 6
    snapshot: Path | None,
    snapshots_dir: Path,
    *,
    required: bool = True,
) -> list:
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


@_boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_classify(args: argparse.Namespace) -> int:  # ---- 7
    """고정 분류표로 로컬 스냅샷을 검토하여 터미널에 출력한다. Drive 인증·조회는 수행하지 않는다."""
    catalog = load_catalog(args.category_tree, args.content_map)
    records = _resolve_snapshot_records(args.snapshot, Path(SNAPSHOTS_DIR))
    result = classify_records(records, catalog, strict=args.strict)
    summary = format_classification_summary(result)
    console.print(summary, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


@_boundary_guarded(BoundaryKind.FILESYSTEM, preserve_snapshot=True)
def cmd_update(args: argparse.Namespace) -> int:  # ---- 8
    """조회 → 분류 → 점검 → snapshots/YYYY-MM-DD.json 저장 및 터미널 요약 출력."""
    snapshots_dir = Path(args.snapshots_dir or SNAPSHOTS_DIR)
    category_tree_path = Path(args.category_tree or CATEGORY_TREE_FILE)
    content_map_path = Path(args.content_map or CONTENT_CATEGORY_MAP_FILE)
    console.print("\n[bold cyan]📚 콘텐츠 스냅샷 갱신[/bold cyan]", soft_wrap=True)

    drive = build_drive()
    if not drive.service:
        raise DriveAuthError(AUTH_MISSING_MESSAGE, preserve_snapshot=True)
    records = drive.list_pdf_files()
    if not records:
        raise DriveListError(
            "드라이브에서 PDF를 0개 조회했습니다. 빈 스냅샷을 막기 위해 중단합니다 (폴더 ID·권한 확인).",  # ---- 9
            preserve_snapshot=True,
        )

    catalog = load_catalog(category_tree_path, content_map_path)
    result = classify_records(records, catalog, strict=args.strict)

    warnings = run_checks(records)
    vt_checked, vt_flagged = audit_drive_records(
        records,
        api_key=VIRUSTOTAL_API_KEY or None,
        cache_path=VT_CACHE_FILE,
    )
    if vt_flagged and args.strict:  # ---- 10
        flagged_names = ", ".join(r.get("name", r.get("id", "")) for r, _ in vt_flagged)
        raise SecurityAuditError(
            f"VirusTotal 위협 감지 {len(vt_flagged)}건: {flagged_names}",
            preserve_snapshot=True,
        )

    now = now_kst()
    run = record_run(records, snapshots_dir, now)

    unclassified = len(result.unclassified)
    console.print(
        f"[bold green]✅ 총 {run.total}권[/bold green] · 분류 {run.total - unclassified}권 · "
        f"미분류 {unclassified}권 · 경고 {len(warnings)}건",
        soft_wrap=True,
    )
    if vt_checked:
        console.print(
            f"🛡️ VirusTotal(SHA-256) 확인: {vt_checked}건 · 위협 {len(vt_flagged)}건",
            soft_wrap=True,
        )
    console.print(f"🔄 최근 변경: {change_summary(run)}", soft_wrap=True)
    console.print(f"🗂️ 스냅샷: {run.snapshot_path}", soft_wrap=True)
    return 0


def _run_track_audit(paths: Sequence[Path]) -> bool:
    has_track_failure = False
    seen_dirs: set[Path] = set()
    for raw_path in paths:
        cand = raw_path if raw_path.is_dir() else raw_path.parent
        proj_dir = cand.parent if cand.name == "contents" else cand
        if proj_dir in seen_dirs:
            continue
        seen_dirs.add(proj_dir)
        track = load_track_manifest(proj_dir)
        if track is None:
            continue
        ok_scaf, missing_scaf = verify_project_scaffold("handcrafted", proj_dir)
        _, total_items, ir_errors = _validate_project_ir_dirs(proj_dir, None, None)
        if not ok_scaf or ir_errors:
            has_track_failure = True
            console.print(
                f"❌ 트랙 점검 실패 ({track.track}): 스캐폴드 누락 {len(missing_scaf)}건 · IR 오류 {len(ir_errors)}건",
                style="red",
                markup=False,
                soft_wrap=True,
            )
        else:
            console.print(
                f"✅ 트랙 무결성 통과 ({track.track}, lang={track.target_lang}, IR 항목 {total_items}개)",
                markup=False,
                soft_wrap=True,
            )
    return has_track_failure


def _load_tree_catalog_maps(args: argparse.Namespace) -> tuple[tuple[str, ...], dict[str, str]]:
    cat_tree = Path(args.category_tree or CATEGORY_TREE_FILE)
    cat_map = Path(args.content_map or CONTENT_CATEGORY_MAP_FILE)
    catalog = load_catalog(cat_tree, cat_map)
    sub_ids = tuple(sub.id for cat in catalog.categories for sub in cat.subcategories)
    assigns = {a.file_id: a.category_id for a in catalog.assignments}
    return sub_ids, assigns


def _run_self_check_audit() -> int:
    ok, results = run_tree_auditor_self_check()
    console.print(format_self_check_report(ok, results), markup=False, highlight=False, soft_wrap=True, end="")
    return 0 if ok else 1


def _resolve_local_corpus_map_for_audit(args: argparse.Namespace) -> Path | None:
    explicit = getattr(args, "local_corpus_map", None)
    if explicit is not None:
        return Path(explicit)
    default_map = Path(LOCAL_CORPUS_MAP_FILE)
    if getattr(args, "workspace_dir", None) is None and default_map.is_file():
        return default_map
    return None


def _run_tree_audit_phase(args: argparse.Namespace, records: Sequence[Any], snapshots_dir: Path) -> bool:
    ws_dir = Path(args.workspace_dir or WORKSPACE_DIR)
    cache_file = _resolve_cache_file(args, snapshots_dir)
    sub_ids, assigns = _load_tree_catalog_maps(args)
    corpus_map = _resolve_local_corpus_map_for_audit(args)
    inputs = TreeAuditInputs(
        records=tuple(records),
        subcategory_ids=sub_ids,
        assignments_by_id=assigns,
        workspace_dir=ws_dir,
        cache_path=cache_file,
        fast_mode=bool(getattr(args, "fast", False)),
        local_corpus_map_path=corpus_map,
    )
    tree_report = audit_workspace_book_tree(inputs)
    stamp = format_toolcall_stamp(tree_report, len(sub_ids))
    console.print(stamp + format_tree_audit_report(tree_report), markup=False, highlight=False, soft_wrap=True, end="")
    return not tree_report.is_clean


@_boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_audit(args: argparse.Namespace) -> int:  # ---- 11
    """드라이브 스냅샷(SHA-256), 로컬 contents/*.pdf 보안·무결성 및 category_tree.yaml 분류 그래프 정합성을 점검한다."""
    if args.self_check:
        return _run_self_check_audit()
    snapshots_dir = Path(args.snapshots_dir or SNAPSHOTS_DIR)
    records = _resolve_snapshot_records(args.snapshot, snapshots_dir, required=False)
    if args.tree and args.fast:
        failed = _run_tree_audit_phase(args, records, snapshots_dir)
        return 1 if args.strict and failed else 0
    api_key = args.vt_api_key if args.vt_api_key is not None else (VIRUSTOTAL_API_KEY or None)
    cache_path = Path(args.vt_cache or VT_CACHE_FILE)

    vt_checked, vt_flagged = audit_drive_records(records, api_key=api_key, cache_path=cache_path)

    ws_root = Path(args.workspace_dir or WORKSPACE_DIR)
    roots = list(args.paths) if args.paths else discover_workspace_content_dirs(ws_root)
    local_audits = audit_local_pdfs(roots, api_key=api_key, cache_path=cache_path)
    local_flagged = [a for a in local_audits if not a.is_safe]

    console.print(
        f"🛡️ 보안 점검 요약: 드라이브 스냅샷 {len(records)}권(VT 조회 {vt_checked}건, 위협 {len(vt_flagged)}건) · "
        f"로컬 PDF {len(local_audits)}개(주의/위협 {len(local_flagged)}개)",
        markup=False,
        soft_wrap=True,
    )
    for rec, verdict in vt_flagged:
        console.print(
            f"[드라이브 VT 경고] {rec.get('name')} (sha256={verdict.sha256}, "
            f"status={verdict.status}, malicious={verdict.malicious}, suspicious={verdict.suspicious})",
            style="red",
            markup=False,
            soft_wrap=True,
        )
    for audit in local_flagged:
        reasons = format_local_audit_reasons(audit)
        console.print(
            f"[로컬 PDF 주의] {audit.path} (sha256={audit.sha256[:16]}... · {'; '.join(reasons)})",
            style="yellow",
            markup=False,
            soft_wrap=True,
        )

    track_failed = _run_track_audit(roots) if args.track else False
    tree_failed = _run_tree_audit_phase(args, records, snapshots_dir) if args.tree else False
    has_failure = bool(vt_flagged or local_flagged or track_failed or tree_failed)
    return 1 if args.strict and has_failure else 0


@_boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_layout(args: argparse.Namespace) -> int:  # ---- 12
    """프로젝트 레이아웃 프로필(config/project_layout_profiles.yaml)을 CLI로 조회 및 원자적 수정한다."""
    layout_path = Path(args.file or PROJECT_LAYOUT_PROFILES_FILE)
    if args.layout_action == "get":
        data = load_layout_profiles(layout_path)
        value = get_layout_value(data, profile=args.profile, field=args.field)
        rendered = format_layout_value(value, fmt=args.format)
        console.print(rendered, markup=False, highlight=False, soft_wrap=True, end="")
        return 0
    if args.layout_action == "set":
        updated_profile = set_layout_field(layout_path, args.profile, args.field, args.values)
        console.print(
            f"✅ 레이아웃 프로필 갱신 완료: {args.profile}.{args.field} -> {updated_profile[args.field]}",
            markup=False,
            soft_wrap=True,
        )
        return 0
    if args.layout_action == "add":
        updated_list = add_layout_items(layout_path, args.profile, args.field, args.items)
        console.print(
            f"✅ 레이아웃 항목 추가 완료: {args.profile}.{args.field} ({len(updated_list)}개 항목)",
            markup=False,
            soft_wrap=True,
        )
        return 0
    updated_list = remove_layout_items(layout_path, args.profile, args.field, args.items)
    console.print(
        f"✅ 레이아웃 항목 제거 완료: {args.profile}.{args.field} ({len(updated_list)}개 항목)",
        markup=False,
        soft_wrap=True,
    )
    return 0


def _resolve_cache_file(args: argparse.Namespace, snapshots_dir: Path) -> Path:
    if args.cache_file:
        return Path(args.cache_file)
    if args.snapshots_dir:
        return snapshots_dir / ".local_contents_cache.json"
    if args.snapshot:
        return Path(args.snapshot).parent / ".local_contents_cache.json"
    return Path(LOCAL_CONTENTS_CACHE_FILE)


def _sync_local_corpus_phase(args: argparse.Namespace, ws_dir: Path, matched_groups: Sequence[Any]) -> None:
    matched_dirs = frozenset(
        f"{parts[0]}/{normalize_nfc(parts[2])}"
        for grp in matched_groups
        for le in grp.local_entries
        if len(parts := Path(le.relative_path).parts) >= 3 and parts[1] == "contents"
    )
    corpus_map_path = Path(getattr(args, "local_corpus_map", None) or LOCAL_CORPUS_MAP_FILE)
    synced = discover_and_sync_local_corpus_map(
        ws_dir,
        matched_dirs,
        ALL_HANDCRAFTED_TRACKS,
        corpus_map_path,
    )
    console.print(
        f"🗂️ 로컬 코퍼스·오픈소스 매핑 동기화 완료: {len(synced)}건 ➔ {corpus_map_path}",
        markup=False,
        soft_wrap=True,
    )


@_boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_sync(args: argparse.Namespace) -> int:  # ---- 13
    """Step 1: 드라이브 스냅샷(SHA-256)과 로컬 워크스페이스 contents/(SHA-256)의 3-Way 정합성을 판별한다."""
    snapshots_dir = Path(args.snapshots_dir or SNAPSHOTS_DIR)
    ws_dir = Path(args.workspace_dir or WORKSPACE_DIR)
    cache_file = _resolve_cache_file(args, snapshots_dir)
    records = _resolve_snapshot_records(args.snapshot, snapshots_dir)
    local_entries, hits, recomp = scan_workspace_contents(ws_dir, cache_path=cache_file)
    comparison = compare_drive_and_local(
        records,
        local_entries,
        cache_hits=hits,
        recomputed=recomp,
    )
    report = format_sync_report(comparison, len(records), len(local_entries))
    console.print(report, markup=False, highlight=False, soft_wrap=True, end="")
    if getattr(args, "sync_corpus", False):
        _sync_local_corpus_phase(args, ws_dir, comparison.matched)
    return 0


def _validate_pull_mode_args(args: argparse.Namespace) -> None:
    if args.missing:
        if args.query or args.project:
            raise ClassificationError("--missing 모드에서는 개별 query/project 인자를 함께 지정할 수 없습니다.")
        return
    if args.apply or args.track:
        raise ClassificationError("--apply 및 --track 옵션은 --missing 모드에서만 사용할 수 있습니다.")
    if not args.query or not args.project:
        raise ClassificationError("내려받을 도서 검색어(query)와 대상 프로젝트(project)를 모두 지정하거나 --missing을 사용하세요.")


def _print_missing_pull_progress(idx: int, total: int, item: MissingPullItem) -> None:
    mib = item.size_bytes / (1024**2)
    console.print(
        f"  ⬇️ [{idx}/{total}] {item.name} ({mib:.1f} MiB) ➔ {item.dest_rel_path}",
        markup=False,
        soft_wrap=True,
    )


def _run_missing_pull(
    args: argparse.Namespace,
    records: Sequence[Any],
    ws_dir: Path,
    cache_file: Path,
) -> int:
    _, assigns = _load_tree_catalog_maps(args)
    opts = MissingPullOptions(
        workspace_dir=ws_dir,
        cache_path=cache_file,
        track_filter=args.track,
        on_progress=_print_missing_pull_progress if args.apply else None,
    )
    plan = plan_missing_pulls(records, assigns, options=opts)
    if args.apply and plan.items:
        drive = build_drive()
        if not drive.service:
            raise DriveAuthError(AUTH_MISSING_MESSAGE)
        execute_missing_pulls(drive, records, plan, options=opts)
    console.print(format_missing_pull_plan(plan, applied=args.apply), markup=False, highlight=False, soft_wrap=True, end="")
    return 0


@_boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_pull(args: argparse.Namespace) -> int:  # ---- 14
    """Step 1: 드라이브 스냅샷에서 단일 도서 또는 미배치 도서 전체(--missing)를 담당 트랙 contents/로 내려받는다."""
    _validate_pull_mode_args(args)
    snapshots_dir = Path(args.snapshots_dir or SNAPSHOTS_DIR)
    ws_dir = Path(args.workspace_dir or WORKSPACE_DIR)
    cache_file = _resolve_cache_file(args, snapshots_dir)
    records = _resolve_snapshot_records(args.snapshot, snapshots_dir)
    if args.missing:
        return _run_missing_pull(args, records, ws_dir, cache_file)
    drive = build_drive()
    if not drive.service:
        raise DriveAuthError(AUTH_MISSING_MESSAGE)
    rec, dest_path = pull_drive_pdf_to_project(
        drive,
        records,
        args.query,
        args.project,
        workspace_dir=ws_dir,
        subdir=args.subdir,
        output_name=args.output_name,
        cache_path=cache_file,
    )
    sha_preview = str(rec.get("sha256") or "")[:16]
    console.print(
        f"📥 도서 가져오기 완료: {rec['name']} ➔ {dest_path} (sha256={sha_preview}...)",
        markup=False,
        soft_wrap=True,
    )
    return 0


@_boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_organize(args: argparse.Namespace) -> int:
    """contents/ 내 PDF를 contents/<도서명>/<도서명>.pdf 1단계 평탄 구조로 정리한다."""
    ws_dir = Path(args.workspace_dir or WORKSPACE_DIR)
    if args.apply:
        cache_file = Path(args.cache_file or LOCAL_CONTENTS_CACHE_FILE)
        plan = apply_contents_relocation(
            args.project,
            workspace_dir=ws_dir,
            cache_path=cache_file,
            flatten_nested=args.flatten,
        )
    else:
        plan = plan_contents_relocation(
            args.project,
            workspace_dir=ws_dir,
            flatten_nested=args.flatten,
        )
    report = format_relocation_plan(plan, applied=args.apply)
    console.print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _print_ocr_status(proj_dir: Path, book_query: str | None) -> int:
    statuses = get_ocr_status(proj_dir, book_query=book_query)
    report = format_ocr_status_report(proj_dir.name, statuses)
    console.print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _print_ocr_search(proj_dir: Path, book_query: str, keyword: str) -> int:
    hits = search_ocr_text(proj_dir, book_query, keyword, options=OcrSearchOptions())
    console.print(f"🔎 검색 '{keyword}' 일치 {len(hits)}건", markup=False, soft_wrap=True)
    for hit in hits:
        console.print(f"  p.{hit.page}:{hit.line} | {hit.matched_text}", markup=False, soft_wrap=True)
    return 0


def _run_ocr_export(proj_dir: Path, book_query: str, output_file: Path | None) -> int:
    out_md = export_ocr_markdown(proj_dir, book_query, output_file=output_file)
    console.print(f"📝 전체 마크다운 내보내기 완료: {out_md}", markup=False, soft_wrap=True)
    return 0


@_boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_ocr(args: argparse.Namespace) -> int:
    """대상 프로젝트의 도서 PDF에 Apple Vision OCR을 실행하거나 현황·검색·내보내기를 수행한다."""
    ws_dir = Path(args.workspace_dir or WORKSPACE_DIR)
    proj_dir = resolve_project_dir(args.project, workspace_dir=ws_dir)
    if args.status:
        return _print_ocr_status(proj_dir, args.book)
    if not args.book:
        raise ClassificationError("대상 도서 검색어를 지정하거나 --status 를 사용하세요.")
    if args.search is not None:
        return _print_ocr_search(proj_dir, args.book, args.search)
    if args.export_md:
        return _run_ocr_export(proj_dir, args.book, args.output)
    opts = OcrRunOptions(
        start=args.start,
        end=args.end,
        mode=args.mode,
        force=args.force,
        scale=args.scale,
        workers=args.workers,
    )
    res = run_vision_ocr(proj_dir, args.book, options=opts)
    console.print(
        f"✅ OCR 완료: {res.book_rel} ➔ {res.ocr_dir}",
        markup=False,
        soft_wrap=True,
    )
    return 0


def _run_scaffold_reset(args: argparse.Namespace, layout_path: Path) -> int:
    opts = ScaffoldResetOptions(
        layout_file=layout_path,
        target_lang=args.lang,
        workspace_dir=Path(args.workspace_dir or WORKSPACE_DIR),
    )
    runner = apply_scaffold_reset if args.apply else plan_scaffold_reset
    plan = runner(args.profile, args.path, options=opts)
    report = format_scaffold_reset_plan(plan, applied=args.apply)
    console.print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _validate_scaffold_mode_flags(args: argparse.Namespace) -> None:
    if args.check and args.reset:
        raise ClassificationError("--check와 --reset은 함께 사용할 수 없습니다.")
    if args.apply and not args.reset:
        raise ClassificationError("--apply는 --reset 모드에서만 사용할 수 있습니다.")


@_boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_scaffold(args: argparse.Namespace) -> int:  # ---- 15
    """Step 2: 로컬 프로젝트를 지정한 레이아웃 프로필(handcrafted/toolchain) 구조로 강제 생성·보정·초기화한다."""
    _validate_scaffold_mode_flags(args)
    layout_path = Path(args.file or PROJECT_LAYOUT_PROFILES_FILE)
    if args.reset:
        return _run_scaffold_reset(args, layout_path)
    if args.check:
        ok, missing = verify_project_scaffold(
            args.profile,
            args.path,
            layout_file=layout_path,
        )
        if not ok:
            raise ClassificationError(
                f"{args.path} 레이아웃 누락 항목 ({len(missing)}개): {', '.join(missing)}"
            )
        console.print(
            f"✅ 프로젝트 레이아웃 검증 통과: {Path(args.path).resolve()} (프로필: {args.profile})",
            markup=False,
            soft_wrap=True,
        )
        return 0

    res = scaffold_project(
        args.profile,
        args.path,
        layout_file=layout_path,
        overwrite=args.overwrite,
    )
    console.print(
        f"🏗️ 프로젝트 스캐폴딩 완료: {res.target_dir} (프로필: {res.profile} · "
        f"생성 폴더 {len(res.created_dirs)}개 · 생성 파일 {len(res.created_files)}개 · 보존 파일 {len(res.preserved_files)}개)",
        markup=False,
        soft_wrap=True,
    )
    return 0


def _discover_parse_targets(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    search_root = target / "contents" if (target / "contents").is_dir() else target
    pdfs = discover_local_pdfs([search_root])
    if not pdfs:
        raise ClassificationError(f"파싱할 PDF 파일을 찾을 수 없습니다: {target}")
    return pdfs


def _discover_ir_book_dirs(target: Path) -> list[Path]:
    base = target / "content_data" if (target / "content_data").is_dir() else target
    if not base.is_dir():
        return []
    if discover_data_files(base) and not (base / "index.json").is_file():
        return [base]
    return sorted(
        d for d in base.iterdir() if d.is_dir() and not (d / "index.json").is_file() and discover_data_files(d)
    )


def _validate_project_ir_dirs(
    proj_dir: Path,
    book_filter: str | None,
    explicit_lang: str | None,
) -> tuple[int, int, list[str]]:
    track = load_track_manifest(proj_dir)
    lang = (explicit_lang or (track.target_lang if track else "python")).lower()
    lowered = normalize_nfc(book_filter).lower() if book_filter else ""
    dirs = [
        d
        for d in _discover_ir_book_dirs(proj_dir)
        if not lowered or lowered in normalize_nfc(d.name).lower()
    ]
    total_items = 0
    error_lines: list[str] = []
    for book_dir in dirs:
        items = load_book_items(book_dir)
        total_items += len(items)
        error_lines.extend(
            f"[{book_dir.name}#{issue.index + 1} {issue.field}] {issue.message}"
            for issue in validate_ir_items(items, target_lang=lang)
        )
    return len(dirs), total_items, error_lines


@_boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_vlm(args: argparse.Namespace) -> int:
    """도서 `.ocr/` PNG+OCR에 대해 2단 분리 VLM(`.vlm.txt` -> `.md`) 정제를 실행한다."""
    ws_dir = Path(args.workspace_dir or WORKSPACE_DIR)
    proj_dir = resolve_project_dir(args.project, workspace_dir=ws_dir)
    track = load_track_manifest(proj_dir)
    lang = (args.lang or (track.target_lang if track else "python")).lower()
    opts = TwoStagePageOptions(
        target_lang=lang,
        allow_self_correct=not args.no_self_correct,
        allow_escalation=not args.no_escalation,
    )
    res = run_two_stage_book(proj_dir, args.book, options=opts, force=args.force)
    console.print(
        f"🧠 VLM 2단 정제 완료 ({res.book_rel}): 처리 {len(res.processed_pages)}p · "
        f"합격 {len(res.passed_pages)}p · 실패 {len(res.failed_pages)}p · 스킵 {len(res.skipped_pages)}p",
        markup=False,
        soft_wrap=True,
    )
    return 1 if args.strict and res.failed_pages else 0


@_boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_validate(args: argparse.Namespace) -> int:
    """프로젝트 `content_data/` 섹션 IR 또는 레거시 모듈의 필수 스키마와 언어 구문을 검증한다."""
    ws_dir = Path(args.workspace_dir or WORKSPACE_DIR)
    proj_dir = resolve_project_dir(args.project, workspace_dir=ws_dir)
    book_count, total_items, errors = _validate_project_ir_dirs(proj_dir, args.book, args.lang)
    if book_count == 0:
        raise ClassificationError(f"검증할 content_data 도서 디렉터리를 찾을 수 없습니다: {proj_dir}")
    if errors:
        for line in errors[:20]:
            console.print(f"❌ {line}", style="red", markup=False, soft_wrap=True)
        console.print(f"⚠️ 총 검증 오류 {len(errors)}건 (도서 {book_count}권 · 항목 {total_items}개)", markup=False, soft_wrap=True)
        return 1
    console.print(f"✅ IR 스키마/구문 검증 통과: {proj_dir.name} (도서 {book_count}권 · 항목 {total_items}개)", markup=False, soft_wrap=True)
    return 0


@_boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_migrate(args: argparse.Namespace) -> int:
    """레거시 `.py` 데이터 모듈(`ITEMS`/`ITEM`/`ENGINE`/`SECTIONS`)을 섹션형 `.txt` IR로 일괄 변환한다."""
    report = migrate_data_directory(args.source, args.output_dir, overwrite=args.overwrite)
    console.print(
        f"🔄 IR 마이그레이션 완료: 변환 {len(report.converted_files)}개 · "
        f"건너뜀 {len(report.skipped_files)}개 · 항목 {report.total_items}개 ➔ {report.target_dir}",
        markup=False,
        soft_wrap=True,
    )
    return 0


@_boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_parse(args: argparse.Namespace) -> int:  # ---- 16
    """Step 3: `.ocr` 페이지 -> 섹션 `.txt` IR 구조화(`--book`) 또는 레거시 PDF 페이지 파싱을 수행한다."""
    if args.book:
        res = build_book_content_data(
            args.target,
            args.book,
            start=args.start,
            end=args.end,
            target_lang=args.lang,
            force=args.force,
        )
        console.print(
            f"📄 IR 구조 파싱 완료: {res.book_rel} (작성 {res.files_written}개 · 총 {res.total_items}항목 · "
            f"recall={res.inclusion.token_recall:.3f} ➔ {res.output_dir})",
            markup=False,
            soft_wrap=True,
        )
        return 1 if args.strict and not res.inclusion.passed else 0

    pdfs = _discover_parse_targets(Path(args.target))
    has_warnings = False
    for pdf_path in pdfs:
        res = parse_pdf_to_content_data(
            pdf_path,
            output_dir=args.output_dir,
            verify=args.verify or args.strict,
            dot_bin=args.dot_bin,
        )
        if res.warned_pages > 0:
            has_warnings = True
        console.print(
            f"📄 PDF 파싱 완료: {res.content_name} (총 {res.total_pages}페이지 · "
            f"PASS {res.passed_pages} · WARN {res.warned_pages} ➔ {res.index_json_path})",
            markup=False,
            soft_wrap=True,
        )
    if args.strict and has_warnings:
        return 1
    return 0


def _discover_practice_content_dirs(target: Path) -> list[Path]:
    if (target / "index.json").is_file():
        return [target]
    base = target / "content_data" if (target / "content_data").is_dir() else target
    return sorted(idx.parent for idx in base.rglob("index.json")) if base.is_dir() else []


def _print_practice_result(res: Any) -> None:
    console.print(
        f"🎯 실습(Kata) 생성 완료: {res.content_name} (장 {res.chapters_count}개 · "
        f"과제 {res.katas_count}개 · 언어 .{res.lang_ext} ➔ {res.practice_content_dir})",
        markup=False,
        soft_wrap=True,
    )


def _run_practice_generation(args: argparse.Namespace) -> None:
    target = Path(args.target)
    content_dirs = _discover_practice_content_dirs(target)
    for cdir in content_dirs:
        _print_practice_result(
            build_practice_katas(
                cdir,
                practice_root=args.practice_dir,
                lang=args.lang,
                overwrite=args.overwrite,
                dot_bin=args.dot_bin,
            )
        )
    ir_dirs = _discover_ir_book_dirs(target)
    for idir in ir_dirs:
        _print_practice_result(
            build_practice_katas_from_items(
                idir,
                load_book_items(idir),
                practice_root=args.practice_dir,
                lang=args.lang,
                overwrite=args.overwrite,
                dot_bin=args.dot_bin,
            )
        )
    practice_target = Path(args.practice_dir) if args.practice_dir else target
    backfilled = backfill_practice_pitfalls(
        practice_target,
        lang=args.lang,
        overwrite=args.overwrite,
    )
    if backfilled:
        console.print(
            f"🛠️ 기존 실습(Kata) PITFALLS.md 보강 완료: {len(backfilled)}개 절 폴더 ({practice_target.resolve()})",
            markup=False,
            soft_wrap=True,
        )
    if not content_dirs and not ir_dirs and not backfilled:
        raise ClassificationError(
            f"실습을 생성할 content_data 도서 디렉터리(index.json 포함)를 찾을 수 없습니다: {target}"
        )


@_boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_practice(args: argparse.Namespace) -> int:  # ---- 17
    """Step 4: content_data/<도서명>/ 중간 결과물을 조합해 practice/<도서명>/<장>/<절>/ 실습 코드를 생성하거나 검증(--check)한다."""
    if args.check:
        check_target = Path(args.practice_dir) if args.practice_dir else Path(args.target)
        ok, missing = verify_practice_katas(check_target)
        if not ok:
            raise ClassificationError(
                f"{check_target} 실습(Kata) 4대 표준 파일 누락 항목 ({len(missing)}개): {', '.join(missing)}"
            )
        console.print(
            f"✅ 실습(Kata) 4대 표준 파일 검증 통과: {check_target.resolve()}",
            markup=False,
            soft_wrap=True,
        )
        return 0

    _run_practice_generation(args)
    return 0


@_boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_snippet(args: argparse.Namespace) -> int:  # ---- 18
    """실습 코드(practice/) 내 [[snippet]] / @snippet 추출, 인간 검증(--verify) 및 마크다운·블로그 내보내기를 수행한다."""
    project_dir = Path(args.path).resolve()
    today_str = now_kst().strftime("%Y-%m-%d")
    acted = False

    if args.verify:
        verified = verify_snippet(
            project_dir,
            args.verify,
            reviewer=args.reviewer,
            verified_at=today_str,
        )
        console.print(
            f"✅ 스니펫 인간 검증 완료 ({len(verified)}건, reviewer={args.reviewer}): "
            + ", ".join(r.symbol for r in verified),
            markup=False,
            soft_wrap=True,
        )
        acted = True

    if args.export is not None:
        out_md = export_snippets_markdown(project_dir, args.export or None)
        console.print(f"📝 스니펫 마크다운 대시보드 내보내기 완료: {out_md}", markup=False, soft_wrap=True)
        acted = True

    if args.export_blog is not None:
        posts = export_snippets_blog_posts(
            project_dir,
            args.export_blog or None,
            date_prefix=today_str,
        )
        console.print(
            f"📰 기술 블로그 포스트 내보내기 완료 ({len(posts)}건): {posts[0].parent}",
            markup=False,
            soft_wrap=True,
        )
        acted = True

    if not acted or args.list or args.status:
        records = sync_snippet_registry(project_dir)
        report = format_snippets_report(records, query=args.query)
        console.print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


class DoctreeHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """한글 명령어·옵션 설명이 줄바꿈으로 잘리지 않도록 정렬 폭을 넓힌 도움말 포매터."""

    __slots__ = ()

    def __init__(self, prog: str) -> None:
        super().__init__(prog, max_help_position=34, width=108)

    def add_argument(self, action: argparse.Action) -> None:
        if action.option_strings == ["-h", "--help"]:
            action.help = "이 도움말 메시지를 출력하고 종료"
        super().add_argument(action)


_ROOT_DESCRIPTION = """\
📚 doctree — 구글 드라이브 & 로컬 기술 도서 PDF 스냅샷·분류·레이아웃 규격·보안 감사 CLI

원본 PDF를 내려받지 않고 Google Drive 메타데이터(file_id, SHA-256, 폴더 경로, 용량)만 수집해
일별 불변 스냅샷(snapshots/YYYY-MM-DD.json)으로 기록하고, 18개 대분야·81개 세부분야 고정 분류 체계 검증,
다일차 변경 추적(Diff), 중복·파일명 린팅, 프로젝트 레이아웃 프로필 입출력, 다운로드 전·후 이중 PDF 보안 감사,
그리고 로컬 워크스페이스 4단계 파이프라인(동기화 ➔ 스캐폴딩 ➔ 페이지별 파싱·검증 ➔ 실습 Kata 생성)을 수행합니다.\
"""

_ROOT_EPILOG = """\
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🧭 [1] 스냅샷 · 분류 · 보안 감사 · 레이아웃 기본 워크플로
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  doctree auth                                         # 최초 OAuth 2.0 로그인 및 token.json 발급
  doctree status                                       # 구글 드라이브 계정·스토리지 사용량 대시보드 확인
  doctree update [--strict]                            # 드라이브 조회 ➔ 분류·린팅·VT 감사 ➔ 스냅샷 원자적 저장
  doctree classify [--strict] [--snapshot PATH]        # 오프라인 18대 분야 분류 트리 및 [미분류·검토 대기] 출력
  doctree audit [--strict] [--track] [--tree|--self-check] [PATHS...] # 해시·위험 태그·트랙 IR·category_tree.yaml 분류 그래프 점검
  doctree layout get [PROFILE] [FIELD] [--format ...]  # 레이아웃 프로필(handcrafted/toolchain) 조회
  doctree layout set|add|remove <PROFILE> <FIELD> ...  # 레이아웃 프로필 필드 원자적 갱신·항목 추가/제거

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🚀 [2] Step 1~4 로컬 학습 프로젝트 파이프라인 워크플로
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  [Step 1] 도서 동기화 및 다운로드 (sync / pull)
    doctree sync [--workspace-dir DIR] [--sync-corpus] # 드라이브 스냅샷 ⟷ 로컬 */contents/*.pdf 대조 및 로컬 코퍼스 동기화
    doctree pull <QUERY> <PROJECT> | --missing [--apply] # 단일 도서 또는 미배치 도서 전체를 담당 트랙 contents/에 배치
    doctree organize <PROJECT> [--flatten] [--apply]   # contents/ 내 PDF를 contents/<도서명>/<도서명>.pdf 1단계 평탄화
    doctree ocr <PROJECT> [BOOK] [--status|--search]   # Apple Vision OCR 실행 · 진행 현황 집계 · 검색 · 마크다운 내보내기
    doctree vlm <PROJECT> <BOOK> [--force]             # Stage 1-B(.vlm.txt) ➔ Stage 2(.md) 2단 VLM 정제
    doctree validate <PROJECT> [BOOK] [--lang ...]     # content_data/*.txt IR 스키마 · 언어 구문 무결성 검증
    doctree migrate <SOURCE_DIR> [--output-dir DIR]    # 레거시 .py 모듈 ➔ 통합 섹션형 .txt IR 일괄 마이그레이션

  [Step 2] 프로젝트 표준 구조 강제 및 순수 뼈대 초기화 (scaffold)
    doctree scaffold handcrafted <PATH> [--overwrite]  # contents/, content_data/, practice/, scripts/*.sh, .gitignore 생성
    doctree scaffold handcrafted <PATH> --check        # 파일 생성 없이 레이아웃 프로필 규격 충족 여부만 검증
    doctree scaffold handcrafted <PATH> --reset [--apply] # 비표준 항목·파생물을 비우고 순수 뼈대 + contents/ 원본만 보존

  [Step 3] 페이지별 PDF 파싱 및 5대 동일성 기계 검증 (parse)
    doctree parse <TARGET> --verify --strict           # 페이지별 .md + 크롭 .png + DOT .svg 추출 및 원본 대조 검증

  [Step 4] 장·절별 실습(Kata) · 테스트 및 스니펫 프레임워크 (practice / snippet)
    doctree practice <TARGET> [--lang py|cpp|java|sql] # content_data/ 기반 practice/<도서>/<장>/<절>/ 과제 생성
    doctree snippet [--path DIR] [--list|--verify ...] # [[snippet]] / @snippet 추출·해시 검증 및 블로그 내보내기

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🗂️ [3] 핵심 설정 파일 및 산출물 경로
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  • config/category_tree.yaml            : 18개 대분야·81개 세부분야 고정 분류 트리 (단일 진실 공급원)
  • config/content_category_map.yaml     : Google Drive file_id ➔ 세부분야 category_id 명시적 배정표
  • config/local_corpus_map.yaml         : 로컬 법령·기준·용어집·배포 버전 오픈소스 ➔ category_id 배정표
  • config/project_layout_profiles.yaml  : 프로젝트 유형별(handcrafted/toolchain) 디렉토리·필수 파일 규격
  • snapshots/YYYY-MM-DD.json            : KST 기준 일별 드라이브 PDF 메타데이터 불변 스냅샷 (.gitignore 대상)

💡 특정 명령어의 상세 옵션과 예시는 `doctree help <command>` 또는 `doctree <command> --help`로 확인하세요.
   (예: doctree help update | doctree help classify | doctree help layout | doctree help parse)\
"""


def cmd_help(args: argparse.Namespace) -> int:
    """전체 워크플로 요약 또는 지정한 서브커맨드의 상세 도움말을 출력한다."""
    key = tuple(args.topic)
    target_parser = args.topic_parsers.get(key)
    if target_parser is None:
        available = ", ".join(k[0] for k in args.topic_parsers if len(k) == 1)
        return _render_boundary_error(
            ClassificationError(
                f"알 수 없는 명령어입니다: {' '.join(args.topic)} (사용 가능: {available})"
            ),
            default_boundary=BoundaryKind.TAXONOMY,
        )
    console.print(
        target_parser.format_help(),
        markup=False,
        highlight=False,
        soft_wrap=True,
        end="",
    )
    return 0


def _register_audit_subparser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_audit = subparsers.add_parser(
        "audit",
        help="드라이브 스냅샷(SHA-256), 로컬 contents/*.pdf 보안·무결성 및 category_tree.yaml 분류 그래프 점검",
        description=(
            "원격 드라이브 스냅샷의 SHA-256 해시 평판(VirusTotal API v3 / 로컬 캐시),\n"
            "로컬 워크스페이스(*/contents/*.pdf) 파일의 %PDF- 헤더·%%EOF 마커·6대 위험 실행 태그,\n"
            "그리고 --tree [--fast] 지정 시 category_tree.yaml 분류 그래프 정합성 검사 및 자가진단(--self-check)을 수행합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree audit                                        # 최신 스냅샷 + 워크스페이스 전체 contents/*.pdf 점검\n"
            "  doctree audit --tree --fast --strict                 # 해시 캐시 기반 고속(0.2초) category_tree.yaml 정합성 점검\n"
            "  doctree audit --tree --track --strict                # 보안 감사 + 트랙 스캐폴드 + 분류 그래프 전수 검증\n"
            "  doctree audit --self-check                           # 결함 주입 기반 검증기 자가진단(9종 시나리오) 실행"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_audit.add_argument("paths", nargs="*", type=Path, help="점검할 로컬 PDF 파일 또는 디렉터리 (생략 시 워크스페이스 전체 contents/)")
    p_audit.add_argument("--snapshot", type=Path, default=None, help="점검할 스냅샷 JSON 경로 (생략 시 최신 스냅샷)")
    p_audit.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 디렉터리")
    p_audit.add_argument("--workspace-dir", type=Path, default=None, help="로컬 워크스페이스 루트 디렉터리")
    p_audit.add_argument("--cache-file", type=Path, default=None, help="로컬 해시 캐시 파일 경로")
    p_audit.add_argument("--category-tree", dest="category_tree", type=Path, default=None, help="고정 분류 트리 YAML")
    p_audit.add_argument("--content-map", dest="content_map", type=Path, default=None, help="Drive 파일 ID별 분류 배정 YAML")
    p_audit.add_argument("--local-corpus-map", dest="local_corpus_map", type=Path, default=None, help="로컬 코퍼스·오픈소스 분류 배정 YAML")
    p_audit.add_argument("--vt-api-key", type=str, default=None, help="VirusTotal API 키 (기본: 환경변수 VIRUSTOTAL_API_KEY)")
    p_audit.add_argument("--vt-cache", type=Path, default=None, help="VirusTotal SHA-256 결과 캐시 파일 경로")
    p_audit.add_argument("--strict", action="store_true", help="위협/손상/구조 위반 발견 시 종료 코드 1 반환")
    p_audit.add_argument("--track", action="store_true", help="대상 경로의 .doctree-track.yaml 스캐폴드·IR 검증도 함께 수행")
    p_audit.add_argument("--tree", action="store_true", help="category_tree.yaml 분류 그래프 및 1단계 평탄 구조 정합성 검사")
    p_audit.add_argument("--fast", action="store_true", help="--tree 모드에서 해시 캐시 기반 고속(0.2초) 그래프 정합성 검사만 수행")
    p_audit.add_argument("--self-check", action="store_true", help="격리 샌드박스에 8종 고의 결함을 주입해 검증기 포착 능력 자가 증명")
    p_audit.set_defaults(func=cmd_audit)
    return p_audit


def _register_core_subparsers(
    subparsers: argparse._SubParsersAction,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    p_help = subparsers.add_parser(
        "help",
        help="전체 워크플로 요약 또는 특정 서브커맨드의 상세 도움말 출력",
        description="doctree 전체 워크플로 요약 또는 지정한 서브커맨드(하위 액션 포함)의 상세 도움말과 사용 예시를 출력합니다.",
        epilog=(
            "사용 예시:\n"
            "  doctree help                  # 전체 명령어 및 Step 1~4 워크플로 도움말 출력\n"
            "  doctree help update           # update 명령어의 상세 옵션 및 예시 확인\n"
            "  doctree help classify         # classify 오프라인 분류 트리 검토 옵션 확인\n"
            "  doctree help layout           # layout 서브커맨드 전체 안내 확인\n"
            "  doctree help layout get       # layout get 하위 액션의 상세 옵션 확인\n"
            "  doctree help parse            # parse 명령어의 5대 동일성 검증 옵션 확인"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_help.add_argument(
        "topic",
        nargs="*",
        help="상세 도움말을 확인할 서브커맨드 이름 (예: update, classify, layout get, parse)",
    )

    p_auth = subparsers.add_parser(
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
    p_auth.set_defaults(func=cmd_auth)

    p_status = subparsers.add_parser(
        "status",
        help="구글 드라이브 계정·스토리지 용량 출력",
        description="현재 연동된 Google Drive 계정 정보와 전체 스토리지 한도·사용량(GB 및 비율 게이지)을 출력합니다.",
        epilog="사용 예시:\n  doctree status                # 계정 이메일 및 스토리지 사용량 대시보드 출력",
        formatter_class=DoctreeHelpFormatter,
    )
    p_status.set_defaults(func=cmd_status)

    p_classify = subparsers.add_parser(
        "classify",
        help="고정 분류표로 로컬 스냅샷 검토 (터미널 출력)",
        description=(
            "네트워크나 Google Drive API를 호출하지 않고 로컬 스냅샷(snapshots/YYYY-MM-DD.json)과\n"
            "config/{category_tree,content_category_map}.yaml만을 대조하여 18개 대분야·81개 세부분야 트리와\n"
            "[미분류·검토 대기] 목록을 터미널에 출력합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree classify                                     # 최신 스냅샷 기준 분류 트리 및 미분류 목록 출력\n"
            "  doctree classify --strict                            # 미분류 도서가 1권이라도 있으면 종료 코드 1 반환\n"
            "  doctree classify --snapshot snapshots/2026-10-27.json"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_classify.add_argument("--snapshot", type=Path, default=None, help="records 배열을 가진 JSON 스냅샷 (생략 시 최신 스냅샷)")
    p_classify.add_argument(
        "--category-tree",
        "--categories",
        dest="category_tree",
        type=Path,
        default=Path(CATEGORY_TREE_FILE),
        help="고정 분류 트리 YAML (config/category_tree.yaml)",
    )
    p_classify.add_argument(
        "--content-map",
        "--assignments",
        dest="content_map",
        type=Path,
        default=Path(CONTENT_CATEGORY_MAP_FILE),
        help="Drive 파일 ID별 분류 배정 매핑 YAML (config/content_category_map.yaml)",
    )
    p_classify.add_argument("--strict", action="store_true", help="미분류 콘텐츠가 있으면 실패 (종료 코드 1)")
    p_classify.set_defaults(func=cmd_classify)

    p_update = subparsers.add_parser(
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
    p_update.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 출력 디렉터리 (기본: settings.SNAPSHOTS_DIR)")
    p_update.add_argument(
        "--category-tree",
        "--categories",
        dest="category_tree",
        type=Path,
        default=None,
        help="고정 분류 트리 YAML (기본: settings.CATEGORY_TREE_FILE)",
    )
    p_update.add_argument(
        "--content-map",
        "--assignments",
        dest="content_map",
        type=Path,
        default=None,
        help="Drive 파일 ID별 분류 배정 매핑 YAML (기본: settings.CONTENT_CATEGORY_MAP_FILE)",
    )
    p_update.add_argument("--strict", action="store_true", help="미분류 콘텐츠가 있으면 실패하고 스냅샷을 저장하지 않음")
    p_update.set_defaults(func=cmd_update)
    p_audit = _register_audit_subparser(subparsers)

    return {
        ("help",): p_help,
        ("auth",): p_auth,
        ("status",): p_status,
        ("classify",): p_classify,
        ("update",): p_update,
        ("audit",): p_audit,
    }


def _register_layout_subparsers(
    subparsers: argparse._SubParsersAction,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    p_layout = subparsers.add_parser(
        "layout",
        help="프로젝트 레이아웃 프로필(config/project_layout_profiles.yaml) 조회 및 원자적 수정",
        description=(
            "프로젝트 유형별(handcrafted, toolchain) 표준 디렉터리·필수 파일·gitignore 구조 규격이 정의된\n"
            "config/project_layout_profiles.yaml을 CLI로 조회(get)하거나 원자적으로 수정(set/add/remove)합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree layout get                                   # 전체 프로필 YAML 출력\n"
            "  doctree layout get handcrafted directories --format lines\n"
            "  doctree layout set handcrafted practice_dir practice\n"
            "  doctree layout add handcrafted directories benchmarks\n"
            "  doctree layout remove handcrafted directories benchmarks"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    layout_sub = p_layout.add_subparsers(dest="layout_action", metavar="<action>", required=True)

    p_layout_get = layout_sub.add_parser(
        "get",
        help="전체 레이아웃 또는 특정 프로필·필드 값을 조회",
        description="config/project_layout_profiles.yaml 전체 또는 특정 프로필·필드 값을 yaml/json/lines 포맷으로 출력합니다.",
        epilog=(
            "사용 예시:\n"
            "  doctree layout get\n"
            "  doctree layout get handcrafted\n"
            "  doctree layout get handcrafted directories --format lines"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_layout_get.add_argument("profile", nargs="?", default=None, help="조회할 프로필 이름 (예: handcrafted, toolchain)")
    p_layout_get.add_argument("field", nargs="?", default=None, help="조회할 필드 이름 (예: directories, required_files, content_dir)")
    p_layout_get.add_argument(
        "--format",
        choices=OUTPUT_FORMATS,
        default="yaml",
        help="출력 포맷 (yaml | json | lines, 기본: yaml)",
    )
    p_layout_get.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로 (기본: config/project_layout_profiles.yaml)")
    p_layout_get.set_defaults(func=cmd_layout)

    p_layout_set = layout_sub.add_parser(
        "set",
        help="특정 프로필의 스칼라 또는 목록 필드를 새 값으로 설정",
        description="지정한 레이아웃 프로필의 단일 문자열 필드 또는 목록 필드를 새 값으로 원자적 교체합니다.",
        epilog="사용 예시:\n  doctree layout set handcrafted content_dir contents",
        formatter_class=DoctreeHelpFormatter,
    )
    p_layout_set.add_argument("profile", help="대상 프로필 이름")
    p_layout_set.add_argument("field", help="대상 필드 이름 (content_dir, directories, required_files 등)")
    p_layout_set.add_argument("values", nargs="+", help="설정할 값(들)")
    p_layout_set.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로")
    p_layout_set.set_defaults(func=cmd_layout)

    p_layout_add = layout_sub.add_parser(
        "add",
        help="특정 프로필의 목록 필드(directories, required_files, gitignore_entries)에 항목 추가",
        description="지정한 레이아웃 프로필의 목록 필드에 중복 없이 새 항목을 추가하고 원자적으로 저장합니다.",
        epilog="사용 예시:\n  doctree layout add handcrafted directories benchmarks",
        formatter_class=DoctreeHelpFormatter,
    )
    p_layout_add.add_argument("profile", help="대상 프로필 이름")
    p_layout_add.add_argument("field", help="대상 목록 필드 이름")
    p_layout_add.add_argument("items", nargs="+", help="추가할 항목(들)")
    p_layout_add.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로")
    p_layout_add.set_defaults(func=cmd_layout)

    p_layout_remove = layout_sub.add_parser(
        "remove",
        help="특정 프로필의 목록 필드에서 항목 제거",
        description="지정한 레이아웃 프로필의 목록 필드에서 특정 항목을 제거하고 원자적으로 저장합니다.",
        epilog="사용 예시:\n  doctree layout remove handcrafted directories benchmarks",
        formatter_class=DoctreeHelpFormatter,
    )
    p_layout_remove.add_argument("profile", help="대상 프로필 이름")
    p_layout_remove.add_argument("field", help="대상 목록 필드 이름")
    p_layout_remove.add_argument("items", nargs="+", help="제거할 항목(들)")
    p_layout_remove.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로")
    p_layout_remove.set_defaults(func=cmd_layout)

    return {
        ("layout",): p_layout,
        ("layout", "get"): p_layout_get,
        ("layout", "set"): p_layout_set,
        ("layout", "add"): p_layout_add,
        ("layout", "remove"): p_layout_remove,
    }


def _register_pull_subparser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    p_pull = subparsers.add_parser(
        "pull",
        help="드라이브의 단일 도서 또는 미배치 도서 전체(--missing)를 로컬 트랙 contents/로 내려받기",
        description=(
            "[Step 1] 드라이브 스냅샷에서 단일 도서(<query> <project>)를 내려받거나,\n"
            "--missing [--apply] 지정 시 55개 세부분야-15개 트랙 매핑표를 따라 미배치 도서 전체를\n"
            "<트랙>/contents/<도서명>/<도서명>.pdf 정준 경로로 배정·다운로드하고 SHA-256 무결성을 검증합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree pull \"친절한 SQL 튜닝\" databases\n"
            "  doctree pull --missing                               # 미배치 도서 전체의 트랙별 배정 미리보기(Dry-run)\n"
            "  doctree pull --missing --track databases --apply     # 특정 트랙 미배치 도서만 다운로드\n"
            "  doctree pull --missing --apply                       # 미배치 도서 전체 일괄 다운로드 및 해시 검증"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_pull.add_argument("query", nargs="?", default=None, help="내려받을 도서의 Drive 파일 ID, SHA-256 해시 또는 도서명 키워드")
    p_pull.add_argument("project", nargs="?", default=None, help="배치할 로컬 프로젝트 (contents/<도서 파일명>/ 자동 생성)")
    p_pull.add_argument("--missing", action="store_true", help="로컬에 없는 드라이브 도서 전체를 분류 트리 매핑 트랙으로 배정(기본: Dry-run)")
    p_pull.add_argument("--apply", action="store_true", help="--missing 모드에서 실제 다운로드 및 해시 캐시 갱신 실행")
    p_pull.add_argument("--track", default=None, help="--missing 모드에서 특정 트랙(예: databases)만 필터링")
    p_pull.add_argument("--subdir", default=None, help="contents/ 아래 배치할 하위 디렉터리 경로 (단일 pull 전용)")
    p_pull.add_argument("--output-name", default=None, help="저장할 파일명 (단일 pull 전용)")
    p_pull.add_argument("--snapshot", type=Path, default=None, help="참조할 스냅샷 JSON 경로 (생략 시 최신 스냅샷)")
    p_pull.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 디렉터리")
    p_pull.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    p_pull.add_argument("--cache-file", type=Path, default=None, help="로컬 해시 캐시 파일 경로")
    p_pull.add_argument("--category-tree", dest="category_tree", type=Path, default=None, help="고정 분류 트리 YAML")
    p_pull.add_argument("--content-map", dest="content_map", type=Path, default=None, help="Drive 파일 ID별 분류 배정 YAML")
    p_pull.set_defaults(func=cmd_pull)
    return p_pull


def _register_pipeline_subparsers(  # ---- 19
    subparsers: argparse._SubParsersAction,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    p_sync = subparsers.add_parser(
        "sync",
        help="드라이브 스냅샷(SHA-256) ⟷ 로컬 프로젝트 contents/(SHA-256) 3-Way 동기화 비교",
        description=(
            "[Step 1] 드라이브 스냅샷의 SHA-256 해시와 로컬 워크스페이스(*/contents/*.pdf)의 SHA-256 해시를 대조하여\n"
            "[양쪽 일치 · 드라이브 전용 · 로컬 전용] 3-Way 동기화 현황을 출력합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree sync                                         # 최신 스냅샷과 워크스페이스 전체 contents/ 비교\n"
            "  doctree sync --workspace-dir ..                      # 상위 워크스페이스 기준 3-Way 비교"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_sync.add_argument("--snapshot", type=Path, default=None, help="비교할 드라이브 스냅샷 JSON 경로 (생략 시 최신 스냅샷)")
    p_sync.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 디렉터리")
    p_sync.add_argument("--workspace-dir", type=Path, default=None, help="로컬 프로젝트들을 탐색할 워크스페이스 루트")
    p_sync.add_argument("--cache-file", type=Path, default=None, help="로컬 contents/ 해시 캐시 파일 경로 (기본: snapshots/.local_contents_cache.json)")
    p_sync.add_argument("--sync-corpus", action="store_true", help="비-드라이브 로컬 코퍼스(contents/) 및 .opensource/ 매핑을 local_corpus_map.yaml에 동기화")
    p_sync.add_argument("--local-corpus-map", dest="local_corpus_map", type=Path, default=None, help="동기화할 local_corpus_map.yaml 저장 경로")
    p_sync.set_defaults(func=cmd_sync)
    p_pull = _register_pull_subparser(subparsers)

    p_scaffold = subparsers.add_parser(
        "scaffold",
        help="로컬 프로젝트 디렉토리·필수 파일·실행 스크립트를 레이아웃 프로필 규격으로 강제 생성 또는 초기화",
        description=(
            "[Step 2] 지정한 레이아웃 프로필(handcrafted | toolchain)에 맞춰\n"
            "로컬 프로젝트의 표준 디렉토리, 필수 문서, 실행 스크립트(scripts/*.sh), .gitignore를 생성·검증(--check)하거나\n"
            "비표준 항목·파생 산출물을 비우고 contents/ 원본만 남기는 뼈대 초기화(--reset [--apply])를 수행합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree scaffold handcrafted ../databases                     # 표준 디렉토리 및 필수 파일 생성·보정\n"
            "  doctree scaffold handcrafted ../databases --check             # 파일 생성 없이 레이아웃 충족 여부만 검증\n"
            "  doctree scaffold handcrafted ../databases --reset             # 뼈대 초기화 삭제 대상 미리보기(Dry-run)\n"
            "  doctree scaffold handcrafted ../databases --reset --apply     # 순수 뼈대 + contents/ 원본만 남기고 실제 초기화\n"
            "  doctree scaffold toolchain ../my-tool --overwrite"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_scaffold.add_argument("profile", help="적용할 레이아웃 프로필 이름 (handcrafted | toolchain)")
    p_scaffold.add_argument("path", type=Path, help="생성·보정·초기화할 로컬 프로젝트 디렉토리 경로")
    p_scaffold.add_argument("--file", type=Path, default=None, help="레이아웃 프로필 YAML 경로 (기본: config/project_layout_profiles.yaml)")
    p_scaffold.add_argument("--overwrite", action="store_true", help="기존 필수 파일도 템플릿으로 덮어쓰기")
    p_scaffold.add_argument("--check", action="store_true", help="파일을 생성하지 않고 레이아웃 규격 충족 여부만 검증")
    p_scaffold.add_argument("--reset", action="store_true", help="순수 뼈대 및 contents/ 원본만 남기는 초기화 계획 수립(기본: Dry-run)")
    p_scaffold.add_argument("--apply", action="store_true", help="--reset 모드에서 실제 파일 삭제 및 순수 뼈대 재생성 반영")
    p_scaffold.add_argument("--lang", default=None, help="--reset 시 .doctree-track.yaml에 기록할 대상 언어 (생략 시 기존 값 또는 python)")
    p_scaffold.add_argument("--workspace-dir", type=Path, default=None, help="보호 루트 판별용 워크스페이스 경로")
    p_scaffold.set_defaults(func=cmd_scaffold)

    p_parse = subparsers.add_parser(
        "parse",
        help="페이지별 PDF 파싱(.txt 중간결과물 + 크롭 .png + DOT .svg) 및 원본 PDF 5대 동일성 기계 검증",
        description=(
            "[Step 3] 로컬 PDF를 페이지별 텍스트 중간결과물(*-Npage.txt), 크롭 이미지(.png), Graphviz DOT 다이어그램(.svg),\n"
            "및 index.json으로 파싱하고 원본 PDF와의 5대 동일성을 기계적으로 검증합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree parse ../databases --verify --strict         # 프로젝트 내 contents/*.pdf 파싱 및 엄격 검증\n"
            "  doctree parse ../databases/contents/book.pdf --verify"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_parse.add_argument("target", type=Path, help="파싱할 PDF 파일 또는 프로젝트 디렉토리 경로")
    p_parse.add_argument("--book", default=None, help="지정 시 .ocr/<도서>/ 전사 페이지를 섹션 .txt IR로 구조화")
    p_parse.add_argument("--start", type=int, default=1, help="--book 모드 시작 페이지 (기본 1)")
    p_parse.add_argument("--end", type=int, default=0, help="--book 모드 종료 페이지 (0=끝까지)")
    p_parse.add_argument("--lang", default=None, help="--book 모드 대상 언어 강제 지정 (예: python, cpp, sql)")
    p_parse.add_argument("--force", action="store_true", help="--book 모드 기존 .txt IR 덮어쓰기")
    p_parse.add_argument("--output-dir", type=Path, default=None, help="중간 결과물 출력 디렉토리 (기본: <프로젝트>/content_data/<도서명>)")
    p_parse.add_argument("--verify", action="store_true", help="원본 PDF ⟷ content_data/ 5대 동일성 기계 검증 수행")
    p_parse.add_argument("--strict", action="store_true", help="검증 경고(WARN) 페이지 발생 시 종료 코드 1 반환")
    p_parse.add_argument("--dot-bin", default="dot", help="Graphviz dot 실행 파일 경로 (기본: dot)")
    p_parse.set_defaults(func=cmd_parse)

    p_practice = subparsers.add_parser(
        "practice",
        help="중간 결과물(content_data/)을 장·절별로 묶어 실습·테스트 프레임워크(practice/) 생성 및 검증",
        description=(
            "[Step 4] 파싱된 content_data/ 중간 결과물을 장·절 단위로 조합하여\n"
            "practice/<도서명>/<장>/<절>/ 아래에 README.md, PITFALLS.md, main.<ext>, test.<ext> 4대 표준 실습(Kata) 패키지를 생성하거나 검증(--check)합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree practice ../databases                        # 프로젝트 내 전체 도서 실습 패키지 생성\n"
            "  doctree practice ../databases --check                # 4대 표준 실습 파일 존재 여부 검증\n"
            "  doctree practice ../databases/content_data/친절한-SQL-튜닝 --lang sql --overwrite"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_practice.add_argument("target", type=Path, help="content_data/<도서명> 폴더 또는 프로젝트 디렉토리 경로")
    p_practice.add_argument("--practice-dir", type=Path, default=None, help="실습 코드 루트 디렉토리 (기본: <프로젝트>/practice)")
    p_practice.add_argument("--lang", default=None, help="실습 코드 언어 강제 지정 (py | cpp | java | sql)")
    p_practice.add_argument("--overwrite", action="store_true", help="기존 실습 파일도 다시 생성하여 덮어쓰기")
    p_practice.add_argument("--check", action="store_true", help="파일을 생성하지 않고 4대 표준 실습 파일(README.md, PITFALLS.md, main.*, test.*) 충족 여부만 검증")
    p_practice.add_argument("--dot-bin", default="dot", help="Graphviz dot 실행 파일 경로 (기본: dot)")
    p_practice.set_defaults(func=cmd_practice)

    return {
        ("sync",): p_sync,
        ("pull",): p_pull,
        ("scaffold",): p_scaffold,
        ("parse",): p_parse,
        ("practice",): p_practice,
    }


def _register_ocr_and_organize_subparsers(
    subparsers: argparse._SubParsersAction,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    p_organize = subparsers.add_parser(
        "organize",
        help="contents/ 내 PDF를 contents/<도서명>/<도서명>.pdf 1단계 평탄 구조로 원자적 정리",
        description=(
            "[Step 1] 프로젝트 contents/ 바로 아래(또는 --flatten 지정 시 모든 중첩 하위 폴더·NFD 경로)의 PDF를\n"
            "contents/<도서명>/<도서명>.pdf(NFC)로 정리합니다. 기본값은 미리보기(dry-run)이며 --apply 지정 시에만 반영합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree organize handcrafted-python\n"
            "  doctree organize handcrafted-cpp --flatten           # 중첩 하위 폴더·NFD PDF 평탄화 미리보기\n"
            "  doctree organize handcrafted-cpp --flatten --apply   # 실제 평탄화 반영 및 빈 구형 폴더 정리"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_organize.add_argument("project", help="정리할 프로젝트명 또는 경로 (예: handcrafted-cpp)")
    p_organize.add_argument("--flatten", action="store_true", help="중첩 하위 폴더의 PDF와 NFD 폴더·파일명까지 1단계 NFC 평탄 구조로 정리")
    p_organize.add_argument("--apply", action="store_true", help="미리보기 대신 실제로 파일 이동 및 캐시 갱신 실행")
    p_organize.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    p_organize.add_argument("--cache-file", type=Path, default=None, help="로컬 contents/ 해시 캐시 파일 경로")
    p_organize.set_defaults(func=cmd_organize)

    p_ocr = subparsers.add_parser(
        "ocr",
        help="Apple Vision 광학 OCR 실행 및 도서별 추출 현황·검색·마크다운 내보내기",
        description=(
            "[Step 1] macOS Apple Vision OCR(ocr_pdf.swift)로 도서 PDF 페이지를 추출하고\n"
            "진행 현황 조회(--status), 키워드 검색(--search), 전체 마크다운 내보내기(--export-md)를 수행합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree ocr handcrafted-python --status\n"
            "  doctree ocr handcrafted-python 파이썬코볼 --start 1 --end 20\n"
            "  doctree ocr handcrafted-python 파이썬코볼 --search BTree"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_ocr.add_argument("project", help="대상 프로젝트명 또는 경로")
    p_ocr.add_argument("book", nargs="?", default=None, help="도서 검색어 (--status 시 생략하면 전체 도서 조회)")
    p_ocr.add_argument("--status", action="store_true", help="도서별 OCR / VLM / MD 추출 진행 현황 출력")
    p_ocr.add_argument("--start", type=int, default=None, help="OCR 시작 페이지 (1-based)")
    p_ocr.add_argument("--end", type=int, default=None, help="OCR 종료 페이지 (포함)")
    p_ocr.add_argument("--mode", choices=("ocr", "text", "both"), default="ocr", help="OCR 모드 (ocr | text | both)")
    p_ocr.add_argument("--force", action="store_true", help="기존 OCR 결과를 무시하고 다시 추출")
    p_ocr.add_argument("--scale", type=float, default=DEFAULT_OCR_SCALE, help="PDF 렌더링 배율 (기본 2.5)")
    p_ocr.add_argument("--workers", type=int, default=None, help="병렬 워커 수")
    p_ocr.add_argument("--search", default=None, help="추출 완료된 페이지에서 키워드 검색")
    p_ocr.add_argument("--export-md", action="store_true", help="추출 페이지를 단일 <도서>_FULL.md로 내보내기")
    p_ocr.add_argument("--output", type=Path, default=None, help="--export-md 저장 경로")
    p_ocr.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    p_ocr.set_defaults(func=cmd_ocr)

    return {
        ("organize",): p_organize,
        ("ocr",): p_ocr,
    }


def _register_v2_pipeline_subparsers(
    subparsers: argparse._SubParsersAction,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    p_vlm = subparsers.add_parser(
        "vlm",
        help="2단 VLM 정제 파이프라인(.ocr.txt -> .vlm.txt -> .md) 실행",
        description="[Stage 1-B/2] 도서 PNG+OCR에 대해 2단 VLM 정제·Lexical Diff·1회 역추적을 실행합니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    p_vlm.add_argument("project", help="대상 프로젝트명 또는 경로")
    p_vlm.add_argument("book", help="도서 검색어")
    p_vlm.add_argument("--lang", default=None, help="대상 코드 언어 강제 지정")
    p_vlm.add_argument("--force", action="store_true", help="이미 완료된 페이지도 다시 실행")
    p_vlm.add_argument("--no-self-correct", action="store_true", help="1회 자기교정 비활성화")
    p_vlm.add_argument("--no-escalation", action="store_true", help="Stage 1-B 역추적 비활성화")
    p_vlm.add_argument("--strict", action="store_true", help="실패 페이지 존재 시 종료 코드 1 반환")
    p_vlm.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    p_vlm.set_defaults(func=cmd_vlm)

    p_validate = subparsers.add_parser(
        "validate",
        help="content_data/ 섹션 IR 및 레거시 모듈 스키마·언어 구문 일괄 검증",
        description="[Stage 3] 프로젝트 content_data/ 항목들의 필수 스키마와 다언어 코드 구문을 검사합니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    p_validate.add_argument("project", help="대상 프로젝트명 또는 경로")
    p_validate.add_argument("book", nargs="?", default=None, help="검증할 도서명 필터 (생략 시 전체 도서)")
    p_validate.add_argument("--lang", default=None, help="대상 언어 강제 지정 (생략 시 .doctree-track.yaml)")
    p_validate.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    p_validate.set_defaults(func=cmd_validate)

    p_migrate = subparsers.add_parser(
        "migrate",
        help="레거시 .py 데이터 모듈(ITEMS/ITEM/ENGINE/SECTIONS)을 통합 섹션 .txt IR로 변환",
        description="[마이그레이션] 기존 레거시 .py 데이터 파일을 통합 섹션형 .txt IR 포맷으로 일괄 변환합니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    p_migrate.add_argument("source", type=Path, help="레거시 .py 모듈들이 있는 소스 디렉터리")
    p_migrate.add_argument("--output-dir", type=Path, default=None, help="출력 디렉터리 (생략 시 원본과 같은 폴더)")
    p_migrate.add_argument("--overwrite", action="store_true", help="기존 .txt 파일 덮어쓰기")
    p_migrate.set_defaults(func=cmd_migrate)

    return {
        ("vlm",): p_vlm,
        ("validate",): p_validate,
        ("migrate",): p_migrate,
    }


def _register_snippet_subparser(
    subparsers: argparse._SubParsersAction,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    p_snippet = subparsers.add_parser(
        "snippet",
        help="실습 코드(practice/) 내 [[snippet]] / @snippet 추출, SHA-256 인간 검증 및 블로그 내보내기",
        description=(
            "practice/ 하위 소스 코드(.py, .cpp, .cc, .c, .h, .hpp, .java, .sql)에서\n"
            "C++17 [[snippet]] / [[snippet(\"설명\")]] 및 @snippet / @snippet(\"설명\") 블록을 추출하고,\n"
            "SHA-256 해시 기반 인간 검증 레지스트리(tips/snippets_registry.json) 관리, 마크다운 대시보드(tips/snippets.md),\n"
            "및 기술 블로그 포스트(tips/posts/YYYY-MM-DD-<slug>.md) 내보내기를 수행합니다."
        ),
        epilog=(
            "사용 예시:\n"
            "  doctree snippet --path ../handcrafted-cpp --list\n"
            "  doctree snippet --path ../handcrafted-cpp --verify solve_kata --reviewer coralstay\n"
            "  doctree snippet --path ../handcrafted-cpp --export\n"
            "  doctree snippet --path ../handcrafted-cpp --export-blog"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    p_snippet.add_argument("query", nargs="?", default=None, help="검색할 심볼·설명·파일명·코드 키워드")
    p_snippet.add_argument("--path", type=Path, default=Path("."), help="대상 프로젝트 또는 practice/ 디렉토리 경로 (기본: 현재 폴더)")
    p_snippet.add_argument("--list", action="store_true", help="추출된 전체 스니펫 목록 출력")
    p_snippet.add_argument("--status", action="store_true", help="스니펫 인간 검증 상태(VERIFIED / PENDING_REVIEW / OUTDATED) 요약 출력")
    p_snippet.add_argument("--verify", default=None, metavar="SYMBOL", help="지정한 심볼 또는 설명의 스니펫을 VERIFIED 상태로 승인")
    p_snippet.add_argument("--reviewer", default="human", help="--verify 승인 시 기록할 검토자 이름 (기본: human)")
    p_snippet.add_argument("--export", nargs="?", const="", default=None, metavar="OUT_PATH", help="스니펫 마크다운 대시보드 내보내기 (기본: <프로젝트>/tips/snippets.md)")
    p_snippet.add_argument("--export-blog", nargs="?", const="", default=None, metavar="POSTS_DIR", help="기술 블로그 포스트 마크다운 내보내기 (기본: <프로젝트>/tips/posts/)")
    p_snippet.set_defaults(func=cmd_snippet)
    return {("snippet",): p_snippet}


def build_parser() -> argparse.ArgumentParser:  # ---- 20
    parser = argparse.ArgumentParser(
        prog="doctree",
        description=_ROOT_DESCRIPTION,
        epilog=_ROOT_EPILOG,
        formatter_class=DoctreeHelpFormatter,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="설치된 doctree 버전 출력",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    topic_parsers: dict[tuple[str, ...], argparse.ArgumentParser] = {(): parser}
    topic_parsers.update(_register_core_subparsers(subparsers))
    topic_parsers.update(_register_layout_subparsers(subparsers))
    topic_parsers.update(_register_pipeline_subparsers(subparsers))
    topic_parsers.update(_register_ocr_and_organize_subparsers(subparsers))
    topic_parsers.update(_register_v2_pipeline_subparsers(subparsers))
    topic_parsers.update(_register_snippet_subparser(subparsers))
    topic_parsers.update(
        register_oss_subparser(
            subparsers,
            formatter_class=DoctreeHelpFormatter,
            now_fn=now_kst,
        )
    )

    topic_parsers[("help",)].set_defaults(func=cmd_help, topic_parsers=topic_parsers)
    return parser


def main(argv: list[str] | None = None) -> int:  # ---- 21
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        console.print(
            "\n⚠️ 사용자에 의해 작업이 중단되었습니다 (Ctrl+C).",
            style="yellow",
            markup=False,
            soft_wrap=True,
        )
        return 130
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())


# ======== 노트 ========
# 1 Drive 클라이언트 생성
#   설명: 기존 credentials.json/token.json 경로를 그대로 쓰므로 재로그인이 필요 없다. 자격 증명의 내용은 이 모듈에서 읽지 않는다.
#   관련: src/doctree/drive_sync/drive_pdf_fetcher.py, backlog/decisions/decision-2
# 2 경계 예외 렌더링
#   설명: 모든 경계 예외를 '❌ <접두사>: <상세>' 한 형식과 종료 코드 1로 맞춘다. preserve_snapshot이면 기존 스냅샷을 그대로 뒀다고 알린다.
#   관련: src/doctree/runtime_env/boundary_errors.py
# 3 명령 핸들러 가드 데코레이터
#   설명: OSError, UnicodeError, JSON 오류와 경계 예외를 잡아 _render_boundary_error로 보낸다. 명령마다 기본 경계(TAXONOMY/FILESYSTEM)를 인자로 정한다.
# 4 auth 명령
#   설명: 브라우저 OAuth 로그인으로 token.json을 만들거나 갱신한다. 수동 실행 전용이다.
#   관련: backlog/decisions/decision-2
# 5 시계 주입 지점
#   설명: 현재 시각을 돌려주는 함수를 따로 둬서 테스트가 monkeypatch로 날짜를 고정한다. 스냅샷 파일 이름이 이 날짜로 정해진다.
#   관련: src/doctree/drive_sync/snapshot_diff_tracker.py
# 6 스냅샷 선택 규칙
#   설명: --snapshot이 있으면 그것을, 없으면 최신 스냅샷을 쓴다. required=False(audit)일 때만 스냅샷이 없어도 빈 목록으로 진행한다.
# 7 classify 명령
#   설명: 오프라인 명령이다. Drive 인증·조회 없이 저장된 스냅샷과 분류표만 읽는다. --strict면 미분류가 있을 때 종료 코드 1이다.
#   관련: src/doctree/content_taxonomy/category_classifier.py
# 8 update 명령의 단계 순서
#   설명: 조회 -> 분류 -> 점검 -> VT 감사 -> 스냅샷 저장 순서다. 스냅샷 저장이 맨 마지막이라 앞 단계가 실패하면 기존 스냅샷이 보존된다(preserve_snapshot=True).
#   관련: src/doctree/drive_sync/snapshot_diff_tracker.py
# 9 빈 스냅샷 방지
#   설명: 조회 결과가 0건이면 오류로 중단한다. 폴더 ID나 권한 문제로 빈 목록을 받았을 때 직전 스냅샷을 빈 값으로 덮어 변경 이력을 잃는 사고를 막는다.
#   관련: KBI-6#B2
# 10 strict에서의 위협 처리
#   설명: --strict일 때만 VirusTotal 위협 감지가 저장을 중단시킨다. VT API 키가 없으면 원격 조회 없이 캐시에 있는 판정만 쓴다.
#   관련: src/doctree/pdf_threat_audit/threat_intel_client.py
# 11 audit 명령
#   설명: 스냅샷의 SHA-256 평판 조회와 로컬 contents/*.pdf 바이트 검사를 함께 한다. --strict면 위협 또는 손상 PDF가 하나라도 있을 때 종료 코드 1이다.
#   관련: src/doctree/pdf_threat_audit/pdf_byte_inspector.py
# 12 layout 명령
#   설명: 레이아웃 프로필을 get/set/add/remove로 조회·수정한다. 수정은 검증 후 원자적으로 저장된다.
#   관련: src/doctree/runtime_env/layout_profile_store.py
# 13 sync 명령
#   설명: 최신 스냅샷의 SHA-256과 로컬 */contents/*.pdf를 3-Way로 비교해 보고서를 출력한다. 로컬 해시는 캐시로 가속한다.
#   관련: src/doctree/drive_sync/workspace_sync_engine.py
# 14 pull 명령
#   설명: 스냅샷에서 도서를 찾아 contents/로 내려받고 해시를 대조한다. 인증이 안 돼 있으면 DriveAuthError다.
#   관련: src/doctree/drive_sync/workspace_sync_engine.py
# 15 scaffold 명령(폐기 대상)
#   설명: 프로젝트를 레이아웃 프로필 구조로 생성·보정하거나 --check로 검증한다. decision-1에서 폐기된 PDF->Markdown 파이프라인에 속하며 제거될 수 있다.
#   관련: backlog/decisions/decision-1, src/doctree/runtime_env/project_scaffolder.py
# 16 parse 명령(폐기 대상)
#   설명: PDF를 페이지별 마크다운·PNG·DOT SVG로 파싱하고 원본과의 동일성을 검증한다. decision-1에서 폐기된 PDF->Markdown 파이프라인에 속하며 제거될 수 있다.
#   관련: backlog/decisions/decision-1, src/doctree/pdf_threat_audit/pdf_page_ingestor.py
# 17 practice 명령(폐기 대상)
#   설명: content_data를 조합해 practice 실습 코드를 만들거나 --check로 검증한다. decision-1에서 폐기된 PDF->Markdown 파이프라인에 속하며 제거될 수 있다.
#   관련: backlog/decisions/decision-1, src/doctree/content_taxonomy/practice_kata_builder.py
# 18 snippet 명령
#   설명: practice 코드의 snippet 표식을 추출·검증·내보낸다. practice 흐름에 딸린 기능이라 그 흐름이 제거되면 함께 정리 대상이 될 수 있다(decision-1, 확인 필요).
#   관련: src/doctree/content_taxonomy/snippet_registry.py
# 19 파이프라인 서브커맨드 등록
#   설명: sync/pull/scaffold/parse/practice 서브파서를 등록한다. 이 중 scaffold/parse/practice는 폐기된 파이프라인의 명령이다.
#   관련: backlog/decisions/decision-1
# 20 파서 조립
#   설명: 서브커맨드 그룹을 차례로 등록하고 help가 모든 하위 파서를 찾을 수 있도록 topic_parsers 표를 넘긴다.
# 21 진입점과 종료 코드
#   설명: pyproject의 console script `doctree`가 부르는 함수다. 각 핸들러의 정수 반환이 곧 종료 코드이며, Ctrl+C는 130이다.
#   관련: pyproject.toml
