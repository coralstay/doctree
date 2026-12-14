# ---
# title: audit_cli_handlers
# description: doctree 분류(classify) 및 보안·트랙·분류 그래프 감사(audit) CLI 핸들러 및 파서 등록
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 740줄 drive_cli_handlers.py에서 오프라인 분류(classify)와 다단계 감사(audit) 책임을 응집도 높은
#   전용 모듈로 분리해 실결합(TRUE Ce <= 12)과 cmd_audit 순환 복잡도(CC <= 12)를 낮추고, classify 기본 경로를
#   실행 시점 CliRuntimeContext로 지연 해석하며 수평 CLI 핸들러 결합을 제거한다.
#   참고: 『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-03·FF-06),
#   『Fundamentals of Software Architecture』 Ch.3(Ce/Ca/I) / 『클린 소프트웨어』,
#   『만들면서 배우는 클린아키텍처』 계층 분리,
#   『리팩터링 2판』 Extract Module·Move Function, 『오브젝트』 Ch.6(일관된 인터페이스 계약).
# [동작] 입력: argparse.Namespace → 처리: classify(분류표 대조) 또는 audit(자가진단·고속 트리·보안·트랙 단계 실행)
#   → 출력: stdout 리포트, stderr 경계 오류, 종료 코드(0/1).
# [확인] pytest tests/doctree_cli/test_audit_cli_handlers.py (classify 동적 기본값·audit Pairwise·--tree --fast --track).
# [한계] VirusTotal 실시간 조회는 VIRUSTOTAL_API_KEY 및 외부 네트워크가 필요하며 미설정 시 캐시만 활용한다.
"""doctree 오프라인 분류 및 보안·트랙·트리 감사 CLI 핸들러: classify, audit."""
from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    DoctreeHelpFormatter,
    active_console,
    active_error_console,
    boundary_guarded,
    read_secret_key_file,
    resolve_cache_file,
    resolve_handler_context,
    resolve_snapshot_records,
)
from doctree.runtime_env.boundary_errors import BoundaryKind
from doctree.runtime_env.workspace_settings import (
    CATEGORY_TREE_FILE,
    CONTENT_CATEGORY_MAP_FILE,
    LOCAL_CORPUS_MAP_FILE,
    SNAPSHOTS_DIR,
    VIRUSTOTAL_API_KEY,
    VT_CACHE_FILE,
    WORKSPACE_DIR,
)

__all__ = [
    "cmd_audit",
    "cmd_classify",
    "register_audit_subparsers",
]


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_classify(args: argparse.Namespace) -> int:  # ---- 1
    """고정 분류표로 로컬 스냅샷을 검토하여 터미널에 출력한다. Drive 인증·조회는 수행하지 않는다."""
    from doctree.content_taxonomy.category_classifier import classify_records, load_catalog
    from doctree.doctree_cli.terminal_tree_renderer import format_classification_summary

    runtime_context = resolve_handler_context(args)
    category_tree_path = runtime_context.resolve_path(args.category_tree, "CATEGORY_TREE_FILE", CATEGORY_TREE_FILE)
    content_map_path = runtime_context.resolve_path(
        args.content_map,
        "CONTENT_CATEGORY_MAP_FILE",
        CONTENT_CATEGORY_MAP_FILE,
    )
    snapshots_dir = runtime_context.resolve_path(None, "SNAPSHOTS_DIR", SNAPSHOTS_DIR)
    catalog = load_catalog(category_tree_path, content_map_path)
    records = resolve_snapshot_records(args.snapshot, snapshots_dir)
    result = classify_records(records, catalog, strict=args.strict)
    summary = format_classification_summary(result)
    active_console(runtime_context).print(summary, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _run_track_audit(paths: Sequence[Path], runtime_context: CliRuntimeContext) -> bool:
    from doctree.pipeline.verify_rules import validate_project_ir_dirs
    from doctree.runtime_env.project_scaffolder import verify_project_scaffold
    from doctree.runtime_env.track_manifest import load_track_manifest

    has_track_failure = False
    seen_dirs: set[Path] = set()
    out = active_console(runtime_context)
    for raw_path in paths:
        candidate = raw_path if raw_path.is_dir() else raw_path.parent
        project_dir = candidate.parent if candidate.name == "contents" else candidate
        if project_dir in seen_dirs:
            continue
        seen_dirs.add(project_dir)
        track = load_track_manifest(project_dir)
        if track is None:
            continue
        ok_scaffold, missing_scaffold = verify_project_scaffold("handcrafted", project_dir, check_scripts=True)
        _, total_items, ir_errors = validate_project_ir_dirs(project_dir, None, None)
        if not ok_scaffold or ir_errors:
            has_track_failure = True
            out.print(
                f"❌ 트랙 점검 실패 ({track.track}): 스캐폴드 누락 {len(missing_scaffold)}건 · IR 오류 {len(ir_errors)}건",
                style="red",
                markup=False,
                soft_wrap=True,
            )
        else:
            out.print(
                f"✅ 트랙 무결성 통과 ({track.track}, lang={track.target_lang}, IR 항목 {total_items}개)",
                markup=False,
                soft_wrap=True,
            )
    return has_track_failure


def _load_tree_catalog_maps(
    args: argparse.Namespace,
    runtime_context: CliRuntimeContext,
) -> tuple[tuple[str, ...], dict[str, str]]:
    from doctree.content_taxonomy.category_classifier import load_catalog

    category_tree = runtime_context.resolve_path(args.category_tree, "CATEGORY_TREE_FILE", CATEGORY_TREE_FILE)
    content_map = runtime_context.resolve_path(args.content_map, "CONTENT_CATEGORY_MAP_FILE", CONTENT_CATEGORY_MAP_FILE)
    catalog = load_catalog(category_tree, content_map)
    subcategory_ids = tuple(subcategory.id for category in catalog.categories for subcategory in category.subcategories)
    assignments = {assignment.file_id: assignment.category_id for assignment in catalog.assignments}
    return subcategory_ids, assignments


def _run_self_check_audit(runtime_context: CliRuntimeContext) -> int:
    from doctree.drive_sync.workspace_tree_auditor import format_self_check_report, run_tree_auditor_self_check

    self_check_runner = runtime_context.resolve("run_tree_auditor_self_check", run_tree_auditor_self_check)
    passed, results = self_check_runner()
    active_console(runtime_context).print(
        format_self_check_report(passed, results),
        markup=False,
        highlight=False,
        soft_wrap=True,
        end="",
    )
    return 0 if passed else 1


def _resolve_local_corpus_map_for_audit(
    args: argparse.Namespace,
    runtime_context: CliRuntimeContext,
) -> Path | None:
    explicit = getattr(args, "local_corpus_map", None)
    if explicit is not None:
        return Path(explicit)
    default_map = runtime_context.resolve_path(None, "LOCAL_CORPUS_MAP_FILE", LOCAL_CORPUS_MAP_FILE)
    if getattr(args, "workspace_dir", None) is None and default_map.is_file():
        return default_map
    return None


def _run_tree_audit_phase(
    args: argparse.Namespace,
    records: Sequence[Any],
    snapshots_dir: Path,
    runtime_context: CliRuntimeContext,
) -> bool:
    from doctree.drive_sync.workspace_tree_auditor import (
        TreeAuditInputs,
        audit_workspace_book_tree,
        format_toolcall_stamp,
        format_tree_audit_report,
    )

    workspace_dir = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    cache_file = resolve_cache_file(args, snapshots_dir, runtime_context=runtime_context)
    subcategory_ids, assignments = _load_tree_catalog_maps(args, runtime_context)
    corpus_map = _resolve_local_corpus_map_for_audit(args, runtime_context)
    inputs = TreeAuditInputs(
        records=tuple(records),
        subcategory_ids=subcategory_ids,
        assignments_by_id=assignments,
        workspace_dir=workspace_dir,
        cache_path=cache_file,
        fast_mode=bool(getattr(args, "fast", False)),
        local_corpus_map_path=corpus_map,
    )
    tree_report = audit_workspace_book_tree(inputs)
    stamp = format_toolcall_stamp(tree_report, len(subcategory_ids))
    active_console(runtime_context).print(
        stamp + format_tree_audit_report(tree_report),
        markup=False,
        highlight=False,
        soft_wrap=True,
        end="",
    )
    return not tree_report.is_clean


def _resolve_audit_roots(args: argparse.Namespace, runtime_context: CliRuntimeContext) -> list[Path]:
    if args.paths:
        return list(args.paths)
    from doctree.drive_sync.workspace_sync_engine import discover_workspace_content_dirs

    workspace_root = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    discover_content_dirs = runtime_context.resolve("discover_workspace_content_dirs", discover_workspace_content_dirs)
    return discover_content_dirs(workspace_root)


def _resolve_vt_api_key(args: argparse.Namespace, runtime_context: CliRuntimeContext) -> str | None:
    key_file = getattr(args, "vt_api_key_file", None)
    if key_file is not None:
        return read_secret_key_file(Path(key_file))
    if args.vt_api_key is not None:
        if args.vt_api_key:
            active_error_console(runtime_context).print(
                "⚠️ [보안 경고] --vt-api-key CLI 인자는 ps/셸 히스토리에 노출됩니다. "
                "VIRUSTOTAL_API_KEY 환경변수 또는 --vt-api-key-file(0600)을 사용하세요.",
                style="yellow",
                markup=False,
                soft_wrap=True,
            )
        return args.vt_api_key
    return runtime_context.resolve("VIRUSTOTAL_API_KEY", VIRUSTOTAL_API_KEY) or None


def _report_vt_drive_findings(
    vt_flagged: Sequence[tuple[dict[str, Any], Any]],
    out: Any,
    err_out: Any,
) -> None:
    for record, verdict in vt_flagged:
        if verdict.is_flagged:
            out.print(
                f"[드라이브 VT 경고] {record.get('name')} (sha256={verdict.sha256}, "
                f"status={verdict.status}, malicious={verdict.malicious}, suspicious={verdict.suspicious})",
                style="red",
                markup=False,
                soft_wrap=True,
            )
        else:
            err_out.print(
                f"❌ [드라이브 VT 조회 오류] {record.get('name')} (sha256={verdict.sha256}, "
                f"detail={verdict.detail or 'lookup_failed'})",
                style="red",
                markup=False,
                soft_wrap=True,
            )


def _report_local_audit_findings(
    local_flagged: Sequence[Any],
    format_reasons: Any,
    out: Any,
    err_out: Any,
) -> None:
    for audit in local_flagged:
        reasons = format_reasons(audit)
        if audit.vt_verdict is not None and audit.vt_verdict.is_error:
            err_out.print(
                f"❌ [로컬 PDF VT 조회 오류] {audit.path} (sha256={audit.sha256[:16]}... · {'; '.join(reasons)})",
                style="red",
                markup=False,
                soft_wrap=True,
            )
        else:
            out.print(
                f"[로컬 PDF 주의] {audit.path} (sha256={audit.sha256[:16]}... · {'; '.join(reasons)})",
                style="yellow",
                markup=False,
                soft_wrap=True,
            )


def _run_security_audit_phase(
    args: argparse.Namespace,
    records: Sequence[Any],
    roots: Sequence[Path],
    runtime_context: CliRuntimeContext,
) -> bool:
    from doctree.doctree_cli.terminal_tree_renderer import format_local_audit_reasons
    from doctree.pdf_threat_audit.threat_intel_client import audit_drive_records, audit_local_pdfs

    api_key = _resolve_vt_api_key(args, runtime_context)
    cache_path = runtime_context.resolve_path(args.vt_cache, "VT_CACHE_FILE", VT_CACHE_FILE)
    vt_checked, vt_flagged = audit_drive_records(records, api_key=api_key, cache_path=cache_path)
    local_audits = audit_local_pdfs(roots, api_key=api_key, cache_path=cache_path)
    local_flagged = [audit for audit in local_audits if not audit.is_safe]
    vt_threats = [item for item in vt_flagged if item[1].is_flagged]
    vt_errors = [item for item in vt_flagged if not item[1].is_flagged]
    out = active_console(runtime_context)
    err_out = active_error_console(runtime_context)
    err_suffix = f", 오류 {len(vt_errors)}건" if vt_errors else ""
    out.print(
        f"🛡️ 보안 점검 요약: 드라이브 스냅샷 {len(records)}권(VT 조회 {vt_checked}건, 위협 {len(vt_threats)}건{err_suffix}) · "
        f"로컬 PDF {len(local_audits)}개(주의/위협 {len(local_flagged)}개)",
        markup=False,
        soft_wrap=True,
    )
    _report_vt_drive_findings(vt_flagged, out, err_out)
    _report_local_audit_findings(local_flagged, format_local_audit_reasons, out, err_out)
    return bool(vt_flagged or local_flagged)


def _run_fast_tree_audit_phases(
    args: argparse.Namespace,
    records: Sequence[Any],
    snapshots_dir: Path,
    roots: Sequence[Path],
    runtime_context: CliRuntimeContext,
) -> bool:
    tree_failed = _run_tree_audit_phase(args, records, snapshots_dir, runtime_context)
    track_failed = _run_track_audit(roots, runtime_context) if args.track else False
    return any((tree_failed, track_failed))


def _run_full_audit_phases(
    args: argparse.Namespace,
    records: Sequence[Any],
    snapshots_dir: Path,
    roots: Sequence[Path],
    runtime_context: CliRuntimeContext,
) -> bool:
    security_failed = _run_security_audit_phase(args, records, roots, runtime_context)
    track_failed = _run_track_audit(roots, runtime_context) if args.track else False
    tree_failed = _run_tree_audit_phase(args, records, snapshots_dir, runtime_context) if args.tree else False
    return any((security_failed, track_failed, tree_failed))


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_audit(args: argparse.Namespace) -> int:  # ---- 2
    """드라이브 스냅샷(SHA-256), 로컬 contents/*.pdf 보안·무결성 및 category_tree.yaml 분류 그래프 정합성을 점검한다."""
    runtime_context = resolve_handler_context(args)
    if args.self_check:
        return _run_self_check_audit(runtime_context)
    snapshots_dir = runtime_context.resolve_path(args.snapshots_dir, "SNAPSHOTS_DIR", SNAPSHOTS_DIR)
    records = resolve_snapshot_records(args.snapshot, snapshots_dir, required=False)
    roots = _resolve_audit_roots(args, runtime_context)
    if args.tree and args.fast:
        has_failure = _run_fast_tree_audit_phases(args, records, snapshots_dir, roots, runtime_context)
    else:
        has_failure = _run_full_audit_phases(args, records, snapshots_dir, roots, runtime_context)
    return int(bool(args.strict and has_failure))


def _register_classify_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    classify_parser = subparsers.add_parser(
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
    classify_parser.add_argument("--snapshot", type=Path, default=None, help="records 배열을 가진 JSON 스냅샷 (생략 시 최신 스냅샷)")
    classify_parser.add_argument(
        "--category-tree",
        "--categories",
        dest="category_tree",
        type=Path,
        default=None,
        help="고정 분류 트리 YAML (기본: config/category_tree.yaml)",
    )
    classify_parser.add_argument(
        "--content-map",
        "--assignments",
        dest="content_map",
        type=Path,
        default=None,
        help="Drive 파일 ID별 분류 배정 매핑 YAML (기본: config/content_category_map.yaml)",
    )
    classify_parser.add_argument("--strict", action="store_true", help="미분류 콘텐츠가 있으면 실패 (종료 코드 1)")
    classify_parser.set_defaults(func=cmd_classify)
    return classify_parser


def _register_audit_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    audit_parser = subparsers.add_parser(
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
    audit_parser.add_argument("paths", nargs="*", type=Path, help="점검할 로컬 PDF 파일 또는 디렉터리 (생략 시 워크스페이스 전체 contents/)")
    audit_parser.add_argument("--snapshot", type=Path, default=None, help="점검할 스냅샷 JSON 경로 (생략 시 최신 스냅샷)")
    audit_parser.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 디렉터리")
    audit_parser.add_argument("--workspace-dir", type=Path, default=None, help="로컬 워크스페이스 루트 디렉터리")
    audit_parser.add_argument("--cache-file", type=Path, default=None, help="로컬 해시 캐시 파일 경로")
    audit_parser.add_argument("--category-tree", dest="category_tree", type=Path, default=None, help="고정 분류 트리 YAML")
    audit_parser.add_argument("--content-map", dest="content_map", type=Path, default=None, help="Drive 파일 ID별 분류 배정 YAML")
    audit_parser.add_argument("--local-corpus-map", dest="local_corpus_map", type=Path, default=None, help="로컬 코퍼스·오픈소스 분류 배정 YAML")
    audit_parser.add_argument(
        "--vt-api-key-file",
        type=Path,
        default=None,
        help="VirusTotal API 키 파일 경로 (권한 0600 필수, 권장: VIRUSTOTAL_API_KEY 환경변수)",
    )
    audit_parser.add_argument(
        "--vt-api-key",
        type=str,
        default=None,
        help="[DEPRECATED: ps 노출 위험] VirusTotal API 키 (대신 VIRUSTOTAL_API_KEY 또는 --vt-api-key-file 사용)",
    )
    audit_parser.add_argument("--vt-cache", type=Path, default=None, help="VirusTotal SHA-256 결과 캐시 파일 경로")
    audit_parser.add_argument("--strict", action="store_true", help="위협/손상/구조 위반 발견 시 종료 코드 1 반환")
    audit_parser.add_argument("--track", action="store_true", help="대상 경로의 .doctree-track.yaml 스캐폴드·IR 검증도 함께 수행")
    audit_parser.add_argument("--tree", action="store_true", help="category_tree.yaml 분류 그래프 및 1단계 평탄 구조 정합성 검사")
    audit_parser.add_argument("--fast", action="store_true", help="--tree 모드에서 해시 캐시 기반 고속(0.2초) 그래프 정합성 검사만 수행")
    audit_parser.add_argument("--self-check", action="store_true", help="격리 샌드박스에 정상 1종 + 8종 고의 결함(총 9종 시나리오)을 실행해 검증기 포착 능력 자가 증명")
    audit_parser.set_defaults(func=cmd_audit)
    return audit_parser


def register_audit_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """classify·audit 서브파서를 등록하고 토픽 사전을 반환한다."""
    return {
        ("classify",): _register_classify_subparser(subparsers),
        ("audit",): _register_audit_subparser(subparsers),
    }


# ======== 노트 ========
# 1 classify 지연 기본값 해석
#   설명: 파서 조립 시점에 CATEGORY_TREE_FILE/CONTENT_CATEGORY_MAP_FILE을 동결하지 않고 실행 시점 CliRuntimeContext에서 해석한다.
#   관련: src/doctree/doctree_cli/cli_runtime.py (CliRuntimeContext), 『만들면서 배우는 클린아키텍처』 DIP
# 2 단계 분해 및 --tree --fast --track 보장
#   설명: 고속 트리 모드와 전체 감사 모드를 전용 단계 실행기로 분리해 McCabe CC <= 12를 지키고 --track 무음 생략을 차단한다.
#   관련: 『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-03), src/doctree/drive_sync/workspace_tree_auditor.py
