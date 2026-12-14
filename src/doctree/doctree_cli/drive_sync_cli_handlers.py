# ---
# title: drive_sync_cli_handlers
# description: doctree 로컬 워크스페이스 동기화·도서 배치·평탄화(sync·pull·organize) CLI 핸들러 및 파서 등록
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 740줄 drive_cli_handlers.py에서 Step 1 로컬 동기화·배치·정리(sync·pull·organize) 책임을
#   독립 모듈로 분리해 실결합(TRUE Ce <= 12)과 높은 모듈 응집도를 달성하고, CliRuntimeContext 단방향 주입을
#   일관되게 적용한다.
#   참고: 『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-06),
#   『Fundamentals of Software Architecture』 Ch.3(Ce/Ca/I) / 『클린 소프트웨어』, 『리팩터링 2판』 Extract Module,
#   『Code Complete 2』 Ch.7(§7.4 루틴 <=65줄), CLIG.dev (https://clig.dev/).
# [동작] 입력: argparse.Namespace → 처리: sync(3-Way 해시 비교·코퍼스 동기화), pull(단일/미배치 일괄 배치),
#   organize(1단계 NFC 평탄화) 실행 → 출력: stdout 리포트, stderr 경계 오류, 종료 코드(0/1).
# [확인] pytest tests/doctree_cli/test_drive_sync_cli_handlers.py (sync/pull/organize 인자 검증·배치 실행).
# [한계] 실제 Drive PDF 다운로드(pull, pull --missing --apply)는 인증된 Drive 서비스가 필요하다.
"""doctree 로컬 워크스페이스 동기화·배치·정리 CLI 핸들러: sync, pull, organize."""
from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    DoctreeHelpFormatter,
    active_console,
    boundary_guarded,
    build_drive,
    resolve_cache_file,
    resolve_handler_context,
    resolve_snapshot_records,
)
from doctree.runtime_env.boundary_errors import (
    AUTH_MISSING_MESSAGE,
    BoundaryKind,
    ClassificationError,
    DriveAuthError,
)
from doctree.runtime_env.workspace_settings import (
    CATEGORY_TREE_FILE,
    CONTENT_CATEGORY_MAP_FILE,
    LOCAL_CONTENTS_CACHE_FILE,
    LOCAL_CORPUS_MAP_FILE,
    SNAPSHOTS_DIR,
    WORKSPACE_DIR,
    normalize_nfc,
)

__all__ = [
    "cmd_organize",
    "cmd_pull",
    "cmd_sync",
    "register_drive_sync_subparsers",
]


def _build_active_drive(runtime_context: CliRuntimeContext) -> Any:
    factory = runtime_context.resolve("build_drive", build_drive)
    if factory is build_drive:
        return build_drive(runtime_context=runtime_context)
    return factory()


def _sync_local_corpus_phase(
    args: argparse.Namespace,
    workspace_dir: Path,
    matched_groups: Sequence[Any],
    runtime_context: CliRuntimeContext,
) -> None:
    from doctree.drive_sync.local_corpus_auditor import discover_and_sync_local_corpus_map
    from doctree.drive_sync.workspace_tree_auditor import ALL_HANDCRAFTED_TRACKS

    matched_dirs = frozenset(  # ---- 1
        f"{parts[0]}/{normalize_nfc(parts[2])}"
        for group in matched_groups
        for entry in group.local_entries
        if len(parts := Path(entry.relative_path).parts) >= 3 and parts[1] == "contents"
    )
    corpus_map_path = runtime_context.resolve_path(
        getattr(args, "local_corpus_map", None),
        "LOCAL_CORPUS_MAP_FILE",
        LOCAL_CORPUS_MAP_FILE,
    )
    synced = discover_and_sync_local_corpus_map(
        workspace_dir,
        matched_dirs,
        ALL_HANDCRAFTED_TRACKS,
        corpus_map_path,
    )
    active_console(runtime_context).print(
        f"🗂️ 로컬 코퍼스·오픈소스 매핑 동기화 완료: {len(synced)}건 ➔ {corpus_map_path}",
        markup=False,
        soft_wrap=True,
    )


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_sync(args: argparse.Namespace) -> int:
    """Step 1: 드라이브 스냅샷(SHA-256)과 로컬 워크스페이스 contents/(SHA-256)의 3-Way 정합성을 판별한다."""
    from doctree.drive_sync.workspace_sync_engine import (
        compare_drive_and_local,
        format_sync_report,
        scan_workspace_contents,
    )

    runtime_context = resolve_handler_context(args)
    snapshots_dir = runtime_context.resolve_path(args.snapshots_dir, "SNAPSHOTS_DIR", SNAPSHOTS_DIR)
    workspace_dir = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    cache_file = resolve_cache_file(args, snapshots_dir, runtime_context=runtime_context)
    records = resolve_snapshot_records(args.snapshot, snapshots_dir)
    local_entries, cache_hits, recomputed = scan_workspace_contents(workspace_dir, cache_path=cache_file)
    comparison = compare_drive_and_local(
        records,
        local_entries,
        cache_hits=cache_hits,
        recomputed=recomputed,
    )
    report = format_sync_report(comparison, len(records), len(local_entries))
    active_console(runtime_context).print(report, markup=False, highlight=False, soft_wrap=True, end="")
    if getattr(args, "sync_corpus", False):
        _sync_local_corpus_phase(args, workspace_dir, comparison.matched, runtime_context)
    return 0


def _validate_pull_mode_args(args: argparse.Namespace) -> None:  # ---- 2
    if args.missing:
        if args.query or args.project:
            raise ClassificationError("--missing 모드에서는 개별 query/project 인자를 함께 지정할 수 없습니다.")
        return
    if args.apply or args.track:
        raise ClassificationError("--apply 및 --track 옵션은 --missing 모드에서만 사용할 수 있습니다.")
    if not args.query or not args.project:
        raise ClassificationError("내려받을 도서 검색어(query)와 대상 프로젝트(project)를 모두 지정하거나 --missing을 사용하세요.")


def _load_pull_assignments(args: argparse.Namespace, runtime_context: CliRuntimeContext) -> dict[str, str]:
    from doctree.content_taxonomy.category_classifier import load_catalog

    category_tree = runtime_context.resolve_path(args.category_tree, "CATEGORY_TREE_FILE", CATEGORY_TREE_FILE)
    content_map = runtime_context.resolve_path(args.content_map, "CONTENT_CATEGORY_MAP_FILE", CONTENT_CATEGORY_MAP_FILE)
    catalog = load_catalog(category_tree, content_map)
    return {assignment.file_id: assignment.category_id for assignment in catalog.assignments}


def _print_missing_pull_progress(
    position: int,
    total: int,
    item: Any,
    runtime_context: CliRuntimeContext,
) -> None:
    mib = item.size_bytes / (1024**2)
    active_console(runtime_context).print(
        f"  ⬇️ [{position}/{total}] {item.name} ({mib:.1f} MiB) ➔ {item.dest_rel_path}",
        markup=False,
        soft_wrap=True,
    )


def _run_missing_pull(
    args: argparse.Namespace,
    records: Sequence[Any],
    workspace_dir: Path,
    cache_file: Path,
    runtime_context: CliRuntimeContext,
) -> int:
    from doctree.drive_sync.workspace_tree_auditor import (
        MissingPullOptions,
        execute_missing_pulls,
        format_missing_pull_plan,
        plan_missing_pulls,
    )

    assignments = _load_pull_assignments(args, runtime_context)
    progress_callback = (
        (lambda position, total, item: _print_missing_pull_progress(position, total, item, runtime_context))
        if args.apply
        else None
    )
    missing_options = MissingPullOptions(
        workspace_dir=workspace_dir,
        cache_path=cache_file,
        track_filter=args.track,
        on_progress=progress_callback,
    )
    plan = plan_missing_pulls(records, assignments, options=missing_options)
    if args.apply and plan.items:
        drive = _build_active_drive(runtime_context)
        if not drive.service:
            raise DriveAuthError(AUTH_MISSING_MESSAGE)
        execute_missing_pulls(drive, records, plan, options=missing_options)
    active_console(runtime_context).print(
        format_missing_pull_plan(plan, applied=args.apply),
        markup=False,
        highlight=False,
        soft_wrap=True,
        end="",
    )
    return 0


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_pull(args: argparse.Namespace) -> int:
    """Step 1: 드라이브 스냅샷에서 단일 도서 또는 미배치 도서 전체(--missing)를 담당 트랙 contents/로 내려받는다."""
    from doctree.drive_sync.workspace_sync_engine import PullOptions, pull_drive_pdf_to_project

    _validate_pull_mode_args(args)
    runtime_context = resolve_handler_context(args)
    snapshots_dir = runtime_context.resolve_path(args.snapshots_dir, "SNAPSHOTS_DIR", SNAPSHOTS_DIR)
    workspace_dir = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    cache_file = resolve_cache_file(args, snapshots_dir, runtime_context=runtime_context)
    records = resolve_snapshot_records(args.snapshot, snapshots_dir)
    if args.missing:
        return _run_missing_pull(args, records, workspace_dir, cache_file, runtime_context)
    drive = _build_active_drive(runtime_context)
    if not drive.service:
        raise DriveAuthError(AUTH_MISSING_MESSAGE)
    record, dest_path = pull_drive_pdf_to_project(
        drive,
        records,
        args.query,
        args.project,
        workspace_dir=workspace_dir,
        options=PullOptions(
            subdir=args.subdir,
            output_name=args.output_name,
            cache_path=cache_file,
        ),
    )
    sha_preview = str(record.get("sha256") or "")[:16]
    active_console(runtime_context).print(
        f"📥 도서 가져오기 완료: {record['name']} ➔ {dest_path} (sha256={sha_preview}...)",
        markup=False,
        soft_wrap=True,
    )
    return 0


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_organize(args: argparse.Namespace) -> int:  # ---- 3
    """contents/ 내 PDF를 contents/<도서명>/<도서명>.pdf 1단계 평탄 구조로 정리한다."""
    from doctree.drive_sync.contents_organizer import (
        apply_contents_relocation,
        format_relocation_plan,
        plan_contents_relocation,
    )

    runtime_context = resolve_handler_context(args)
    workspace_dir = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    if args.apply:
        cache_file = runtime_context.resolve_path(args.cache_file, "LOCAL_CONTENTS_CACHE_FILE", LOCAL_CONTENTS_CACHE_FILE)
        plan = apply_contents_relocation(
            args.project,
            workspace_dir=workspace_dir,
            cache_path=cache_file,
            flatten_nested=args.flatten,
        )
    else:
        plan = plan_contents_relocation(
            args.project,
            workspace_dir=workspace_dir,
            flatten_nested=args.flatten,
        )
    report = format_relocation_plan(plan, applied=args.apply)
    active_console(runtime_context).print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _register_sync_and_organize_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    sync_parser = subparsers.add_parser(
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
    sync_parser.add_argument("--snapshot", type=Path, default=None, help="비교할 드라이브 스냅샷 JSON 경로 (생략 시 최신 스냅샷)")
    sync_parser.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 디렉터리")
    sync_parser.add_argument("--workspace-dir", type=Path, default=None, help="로컬 프로젝트들을 탐색할 워크스페이스 루트")
    sync_parser.add_argument("--cache-file", type=Path, default=None, help="로컬 contents/ 해시 캐시 파일 경로")
    sync_parser.add_argument("--sync-corpus", action="store_true", help="비-드라이브 로컬 코퍼스(contents/) 및 .opensource/ 매핑 동기화")
    sync_parser.add_argument("--local-corpus-map", dest="local_corpus_map", type=Path, default=None, help="동기화할 local_corpus_map.yaml 저장 경로")
    sync_parser.set_defaults(func=cmd_sync)

    organize_parser = subparsers.add_parser(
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
    organize_parser.add_argument("project", help="정리할 프로젝트명 또는 경로 (예: handcrafted-cpp)")
    organize_parser.add_argument("--flatten", action="store_true", help="중첩 하위 폴더의 PDF와 NFD 폴더·파일명까지 1단계 NFC 평탄 구조로 정리")
    organize_parser.add_argument("--apply", action="store_true", help="미리보기 대신 실제로 파일 이동 및 캐시 갱신 실행")
    organize_parser.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    organize_parser.add_argument("--cache-file", type=Path, default=None, help="로컬 contents/ 해시 캐시 파일 경로")
    organize_parser.set_defaults(func=cmd_organize)
    return {("sync",): sync_parser, ("organize",): organize_parser}


def _register_pull_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    pull_parser = subparsers.add_parser(
        "pull",
        help="드라이브의 단일 도서 또는 미배치 도서 전체(--missing)를 로컬 트랙 contents/로 내려받기",
        description=(
            "[Step 1] 드라이브 스냅샷에서 단일 도서(<query> <project>)를 내려받거나,\n"
            "--missing [--apply] 지정 시 81개 세부분야-17개 트랙 매핑표를 따라 미배치 도서 전체를\n"
            "<트랙>/contents/<도서명>/<도서명>.pdf 정준 경로로 배정·다운로드하고 SHA-256 무결성을 검증합니다."
        ),
        epilog=(
            "사용 예시:\n"
            '  doctree pull "친절한 SQL 튜닝" databases\n'
            "  doctree pull --missing                               # 미배치 도서 전체의 트랙별 배정 미리보기(Dry-run)\n"
            "  doctree pull --missing --track databases --apply     # 특정 트랙 미배치 도서만 다운로드\n"
            "  doctree pull --missing --apply                       # 미배치 도서 전체 일괄 다운로드 및 해시 검증"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    pull_parser.add_argument("query", nargs="?", default=None, help="내려받을 도서의 Drive 파일 ID, SHA-256 해시 또는 도서명 키워드")
    pull_parser.add_argument("project", nargs="?", default=None, help="배치할 로컬 프로젝트 (contents/<도서 파일명>/ 자동 생성)")
    pull_parser.add_argument("--missing", action="store_true", help="로컬에 없는 드라이브 도서 전체를 분류 트리 매핑 트랙으로 배정(기본: Dry-run)")
    pull_parser.add_argument("--apply", action="store_true", help="--missing 모드에서 실제 다운로드 및 해시 캐시 갱신 실행")
    pull_parser.add_argument("--track", default=None, help="--missing 모드에서 특정 트랙(예: databases)만 필터링")
    pull_parser.add_argument("--subdir", default=None, help="contents/ 아래 배치할 하위 디렉터리 경로 (단일 pull 전용)")
    pull_parser.add_argument("--output-name", default=None, help="저장할 파일명 (단일 pull 전용)")
    pull_parser.add_argument("--snapshot", type=Path, default=None, help="참조할 스냅샷 JSON 경로 (생략 시 최신 스냅샷)")
    pull_parser.add_argument("--snapshots-dir", type=Path, default=None, help="스냅샷 디렉터리")
    pull_parser.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    pull_parser.add_argument("--cache-file", type=Path, default=None, help="로컬 해시 캐시 파일 경로")
    pull_parser.add_argument("--category-tree", dest="category_tree", type=Path, default=None, help="고정 분류 트리 YAML")
    pull_parser.add_argument("--content-map", dest="content_map", type=Path, default=None, help="Drive 파일 ID별 분류 배정 YAML")
    pull_parser.set_defaults(func=cmd_pull)
    return pull_parser


def register_drive_sync_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """sync·pull·organize 서브파서를 등록하고 토픽 사전을 반환한다."""
    return {
        **_register_sync_and_organize_subparsers(subparsers),
        ("pull",): _register_pull_subparser(subparsers),
    }


# ======== 노트 ========
# 1 3-파트 NFC 로컬 코퍼스 경로 추출
#   설명: `<track>/contents/<book_dir>/...` 3세그먼트 이상 경로만 선별해 도서 폴더명을 NFC 정규화함으로써 macOS NFD 충돌 없이 Drive 일치 디렉터리를 제외한다.
#   관련: src/doctree/drive_sync/local_corpus_auditor.py, Unicode UAX #15 (https://unicode.org/reports/tr15/)
# 2 pull 단일/일괄 모드 상호 배타 플래그 계약
#   설명: --missing 일괄 모드와 개별 <query> <project> 인자, 그리고 --apply/--track의 모드 경계를 실행 전 Fail-Fast로 검증한다.
#   관련: 『굳코드 배드코드』 Ch.3(정직한 계약), CLIG.dev (https://clig.dev/)
# 3 organize 기본 Dry-run 안전 계약
#   설명: --apply 미지정 시 파일 이동과 캐시 갱신을 수행하지 않고 미리보기 계획만 출력해 파괴적 파일 재배치 사고를 예방한다.
#   관련: src/doctree/drive_sync/contents_organizer.py, CLIG.dev (https://clig.dev/)
