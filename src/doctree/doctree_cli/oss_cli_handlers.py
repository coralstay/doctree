# ---
# title: oss_cli_handlers
# description: doctree oss (find·render·check·sync) 서브커맨드 파서 등록 및 일관된 cmd_oss_* 실행 핸들러
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] command_dispatcher의 복잡도와 기동 시간을 늘리지 않으면서 doctree oss 하위 명령(find·render·check·sync)을
#   일관된 cmd_oss_* 명명 디스패치, 실행 시점 --registry/WORKSPACE_DIR 지연 해석, @boundary_guarded 오류 경계,
#   NFC 슬러그 정규화, 부분 동기화 성공분 보존과 함께 제공한다 (lambda·비표준 __getattr__ seam 제거).
#   참고: 『오브젝트』 Ch.6(일관된 인터페이스 계약), 『리팩터링 2판』 Facade·함수 분해,
#   『Fundamentals of Software Architecture』 Ch.3(일관된 경계 정책),
#   POSIX.1-2024 XBD §4.13 경로 해석 (https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html),
#   CLIG.dev (https://clig.dev/#errors).
# [동작] register_oss_subparser가 --registry 기본값 None으로 4개 하위 파서를 cmd_oss_*에 직접 바인딩하고,
#   실행 시점 CliRuntimeContext에서 WORKSPACE_DIR/now_fn을 해석해 검색·렌더·점검·동기화를 수행한다.
# [확인] pytest tests/doctree_cli/test_oss_cli_handlers.py (find·render·check·sync, WORKSPACE_DIR 오버라이드, cmd_oss_* 디스패치).
# [한계] 네트워크 점검(check)·다운로드(sync --apply)는 외부 GitHub/kernel.org 연결 상태와 레이트 제한의 영향을 받는다.
"""doctree oss (find·render·check·sync) CLI 핸들러 및 서브파서 등록."""
from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    active_console,
    boundary_guarded,
    resolve_handler_context,
)
from doctree.runtime_env.boundary_errors import BoundaryKind
from doctree.runtime_env.workspace_settings import WORKSPACE_DIR, normalize_nfc

__all__ = [
    "cmd_oss_check",
    "cmd_oss_find",
    "cmd_oss_render",
    "cmd_oss_sync",
    "handle_oss_check",
    "handle_oss_find",
    "handle_oss_render",
    "handle_oss_sync",
    "register_oss_subparser",
]


def _resolve_registry_path(args: argparse.Namespace, runtime_context: CliRuntimeContext) -> Path:
    if getattr(args, "registry", None) is not None:
        return Path(args.registry).resolve()
    workspace_dir = runtime_context.resolve_path(None, "WORKSPACE_DIR", WORKSPACE_DIR)
    return (workspace_dir / "references" / "registry.yaml").resolve()


def _resolve_now_callable(
    args: argparse.Namespace,
    runtime_context: CliRuntimeContext,
    explicit_clock: Callable[[], datetime] | None,
) -> Callable[[], datetime]:
    if explicit_clock is not None:
        return explicit_clock
    attached = getattr(args, "oss_now_fn", None)
    if callable(attached):
        return attached
    return runtime_context.resolve_now


def _resolve_check_source_release(runtime_context: CliRuntimeContext) -> Any:
    release_checker_override = runtime_context.resolve("check_source_release", None)
    if release_checker_override is not None:
        return release_checker_override
    from doctree.reference_hub.release_manager import check_source_release

    return check_source_release


def _select_sources(
    sources: tuple[Any, ...],
    slugs: list[str] | None,
    *,
    default_track: str | None = None,
) -> list[Any]:
    if not slugs:
        if not default_track or default_track == "all":
            return list(sources)
        return [source for source in sources if source.ingestion_track == default_track]
    wanted = {normalize_nfc(slug).strip() for slug in slugs}
    selected = [source for source in sources if source.slug in wanted]
    missing = sorted(wanted - {source.slug for source in selected})
    if missing:
        raise ValueError(f"레지스트리에 없는 슬러그: {', '.join(missing)}")
    return selected


def _print_find_human(
    query: str,
    result: dict[str, list[dict[str, Any]]],
    runtime_context: CliRuntimeContext,
) -> None:
    out = active_console(runtime_context)
    out.print(
        f"🔎 '{query}' 검색 결과 — 소스 {len(result['sources'])}건 · "
        f"표준 {len(result['standards'])}건 · 서지/코퍼스 {len(result['items'])}건",
        markup=False,
    )
    for source in result["sources"]:
        version = source["installed_version"] or "미설치"
        tag = "BOOK" if source.get("ingestion_track") == "book_local" else "EXT"
        out.print(
            f"  [{tag}] {source['slug']} ({version} | latest={source['latest_version'] or '-'}) "
            f"-> {source['upstream_url']} | local={source['local_path']}",
            markup=False,
        )
        for doc in source["official_docs"]:
            out.print(f"        DOC: {doc['title']} -> {doc['url']}", markup=False)
    for standard in result["standards"]:
        out.print(f"  [STD] {standard['id']} | {standard['title']} -> {standard['url']}", markup=False)
    for item in result["items"]:
        out.print(
            f"  [{item['origin']}:{item['item_id']}] {item['title']} ({item['category_id']}) "
            f"| sources={','.join(item['sources']) or '-'} | stds={','.join(item['standards']) or '-'}",
            markup=False,
        )


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_oss_find(args: argparse.Namespace) -> int:
    """키워드로 공식문서·표준·외부 참조 소스·로컬 도서 부록·서지/코퍼스를 즉시 검색한다."""
    from doctree.reference_hub import load_doctree_catalog, load_registry, search_reference_hub

    runtime_context = resolve_handler_context(args)
    registry_path = _resolve_registry_path(args, runtime_context)
    registry = load_registry(registry_path)
    workspace_root = registry_path.parent.parent
    categories, items, _ = load_doctree_catalog(workspace_root, registry.pointers)
    store_root = registry.resolve_store_root(workspace_root, book_local=False)
    book_store_root = registry.resolve_store_root(workspace_root, book_local=True)
    selected_track = getattr(args, "track", "all")
    result = search_reference_hub(
        registry,
        categories,
        items,
        store_root,
        args.query,
        book_store_root=book_store_root,
        track=None if selected_track == "all" else selected_track,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _print_find_human(args.query, result, runtime_context)
    return 0


def _print_render_human(
    summary: dict[str, Any],
    *,
    check: bool,
    runtime_context: CliRuntimeContext,
) -> None:
    out = active_console(runtime_context)
    if check and summary["drifted_files"]:
        out.print(
            f"❌ 공개 인덱스 드리프트 감지 ({len(summary['drifted_files'])}건): "
            f"{', '.join(summary['drifted_files'])}",
            markup=False,
        )
        return
    if check:
        label = "✅ 공개 인덱스 드리프트 없음"
    elif summary["changed"]:
        label = "✅ 공개 인덱스 생성 완료"
    else:
        label = "✅ 공개 인덱스 최신 상태 유지 (변경 없음)"
    out.print(
        f"{label}: 서지·코퍼스 {summary['mapped_items']}/{summary['total_items']}건 "
        f"(Drive {summary['drive_items']} + 로컬 {summary['local_corpus_items']}) · "
        f"정준 분류 {summary['total_categories']}개 · 외부 참조 {summary['external_sources']}종 + "
        f"로컬 도서 부록 {summary['book_local_sources']}종 · 표준 {summary['total_standards']}종",
        markup=False,
    )
    out.print(f"   MD  : {summary['md_path']}", markup=False)
    out.print(f"   JSON: {summary['json_path']}", markup=False)


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_oss_render(
    args: argparse.Namespace,
    *,
    now_fn: Callable[[], datetime] | None = None,
) -> int:
    """doctree 라이브 포인터 기준으로 OFFICIAL_DOCS_AND_SOURCES.md 및 index.json을 재생성하거나 드리프트를 검사한다."""
    from doctree.reference_hub import write_reference_indexes

    runtime_context = resolve_handler_context(args)
    clock = _resolve_now_callable(args, runtime_context, now_fn)
    summary = write_reference_indexes(
        _resolve_registry_path(args, runtime_context),
        generated_at=clock().strftime("%Y-%m-%d %H:%M:%S %Z").strip(),
        check=args.check,
    )
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        _print_render_human(summary, check=args.check, runtime_context=runtime_context)
    has_issue = any((
        summary["unmapped_categories"],
        summary["unmapped_items"],
        summary["broken_symlinks"],
        summary["track_mismatches"],
    ))
    has_drift = bool(args.check and summary["drifted_files"])
    return int(has_drift or (args.strict and has_issue))


def _print_check_results(results: list[Any], runtime_context: CliRuntimeContext) -> None:
    out = active_console(runtime_context)
    for item in results:
        out.print(
            f"  [{item.status:<16}] {item.slug:<32} installed={item.installed_version or '-':<18} "
            f"latest={item.latest_version or '-'} ({item.release_url})",
            markup=False,
        )


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_oss_check(
    args: argparse.Namespace,
    *,
    now_fn: Callable[[], datetime] | None = None,
) -> int:
    """업스트림 최신 안정 릴리즈를 조회해 로컬 설치 버전과 비교한다 (기본 external_ref 전용)."""
    from doctree.reference_hub import load_registry, update_registry_versions, write_reference_indexes

    runtime_context = resolve_handler_context(args)
    clock = _resolve_now_callable(args, runtime_context, now_fn)
    release_checker = _resolve_check_source_release(runtime_context)
    registry_path = _resolve_registry_path(args, runtime_context)
    registry = load_registry(registry_path)
    workspace_root = registry_path.parent.parent
    selected_track = getattr(args, "track", "external_ref")
    targets = _select_sources(registry.sources, args.slug, default_track=selected_track)
    results = [
        release_checker(source, registry.store_root_for(workspace_root, source))
        for source in targets
    ]
    if args.write:
        checked_at = clock().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
        update_registry_versions(registry_path, results, checked_at=checked_at)
        write_reference_indexes(registry_path, generated_at=checked_at)
    if args.json:
        print(json.dumps([asdict(item) for item in results], ensure_ascii=False, indent=2))
    else:
        _print_check_results(results, runtime_context)
    return 1 if any(item.status == "ERROR" for item in results) else 0


def _sync_targets_from_checks(
    targets: list[Any],
    results: list[Any],
    *,
    only_outdated: bool,
) -> list[tuple[Any, Any]]:
    pairs = list(zip(targets, results, strict=True))
    if not only_outdated:
        return pairs
    return [(source, check_result) for source, check_result in pairs if check_result.status in {"UPDATE_AVAILABLE", "LINK_ONLY"}]


def _commit_synced_outcomes(
    registry_path: Path,
    checks: list[Any],
    outcomes: list[Any],
    clock: Callable[[], datetime],
) -> None:
    from doctree.reference_hub import update_registry_versions, write_reference_indexes

    synced_map = {item.slug: item.version for item in outcomes if item.action == "SYNCED" and item.version}
    if synced_map:
        checked_at = clock().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
        update_registry_versions(registry_path, checks, checked_at=checked_at, synced_versions=synced_map)
        write_reference_indexes(registry_path, generated_at=checked_at)


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_oss_sync(  # ---- 1
    args: argparse.Namespace,
    *,
    now_fn: Callable[[], datetime] | None = None,
) -> int:
    """외부 참조(external_ref) 최신 릴리즈 소스를 .opensource/<slug>/current로 동기화한다 (기본 dry-run)."""
    from doctree.reference_hub import load_registry, sync_source_release

    runtime_context = resolve_handler_context(args)
    clock = _resolve_now_callable(args, runtime_context, now_fn)
    release_checker = _resolve_check_source_release(runtime_context)
    registry_path = _resolve_registry_path(args, runtime_context)
    registry = load_registry(registry_path)
    workspace_root = registry_path.parent.parent
    targets = _select_sources(registry.sources, args.slug, default_track="external_ref")
    checks = [
        release_checker(source, registry.store_root_for(workspace_root, source))
        for source in targets
    ]
    selected = _sync_targets_from_checks(targets, checks, only_outdated=args.outdated)
    outcomes: list[Any] = []
    try:
        for source, check_result in selected:
            outcomes.append(
                sync_source_release(source, registry.store_root_for(workspace_root, source), check_result, apply=args.apply)
            )
    finally:
        if args.apply:
            _commit_synced_outcomes(registry_path, checks, outcomes, clock)
    if args.json:
        print(json.dumps([asdict(item) for item in outcomes], ensure_ascii=False, indent=2))
    else:
        out = active_console(runtime_context)
        for item in outcomes:
            out.print(f"  [{item.action:<7}] {item.slug:<30} -> {item.target_path} ({item.detail})", markup=False)
    return 1 if any(check_result.status == "ERROR" for check_result in checks) else 0


handle_oss_find = cmd_oss_find
handle_oss_render = cmd_oss_render
handle_oss_check = cmd_oss_check
handle_oss_sync = cmd_oss_sync


def _add_common_cli_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--registry", default=None, help="SSOT registry.yaml 경로 (기본: <WORKSPACE_DIR>/references/registry.yaml)")
    parser.add_argument("--json", action="store_true", help="에이전트·스크립트 파싱용 JSON 출력")


def register_oss_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    *,
    formatter_class: type[argparse.HelpFormatter],
    now_fn: Callable[[], datetime] | None = None,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """doctree oss (find·render·check·sync) 서브파서를 명명된 cmd_oss_* 핸들러로 등록하고 토픽 사전을 반환한다."""
    oss_parser = subparsers.add_parser(
        "oss",
        help="doctree SSOT 포인터 연계 공식문서·국제/국가 표준·업스트림 최신 릴리즈 소스 조회 및 동기화",
        formatter_class=formatter_class,
    )
    oss_subparsers = oss_parser.add_subparsers(dest="oss_action", metavar="<action>", required=True)

    find_parser = oss_subparsers.add_parser("find", help="키워드로 공식문서·표준·외부 참조·로컬 도서 부록·서지/코퍼스 즉시 검색", formatter_class=formatter_class)
    find_parser.add_argument("query", help="검색 키워드 (예: postgres, rfc, java, KCS, law.tax)")
    find_parser.add_argument("--track", choices=("all", "external_ref", "book_local"), default="all", help="인제스천 트랙 필터")
    _add_common_cli_options(find_parser)
    find_parser.set_defaults(func=cmd_oss_find)

    render_parser = oss_subparsers.add_parser("render", help="공개 OFFICIAL_DOCS_AND_SOURCES.md 및 index.json 재생성 또는 드리프트 검사", formatter_class=formatter_class)
    _add_common_cli_options(render_parser)
    render_parser.add_argument("--check", action="store_true", help="디스크에 쓰지 않고 기존 공개 인덱스와의 드리프트만 검사 (불일치 시 종료 코드 1)")
    render_parser.add_argument("--strict", action="store_true", help="미매핑·깨진 심볼릭 링크·2트랙 경로 오염 발견 시 종료 코드 1")
    render_parser.set_defaults(func=cmd_oss_render, oss_now_fn=now_fn)

    check_parser = oss_subparsers.add_parser("check", help="업스트림 최신 안정 릴리즈와 로컬 설치 버전 비교 (기본 external_ref 전용)", formatter_class=formatter_class)
    check_parser.add_argument("--slug", action="append", default=None, help="점검할 특정 슬러그 (반복 지정 가능, 생략 시 트랙 전체)")
    check_parser.add_argument("--track", choices=("external_ref", "book_local", "all"), default="external_ref", help="점검 대상 인제스천 트랙")
    check_parser.add_argument("--write", action="store_true", help="조회된 최신 릴리즈 정보를 registry.yaml과 공개 인덱스에 반영")
    _add_common_cli_options(check_parser)
    check_parser.set_defaults(func=cmd_oss_check, oss_now_fn=now_fn)

    sync_parser = oss_subparsers.add_parser("sync", help="최신 릴리즈 소스를 .opensource/<slug>/current로 동기화 (기본 dry-run)", formatter_class=formatter_class)
    sync_parser.add_argument("--slug", action="append", default=None, help="동기화할 슬러그 (반복 지정 가능)")
    sync_parser.add_argument("--outdated", action="store_true", help="업데이트가 필요하거나 미설치된 항목만 선별")
    sync_parser.add_argument("--apply", action="store_true", help="실제 다운로드·SHA-256 검증·전개 및 current 교체 실행")
    _add_common_cli_options(sync_parser)
    sync_parser.set_defaults(func=cmd_oss_sync, oss_now_fn=now_fn)

    return {
        ("oss",): oss_parser,
        ("oss", "find"): find_parser,
        ("oss", "render"): render_parser,
        ("oss", "check"): check_parser,
        ("oss", "sync"): sync_parser,
    }


# ======== 노트 ========
# 1 부분 동기화 결과 커밋 및 ERROR 종료 코드
#   설명: 다중 슬러그 동기화 중 중간 항목이 예외를 내더라도 try/finally에서 이미 SYNCED 완료된 항목을 registry.yaml과 공개 인덱스에 반영해 디스크·SSOT 불일치를 방지한다.
#   관련: src/doctree/reference_hub/release_manager.py (update_registry_versions), 『데이터 중심 어플리케이션 설계』 Ch.7
#   개념: 부분 성공 보존(Partial Commit)
