# ---
# title: oss_cli_handlers
# description: doctree oss (find·render·check·sync) 서브커맨드 파서 등록 및 실행 핸들러
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] command_dispatcher.py의 복잡도를 늘리지 않으면서 doctree oss 하위 명령(find·render·check·sync)을
#   일관된 출력(사람용 표 + 에이전트용 --json)과 2단계 안전 실행(기본 dry-run -> --apply)으로 제공한다.
# [동작] register_oss_subparser가 argparse 하위 파서를 등록하고, 각 핸들러가 reference_hub 모듈을 호출해
#   검색 결과·인덱스 생성 결과·최신 릴리즈 점검·원자적 동기화 결과를 출력한다.
# [확인] tests/doctree_cli/test_oss_cli_handlers.py, 100% 분기 커버리지 통과.
# [한계] 네트워크 점검(check)·다운로드(sync --apply)는 외부 GitHub/kernel.org 연결 상태와 레이트 제한의 영향을 받는다.
from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from doctree.doctree_cli.terminal_tree_renderer import console
from doctree.reference_hub import (
    ReleaseCheckResult,
    SourceEntry,
    check_source_release,
    default_catalog_path,
    default_registry_path,
    load_registry,
    parse_verified_catalog,
    search_reference_hub,
    sync_source_release,
    update_registry_versions,
    write_reference_indexes,
)

__all__ = [
    "handle_oss_check",
    "handle_oss_find",
    "handle_oss_render",
    "handle_oss_sync",
    "register_oss_subparser",
]


def _select_sources(sources: tuple[SourceEntry, ...], slugs: list[str] | None) -> list[SourceEntry]:
    if not slugs:
        return list(sources)
    wanted = set(slugs)
    selected = [src for src in sources if src.slug in wanted]
    missing = sorted(wanted - {src.slug for src in selected})
    if missing:
        raise ValueError(f"레지스트리에 없는 슬러그: {', '.join(missing)}")
    return selected


def _print_find_human(query: str, result: dict[str, list[dict[str, Any]]]) -> None:
    console.print(
        f"🔎 '{query}' 검색 결과 — 소스 {len(result['sources'])}건 · "
        f"표준 {len(result['standards'])}건 · 도서 {len(result['books'])}건",
        markup=False,
    )
    for src in result["sources"]:
        ver = src["installed_version"] or "미설치"
        console.print(
            f"  [SRC] {src['slug']} ({ver} | latest={src['latest_version'] or '-'}) "
            f"-> {src['upstream_url']} | local={src['local_path']}",
            markup=False,
        )
        for doc in src["official_docs"]:
            console.print(f"        DOC: {doc['title']} -> {doc['url']}", markup=False)
    for std in result["standards"]:
        console.print(f"  [STD] {std['id']} | {std['title']} -> {std['url']}", markup=False)
    for book in result["books"]:
        console.print(
            f"  [BOOK #{book['number']}] {book['title']} ({book['category']}/{book['subcategory']}) "
            f"| sources={','.join(book['sources']) or '-'} | stds={','.join(book['standards']) or '-'}",
            markup=False,
        )


def handle_oss_find(args: argparse.Namespace) -> int:
    """키워드로 공식문서·표준·업스트림 소스·234권 도서를 즉시 검색한다."""
    reg_path = Path(args.registry)
    cat_path = Path(args.catalog)
    registry = load_registry(reg_path)
    books = parse_verified_catalog(cat_path)
    store_root = reg_path.parent.parent / registry.store_root
    result = search_reference_hub(registry, books, store_root, args.query)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _print_find_human(args.query, result)
    return 0


def handle_oss_render(args: argparse.Namespace, *, now_fn: Callable[[], datetime]) -> int:
    """OFFICIAL_DOCS_AND_SOURCES.md 및 index.json을 재생성하고 무결성을 검증한다."""
    summary = write_reference_indexes(
        Path(args.registry),
        Path(args.catalog),
        generated_at=now_fn().strftime("%Y-%m-%d %H:%M:%S %Z").strip(),
    )
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        console.print(
            f"✅ 공개 인덱스 생성 완료: 도서 {summary['mapped_books']}/{summary['total_books']}건 · "
            f"소스 {summary['total_sources']}종 · 표준 {summary['total_standards']}종",
            markup=False,
        )
        console.print(f"   MD  : {summary['md_path']}", markup=False)
        console.print(f"   JSON: {summary['json_path']}", markup=False)
    has_issue = bool(summary["unmapped_books"] or summary["broken_symlinks"])
    return 1 if (args.strict and has_issue) else 0


def _print_check_results(results: list[ReleaseCheckResult]) -> None:
    for res in results:
        console.print(
            f"  [{res.status:<16}] {res.slug:<32} installed={res.installed_version or '-':<18} "
            f"latest={res.latest_version or '-'} ({res.release_url})",
            markup=False,
        )


def handle_oss_check(args: argparse.Namespace, *, now_fn: Callable[[], datetime]) -> int:
    """업스트림 최신 안정 릴리즈를 조회해 로컬 설치 버전과 비교한다."""
    reg_path = Path(args.registry)
    registry = load_registry(reg_path)
    store_root = reg_path.parent.parent / registry.store_root
    targets = _select_sources(registry.sources, args.slug)
    results = [check_source_release(src, store_root) for src in targets]
    if args.write:
        checked_at = now_fn().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
        update_registry_versions(reg_path, results, checked_at=checked_at)
        write_reference_indexes(reg_path, Path(args.catalog), generated_at=checked_at)
    if args.json:
        print(json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2))
    else:
        _print_check_results(results)
    return 1 if any(r.status == "ERROR" for r in results) else 0


def _sync_targets_from_checks(
    targets: list[SourceEntry],
    results: list[ReleaseCheckResult],
    *,
    only_outdated: bool,
) -> list[tuple[SourceEntry, ReleaseCheckResult]]:
    pairs = list(zip(targets, results, strict=True))
    if not only_outdated:
        return pairs
    return [(s, r) for s, r in pairs if r.status in {"UPDATE_AVAILABLE", "LINK_ONLY"}]


def handle_oss_sync(args: argparse.Namespace, *, now_fn: Callable[[], datetime]) -> int:
    """최신 릴리즈 소스를 로컬 .opensource/<slug>/current로 동기화한다 (기본 dry-run)."""
    reg_path = Path(args.registry)
    registry = load_registry(reg_path)
    store_root = reg_path.parent.parent / registry.store_root
    targets = _select_sources(registry.sources, args.slug)
    checks = [check_source_release(src, store_root) for src in targets]
    selected = _sync_targets_from_checks(targets, checks, only_outdated=args.outdated)
    outcomes = [
        sync_source_release(src, store_root, chk, apply=args.apply)
        for src, chk in selected
    ]
    if args.apply and outcomes:
        checked_at = now_fn().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
        synced_map = {o.slug: o.version for o in outcomes if o.action == "SYNCED" and o.version}
        update_registry_versions(reg_path, checks, checked_at=checked_at, synced_versions=synced_map)
        write_reference_indexes(reg_path, Path(args.catalog), generated_at=checked_at)
    if args.json:
        print(json.dumps([asdict(o) for o in outcomes], ensure_ascii=False, indent=2))
    else:
        for out in outcomes:
            console.print(f"  [{out.action:<7}] {out.slug:<30} -> {out.target_path} ({out.detail})", markup=False)
    return 0


def _add_common_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--registry", default=str(default_registry_path()), help="SSOT registry.yaml 경로")
    parser.add_argument("--catalog", default=str(default_catalog_path()), help="234권 VERIFIED_LIBRARY_CATALOG.md 경로")
    parser.add_argument("--json", action="store_true", help="에이전트·스크립트 파싱용 JSON 출력")


def register_oss_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    *,
    formatter_class: type[argparse.HelpFormatter],
    now_fn: Callable[[], datetime],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """doctree oss (find·render·check·sync) 서브파서를 등록하고 토픽 사전을 반환한다."""
    p_oss = subparsers.add_parser(
        "oss",
        help="234권 도서 연계 공식문서·국제/국가 표준·업스트림 최신 릴리즈 소스 조회 및 동기화",
        formatter_class=formatter_class,
    )
    oss_sub = p_oss.add_subparsers(dest="oss_action", metavar="<action>", required=True)

    p_find = oss_sub.add_parser("find", help="키워드로 공식문서·표준·소스·도서 즉시 검색", formatter_class=formatter_class)
    p_find.add_argument("query", help="검색 키워드 (예: postgres, rfc, java, KCS, 014)")
    _add_common_paths(p_find)
    p_find.set_defaults(func=handle_oss_find)

    p_render = oss_sub.add_parser("render", help="공개 OFFICIAL_DOCS_AND_SOURCES.md 및 index.json 재생성", formatter_class=formatter_class)
    _add_common_paths(p_render)
    p_render.add_argument("--strict", action="store_true", help="미매핑 도서나 깨진 심볼릭 링크 발견 시 종료 코드 1")
    p_render.set_defaults(func=lambda a: handle_oss_render(a, now_fn=now_fn))

    p_check = oss_sub.add_parser("check", help="업스트림 최신 안정 릴리즈와 로컬 설치 버전 비교", formatter_class=formatter_class)
    p_check.add_argument("--slug", action="append", default=None, help="점검할 특정 슬러그 (반복 지정 가능, 생략 시 전체)")
    p_check.add_argument("--write", action="store_true", help="조회된 최신 릴리즈 정보를 registry.yaml과 공개 인덱스에 반영")
    _add_common_paths(p_check)
    p_check.set_defaults(func=lambda a: handle_oss_check(a, now_fn=now_fn))

    p_sync = oss_sub.add_parser("sync", help="최신 릴리즈 소스를 .opensource/<slug>/current로 동기화 (기본 dry-run)", formatter_class=formatter_class)
    p_sync.add_argument("--slug", action="append", default=None, help="동기화할 슬러그 (반복 지정 가능)")
    p_sync.add_argument("--outdated", action="store_true", help="업데이트가 필요하거나 미설치된 항목만 선별")
    p_sync.add_argument("--apply", action="store_true", help="실제 다운로드·SHA-256 검증·전개 및 current 교체 실행")
    _add_common_paths(p_sync)
    p_sync.set_defaults(func=lambda a: handle_oss_sync(a, now_fn=now_fn))

    return {
        ("oss",): p_oss,
        ("oss", "find"): p_find,
        ("oss", "render"): p_render,
        ("oss", "check"): p_check,
        ("oss", "sync"): p_sync,
    }
