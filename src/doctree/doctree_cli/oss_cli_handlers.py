# ---
# title: oss_cli_handlers
# description: doctree oss (find·render·check·sync) 서브커맨드 파서 등록 및 실행 핸들러
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-11'
# ---
# [왜] command_dispatcher.py의 복잡도를 늘리지 않으면서 doctree 라이브 SSOT 포인터 기반의
#   doctree oss 하위 명령(find·render·check·sync)을 사람용 표 + 에이전트용 --json으로 제공한다.
# [동작] register_oss_subparser가 argparse 하위 파서를 등록하고, 각 핸들러가 registry.yaml의
#   doctree_pointers를 따라 검색·멱등 인덱스 생성/드리프트 검증(--check)·최신 릴리즈 점검·원자적 동기화를 실행한다.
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
    default_registry_path,
    load_doctree_catalog,
    load_registry,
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


def _select_sources(
    sources: tuple[SourceEntry, ...],
    slugs: list[str] | None,
    *,
    default_track: str | None = None,
) -> list[SourceEntry]:
    if not slugs:
        if not default_track or default_track == "all":
            return list(sources)
        return [src for src in sources if src.ingestion_track == default_track]
    wanted = set(slugs)
    selected = [src for src in sources if src.slug in wanted]
    missing = sorted(wanted - {src.slug for src in selected})
    if missing:
        raise ValueError(f"레지스트리에 없는 슬러그: {', '.join(missing)}")
    return selected


def _print_find_human(query: str, result: dict[str, list[dict[str, Any]]]) -> None:
    console.print(
        f"🔎 '{query}' 검색 결과 — 소스 {len(result['sources'])}건 · "
        f"표준 {len(result['standards'])}건 · 서지/코퍼스 {len(result['items'])}건",
        markup=False,
    )
    for src in result["sources"]:
        ver = src["installed_version"] or "미설치"
        tag = "BOOK" if src.get("ingestion_track") == "book_local" else "EXT"
        console.print(
            f"  [{tag}] {src['slug']} ({ver} | latest={src['latest_version'] or '-'}) "
            f"-> {src['upstream_url']} | local={src['local_path']}",
            markup=False,
        )
        for doc in src["official_docs"]:
            console.print(f"        DOC: {doc['title']} -> {doc['url']}", markup=False)
    for std in result["standards"]:
        console.print(f"  [STD] {std['id']} | {std['title']} -> {std['url']}", markup=False)
    for item in result["items"]:
        console.print(
            f"  [{item['origin']}:{item['item_id']}] {item['title']} ({item['category_id']}) "
            f"| sources={','.join(item['sources']) or '-'} | stds={','.join(item['standards']) or '-'}",
            markup=False,
        )


def handle_oss_find(args: argparse.Namespace) -> int:
    """키워드로 공식문서·표준·외부 참조 소스·로컬 도서 부록·서지/코퍼스를 즉시 검색한다."""
    reg_path = Path(args.registry)
    registry = load_registry(reg_path)
    workspace_root = reg_path.parent.parent
    categories, items, _ = load_doctree_catalog(workspace_root, registry.pointers)
    store_root = workspace_root / registry.store_root
    book_store_root = workspace_root / registry.book_store_root
    track_opt = getattr(args, "track", "all")
    result = search_reference_hub(
        registry,
        categories,
        items,
        store_root,
        args.query,
        book_store_root=book_store_root,
        track=None if track_opt == "all" else track_opt,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _print_find_human(args.query, result)
    return 0


def _print_render_human(summary: dict[str, Any], *, check: bool) -> None:
    if check and summary["drifted_files"]:
        console.print(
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
    console.print(
        f"{label}: 서지·코퍼스 {summary['mapped_items']}/{summary['total_items']}건 "
        f"(Drive {summary['drive_items']} + 로컬 {summary['local_corpus_items']}) · "
        f"정준 분류 {summary['total_categories']}개 · 외부 참조 {summary['external_sources']}종 + "
        f"로컬 도서 부록 {summary['book_local_sources']}종 · 표준 {summary['total_standards']}종",
        markup=False,
    )
    console.print(f"   MD  : {summary['md_path']}", markup=False)
    console.print(f"   JSON: {summary['json_path']}", markup=False)


def handle_oss_render(args: argparse.Namespace, *, now_fn: Callable[[], datetime]) -> int:
    """doctree 라이브 포인터 기준으로 OFFICIAL_DOCS_AND_SOURCES.md 및 index.json을 재생성하거나 드리프트를 검사한다."""
    summary = write_reference_indexes(
        Path(args.registry),
        generated_at=now_fn().strftime("%Y-%m-%d %H:%M:%S %Z").strip(),
        check=args.check,
    )
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        _print_render_human(summary, check=args.check)
    has_issue = bool(
        summary["unmapped_categories"]
        or summary["unmapped_items"]
        or summary["broken_symlinks"]
        or summary["track_mismatches"]
    )
    has_drift = bool(args.check and summary["drifted_files"])
    return 1 if (has_drift or (args.strict and has_issue)) else 0


def _print_check_results(results: list[ReleaseCheckResult]) -> None:
    for res in results:
        console.print(
            f"  [{res.status:<16}] {res.slug:<32} installed={res.installed_version or '-':<18} "
            f"latest={res.latest_version or '-'} ({res.release_url})",
            markup=False,
        )


def handle_oss_check(args: argparse.Namespace, *, now_fn: Callable[[], datetime]) -> int:
    """업스트림 최신 안정 릴리즈를 조회해 로컬 설치 버전과 비교한다 (기본 external_ref 전용)."""
    reg_path = Path(args.registry)
    registry = load_registry(reg_path)
    workspace_root = reg_path.parent.parent
    track_opt = getattr(args, "track", "external_ref")
    targets = _select_sources(registry.sources, args.slug, default_track=track_opt)
    results = [
        check_source_release(src, registry.store_root_for(workspace_root, src))
        for src in targets
    ]
    if args.write:
        checked_at = now_fn().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
        update_registry_versions(reg_path, results, checked_at=checked_at)
        write_reference_indexes(reg_path, generated_at=checked_at)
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
    """외부 참조(external_ref) 최신 릴리즈 소스를 .opensource/<slug>/current로 동기화한다 (기본 dry-run)."""
    reg_path = Path(args.registry)
    registry = load_registry(reg_path)
    workspace_root = reg_path.parent.parent
    targets = _select_sources(registry.sources, args.slug, default_track="external_ref")
    checks = [
        check_source_release(src, registry.store_root_for(workspace_root, src))
        for src in targets
    ]
    selected = _sync_targets_from_checks(targets, checks, only_outdated=args.outdated)
    outcomes = [
        sync_source_release(src, registry.store_root_for(workspace_root, src), chk, apply=args.apply)
        for src, chk in selected
    ]
    synced_map = {o.slug: o.version for o in outcomes if o.action == "SYNCED" and o.version}
    if args.apply and synced_map:
        checked_at = now_fn().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
        update_registry_versions(reg_path, checks, checked_at=checked_at, synced_versions=synced_map)
        write_reference_indexes(reg_path, generated_at=checked_at)
    if args.json:
        print(json.dumps([asdict(o) for o in outcomes], ensure_ascii=False, indent=2))
    else:
        for out in outcomes:
            console.print(f"  [{out.action:<7}] {out.slug:<30} -> {out.target_path} ({out.detail})", markup=False)
    return 0


def _add_common_opts(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--registry", default=str(default_registry_path()), help="SSOT registry.yaml 경로")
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
        help="doctree SSOT 포인터 연계 공식문서·국제/국가 표준·업스트림 최신 릴리즈 소스 조회 및 동기화",
        formatter_class=formatter_class,
    )
    oss_sub = p_oss.add_subparsers(dest="oss_action", metavar="<action>", required=True)

    p_find = oss_sub.add_parser("find", help="키워드로 공식문서·표준·외부 참조·로컬 도서 부록·서지/코퍼스 즉시 검색", formatter_class=formatter_class)
    p_find.add_argument("query", help="검색 키워드 (예: postgres, rfc, java, KCS, law.tax)")
    p_find.add_argument("--track", choices=("all", "external_ref", "book_local"), default="all", help="인제스천 트랙 필터")
    _add_common_opts(p_find)
    p_find.set_defaults(func=handle_oss_find)

    p_render = oss_sub.add_parser("render", help="공개 OFFICIAL_DOCS_AND_SOURCES.md 및 index.json 재생성 또는 드리프트 검사", formatter_class=formatter_class)
    _add_common_opts(p_render)
    p_render.add_argument("--check", action="store_true", help="디스크에 쓰지 않고 기존 공개 인덱스와의 드리프트만 검사 (불일치 시 종료 코드 1)")
    p_render.add_argument("--strict", action="store_true", help="미매핑·깨진 심볼릭 링크·2트랙 경로 오염 발견 시 종료 코드 1")
    p_render.set_defaults(func=lambda a: handle_oss_render(a, now_fn=now_fn))

    p_check = oss_sub.add_parser("check", help="업스트림 최신 안정 릴리즈와 로컬 설치 버전 비교 (기본 external_ref 전용)", formatter_class=formatter_class)
    p_check.add_argument("--slug", action="append", default=None, help="점검할 특정 슬러그 (반복 지정 가능, 생략 시 트랙 전체)")
    p_check.add_argument("--track", choices=("external_ref", "book_local", "all"), default="external_ref", help="점검 대상 인제스천 트랙")
    p_check.add_argument("--write", action="store_true", help="조회된 최신 릴리즈 정보를 registry.yaml과 공개 인덱스에 반영")
    _add_common_opts(p_check)
    p_check.set_defaults(func=lambda a: handle_oss_check(a, now_fn=now_fn))

    p_sync = oss_sub.add_parser("sync", help="최신 릴리즈 소스를 .opensource/<slug>/current로 동기화 (기본 dry-run)", formatter_class=formatter_class)
    p_sync.add_argument("--slug", action="append", default=None, help="동기화할 슬러그 (반복 지정 가능)")
    p_sync.add_argument("--outdated", action="store_true", help="업데이트가 필요하거나 미설치된 항목만 선별")
    p_sync.add_argument("--apply", action="store_true", help="실제 다운로드·SHA-256 검증·전개 및 current 교체 실행")
    _add_common_opts(p_sync)
    p_sync.set_defaults(func=lambda a: handle_oss_sync(a, now_fn=now_fn))

    return {
        ("oss",): p_oss,
        ("oss", "find"): p_find,
        ("oss", "render"): p_render,
        ("oss", "check"): p_check,
        ("oss", "sync"): p_sync,
    }
