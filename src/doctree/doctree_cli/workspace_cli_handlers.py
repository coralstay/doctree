# ---
# title: workspace_cli_handlers
# description: doctree 워크스페이스 서브커맨드(layout·scaffold·practice·snippet) 핸들러 및 파서 등록
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 레이아웃 프로필·스캐폴딩·실습 Kata·스니펫 레지스트리 책임을 전용 CLI 핸들러 모듈로 관리하며,
#   도메인 IR 탐색을 doctree.pipeline.section_ir에서 직접 참조해 형제 CLI 간 수평 결합을 없애고
#   단방향 CliRuntimeContext와 POSIX.1-2024 Guideline 7(옵션 인자 선택 생략 금지) 옵션을 일관되게 보장한다.
#   참고: 『만들면서 배우는 클린아키텍처』 계층 분리, 『리팩터링 2판』 Extract Module,
#   『Fundamentals of Software Architecture』 Ch.3(모듈성·응집도), 『Code Complete 2』 Ch.7(§7.4 루틴 <=65줄),
#   POSIX.1-2024 §12.2 Guideline 7 (https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html).
# [동작] 입력: argparse.Namespace → 처리: layout_profile_store·project_scaffolder·project_resetter·
#   practice_kata_builder·snippet_registry 호출 → 출력: stdout 요약 렌더링 및 종료 코드(0/1).
# [확인] pytest tests/doctree_cli/test_workspace_cli_handlers.py (Pairwise scaffold 플래그·layout/practice/snippet).
# [한계] practice 생성 시 Graphviz dot 미설치 환경은 플레이스홀더 SVG 폴백을 사용한다.
"""doctree 워크스페이스 CLI 핸들러: layout, scaffold, practice, snippet."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Final

from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    DoctreeHelpFormatter,
    active_console,
    boundary_guarded,
    resolve_handler_context,
)
from doctree.runtime_env.boundary_errors import BoundaryKind, ClassificationError
from doctree.runtime_env.workspace_settings import PROJECT_LAYOUT_PROFILES_FILE, WORKSPACE_DIR

_LAYOUT_OUTPUT_FORMATS: Final[tuple[str, ...]] = ("yaml", "json", "lines")

__all__ = [
    "cmd_layout",
    "cmd_practice",
    "cmd_scaffold",
    "cmd_snippet",
    "register_workspace_subparsers",
]


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_layout(args: argparse.Namespace) -> int:
    """프로젝트 레이아웃 프로필(config/project_layout_profiles.yaml)을 CLI로 조회 및 원자적 수정한다."""
    from doctree.runtime_env.layout_profile_store import (
        add_layout_items,
        format_layout_value,
        get_layout_value,
        load_layout_profiles,
        remove_layout_items,
        set_layout_field,
    )

    runtime_context = resolve_handler_context(args)
    layout_path = runtime_context.resolve_path(
        args.file,
        "PROJECT_LAYOUT_PROFILES_FILE",
        PROJECT_LAYOUT_PROFILES_FILE,
    )
    out = active_console(runtime_context)
    if args.layout_action == "get":
        data = load_layout_profiles(layout_path)
        value = get_layout_value(data, profile=args.profile, field=args.field)
        rendered = format_layout_value(value, output_format=args.format)
        out.print(rendered, markup=False, highlight=False, soft_wrap=True, end="")
        return 0
    if args.layout_action == "set":
        updated_profile = set_layout_field(layout_path, args.profile, args.field, args.values)
        out.print(f"✅ 레이아웃 프로필 갱신 완료: {args.profile}.{args.field} -> {updated_profile[args.field]}", markup=False, soft_wrap=True)
        return 0
    if args.layout_action == "add":
        updated_list = add_layout_items(layout_path, args.profile, args.field, args.items)
        out.print(f"✅ 레이아웃 항목 추가 완료: {args.profile}.{args.field} ({len(updated_list)}개 항목)", markup=False, soft_wrap=True)
        return 0
    updated_list = remove_layout_items(layout_path, args.profile, args.field, args.items)
    out.print(f"✅ 레이아웃 항목 제거 완료: {args.profile}.{args.field} ({len(updated_list)}개 항목)", markup=False, soft_wrap=True)
    return 0


def _run_scaffold_reset(
    args: argparse.Namespace,
    layout_path: Path,
    runtime_context: CliRuntimeContext,
) -> int:
    from doctree.runtime_env.project_resetter import (
        ScaffoldResetOptions,
        apply_scaffold_reset,
        format_scaffold_reset_plan,
        plan_scaffold_reset,
    )

    reset_options = ScaffoldResetOptions(
        layout_file=layout_path,
        target_lang=args.lang,
        workspace_dir=runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR),
    )
    runner = apply_scaffold_reset if args.apply else plan_scaffold_reset
    plan = runner(args.profile, args.path, options=reset_options)
    report = format_scaffold_reset_plan(plan, applied=args.apply)
    active_console(runtime_context).print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _validate_scaffold_mode_flags(args: argparse.Namespace) -> None:  # ---- 1
    if args.check and args.reset:
        raise ClassificationError("--check와 --reset은 함께 사용할 수 없습니다.")
    if args.apply and not args.reset:
        raise ClassificationError("--apply는 --reset 모드에서만 사용할 수 있습니다.")


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_scaffold(args: argparse.Namespace) -> int:
    """Step 2: 로컬 프로젝트를 지정한 레이아웃 프로필(handcrafted/toolchain) 구조로 강제 생성·보정·초기화한다."""
    from doctree.runtime_env.project_scaffolder import scaffold_project, verify_project_scaffold

    _validate_scaffold_mode_flags(args)
    runtime_context = resolve_handler_context(args)
    layout_path = runtime_context.resolve_path(
        args.file,
        "PROJECT_LAYOUT_PROFILES_FILE",
        PROJECT_LAYOUT_PROFILES_FILE,
    )
    if args.reset:
        return _run_scaffold_reset(args, layout_path, runtime_context)
    out = active_console(runtime_context)
    if args.check:
        ok, missing = verify_project_scaffold(args.profile, args.path, layout_file=layout_path, check_scripts=True)
        if not ok:
            raise ClassificationError(f"{args.path} 레이아웃 누락 항목 ({len(missing)}개): {', '.join(missing)}")
        out.print(f"✅ 프로젝트 레이아웃 검증 통과: {Path(args.path).resolve()} (프로필: {args.profile})", markup=False, soft_wrap=True)
        return 0

    result = scaffold_project(args.profile, args.path, layout_file=layout_path, overwrite=args.overwrite)
    out.print(
        f"🏗️ 프로젝트 스캐폴딩 완료: {result.target_dir} (프로필: {result.profile} · "
        f"생성 폴더 {len(result.created_dirs)}개 · 생성 파일 {len(result.created_files)}개 · 보존 파일 {len(result.preserved_files)}개)",
        markup=False,
        soft_wrap=True,
    )
    return 0


def _has_bak_segment(parts: tuple[str, ...]) -> bool:
    return any(part.lower().endswith(".bak") for part in parts)


def _discover_practice_content_dirs(target: Path) -> list[Path]:
    if _has_bak_segment((target.name,)):
        return []
    if (target / "index.json").is_file():
        return [target]
    base = target / "content_data" if (target / "content_data").is_dir() else target
    if not base.is_dir():
        return []
    return sorted(
        index_file.parent
        for index_file in base.rglob("index.json")
        if not _has_bak_segment(index_file.relative_to(base).parts)
    )


def _print_practice_result(result: Any, runtime_context: CliRuntimeContext) -> None:
    active_console(runtime_context).print(
        f"🎯 실습(Kata) 생성 완료: {result.content_name} (장 {result.chapters_count}개 · "
        f"과제 {result.katas_count}개 · 언어 .{result.lang_ext} ➔ {result.practice_content_dir})",
        markup=False,
        soft_wrap=True,
    )


def _run_practice_generation(args: argparse.Namespace, runtime_context: CliRuntimeContext) -> None:
    from doctree.content_taxonomy.practice_kata_builder import (
        backfill_practice_pitfalls,
        build_practice_katas,
        build_practice_katas_from_items,
    )
    from doctree.pipeline.section_ir import discover_ir_book_dirs, load_book_items

    target = Path(args.target)
    content_dirs = _discover_practice_content_dirs(target)
    for content_dir in content_dirs:
        _print_practice_result(
            build_practice_katas(
                content_dir,
                practice_root=args.practice_dir,
                lang=args.lang,
                overwrite=args.overwrite,
                dot_bin=args.dot_bin,
            ),
            runtime_context,
        )
    ir_dirs = discover_ir_book_dirs(target)  # ---- 2
    for ir_dir in ir_dirs:
        _print_practice_result(
            build_practice_katas_from_items(
                ir_dir,
                load_book_items(ir_dir),
                practice_root=args.practice_dir,
                lang=args.lang,
                overwrite=args.overwrite,
                dot_bin=args.dot_bin,
            ),
            runtime_context,
        )
    practice_target = Path(args.practice_dir) if args.practice_dir else target
    backfilled = backfill_practice_pitfalls(practice_target, lang=args.lang, overwrite=args.overwrite)
    if backfilled:
        active_console(runtime_context).print(
            f"🛠️ 기존 실습(Kata) PITFALLS.md 보강 완료: {len(backfilled)}개 절 폴더 ({practice_target.resolve()})",
            markup=False,
            soft_wrap=True,
        )
    if not content_dirs and not ir_dirs and not backfilled:
        raise ClassificationError(
            f"실습을 생성할 content_data 도서 디렉터리(index.json 포함)를 찾을 수 없습니다: {target}"
        )


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_practice(args: argparse.Namespace) -> int:
    """Step 4: content_data/<도서명>/ 중간 결과물을 조합해 practice/<도서명>/<장>/<절>/ 실습 코드를 생성하거나 검증(--check)한다."""
    runtime_context = resolve_handler_context(args)
    if args.check:
        from doctree.content_taxonomy.practice_kata_builder import verify_practice_katas

        check_target = Path(args.practice_dir) if args.practice_dir else Path(args.target)
        ok, missing = verify_practice_katas(check_target)
        if not ok:
            raise ClassificationError(
                f"{check_target} 실습(Kata) 4대 표준 파일 누락 항목 ({len(missing)}개): {', '.join(missing)}"
            )
        active_console(runtime_context).print(
            f"✅ 실습(Kata) 4대 표준 파일 검증 통과: {check_target.resolve()}",
            markup=False,
            soft_wrap=True,
        )
        return 0
    _run_practice_generation(args, runtime_context)
    return 0


def _run_snippet_actions(
    args: argparse.Namespace,
    project_dir: Path,
    today_str: str,
    out: Any,
) -> bool:
    from doctree.content_taxonomy.snippet_registry import (
        export_snippets_blog_posts,
        export_snippets_markdown,
        verify_snippet,
    )

    acted = False
    if args.verify:
        verified = verify_snippet(project_dir, args.verify, reviewer=args.reviewer, verified_at=today_str)
        out.print(
            f"✅ 스니펫 인간 검증 완료 ({len(verified)}건, reviewer={args.reviewer}): "
            + ", ".join(verified_record.symbol for verified_record in verified),
            markup=False,
            soft_wrap=True,
        )
        acted = True

    export_path = getattr(args, "export_path", None)  # ---- 3
    if args.export or export_path is not None:
        exported_markdown_path = export_snippets_markdown(project_dir, export_path)
        out.print(f"📝 스니펫 마크다운 대시보드 내보내기 완료: {exported_markdown_path}", markup=False, soft_wrap=True)
        acted = True

    export_blog_dir = getattr(args, "export_blog_dir", None)
    if args.export_blog or export_blog_dir is not None:
        posts = export_snippets_blog_posts(
            project_dir,
            export_blog_dir,
            date_prefix=today_str,
            include_unverified=bool(getattr(args, "include_unverified", False)),
        )
        out.print(f"📰 기술 블로그 포스트 내보내기 완료 ({len(posts)}건): {posts[0].parent}", markup=False, soft_wrap=True)
        acted = True
    return acted


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_snippet(args: argparse.Namespace) -> int:
    """실습 코드(practice/) 내 [[snippet]] / @snippet 추출, 인간 검증(--verify) 및 마크다운·블로그 내보내기를 수행한다."""
    from doctree.content_taxonomy.snippet_registry import format_snippets_report, sync_snippet_registry

    runtime_context = resolve_handler_context(args)
    project_dir = Path(args.path).resolve()
    today_str = runtime_context.resolve_now().strftime("%Y-%m-%d")
    out = active_console(runtime_context)
    acted = _run_snippet_actions(args, project_dir, today_str, out)
    if not acted or args.list or args.status:
        records = sync_snippet_registry(project_dir)
        report = format_snippets_report(records, query=args.query)
        out.print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _register_layout_mutation_subparsers(
    layout_subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    set_parser = layout_subparsers.add_parser(
        "set",
        help="특정 프로필의 스칼라 또는 목록 필드를 새 값으로 설정",
        description="지정한 레이아웃 프로필의 단일 문자열 필드 또는 목록 필드를 새 값으로 원자적 교체합니다.",
        epilog="사용 예시:\n  doctree layout set handcrafted content_dir contents",
        formatter_class=DoctreeHelpFormatter,
    )
    set_parser.add_argument("profile", help="대상 프로필 이름")
    set_parser.add_argument("field", help="대상 필드 이름 (content_dir, directories, required_files 등)")
    set_parser.add_argument("values", nargs="+", help="설정할 값(들)")
    set_parser.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로")
    set_parser.set_defaults(func=cmd_layout)

    add_parser = layout_subparsers.add_parser(
        "add",
        help="특정 프로필의 목록 필드(directories, required_files, gitignore_entries)에 항목 추가",
        description="지정한 레이아웃 프로필의 목록 필드에 중복 없이 새 항목을 추가하고 원자적으로 저장합니다.",
        epilog="사용 예시:\n  doctree layout add handcrafted directories benchmarks",
        formatter_class=DoctreeHelpFormatter,
    )
    add_parser.add_argument("profile", help="대상 프로필 이름")
    add_parser.add_argument("field", help="대상 목록 필드 이름")
    add_parser.add_argument("items", nargs="+", help="추가할 항목(들)")
    add_parser.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로")
    add_parser.set_defaults(func=cmd_layout)

    remove_parser = layout_subparsers.add_parser(
        "remove",
        help="특정 프로필의 목록 필드에서 항목 제거",
        description="지정한 레이아웃 프로필의 목록 필드에서 특정 항목을 제거하고 원자적으로 저장합니다.",
        epilog="사용 예시:\n  doctree layout remove handcrafted directories benchmarks",
        formatter_class=DoctreeHelpFormatter,
    )
    remove_parser.add_argument("profile", help="대상 프로필 이름")
    remove_parser.add_argument("field", help="대상 목록 필드 이름")
    remove_parser.add_argument("items", nargs="+", help="제거할 항목(들)")
    remove_parser.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로")
    remove_parser.set_defaults(func=cmd_layout)
    return {("layout", "set"): set_parser, ("layout", "add"): add_parser, ("layout", "remove"): remove_parser}


def _register_layout_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    layout_parser = subparsers.add_parser(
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
            "  doctree layout set handcrafted practice_dir practice"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    layout_subparsers = layout_parser.add_subparsers(dest="layout_action", metavar="<action>", required=True)
    get_parser = layout_subparsers.add_parser(
        "get",
        help="전체 레이아웃 또는 특정 프로필·필드 값을 조회",
        description="config/project_layout_profiles.yaml 전체 또는 특정 프로필·필드 값을 yaml/json/lines 포맷으로 출력합니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    get_parser.add_argument("profile", nargs="?", default=None, help="조회할 프로필 이름 (예: handcrafted, toolchain)")
    get_parser.add_argument("field", nargs="?", default=None, help="조회할 필드 이름 (예: directories, required_files, content_dir)")
    get_parser.add_argument("--format", choices=_LAYOUT_OUTPUT_FORMATS, default="yaml", help="출력 포맷 (yaml | json | lines, 기본: yaml)")
    get_parser.add_argument("--file", type=Path, default=None, help="대상 레이아웃 YAML 경로")
    get_parser.set_defaults(func=cmd_layout)
    return {("layout",): layout_parser, ("layout", "get"): get_parser, **_register_layout_mutation_subparsers(layout_subparsers)}


def _register_scaffold_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    scaffold_parser = subparsers.add_parser(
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
            "  doctree scaffold handcrafted ../databases --reset --apply     # 순수 뼈대 + contents/ 원본만 남기고 실제 초기화"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    scaffold_parser.add_argument("profile", help="적용할 레이아웃 프로필 이름 (handcrafted | toolchain)")
    scaffold_parser.add_argument("path", type=Path, help="생성·보정·초기화할 로컬 프로젝트 디렉토리 경로")
    scaffold_parser.add_argument("--file", type=Path, default=None, help="레이아웃 프로필 YAML 경로")
    scaffold_parser.add_argument("--overwrite", action="store_true", help="기존 필수 파일도 템플릿으로 덮어쓰기")
    scaffold_parser.add_argument("--check", action="store_true", help="파일을 생성하지 않고 레이아웃 규격 충족 여부만 검증")
    scaffold_parser.add_argument("--reset", action="store_true", help="순수 뼈대 및 contents/ 원본만 남기는 초기화 계획 수립(기본: Dry-run)")
    scaffold_parser.add_argument("--apply", action="store_true", help="--reset 모드에서 실제 파일 삭제 및 순수 뼈대 재생성 반영")
    scaffold_parser.add_argument("--lang", default=None, help="--reset 시 .doctree-track.yaml에 기록할 대상 언어")
    scaffold_parser.add_argument("--workspace-dir", type=Path, default=None, help="보호 루트 판별용 워크스페이스 경로")
    scaffold_parser.set_defaults(func=cmd_scaffold)
    return scaffold_parser


def _register_practice_and_snippet_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    practice_parser = subparsers.add_parser(
        "practice",
        help="중간 결과물(content_data/)을 장·절별로 묶어 실습·테스트 프레임워크(practice/) 생성 및 검증",
        description=(
            "[Step 4] 파싱된 content_data/ 중간 결과물을 장·절 단위로 조합하여\n"
            "practice/<도서명>/<장>/<절>/ 아래에 README.md, PITFALLS.md, main.<ext>, test.<ext> 4대 표준 실습(Kata) 패키지를 생성하거나 검증(--check)합니다."
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    practice_parser.add_argument("target", type=Path, help="content_data/<도서명> 폴더 또는 프로젝트 디렉토리 경로")
    practice_parser.add_argument("--practice-dir", type=Path, default=None, help="실습 코드 루트 디렉토리 (기본: <프로젝트>/practice)")
    practice_parser.add_argument("--lang", default=None, help="실습 코드 언어 강제 지정 (py | cpp | java | sql)")
    practice_parser.add_argument("--overwrite", action="store_true", help="기존 실습 파일도 다시 생성하여 덮어쓰기")
    practice_parser.add_argument("--check", action="store_true", help="4대 표준 실습 파일 충족 여부만 검증")
    practice_parser.add_argument("--dot-bin", default="dot", help="Graphviz dot 실행 파일 경로 (기본: dot)")
    practice_parser.set_defaults(func=cmd_practice)

    snippet_parser = subparsers.add_parser(
        "snippet",
        help="실습 코드(practice/) 내 [[snippet]] / @snippet 추출, SHA-256 인간 검증 및 블로그 내보내기",
        description="practice/ 하위 소스 코드에서 스니펫을 추출·검증하고 대시보드/블로그 포스트를 내보냅니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    snippet_parser.add_argument("query", nargs="?", default=None, help="검색할 심볼·설명·파일명·코드 키워드")
    snippet_parser.add_argument("--path", type=Path, default=Path("."), help="대상 프로젝트 또는 practice/ 디렉토리 경로")
    snippet_parser.add_argument("--list", action="store_true", help="추출된 전체 스니펫 목록 출력")
    snippet_parser.add_argument("--status", action="store_true", help="스니펫 인간 검증 상태 요약 출력")
    snippet_parser.add_argument("--verify", default=None, metavar="SYMBOL", help="지정한 심볼 또는 설명의 스니펫을 VERIFIED 상태로 승인")
    snippet_parser.add_argument("--reviewer", default="human", help="--verify 승인 시 기록할 검토자 이름")
    snippet_parser.add_argument("--export", action="store_true", help="스니펫 마크다운 대시보드 내보내기")
    snippet_parser.add_argument("--export-path", type=Path, default=None, metavar="OUT_PATH", help="--export 출력 마크다운 파일 경로")
    snippet_parser.add_argument("--export-blog", action="store_true", help="기술 블로그 포스트 마크다운 내보내기")
    snippet_parser.add_argument("--export-blog-dir", type=Path, default=None, metavar="POSTS_DIR", help="--export-blog 출력 디렉터리 경로")
    snippet_parser.add_argument("--include-unverified", action="store_true", help="--export-blog 시 미검증 스니펫 포함 허용")
    snippet_parser.set_defaults(func=cmd_snippet)
    return {("practice",): practice_parser, ("snippet",): snippet_parser}


def register_workspace_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """layout·scaffold·practice·snippet 서브파서를 등록하고 토픽 사전을 반환한다."""
    return {
        **_register_layout_subparsers(subparsers),
        ("scaffold",): _register_scaffold_subparser(subparsers),
        **_register_practice_and_snippet_subparsers(subparsers),
    }


# ======== 노트 ========
# 1 scaffold 상호 배타 플래그 계약
#   설명: --check와 --reset 동시 지정 및 --reset 없는 --apply 단독 지정을 실행 전에 차단해 의도치 않은 파괴적 초기화를 막는다.
#   관련: src/doctree/runtime_env/project_resetter.py, 『굳코드 배드코드』 Ch.3(정직한 계약)
# 2 도메인 IR 직접 참조(수평 CLI 결합 차단)
#   설명: pipeline_cli_handlers 대신 도메인 계층(doctree.pipeline.section_ir)에서 discover_ir_book_dirs를 직접 가져와 형제 CLI 핸들러 결합을 제거한다.
#   관련: src/doctree/pipeline/section_ir.py, 『만들면서 배우는 클린아키텍처』 계층 분리
# 3 POSIX.1-2024 Guideline 7 옵션 분리
#   설명: 선택적 옵션 인자(nargs='?') 대신 부울 플래그(--export/--export-blog)와 명시적 경로 옵션(--export-path/--export-blog-dir)을 분리해 위치 인자 모호성을 없앤다.
#   관련: POSIX.1-2024 §12.2 Guideline 7 (https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html)
