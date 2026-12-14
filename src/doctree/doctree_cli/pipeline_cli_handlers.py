# ---
# title: pipeline_cli_handlers
# description: doctree 파이프라인 서브커맨드(ocr·vlm·validate·migrate·parse) 핸들러 및 파서 등록
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] OCR·VLM·IR 검증·마이그레이션·파싱 CLI 어댑터를 담당하되 도메인 IR 탐색·검증 구현을
#   doctree.pipeline(section_ir·verify_rules)로 하향 이관해 형제 CLI 간 수평 결합을 끊고,
#   단방향 CliRuntimeContext로 실행 시점 설정을 주입한다.
#   참고: 『만들면서 배우는 클린아키텍처』 계층 분리, 『리팩터링 2판』 Move Function·Extract Module,
#   『Fundamentals of Software Architecture』 Ch.3(도메인 응집도), 『Code Complete 2』 Ch.7(§7.4 루틴 <=65줄),
#   CLIG.dev (https://clig.dev/).
# [동작] 입력: argparse.Namespace → 처리: vision_ocr·two_stage_vlm·verify_rules·section_ir·book_structurer·
#   pdf_page_ingestor 위임 호출 → 출력: 결과 요약 stdout 렌더링 및 종료 코드(0/1).
# [확인] pytest tests/doctree_cli/test_pipeline_cli_handlers.py 및 Fitness Function(<=65줄·0 사이클).
# [한계] 실제 Apple Vision OCR과 Gemini VLM 호출은 macOS swiftc 및 API 키가 준비된 환경에서만 수행된다.
"""doctree 파이프라인 CLI 핸들러: ocr, vlm, validate, migrate, parse."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Final

from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    DoctreeHelpFormatter,
    active_console,
    boundary_guarded,
    resolve_handler_context,
)
from doctree.runtime_env.boundary_errors import BoundaryKind, ClassificationError
from doctree.runtime_env.pdf_primitives import discover_local_pdfs
from doctree.runtime_env.workspace_settings import WORKSPACE_DIR

_DEFAULT_OCR_SCALE: Final[float] = 2.5

__all__ = [
    "cmd_migrate",
    "cmd_ocr",
    "cmd_parse",
    "cmd_validate",
    "cmd_vlm",
    "discover_ir_book_dirs",
    "register_pipeline_subparsers",
    "validate_project_ir_dirs",
]


def discover_ir_book_dirs(target: Path) -> list[Path]:  # ---- 1
    """`doctree.pipeline.section_ir.discover_ir_book_dirs` 호환 위임 래퍼."""
    from doctree.pipeline.section_ir import discover_ir_book_dirs as _discover_ir_book_dirs

    return _discover_ir_book_dirs(target)


def validate_project_ir_dirs(
    project_dir: Path,
    book_filter: str | None,
    explicit_lang: str | None,
) -> tuple[int, int, list[str]]:
    """`doctree.pipeline.verify_rules.validate_project_ir_dirs` 호환 위임 래퍼."""
    from doctree.pipeline.verify_rules import validate_project_ir_dirs as _validate_project_ir_dirs

    return _validate_project_ir_dirs(project_dir, book_filter, explicit_lang)


def _print_ocr_status(project_dir: Path, book_query: str | None, runtime_context: CliRuntimeContext) -> int:
    from doctree.pipeline.vision_ocr import format_ocr_status_report, get_ocr_status

    statuses = get_ocr_status(project_dir, book_query=book_query)
    report = format_ocr_status_report(project_dir.name, statuses)
    active_console(runtime_context).print(report, markup=False, highlight=False, soft_wrap=True, end="")
    return 0


def _print_ocr_search(
    project_dir: Path,
    book_query: str,
    keyword: str,
    runtime_context: CliRuntimeContext,
) -> int:
    from doctree.pipeline.vision_ocr import OcrSearchOptions, search_ocr_text

    hits = search_ocr_text(project_dir, book_query, keyword, options=OcrSearchOptions())
    out = active_console(runtime_context)
    out.print(f"🔎 검색 '{keyword}' 일치 {len(hits)}건", markup=False, soft_wrap=True)
    for hit in hits:
        out.print(f"  p.{hit.page}:{hit.line} | {hit.matched_text}", markup=False, soft_wrap=True)
    return 0


def _run_ocr_export(
    project_dir: Path,
    book_query: str,
    output_file: Path | None,
    runtime_context: CliRuntimeContext,
) -> int:
    from doctree.pipeline.vision_ocr import export_ocr_markdown

    exported_markdown_path = export_ocr_markdown(project_dir, book_query, output_file=output_file)
    active_console(runtime_context).print(f"📝 전체 마크다운 내보내기 완료: {exported_markdown_path}", markup=False, soft_wrap=True)
    return 0


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_ocr(args: argparse.Namespace) -> int:
    """대상 프로젝트의 도서 PDF에 Apple Vision OCR을 실행하거나 현황·검색·내보내기를 수행한다."""
    from doctree.drive_sync.contents_organizer import resolve_project_dir
    from doctree.pipeline.vision_ocr import OcrRunOptions, run_vision_ocr

    runtime_context = resolve_handler_context(args)
    workspace_dir = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    project_dir = resolve_project_dir(args.project, workspace_dir=workspace_dir)
    if args.status:
        return _print_ocr_status(project_dir, args.book, runtime_context)
    if not args.book:
        raise ClassificationError("대상 도서 검색어를 지정하거나 --status 를 사용하세요.")
    if args.search is not None:
        return _print_ocr_search(project_dir, args.book, args.search, runtime_context)
    if args.export_md:
        return _run_ocr_export(project_dir, args.book, args.output, runtime_context)
    ocr_options = OcrRunOptions(
        start=args.start,
        end=args.end,
        mode=args.mode,
        force=args.force,
        scale=args.scale,
        workers=args.workers,
    )
    ocr_runner = runtime_context.resolve("run_vision_ocr", run_vision_ocr)
    result = ocr_runner(project_dir, args.book, options=ocr_options)
    active_console(runtime_context).print(f"✅ OCR 완료: {result.book_rel} ➔ {result.ocr_dir}", markup=False, soft_wrap=True)
    return 0


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_vlm(args: argparse.Namespace) -> int:
    """도서 `.ocr/` PNG+OCR에 대해 2단 분리 VLM(`.vlm.txt` -> `.md`) 정제를 실행한다."""
    from doctree.drive_sync.contents_organizer import resolve_project_dir
    from doctree.pipeline.two_stage_vlm import TwoStagePageOptions, run_two_stage_book
    from doctree.runtime_env.track_manifest import load_track_manifest

    runtime_context = resolve_handler_context(args)
    workspace_dir = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    project_dir = resolve_project_dir(args.project, workspace_dir=workspace_dir)
    track = load_track_manifest(project_dir)
    lang = (args.lang or (track.target_lang if track else "python")).lower()
    vlm_options = TwoStagePageOptions(
        target_lang=lang,
        allow_self_correct=not args.no_self_correct,
        allow_escalation=not args.no_escalation,
    )
    vlm_runner = runtime_context.resolve("run_two_stage_book", run_two_stage_book)
    result = vlm_runner(project_dir, args.book, options=vlm_options, force=args.force)
    active_console(runtime_context).print(
        f"🧠 VLM 2단 정제 완료 ({result.book_rel}): 처리 {len(result.processed_pages)}p · "
        f"합격 {len(result.passed_pages)}p · 실패 {len(result.failed_pages)}p · 스킵 {len(result.skipped_pages)}p",
        markup=False,
        soft_wrap=True,
    )
    return 1 if args.strict and result.failed_pages else 0  # ---- 2


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_validate(args: argparse.Namespace) -> int:
    """프로젝트 `content_data/` 섹션 IR 또는 레거시 모듈의 필수 스키마와 언어 구문을 검증한다."""
    from doctree.drive_sync.contents_organizer import resolve_project_dir

    runtime_context = resolve_handler_context(args)
    workspace_dir = runtime_context.resolve_path(args.workspace_dir, "WORKSPACE_DIR", WORKSPACE_DIR)
    project_dir = resolve_project_dir(args.project, workspace_dir=workspace_dir)
    book_count, total_items, errors = validate_project_ir_dirs(project_dir, args.book, args.lang)
    if book_count == 0:
        raise ClassificationError(f"검증할 content_data 도서 디렉터리를 찾을 수 없습니다: {project_dir}")
    out = active_console(runtime_context)
    if errors:
        for line in errors[:20]:
            out.print(f"❌ {line}", style="red", markup=False, soft_wrap=True)
        out.print(f"⚠️ 총 검증 오류 {len(errors)}건 (도서 {book_count}권 · 항목 {total_items}개)", markup=False, soft_wrap=True)
        return 1
    out.print(f"✅ IR 스키마/구문 검증 통과: {project_dir.name} (도서 {book_count}권 · 항목 {total_items}개)", markup=False, soft_wrap=True)
    return 0


@boundary_guarded(BoundaryKind.FILESYSTEM)
def cmd_migrate(args: argparse.Namespace) -> int:
    """레거시 `.py` 데이터 모듈(`ITEMS`/`ITEM`/`ENGINE`/`SECTIONS`)을 섹션형 `.txt` IR로 일괄 변환한다."""
    from doctree.pipeline.section_ir import migrate_data_directory

    runtime_context = resolve_handler_context(args)
    report = migrate_data_directory(args.source, args.output_dir, overwrite=args.overwrite)
    active_console(runtime_context).print(
        f"🔄 IR 마이그레이션 완료: 변환 {len(report.converted_files)}개 · "
        f"건너뜀 {len(report.skipped_files)}개 · 항목 {report.total_items}개 ➔ {report.target_dir}",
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


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_parse(args: argparse.Namespace) -> int:
    """Step 3: `.ocr` 페이지 -> 섹션 `.txt` IR 구조화(`--book`) 또는 레거시 PDF 페이지 파싱을 수행한다."""
    runtime_context = resolve_handler_context(args)
    out = active_console(runtime_context)
    if args.book:  # ---- 3
        from doctree.pipeline.book_structurer import build_book_content_data

        result = build_book_content_data(
            args.target,
            args.book,
            start=args.start,
            end=args.end,
            target_lang=args.lang,
            force=args.force,
        )
        out.print(
            f"📄 IR 구조 파싱 완료: {result.book_rel} (작성 {result.files_written}개 · 총 {result.total_items}항목 · "
            f"recall={result.inclusion.token_recall:.3f} ➔ {result.output_dir})",
            markup=False,
            soft_wrap=True,
        )
        return 1 if args.strict and not result.inclusion.passed else 0

    from doctree.pipeline.pdf_page_ingestor import parse_pdf_to_content_data

    pdfs = _discover_parse_targets(Path(args.target))
    pdf_parser = runtime_context.resolve("parse_pdf_to_content_data", parse_pdf_to_content_data)
    has_warnings = False
    for pdf_path in pdfs:
        result = pdf_parser(
            pdf_path,
            output_dir=args.output_dir,
            verify=args.verify or args.strict,
            dot_bin=args.dot_bin,
        )
        if result.warned_pages > 0:
            has_warnings = True
        out.print(
            f"📄 PDF 파싱 완료: {result.content_name} (총 {result.total_pages}페이지 · "
            f"PASS {result.passed_pages} · WARN {result.warned_pages} ➔ {result.index_json_path})",
            markup=False,
            soft_wrap=True,
        )
    return 1 if args.strict and has_warnings else 0


def _register_ocr_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    ocr_parser = subparsers.add_parser(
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
    ocr_parser.add_argument("project", help="대상 프로젝트명 또는 경로")
    ocr_parser.add_argument("book", nargs="?", default=None, help="도서 검색어 (--status 시 생략하면 전체 도서 조회)")
    ocr_parser.add_argument("--status", action="store_true", help="도서별 OCR / VLM / MD 추출 진행 현황 출력")
    ocr_parser.add_argument("--start", type=int, default=None, help="OCR 시작 페이지 (1-based)")
    ocr_parser.add_argument("--end", type=int, default=None, help="OCR 종료 페이지 (포함)")
    ocr_parser.add_argument("--mode", choices=("ocr", "text", "both"), default="ocr", help="OCR 모드 (ocr | text | both)")
    ocr_parser.add_argument("--force", action="store_true", help="기존 OCR 결과를 무시하고 다시 추출")
    ocr_parser.add_argument("--scale", type=float, default=_DEFAULT_OCR_SCALE, help="PDF 렌더링 배율 (기본 2.5)")
    ocr_parser.add_argument("--workers", type=int, default=None, help="병렬 워커 수")
    ocr_parser.add_argument("--search", default=None, help="추출 완료된 페이지에서 키워드 검색")
    ocr_parser.add_argument("--export-md", action="store_true", help="추출 페이지를 단일 <도서>_FULL.md로 내보내기")
    ocr_parser.add_argument("--output", type=Path, default=None, help="--export-md 저장 경로")
    ocr_parser.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    ocr_parser.set_defaults(func=cmd_ocr)
    return ocr_parser


def _register_parse_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    parse_parser = subparsers.add_parser(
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
    parse_parser.add_argument("target", type=Path, help="파싱할 PDF 파일 또는 프로젝트 디렉토리 경로")
    parse_parser.add_argument("--book", default=None, help="지정 시 .ocr/<도서>/ 전사 페이지를 섹션 .txt IR로 구조화")
    parse_parser.add_argument("--start", type=int, default=1, help="--book 모드 시작 페이지 (기본 1)")
    parse_parser.add_argument("--end", type=int, default=0, help="--book 모드 종료 페이지 (0=끝까지)")
    parse_parser.add_argument("--lang", default=None, help="--book 모드 대상 언어 강제 지정 (예: python, cpp, sql)")
    parse_parser.add_argument("--force", action="store_true", help="--book 모드 기존 .txt IR 덮어쓰기")
    parse_parser.add_argument("--output-dir", type=Path, default=None, help="중간 결과물 출력 디렉토리 (기본: <프로젝트>/content_data/<도서명>)")
    parse_parser.add_argument("--verify", action="store_true", help="원본 PDF ⟷ content_data/ 5대 동일성 기계 검증 수행")
    parse_parser.add_argument("--strict", action="store_true", help="검증 경고(WARN) 페이지 발생 시 종료 코드 1 반환")
    parse_parser.add_argument("--dot-bin", default="dot", help="Graphviz dot 실행 파일 경로 (기본: dot)")
    parse_parser.set_defaults(func=cmd_parse)
    return parse_parser


def _register_vlm_validate_migrate_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    vlm_parser = subparsers.add_parser(
        "vlm",
        help="2단 VLM 정제 파이프라인(.ocr.txt -> .vlm.txt -> .md) 실행",
        description="[Stage 1-B/2] 도서 PNG+OCR에 대해 2단 VLM 정제·Lexical Diff·1회 역추적을 실행합니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    vlm_parser.add_argument("project", help="대상 프로젝트명 또는 경로")
    vlm_parser.add_argument("book", help="도서 검색어")
    vlm_parser.add_argument("--lang", default=None, help="대상 코드 언어 강제 지정")
    vlm_parser.add_argument("--force", action="store_true", help="이미 완료된 페이지도 다시 실행")
    vlm_parser.add_argument("--no-self-correct", action="store_true", help="1회 자기교정 비활성화")
    vlm_parser.add_argument("--no-escalation", action="store_true", help="Stage 1-B 역추적 비활성화")
    vlm_parser.add_argument("--strict", action="store_true", help="실패 페이지 존재 시 종료 코드 1 반환")
    vlm_parser.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    vlm_parser.set_defaults(func=cmd_vlm)

    validate_parser = subparsers.add_parser(
        "validate",
        help="content_data/ 섹션 IR 및 레거시 모듈 스키마·언어 구문 일괄 검증",
        description="[Stage 3] 프로젝트 content_data/ 항목들의 필수 스키마와 다언어 코드 구문을 검사합니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    validate_parser.add_argument("project", help="대상 프로젝트명 또는 경로")
    validate_parser.add_argument("book", nargs="?", default=None, help="검증할 도서명 필터 (생략 시 전체 도서)")
    validate_parser.add_argument("--lang", default=None, help="대상 언어 강제 지정 (생략 시 .doctree-track.yaml)")
    validate_parser.add_argument("--workspace-dir", type=Path, default=None, help="워크스페이스 루트 디렉터리")
    validate_parser.set_defaults(func=cmd_validate)

    migrate_parser = subparsers.add_parser(
        "migrate",
        help="레거시 .py 데이터 모듈(ITEMS/ITEM/ENGINE/SECTIONS)을 통합 섹션 .txt IR로 변환",
        description="[마이그레이션] 기존 레거시 .py 데이터 파일을 통합 섹션형 .txt IR 포맷으로 일괄 변환합니다.",
        formatter_class=DoctreeHelpFormatter,
    )
    migrate_parser.add_argument("source", type=Path, help="레거시 .py 모듈들이 있는 소스 디렉터리")
    migrate_parser.add_argument("--output-dir", type=Path, default=None, help="출력 디렉터리 (생략 시 원본과 같은 폴더)")
    migrate_parser.add_argument("--overwrite", action="store_true", help="기존 .txt 파일 덮어쓰기")
    migrate_parser.set_defaults(func=cmd_migrate)

    return {("vlm",): vlm_parser, ("validate",): validate_parser, ("migrate",): migrate_parser}


def register_pipeline_subparsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """ocr·parse·vlm·validate·migrate 서브파서를 등록하고 토픽 사전을 반환한다."""
    return {
        ("ocr",): _register_ocr_subparser(subparsers),
        ("parse",): _register_parse_subparser(subparsers),
        **_register_vlm_validate_migrate_subparsers(subparsers),
    }


# ======== 노트 ========
# 1 도메인 IR 탐색·검증 위임 래퍼
#   설명: 기존 CLI 공개 심볼 호환성을 유지하면서 구현은 doctree.pipeline(section_ir·verify_rules)에 단일 소유시켜 형제 CLI 간 수평 결합을 차단한다.
#   관련: src/doctree/pipeline/section_ir.py, src/doctree/pipeline/verify_rules.py, 『만들면서 배우는 클린아키텍처』 계층 분리
# 2 VLM 엄격 모드 종료 코드 계약
#   설명: --lang 미지정 시 .doctree-track.yaml의 target_lang으로 폴백하고, --strict 모드에서 실패 페이지가 1건 이상이면 종료 코드 1을 반환한다.
#   관련: src/doctree/pipeline/two_stage_vlm.py, CLIG.dev (https://clig.dev/)
# 3 parse 이중 경로 디스패치
#   설명: --book 지정 시 .ocr/ 전사 결과를 섹션 .txt IR로 구조화하고, 미지정 시 레거시 PDF 페이지 파서(pdf_page_ingestor) 경로로 분기한다.
#   관련: src/doctree/pipeline/book_structurer.py, src/doctree/pipeline/pdf_page_ingestor.py
