# ---
# title: command_dispatcher
# description: 'doctree CLI 파사드 진입점: 서브커맨드 파서 조립, 단방향 CliRuntimeContext 주입, SIGPIPE 안전 실행'
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] Facade + 6개 응집 서브핸들러(drive·audit·drive_sync·workspace·pipeline·oss)로 책임을 분리하고,
#   __getattr__ 읽기 시 globals() 캐시 변이를 없애 하위 모듈 직접 패치 섀도잉을 제거하며,
#   CliRuntimeContext를 하향(DIP)으로만 주입해 sys.modules 숨은 순환 의존을 완전히 제거한다.
#   참고: 『클린 소프트웨어』 ADP, 『만들면서 배우는 클린아키텍처』 DIP, 『리팩터링 2판』 Facade,
#   『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-04),
#   CLIG.dev (https://clig.dev/), PEP 562 (https://peps.python.org/pep-0562/).
# [동작] 입력: CLI argv 및 선택 CliRuntimeContext → 처리: 6개 서브핸들러 파서 조립 후 명시적 파사드 오버라이드를
#   CliRuntimeContext로 묶어 하향 전달해 핸들러 실행 → 출력: stdout 결과, stderr 경계 오류, 종료 코드(0/1/130).
# [확인] pytest tests/doctree_cli/ (전수 명령·골든 트랜스크립트·BDD·NO_COLOR PTY·SIGPIPE·패치 비섀도잉).
# [한계] 파사드는 레거시 테스트 패치 호환을 위해 주요 설정 상수와 핸들러 심볼을 비캐싱 __getattr__로 재수출한다.
"""doctree: 구글 드라이브 콘텐츠(contents) PDF 스냅샷, 분류, 레이아웃 규격 및 보안 감사 관리 CLI 파사드."""
from __future__ import annotations

import argparse
import importlib
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final

from doctree import __version__
from doctree.doctree_cli.audit_cli_handlers import register_audit_subparsers
from doctree.doctree_cli.cli_runtime import (
    CliRuntimeContext,
    DoctreeHelpFormatter,
    active_console,
    boundary_guarded,
    resolve_handler_context,
    run_with_clean_sigpipe,
    use_cli_context,
)
from doctree.doctree_cli.drive_cli_handlers import register_drive_subparsers
from doctree.doctree_cli.drive_sync_cli_handlers import register_drive_sync_subparsers
from doctree.doctree_cli.oss_cli_handlers import register_oss_subparser
from doctree.doctree_cli.pipeline_cli_handlers import register_pipeline_subparsers
from doctree.doctree_cli.workspace_cli_handlers import register_workspace_subparsers
from doctree.runtime_env.boundary_errors import BoundaryKind, ClassificationError

_LAZY_EXPORTS: Final[Mapping[str, str]] = MappingProxyType({
    "CATEGORY_TREE_FILE": "doctree.runtime_env.workspace_settings",
    "CONTENT_CATEGORY_MAP_FILE": "doctree.runtime_env.workspace_settings",
    "GOOGLE_DRIVE_FOLDER_ID": "doctree.runtime_env.workspace_settings",
    "GOOGLE_SERVICE_ACCOUNT_FILE": "doctree.runtime_env.workspace_settings",
    "GoogleDriveManager": "doctree.drive_sync.drive_pdf_fetcher",
    "LOCAL_CONTENTS_CACHE_FILE": "doctree.runtime_env.workspace_settings",
    "LOCAL_CORPUS_MAP_FILE": "doctree.runtime_env.workspace_settings",
    "PROJECT_LAYOUT_PROFILES_FILE": "doctree.runtime_env.workspace_settings",
    "SNAPSHOTS_DIR": "doctree.runtime_env.workspace_settings",
    "VIRUSTOTAL_API_KEY": "doctree.runtime_env.workspace_settings",
    "VT_CACHE_FILE": "doctree.runtime_env.workspace_settings",
    "WORKSPACE_DIR": "doctree.runtime_env.workspace_settings",
    "build_drive": "doctree.doctree_cli.cli_runtime",
    "check_source_release": "doctree.reference_hub.release_manager",
    "cmd_audit": "doctree.doctree_cli.audit_cli_handlers",
    "cmd_auth": "doctree.doctree_cli.drive_cli_handlers",
    "cmd_classify": "doctree.doctree_cli.audit_cli_handlers",
    "cmd_layout": "doctree.doctree_cli.workspace_cli_handlers",
    "cmd_migrate": "doctree.doctree_cli.pipeline_cli_handlers",
    "cmd_ocr": "doctree.doctree_cli.pipeline_cli_handlers",
    "cmd_organize": "doctree.doctree_cli.drive_sync_cli_handlers",
    "cmd_oss_check": "doctree.doctree_cli.oss_cli_handlers",
    "cmd_oss_find": "doctree.doctree_cli.oss_cli_handlers",
    "cmd_oss_render": "doctree.doctree_cli.oss_cli_handlers",
    "cmd_oss_sync": "doctree.doctree_cli.oss_cli_handlers",
    "cmd_parse": "doctree.doctree_cli.pipeline_cli_handlers",
    "cmd_practice": "doctree.doctree_cli.workspace_cli_handlers",
    "cmd_pull": "doctree.doctree_cli.drive_sync_cli_handlers",
    "cmd_scaffold": "doctree.doctree_cli.workspace_cli_handlers",
    "cmd_snippet": "doctree.doctree_cli.workspace_cli_handlers",
    "cmd_status": "doctree.doctree_cli.drive_cli_handlers",
    "cmd_sync": "doctree.doctree_cli.drive_sync_cli_handlers",
    "cmd_update": "doctree.doctree_cli.drive_cli_handlers",
    "cmd_validate": "doctree.doctree_cli.pipeline_cli_handlers",
    "cmd_vlm": "doctree.doctree_cli.pipeline_cli_handlers",
    "console": "doctree.doctree_cli.terminal_tree_renderer",
    "discover_workspace_content_dirs": "doctree.drive_sync.workspace_sync_engine",
    "error_console": "doctree.doctree_cli.terminal_tree_renderer",
    "now_kst": "doctree.doctree_cli.cli_runtime",
    "parse_pdf_to_content_data": "doctree.pipeline.pdf_page_ingestor",
    "print_account_dashboard": "doctree.doctree_cli.terminal_tree_renderer",
    "run_tree_auditor_self_check": "doctree.drive_sync.workspace_tree_auditor",
    "run_two_stage_book": "doctree.pipeline.two_stage_vlm",
    "run_vision_ocr": "doctree.pipeline.vision_ocr",
})

_STATIC_EXPORTS: Final[tuple[str, ...]] = (
    "CliRuntimeContext",
    "DoctreeHelpFormatter",
    "build_parser",
    "cmd_help",
    "main",
)

__all__ = sorted((*_STATIC_EXPORTS, *_LAZY_EXPORTS))


def __getattr__(name: str) -> Any:  # ---- 1
    if name in _LAZY_EXPORTS:
        module = importlib.import_module(_LAZY_EXPORTS[name])
        return getattr(module, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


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


@boundary_guarded(BoundaryKind.TAXONOMY)
def cmd_help(args: argparse.Namespace) -> int:
    """전체 워크플로 요약 또는 지정한 서브커맨드의 상세 도움말을 출력한다."""
    runtime_context = resolve_handler_context(args)
    key = tuple(args.topic)
    target_parser = args.topic_parsers.get(key)
    if target_parser is None:
        available = ", ".join(topic_key[0] for topic_key in args.topic_parsers if len(topic_key) == 1)
        raise ClassificationError(f"알 수 없는 명령어입니다: {' '.join(args.topic)} (사용 가능: {available})")
    active_console(runtime_context).print(
        target_parser.format_help(),
        markup=False,
        highlight=False,
        soft_wrap=True,
        end="",
    )
    return 0


def _register_help_subparser(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> argparse.ArgumentParser:
    help_parser = subparsers.add_parser(
        "help",
        help="전체 워크플로 요약 또는 특정 서브커맨드의 상세 도움말 출력",
        description="doctree 전체 워크플로 요약 또는 지정한 서브커맨드(하위 액션 포함)의 상세 도움말과 사용 예시를 출력합니다.",
        epilog=(
            "사용 예시:\n"
            "  doctree help                  # 전체 명령어 및 Step 1~4 워크플로 도움말 출력\n"
            "  doctree help update           # update 명령어의 상세 옵션 및 예시 확인\n"
            "  doctree help classify         # classify 오프라인 분류 트리 검토 옵션 확인\n"
            "  doctree help layout get       # layout get 하위 액션의 상세 옵션 확인"
        ),
        formatter_class=DoctreeHelpFormatter,
    )
    help_parser.add_argument("topic", nargs="*", help="상세 도움말을 확인할 서브커맨드 이름 (예: update, classify, layout get, parse)")
    return help_parser


def _collect_facade_overrides() -> Mapping[str, Any]:
    module_vars = globals()
    overrides = {name: module_vars[name] for name in _LAZY_EXPORTS if name in module_vars}
    return MappingProxyType(overrides)


def _build_dispatch_context(runtime_context: CliRuntimeContext | None) -> CliRuntimeContext:
    facade_overrides = _collect_facade_overrides()
    if runtime_context is None:
        return CliRuntimeContext(overrides=facade_overrides)
    if not facade_overrides:
        return runtime_context
    merged = {**facade_overrides, **(runtime_context.overrides or {})}
    return CliRuntimeContext(
        settings=runtime_context.settings,
        console=runtime_context.console,
        error_console=runtime_context.error_console,
        now_fn=runtime_context.now_fn,
        overrides=MappingProxyType(merged),
    )


def build_parser(runtime_context: CliRuntimeContext | None = None) -> argparse.ArgumentParser:  # ---- 2
    """19개 서브커맨드 파서를 6개 책임별 서브핸들러에서 조립해 최상위 ArgumentParser를 반환한다."""
    parser = argparse.ArgumentParser(
        prog="doctree",
        description=_ROOT_DESCRIPTION,
        epilog=_ROOT_EPILOG,
        formatter_class=DoctreeHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}", help="설치된 doctree 버전 출력")
    subparsers = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    topic_parsers: dict[tuple[str, ...], argparse.ArgumentParser] = {
        (): parser,
        ("help",): _register_help_subparser(subparsers),
    }
    topic_parsers.update(register_drive_subparsers(subparsers))
    topic_parsers.update(register_audit_subparsers(subparsers))
    topic_parsers.update(register_drive_sync_subparsers(subparsers))
    topic_parsers.update(register_workspace_subparsers(subparsers))
    topic_parsers.update(register_pipeline_subparsers(subparsers))
    topic_parsers.update(register_oss_subparser(subparsers, formatter_class=DoctreeHelpFormatter))
    topic_parsers[("help",)].set_defaults(func=cmd_help, topic_parsers=topic_parsers)
    if runtime_context is not None:
        parser.set_defaults(cli_runtime_context=runtime_context)
    return parser


def main(
    argv: list[str] | None = None,
    *,
    runtime_context: CliRuntimeContext | None = None,
) -> int:  # ---- 3
    """CLI 공식 진입점: 파싱(`--help` 포함)과 핸들러 실행을 단방향 컨텍스트·SIGPIPE 래퍼로 보호한다."""
    effective_context = _build_dispatch_context(runtime_context)
    parser = build_parser(runtime_context=effective_context)
    with use_cli_context(effective_context):
        return run_with_clean_sigpipe(
            lambda: _parse_and_dispatch(parser, argv, effective_context),
            runtime_context=effective_context,
        )


def _parse_and_dispatch(
    parser: argparse.ArgumentParser,
    argv: list[str] | None,
    runtime_context: CliRuntimeContext,
) -> int:
    args = parser.parse_args(argv)
    args.cli_runtime_context = runtime_context
    handler_name = getattr(args.func, "__name__", "")
    if handler_name == "cmd_help":
        handler = globals().get("cmd_help", args.func)
    elif handler_name.startswith("cmd_"):
        handler = runtime_context.resolve(handler_name, args.func)
    else:
        handler = args.func
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())


# ======== 노트 ========
# 1 비캐싱 PEP 562 __getattr__
#   설명: 파사드 속성 조회 시 globals()에 값을 캐싱하지 않아 getattr(cd, name) 이후에도 하위 모듈 직접 패치가 가려지지 않는다.
#   관련: PEP 562 (https://peps.python.org/pep-0562/)
# 2 파서 조립 파사드
#   설명: 19개 서브커맨드 파서 정의를 6개 응집 서브핸들러 모듈에 위임하고 선택 CliRuntimeContext를 하향 주입한다.
#   관련: 『리팩터링 2판』 Facade, src/doctree/doctree_cli/cli_runtime.py
# 3 SIGPIPE/Ctrl+C 통합 진입점
#   설명: --help 출력이 파이프(head 등)로 조기 종료될 때도 BrokenPipeError를 포착해 트레이스백 없이 0으로 종료한다.
#   관련: CPython SIGPIPE 가이드 (https://docs.python.org/3/library/signal.html#note-on-sigpipe), CLIG.dev (https://clig.dev/)
