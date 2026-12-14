# ---
# title: terminal_tree_renderer
# description: 분류 트리와 드라이브 스토리지 현황을 터미널(Rich)에 그리는 렌더러
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] NO_COLOR=1·TERM=dumb 환경에서는 실제 PTY에서도 ANSI 이스케이프를 0바이트로 차단하고,
#   오류 출력을 stderr 전용 콘솔로 분리하며 사용자 문자열의 Rich 마크업 인젝션을 이스케이프한다.
#   참고: 『읽기 쉬운 코드』 명확한 입출력 분리, 『굳코드 배드코드』 Ch.2(출력 인젝션 방어),
#   NO_COLOR 표준 (https://no-color.org/), CLIG.dev (https://clig.dev/#output),
#   CWE-150 (https://cwe.mitre.org/data/definitions/150.html), OWASP ASVS v5.0 V1.2 (https://github.com/OWASP/ASVS).
# [동작] 입력: 환경변수·ClassificationResult·LocalPdfAudit·계정 정보 → 처리: NO_COLOR/TERM=dumb 감지
#   Console 생성, 제어문자 제거·마크업 이스케이프 후 트리/테이블 포맷 → 출력: 표준출력/표준오류 렌더링.
# [확인] pytest tests/doctree_cli/test_terminal_tree_renderer.py 및 NO_COLOR=1 PTY ANSI 0건 검증.
# [한계] 터미널 폭 자동 감지 비활성화 시 Rich 기본 폭(80컬럼)을 사용한다.
"""터미널 분류 트리 포맷터 및 구글 드라이브 스토리지 Rich 대시보드 렌더러."""
from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Any, Final

from rich.console import Console
from rich.markup import escape as escape_rich_markup
from rich.table import Table

from doctree.content_taxonomy.category_classifier import ClassificationResult, ClassifiedContent
from doctree.pdf_threat_audit.pdf_audit_models import LocalPdfAudit
from doctree.runtime_env.workspace_settings import format_record_path, normalize_nfc

__all__ = [
    "build_console",
    "console",
    "error_console",
    "format_classification_summary",
    "format_local_audit_reasons",
    "print_account_dashboard",
    "should_disable_color",
]


def should_disable_color(env: Mapping[str, str] | None = None) -> bool:  # ---- 1
    """NO_COLOR(비어 있지 않은 값) 또는 TERM=dumb 환경이면 True를 반환한다."""
    source = os.environ if env is None else env
    return bool(source.get("NO_COLOR")) or source.get("TERM") == "dumb"


def build_console(*, stderr: bool = False, env: Mapping[str, str] | None = None) -> Console:
    """환경변수(NO_COLOR/TERM=dumb)를 반영해 PTY에서도 ANSI 누출이 없는 Rich Console을 생성한다."""
    if should_disable_color(env):
        return Console(
            stderr=stderr,
            no_color=True,
            color_system=None,
            highlight=False,
            force_terminal=False,
        )
    return Console(stderr=stderr)


console = build_console(stderr=False)  # ---- 2
error_console = build_console(stderr=True)


def format_local_audit_reasons(audit: LocalPdfAudit) -> list[str]:
    """로컬 PDF 점검 결과에서 비정상·주의 사유 문자열 목록을 생성한다."""
    reasons: list[str] = []
    if not audit.valid_pdf_header:
        reasons.append("PDF 헤더(%PDF-) 누락")
    if not audit.valid_pdf_eof:
        reasons.append("PDF 종료(%%EOF) 누락/손상")
    if audit.dangerous_tags:
        reasons.append("위험 태그: " + ", ".join(audit.dangerous_tags))
    vt_verdict = audit.vt_verdict
    if vt_verdict and vt_verdict.is_flagged:
        count = vt_verdict.malicious if vt_verdict.malicious > 0 else vt_verdict.suspicious
        reasons.append(f"VT={vt_verdict.status}({count})")
    elif vt_verdict and vt_verdict.is_error:
        detail = _single_line(vt_verdict.detail) or "lookup_failed"
        reasons.append(f"VT=error({detail})")
    return reasons


_ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(
    r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])"
)


def _single_line(value: str) -> str:  # ---- 3
    stripped_ansi = _ANSI_ESCAPE_RE.sub("", normalize_nfc(value))
    cleaned = "".join(" " if not char.isprintable() else char for char in stripped_ansi)
    return " ".join(cleaned.split())


def _content_key(content: ClassifiedContent) -> tuple[str, str]:
    return (normalize_nfc(content.record["name"]).casefold(), content.record["id"])


def _tree_branch(is_last: bool) -> str:
    return "└── " if is_last else "├── "


def _tree_indent(is_last: bool) -> str:
    return "    " if is_last else "│   "


def _group_classified_contents(result: ClassificationResult) -> dict[str, list[ClassifiedContent]]:  # ---- 4
    """분류 카탈로그의 세부분야 ID별로 분류된 콘텐츠 목록을 그룹화한다."""
    grouped: dict[str, list[ClassifiedContent]] = {
        subcategory.id: []
        for category in result.catalog.categories
        for subcategory in category.subcategories
    }
    for content in result.contents:
        if content.category_id is not None:
            if content.category_id not in grouped:
                raise ValueError("분류표에 없는 세부분야 ID: " + content.category_id)
            grouped[content.category_id].append(content)
    return grouped


def format_classification_summary(result: ClassificationResult) -> str:  # ---- 5
    """고정 분류 트리 순서(빈 세부분야 포함)와 미분류 검토 목록을 터미널 출력용 텍스트로 만든다."""
    grouped = _group_classified_contents(result)

    unclassified = result.unclassified
    lines = [
        f"파일 {len(result.contents)}개 · 분류 {len(result.contents) - len(unclassified)}권 · 미분류 {len(unclassified)}권",
        "",
        "콘텐츠 목록",
    ]
    categories = result.catalog.categories
    for category_number, category in enumerate(categories, start=1):
        category_last = category_number == len(categories)
        lines.append(f"{_tree_branch(category_last)}{category_number}. {_single_line(category.name)}")
        category_prefix = _tree_indent(category_last)
        for subcategory_number, subcategory in enumerate(category.subcategories, start=1):
            subcategory_last = subcategory_number == len(category.subcategories)
            contents = sorted(grouped[subcategory.id], key=_content_key)
            lines.append(
                f"{category_prefix}{_tree_branch(subcategory_last)}"
                f"{_single_line(subcategory.name)} ({len(contents)})"
            )
            content_prefix = category_prefix + _tree_indent(subcategory_last)
            for content_number, content in enumerate(contents, start=1):
                content_last = content_number == len(contents)
                lines.append(
                    f"{content_prefix}{_tree_branch(content_last)}"
                    f"{_single_line(content.record['name'])}"
                )

    lines.extend(["", "[미분류·검토 대기]"])
    if unclassified:
        lines.extend(
            f"- {_single_line(content.record['name'])} "
            f"(id={_single_line(content.record['id'])}, path={_single_line(format_record_path(content.record))})"
            for content in sorted(unclassified, key=_content_key)
        )
    else:
        lines.append("미분류 콘텐츠가 없습니다.")
    return "\n".join(lines) + "\n"


def _resolve_dashboard_console(target_console: Console | None) -> Console:
    base = console if target_console is None else target_console
    if should_disable_color() and base.color_system is not None:
        return Console(
            file=base.file,
            stderr=base.stderr,
            no_color=True,
            color_system=None,
            highlight=False,
            force_terminal=False,
        )
    return base


def print_account_dashboard(
    account_info: Mapping[str, Any] | None,
    *,
    target_console: Console | None = None,
) -> None:  # ---- 6
    """구글 계정 및 드라이브 스토리지 현황을 rich 대시보드로 출력합니다."""
    dashboard_console = _resolve_dashboard_console(target_console)
    if not account_info:
        dashboard_console.print("[yellow]⚠️ 구글 계정 정보 조회를 건너뜁니다 (인증 필요).[/yellow]")
        return

    table = Table(title="📊 [bold cyan]Google Drive 계정 & 스토리지 상태[/bold cyan]", show_header=True, header_style="bold magenta")
    table.add_column("항목", style="cyan", width=20)
    table.add_column("상태 / 정보", style="green")

    safe_name = escape_rich_markup(_single_line(str(account_info.get("name", "Unknown"))))
    safe_email = escape_rich_markup(_single_line(str(account_info.get("email", "Unknown"))))
    table.add_row("👤 사용자", safe_name)
    table.add_row("📧 계정 이메일", safe_email)

    limit_gb = account_info.get("limit_gb")
    usage_gb = account_info.get("usage_gb", 0)
    usage_percent = account_info.get("usage_percent", 0.0)

    if limit_gb:
        filled_blocks = min(20, max(0, int(usage_percent // 5)))
        gauge_bar = f"[{'█' * filled_blocks}{'░' * (20 - filled_blocks)}] {usage_percent}%"
        table.add_row("💾 전체 스토리지", f"{usage_gb} GB / {limit_gb} GB ({gauge_bar})")
    else:
        table.add_row("💾 전체 스토리지 사용량", f"{usage_gb} GB (무제한/기관)")

    table.add_row("📁 드라이브 순수 사용", f"{account_info.get('drive_usage_gb', 0)} GB")

    dashboard_console.print(table)


# ======== 노트 ========
# 1 NO_COLOR / TERM=dumb 비활성화 규칙
#   설명: NO_COLOR가 빈 문자열이 아닌 값으로 설정되거나 TERM=dumb이면 force_terminal=False·color_system=None으로 PTY에서도 ANSI 코드를 완전히 억제한다.
#   관련: NO_COLOR (https://no-color.org/)
# 2 표준출력/표준오류 콘솔 분리
#   설명: 정상 데이터는 console(stdout), 모든 오류 메시지는 error_console(stderr)로 분리해 JSON 파이프와 스크립트 파싱을 오염시키지 않는다.
#   관련: CLIG.dev (https://clig.dev/#output)
# 3 한 줄 정화
#   설명: 비출력 제어문자를 공백으로 바꾸고 공백을 접는다. 파일명에 줄바꿈이 있어도 트리 출력이 깨지지 않는다.
#   관련: 『굳코드 배드코드』 Ch.2(출력 인젝션 방어)
# 4 세부분야별 묶기
#   설명: 분류 카탈로그에 없는 세부분야 ID가 나오면 ValueError로 막는다(분류기가 이미 걸렀어야 할 불변식).
#   관련: src/doctree/content_taxonomy/category_classifier.py
# 5 분류 트리 출력
#   설명: 고정 분류 트리 순서 그대로, 빈 세부분야도 (0)으로 보여 주고 마지막에 [미분류·검토 대기] 목록을 붙인다.
#   관련: config/category_tree.yaml
# 6 계정 대시보드
#   설명: 사용자 이름·이메일에 Rich 마크업 문자('[')가 포함돼도 escape로 이스케이프해 표시가 깨지지 않게 한다.
#   관련: 『굳코드 배드코드』 Ch.2(출력 인젝션 방어)
