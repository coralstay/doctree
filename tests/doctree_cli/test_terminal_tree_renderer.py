# ---
# title: test_terminal_tree_renderer
# description: 터미널 트리 포맷터와 대시보드 렌더러의 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 터미널 트리 포매터의 제어문자 정화·트리 꺾쇠 구조·로컬 감사 사유 카운트·Rich 마크업 이스케이프·
#   음수 게이지 클램핑 및 계정 대시보드의 동적 NO_COLOR/TERM=dumb ANSI 0바이트 억제를 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4-5, ISO/IEC/IEEE 29119-4:2021, ISTQB CTFL v4.0.1 §4.3,
#   Papadakis et al. (2019), NO_COLOR (https://no-color.org/), CLIG.dev (https://clig.dev/#output).
# [동작] 분류 트리 포매팅, 게이지 바 경계값, Hypothesis 제어문자 퍼징 및 동적 NO_COLOR/TERM=dumb 대시보드 출력을 단언한다.
# [확인] pytest tests/doctree_cli/test_terminal_tree_renderer.py 통과.
# [한계] 실제 터미널 에뮬레이터 색공간 렌더링은 Rich Console(force_terminal=True) 모사로 검증한다.
"""터미널 출력 포맷터 및 대시보드(src.doctree_cli.terminal_tree_renderer) 단위 테스트."""
import io
import unicodedata
from unittest.mock import patch

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from rich.console import Console

from doctree.content_taxonomy.category_classifier import (
    Category,
    ClassificationCatalog,
    ClassificationResult,
    ClassifiedContent,
    Subcategory,
)
from doctree.doctree_cli import terminal_tree_renderer as ui
from doctree.doctree_cli.terminal_tree_renderer import _single_line
from doctree.pdf_threat_audit.pdf_byte_inspector import DANGEROUS_PDF_TAGS, LocalPdfAudit
from doctree.pdf_threat_audit.threat_intel_client import VerdictStatus, VtVerdict


def test_format_classification_summary_renders_tree_and_unclassified_paths():
    catalog = ClassificationCatalog(
        categories=(
            Category(
                id="cs",
                name="컴퓨터\n과학\x7f",
                subcategories=(
                    Subcategory(id="cs.algo", name="알고리즘"),
                    Subcategory(id="cs.os", name="운영체제"),
                ),
            ),
            Category(
                id="db",
                name="데이터베이스",
                subcategories=(
                    Subcategory(id="db.sql", name="SQL"),
                    Subcategory(id="db.nosql", name="NoSQL"),
                ),
            ),
        ),
        assignments=(),
    )
    result = ClassificationResult(
        catalog=catalog,
        contents=(
            ClassifiedContent(record={"id": "1", "name": "알고리즘A.pdf", "folder_path": "CS"}, category_id="cs.algo"),
            ClassifiedContent(record={"id": "4", "name": "알고리즘B.pdf", "folder_path": "CS"}, category_id="cs.algo"),
            ClassifiedContent(record={"id": "5", "name": "SQL입문.pdf", "folder_path": "DB"}, category_id="db.sql"),
            ClassifiedContent(record={"id": "6", "name": "NoSQL-A.pdf", "folder_path": "DB"}, category_id="db.nosql"),
            ClassifiedContent(record={"id": "7", "name": "NoSQL-B.pdf", "folder_path": "DB"}, category_id="db.nosql"),
            ClassifiedContent(record={"id": "2", "name": "미분류_폴더.pdf", "folder_path": "기타/"}, category_id=None),
            ClassifiedContent(record={"id": "3", "name": "미분류_루트.pdf", "folder_path": ""}, category_id=None),
        ),
    )

    summary = ui.format_classification_summary(result)
    expected = (
        "파일 7개 · 분류 5권 · 미분류 2권\n"
        "\n"
        "콘텐츠 목록\n"
        "├── 1. 컴퓨터 과학\n"
        "│   ├── 알고리즘 (2)\n"
        "│   │   ├── 알고리즘A.pdf\n"
        "│   │   └── 알고리즘B.pdf\n"
        "│   └── 운영체제 (0)\n"
        "└── 2. 데이터베이스\n"
        "    ├── SQL (1)\n"
        "    │   └── SQL입문.pdf\n"
        "    └── NoSQL (2)\n"
        "        ├── NoSQL-A.pdf\n"
        "        └── NoSQL-B.pdf\n"
        "\n"
        "[미분류·검토 대기]\n"
        "- 미분류_루트.pdf (id=3, path=미분류_루트.pdf)\n"
        "- 미분류_폴더.pdf (id=2, path=기타/미분류_폴더.pdf)\n"
    )
    assert summary == expected

    # 분류표에 존재하지 않는 category_id가 들어오면 ValueError 발생
    bad_result = ClassificationResult(
        catalog=catalog,
        contents=(ClassifiedContent(record={"id": "9", "name": "이상값.pdf"}, category_id="unknown.sub"),),
    )
    with pytest.raises(ValueError, match="분류표에 없는 세부분야 ID"):
        ui.format_classification_summary(bad_result)


def test_print_account_dashboard_outputs_none_limited_and_unlimited_storage():
    buf = io.StringIO()
    with patch("doctree.doctree_cli.terminal_tree_renderer.console", Console(file=buf, width=120, color_system=None)):
        ui.print_account_dashboard(None)
        ui.print_account_dashboard({
            "name": "coralstay",
            "email": "coralstay@example.com",
            "limit_gb": 100.0,
            "usage_gb": 25.0,
            "drive_usage_gb": 20.0,
            "usage_percent": 25.0,
        })
        ui.print_account_dashboard({
            "name": "OrgUser",
            "email": "org@example.com",
            "limit_gb": None,
            "usage_gb": 50.0,
            "drive_usage_gb": 45.0,
            "usage_percent": 0.0,
        })
    out = buf.getvalue()
    assert "건너뜁니다" in out
    assert "coralstay" in out
    assert "25.0 GB / 100.0 GB" in out
    assert "50.0 GB (무제한/기관)" in out


@settings(max_examples=80, deadline=None)
@given(
    raw_text=st.text(max_size=60),
    valid_header=st.booleans(),
    valid_eof=st.booleans(),
    tags=st.lists(
        st.sampled_from([label for _, label in DANGEROUS_PDF_TAGS]),
        max_size=3,
        unique=True,
    ).map(tuple),
    vt_verdict=st.one_of(
        st.none(),
        st.builds(
            VtVerdict,
            sha256=st.just("a" * 64),
            status=st.sampled_from(list(VerdictStatus)),
            malicious=st.integers(min_value=0, max_value=5),
            suspicious=st.integers(min_value=0, max_value=5),
        ),
    ),
)
@example(
    raw_text="한글\x85\x9b[31m\u2028\u2029\u200b\u1100\u1161",
    valid_header=True,
    valid_eof=True,
    tags=(),
    vt_verdict=VtVerdict(sha256="a" * 64, status=VerdictStatus.SUSPICIOUS, malicious=0, suspicious=3),
)
@example(
    raw_text="정상",
    valid_header=True,
    valid_eof=True,
    tags=(),
    vt_verdict=VtVerdict(sha256="a" * 64, status=VerdictStatus.CLEAN, malicious=2, suspicious=0),
)
def test_property_fuzz_single_line_and_audit_reasons_biconditional(
    raw_text: str,
    valid_header: bool,
    valid_eof: bool,
    tags: tuple[str, ...],
    vt_verdict: VtVerdict | None,
) -> None:
    """_single_line의 C0/C1/비가시 제어문자 제거·멱등성과 LocalPdfAudit.is_safe ⟺ (reasons == []) 동치 불변식을 검증한다."""
    line = _single_line(raw_text)
    assert _single_line(line) == line
    assert _single_line(unicodedata.normalize("NFD", raw_text)) == line
    assert "\n" not in line and "\r" not in line
    assert all(ch.isprintable() for ch in line)

    audit = LocalPdfAudit(
        path="/tmp/fuzz.pdf",
        sha256="a" * 64,
        valid_pdf_header=valid_header,
        valid_pdf_eof=valid_eof,
        dangerous_tags=tags,
        vt_verdict=vt_verdict,
    )
    reasons = ui.format_local_audit_reasons(audit)
    assert audit.is_safe is (len(reasons) == 0)
    if vt_verdict and vt_verdict.is_flagged:
        expected_cnt = vt_verdict.malicious if vt_verdict.malicious > 0 else vt_verdict.suspicious
        assert f"VT={vt_verdict.status}({expected_cnt})" in reasons


@pytest.mark.parametrize(
    "usage_percent, expected_filled",
    [
        (-10.0, 0),
        (0.0, 0),
        (4.9, 0),
        (5.0, 1),
        (50.0, 10),
        (100.0, 20),
        (125.0, 20),
    ],
)
def test_storage_quota_gauge_boundary_values(usage_percent: float, expected_filled: int) -> None:
    """print_account_dashboard의 20칸 게이지 바 경계값(0%, 4.9%, 5.0%, 100%, 125% 상한 클램핑)을 검증한다."""
    buf = io.StringIO()
    test_console = Console(file=buf, width=120, force_terminal=False, color_system=None)
    with patch.object(ui, "console", test_console):
        ui.print_account_dashboard(
            {
                "name": "BoundaryUser",
                "email": "boundary@example.com",
                "limit_gb": 100.0,
                "usage_gb": usage_percent,
                "drive_usage_gb": usage_percent,
                "usage_percent": usage_percent,
            }
        )
    expected_bar = "[" + ("█" * expected_filled) + ("░" * (20 - expected_filled)) + "]"
    assert expected_bar in buf.getvalue()


def test_print_account_dashboard_honors_dynamic_no_color_and_dumb_term(monkeypatch: pytest.MonkeyPatch) -> None:
    """[NO_COLOR/TERM=dumb 회귀] 컬러 TTY Console 생성 이후 NO_COLOR=1 또는 TERM=dumb이 설정돼도 ANSI 이스케이프 0바이트를 출력한다."""
    sample = {
        "name": "DynamicUser",
        "email": "dyn@example.com",
        "limit_gb": 50.0,
        "usage_gb": 10.0,
        "drive_usage_gb": 8.0,
        "usage_percent": 20.0,
    }
    for env_patch in ({"NO_COLOR": "1", "TERM": "xterm-256color"}, {"NO_COLOR": "", "TERM": "dumb"}):
        buf = io.StringIO()
        tty_console = Console(file=buf, width=120, force_terminal=True, color_system="truecolor")
        monkeypatch.setenv("NO_COLOR", env_patch["NO_COLOR"])
        monkeypatch.setenv("TERM", env_patch["TERM"])
        with patch.object(ui, "console", tty_console):
            ui.print_account_dashboard(None)
            ui.print_account_dashboard(sample)
            ui.print_account_dashboard(sample, target_console=tty_console)
        rendered = buf.getvalue()
        assert "\x1b" not in rendered, f"ANSI leaked under {env_patch}: {rendered!r}"
        assert "DynamicUser" in rendered


def test_vt_reason_counts_rich_markup_escape_missing_defaults_and_build_console(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[Round 4 변이·GD-19/20 회귀] VT 카운트 경계, Rich 마크업 인젝션 이스케이프, 누락 필드 기본값, build_console을 검증한다."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("TERM", raising=False)
    # 1) VT 사유 카운트 정확 검증 (malicious > 0 -> >= 0 / > 1 / > -1 변이 킬)
    susp_audit = LocalPdfAudit(
        path="/tmp/s.pdf",
        sha256="a" * 64,
        valid_pdf_header=True,
        valid_pdf_eof=True,
        dangerous_tags=(),
        vt_verdict=VtVerdict(sha256="a" * 64, status=VerdictStatus.SUSPICIOUS, malicious=0, suspicious=3),
    )
    assert ui.format_local_audit_reasons(susp_audit) == ["VT=suspicious(3)"]

    mal1_audit = LocalPdfAudit(
        path="/tmp/m.pdf",
        sha256="a" * 64,
        valid_pdf_header=True,
        valid_pdf_eof=True,
        dangerous_tags=(),
        vt_verdict=VtVerdict(sha256="a" * 64, status=VerdictStatus.MALICIOUS, malicious=1, suspicious=0),
    )
    assert ui.format_local_audit_reasons(mal1_audit) == ["VT=malicious(1)"]

    clean_mal1 = LocalPdfAudit(
        path="/tmp/cm.pdf",
        sha256="a" * 64,
        valid_pdf_header=True,
        valid_pdf_eof=True,
        dangerous_tags=(),
        vt_verdict=VtVerdict(sha256="a" * 64, status=VerdictStatus.CLEAN, malicious=1, suspicious=4),
    )
    assert ui.format_local_audit_reasons(clean_mal1) == ["VT=clean(1)"]

    # 2) GD-19: 사용자 이름/이메일 Rich 마크업 인젝션이 파싱되지 않고 대괄호 원문 그대로 출력된다 + 누락 기본값 0 검증
    buf = io.StringIO()
    plain_console = Console(file=buf, width=160, force_terminal=False, color_system=None)
    ui.print_account_dashboard(
        {
            "name": "[bold red]evil[/bold red]",
            "email": "[link=http://x]a@b[/link]",
            "limit_gb": 10.0,
        },
        target_console=plain_console,
    )
    rendered = buf.getvalue()
    assert "[bold red]evil[/bold red]" in rendered
    assert "[link=http://x]a@b[/link]" in rendered
    assert "0 GB / 10.0 GB ([░░░░░░░░░░░░░░░░░░░░] 0.0%)" in rendered

    # 3) Round 5 CWE-150 회귀: OSC 52 클립보드/CSI ANSI 터미널 이스케이프 시퀀스가 출력에서 완전 제거된다
    ansi_buf = io.StringIO()
    ansi_console = Console(file=ansi_buf, width=160, force_terminal=False, color_system=None, no_color=True)
    ui.print_account_dashboard(
        {
            "name": "Alice\x1b]52;c;cHduZWQ=\x07",
            "email": "a@b.com\x1b[31mRED",
            "limit_gb": 10.0,
        },
        target_console=ansi_console,
    )
    ansi_out = ansi_buf.getvalue()
    assert "\x1b" not in ansi_out
    assert "\x07" not in ansi_out
    assert "cHduZWQ=" not in ansi_out
    assert "Alice" in ansi_out
    assert "a@b.comRED" in ansi_out
    assert "0 GB" in rendered

    # 3) build_console 직접 검증 (NO_COLOR / TERM=dumb vs 기본)
    c_no = ui.build_console(stderr=False, env={"NO_COLOR": "1"})
    c_dumb = ui.build_console(stderr=True, env={"TERM": "dumb"})
    c_default = ui.build_console(stderr=False, env={})
    c_err_default = ui.build_console(stderr=True, env={"TERM": "xterm-256color"})
    assert c_no.no_color is True and c_no.color_system is None and c_no.stderr is False
    assert c_dumb.no_color is True and c_dumb.color_system is None and c_dumb.stderr is True
    assert c_default.no_color is False and c_default.stderr is False
    assert c_err_default.no_color is False and c_err_default.stderr is True


