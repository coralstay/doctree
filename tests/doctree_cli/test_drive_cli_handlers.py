# ---
# title: test_drive_cli_handlers
# description: drive_cli_handlers(auth·status·update) 경계 보호·Rich 마크업 안전성·파사드 비섀도잉 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] auth·status·update 드라이브 핸들러의 @boundary_guarded 일관성, Rich markup=False 대괄호 안전성,
#   그리고 command_dispatcher.__getattr__ 비캐싱으로 인한 직접 모듈 패치 비섀도잉을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 경계 검증, 『클린 소프트웨어』 ADP, 『만들면서 배우는 클린아키텍처』 DIP.
# [동작] 입력: 대괄호 포함 경로·모킹 드라이브·직접 모듈 패치 → 처리: cmd_update/cmd_status 실행
#   → 출력: 종료 코드 0·stdout 출력·직접 패치 반영 단언.
# [확인] pytest tests/doctree_cli/test_drive_cli_handlers.py 통과.
# [한계] Google Drive OAuth 브라우저 상호작용은 모킹된 서비스 객체로 대체한다.
"""`drive_cli_handlers.py` auth·status·update 경계·마크업 안전성·비섀도잉 테스트."""
from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import MagicMock, patch

from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.doctree_cli import drive_cli_handlers as dch
from doctree.doctree_cli.drive_cli_handlers import cmd_auth, cmd_status, cmd_update


def test_all_drive_handlers_are_boundary_guarded() -> None:
    """모든 드라이브 CLI 핸들러가 @boundary_guarded로 일관 보호되는지 확인한다."""
    for handler in (cmd_auth, cmd_status, cmd_update):
        assert getattr(handler, "is_boundary_guarded", False) is True


def test_cmd_update_markup_safe_and_non_shadowing_direct_handler_patch(tmp_path: Path) -> None:
    """[Rich MarkupError + 파사드 비섀도잉 회귀] '[/red]' 경로 안전 처리 및 getattr(cli, ...) 이후 직접 패치 반영을 검증한다."""
    # 파사드 속성을 먼저 읽더라도 command_dispatcher.__dict__에 캐시되지 않아야 한다
    _ = cli.SNAPSHOTS_DIR
    _ = cli.VT_CACHE_FILE
    assert "SNAPSHOTS_DIR" not in vars(cli)
    assert "VT_CACHE_FILE" not in vars(cli)

    snaps_dir = tmp_path / "snaps_[/red]_dir"
    cat_tree = tmp_path / "tree.yaml"
    cat_map = tmp_path / "map.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n  - id: db\n    name: DB\n    subcategories:\n      - id: db.sql\n        name: SQL\n",
        encoding="utf-8",
    )
    cat_map.write_text(
        "schema_version: 1\ncontents:\n  - file_id: b1\n    title: '[red]Book[/red]'\n    category_id: db.sql\n",
        encoding="utf-8",
    )
    fake_drive = MagicMock()
    fake_drive.service = MagicMock()
    fake_drive.list_pdf_files.return_value = [
        {"id": "b1", "name": "[red]Book[/red].pdf", "folder_path": "", "size_bytes": 100, "sha256": "a" * 64}
    ]
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    # 직접 핸들러 모듈의 SNAPSHOTS_DIR를 패치해도 getattr(cli, 'SNAPSHOTS_DIR')에 가려지지 않고 반영된다
    with (
        patch.object(dch, "SNAPSHOTS_DIR", str(snaps_dir)),
        patch.object(dch, "VT_CACHE_FILE", str(tmp_path / ".vt.json")),
        patch.object(cli, "build_drive", return_value=fake_drive),
        patch.object(cli, "console", Console(file=out_buf, color_system=None, force_terminal=False, width=160)),
        patch.object(cli, "error_console", Console(file=err_buf, color_system=None, force_terminal=False, width=160)),
    ):
        rc = cli.main([
            "update",
            "--category-tree", str(cat_tree),
            "--content-map", str(cat_map),
        ])
    assert rc == 0, err_buf.getvalue()
    assert str(snaps_dir) in out_buf.getvalue()
    assert list(snaps_dir.glob("*.json"))


def test_cmd_update_forwards_virustotal_api_key_override_or_none(tmp_path: Path) -> None:
    """[Round 4 변이 회귀] cmd_update가 VIRUSTOTAL_API_KEY를 audit_drive_records에 None으로 드롭하지 않고 전달한다."""
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext
    from doctree.pdf_threat_audit import threat_intel_client as tic

    cat_tree = tmp_path / "tree.yaml"
    cat_map = tmp_path / "map.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n  - id: db\n    name: DB\n    subcategories:\n      - id: db.sql\n        name: SQL\n",
        encoding="utf-8",
    )
    cat_map.write_text(
        "schema_version: 1\ncontents:\n  - file_id: b1\n    title: Book\n    category_id: db.sql\n",
        encoding="utf-8",
    )
    fake_drive = MagicMock()
    fake_drive.service = MagicMock()
    fake_drive.list_pdf_files.return_value = [
        {"id": "b1", "name": "Book.pdf", "folder_path": "", "size_bytes": 100, "sha256": "a" * 64}
    ]
    argv = [
        "update",
        "--snapshots-dir", str(tmp_path / "snaps"),
        "--category-tree", str(cat_tree),
        "--content-map", str(cat_map),
    ]
    with patch.object(tic, "audit_drive_records", return_value=(0, [])) as mock_audit:
        ctx_key = CliRuntimeContext(
            console=Console(file=io.StringIO(), color_system=None, force_terminal=False),
            overrides={
                "build_drive": lambda: fake_drive,
                "VIRUSTOTAL_API_KEY": "drive-vt-secret",
                "VT_CACHE_FILE": str(tmp_path / ".vt.json"),
            },
        )
        assert cli.main(argv, runtime_context=ctx_key) == 0
    assert mock_audit.call_args.kwargs["api_key"] == "drive-vt-secret"

    with patch.object(tic, "audit_drive_records", return_value=(0, [])) as mock_audit_empty:
        ctx_empty = CliRuntimeContext(
            console=Console(file=io.StringIO(), color_system=None, force_terminal=False),
            overrides={
                "build_drive": lambda: fake_drive,
                "VIRUSTOTAL_API_KEY": "",
                "VT_CACHE_FILE": str(tmp_path / ".vt.json"),
            },
        )
        assert cli.main(argv, runtime_context=ctx_empty) == 0
    assert mock_audit_empty.call_args.kwargs["api_key"] is None

    # 기본 print_account_dashboard 분기(:73) 검증
    fake_drive.get_account_and_quota.return_value = None
    out_status = io.StringIO()
    status_ctx = CliRuntimeContext(
        console=Console(file=out_status, color_system=None, force_terminal=False),
        overrides={"build_drive": lambda: fake_drive},
    )
    assert cli.main(["status"], runtime_context=status_ctx) == 0


def test_cmd_update_round5_vt_error_fail_closed_preserves_snapshot(tmp_path: Path) -> None:
    """[Round 5 CWE-636 회귀] VT 조회 오류 발생 시 update --strict는 스냅샷을 저장하지 않고 종료 1을 반환한다."""
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext
    from doctree.pdf_threat_audit import threat_intel_client as tic

    snaps_dir = tmp_path / "snaps"
    cat_tree = tmp_path / "tree.yaml"
    cat_map = tmp_path / "map.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n  - id: db\n    name: DB\n    subcategories:\n      - id: db.sql\n        name: SQL\n",
        encoding="utf-8",
    )
    cat_map.write_text(
        "schema_version: 1\ncontents:\n  - file_id: b1\n    title: Book\n    category_id: db.sql\n",
        encoding="utf-8",
    )
    fake_drive = MagicMock()
    fake_drive.service = MagicMock()
    fake_drive.list_pdf_files.return_value = [
        {"id": "b1", "name": "Book.pdf", "folder_path": "", "size_bytes": 100, "sha256": "a" * 64}
    ]
    base_argv = [
        "update",
        "--snapshots-dir", str(snaps_dir),
        "--category-tree", str(cat_tree),
        "--content-map", str(cat_map),
    ]
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=160),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=160),
        overrides={
            "build_drive": lambda: fake_drive,
            "VIRUSTOTAL_API_KEY": "real-key",
            "VT_CACHE_FILE": str(tmp_path / ".vt.json"),
        },
    )
    with patch.object(tic._VT_SAFE_OPENER, "open", side_effect=OSError("VT unreachable")):  # noqa: SLF001
        rc_strict = cli.main([*base_argv, "--strict"], runtime_context=ctx)
    assert rc_strict == 1
    assert not snaps_dir.exists()
    assert "VirusTotal 조회 오류" in err_buf.getvalue()
    assert "기존 스냅샷은 그대로 두었습니다." in err_buf.getvalue()

    # 비-엄격 모드에서는 stderr 경고 후 저장하되 VT 확인 1건으로 거짓 보고하지 않는다
    out_non_strict = io.StringIO()
    err_non_strict = io.StringIO()
    ctx_non_strict = CliRuntimeContext(
        console=Console(file=out_non_strict, color_system=None, force_terminal=False, width=160),
        error_console=Console(file=err_non_strict, color_system=None, force_terminal=False, width=160),
        overrides={
            "build_drive": lambda: fake_drive,
            "VIRUSTOTAL_API_KEY": "real-key",
            "VT_CACHE_FILE": str(tmp_path / ".vt.json"),
        },
    )
    with patch.object(tic._VT_SAFE_OPENER, "open", side_effect=OSError("VT unreachable")):  # noqa: SLF001
        rc_non_strict = cli.main(base_argv, runtime_context=ctx_non_strict)
    assert rc_non_strict == 0
    assert "VirusTotal 조회 오류" in err_non_strict.getvalue()
    assert "VirusTotal(SHA-256) 확인:" not in out_non_strict.getvalue()


def test_drive_cli_r5b_auth_status_dashboard_and_unauth_guards() -> None:
    """[Round 5b 변이 회귀] auth/status 대시보드 주입·기본 build_drive·미인증 거부·update 파서 등록을 검증한다."""
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext

    help_ns = cli.build_parser().parse_args(["help", "update"])
    assert help_ns.topic_parsers[("update",)] is not None

    fake_drive = MagicMock()
    fake_drive.service = MagicMock()
    fake_drive.get_account_and_quota.return_value = {"email": "u@example.com", "used_bytes": 0, "limit_bytes": 10}
    with patch.object(dch, "build_drive", return_value=fake_drive) as mock_default_build:
        assert dch._build_active_drive(CliRuntimeContext()) is fake_drive  # noqa: SLF001
        mock_default_build.assert_called_once()

    captured_dash: list[object] = []
    auth_out = io.StringIO()
    ctx_auth = CliRuntimeContext(
        console=Console(file=auth_out, color_system=None, force_terminal=False),
        overrides={
            "build_drive": lambda: fake_drive,
            "print_account_dashboard": lambda info: captured_dash.append(info),
        },
    )
    assert cli.main(["auth"], runtime_context=ctx_auth) == 0
    assert len(captured_dash) == 1 and "구글 드라이브 연동 성공" in auth_out.getvalue()

    unauth_drive = MagicMock(service=None)
    ctx_unauth = CliRuntimeContext(
        error_console=Console(file=io.StringIO(), color_system=None, force_terminal=False),
        overrides={"build_drive": lambda: unauth_drive},
    )
    assert cli.main(["status"], runtime_context=ctx_unauth) == 1
    assert cli.main(["update"], runtime_context=ctx_unauth) == 1


def test_drive_cli_r5b_empty_records_and_vt_threat_count_reporting(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] 0건 PDF 거부 및 VT 위협 감지(strict 차단 / non-strict 위협 건수 출력)를 검증한다."""
    from doctree.doctree_cli.cli_runtime import CliRuntimeContext
    from doctree.pdf_threat_audit import threat_intel_client as tic
    from doctree.pdf_threat_audit.pdf_audit_models import VerdictStatus, VtVerdict

    empty_drive = MagicMock(service=MagicMock())
    empty_drive.list_pdf_files.return_value = []
    ctx_empty = CliRuntimeContext(
        console=Console(file=io.StringIO(), color_system=None, force_terminal=False),
        error_console=Console(file=io.StringIO(), color_system=None, force_terminal=False),
        overrides={"build_drive": lambda: empty_drive},
    )
    assert cli.main(["update"], runtime_context=ctx_empty) == 1

    cat_tree = tmp_path / "tree.yaml"
    cat_map = tmp_path / "map.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n  - id: db\n    name: DB\n    subcategories:\n      - id: db.sql\n        name: SQL\n",
        encoding="utf-8",
    )
    cat_map.write_text(
        "schema_version: 1\ncontents:\n  - file_id: b1\n    title: Book\n    category_id: db.sql\n",
        encoding="utf-8",
    )
    fake_drive = MagicMock(service=MagicMock())
    fake_drive.list_pdf_files.return_value = [
        {"id": "b1", "name": "Book.pdf", "folder_path": "", "size_bytes": 100, "sha256": "a" * 64}
    ]
    bad_verdict = VtVerdict(sha256="a" * 64, status=VerdictStatus.MALICIOUS, malicious=3)
    out_vt, err_vt = io.StringIO(), io.StringIO()
    ctx_vt = CliRuntimeContext(
        console=Console(file=out_vt, color_system=None, force_terminal=False, width=160),
        error_console=Console(file=err_vt, color_system=None, force_terminal=False, width=160),
        overrides={"build_drive": lambda: fake_drive, "VT_CACHE_FILE": str(tmp_path / ".vt.json")},
    )
    argv = ["update", "--snapshots-dir", str(tmp_path / "snaps"), "--category-tree", str(cat_tree), "--content-map", str(cat_map)]
    with patch.object(tic, "audit_drive_records", return_value=(2, [({"name": "Book.pdf"}, bad_verdict)])):
        assert cli.main([*argv, "--strict"], runtime_context=ctx_vt) == 1
        assert "VirusTotal 위협 감지 1건" in err_vt.getvalue()
        assert cli.main(argv, runtime_context=ctx_vt) == 0
        assert "확인: 2건 · 위협 1건" in out_vt.getvalue()

