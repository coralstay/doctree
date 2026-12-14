# ---
# title: test_audit_cli_handlers
# description: audit_cli_handlers(classify·audit) 단위·Pairwise(PW-1)·동적 파사드 오버라이드 회귀 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] `audit --tree --fast --track` 조합에서 --track 검증이 무음 생략되던 회귀 결함(EC-30),
#   audit 5종 플래그 2-way Pairwise 조합, 그리고 `classify`의 지연 기본값 해석(CATEGORY_TREE_FILE /
#   CONTENT_CATEGORY_MAP_FILE 파사드·CliRuntimeContext 오버라이드 계약)을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 조합·경계 검증, 『오브젝트』 Ch.6(일관된 인터페이스 계약),
#   NIST Combinatorial Testing (Pairwise 2-way).
# [동작] 입력: 격리 워크스페이스·Pairwise 플래그·파사드/컨텍스트 오버라이드 → 처리: cmd_audit/cmd_classify 실행
#   → 출력: 트랙 실패 검출·종료 코드·오버라이드 적용 단언.
# [확인] pytest tests/doctree_cli/test_audit_cli_handlers.py 통과.
# [한계] VirusTotal 실시간 네트워크 호출은 로컬 캐시로 대체한다.
"""`audit_cli_handlers.py` classify 지연 기본값·audit Pairwise(PW-1)·트랙 회귀 테스트."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from rich.console import Console

from doctree.doctree_cli import audit_cli_handlers as ach
from doctree.doctree_cli import command_dispatcher as cli
from doctree.doctree_cli.audit_cli_handlers import cmd_audit, cmd_classify
from doctree.doctree_cli.cli_runtime import CliRuntimeContext
from doctree.runtime_env.workspace_settings import WorkspaceSettings


def _seed_audit_workspace(tmp_path: Path, *, break_track: bool, break_tree: bool) -> dict[str, Path]:
    ws = tmp_path / "ws"
    book_dir = ws / "databases" / "contents" / "SqlBook"
    book_dir.mkdir(parents=True)
    pdf_bytes = b"%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n"
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
    (book_dir / "SqlBook.pdf").write_bytes(pdf_bytes)
    if break_tree:
        (ws / "databases" / "practice" / "GhostOrphan").mkdir(parents=True)

    (ws / "databases" / ".doctree-track.yaml").write_text(
        yaml.safe_dump({"schema_version": 1, "track": "databases", "target_lang": "python"}, allow_unicode=True),
        encoding="utf-8",
    )
    if break_track:
        bad_ir = ws / "databases" / "content_data" / "SqlBook"
        bad_ir.mkdir(parents=True)
        (bad_ir / "chap01.txt").write_text(
            "title: Broken\n=== CONCEPT ===\nbad\n=== TARGET_CODE ===\ndef broken(:\n",
            encoding="utf-8",
        )
    else:
        from doctree.runtime_env.project_scaffolder import scaffold_project

        scaffold_project("handcrafted", ws / "databases")

    cat_tree = tmp_path / "category_tree.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n"
        "  - id: databases\n    name: DB\n    subcategories:\n      - id: databases.sql\n        name: SQL\n",
        encoding="utf-8",
    )
    cat_map = tmp_path / "content_map.yaml"
    cat_map.write_text(
        "schema_version: 1\ncontents:\n  - file_id: f1\n    title: SqlBook\n    category_id: databases.sql\n",
        encoding="utf-8",
    )
    snaps = tmp_path / "snapshots"
    snaps.mkdir()
    (snaps / "2026-12-12.json").write_text(
        json.dumps({"count": 1, "records": [{"id": "f1", "name": "SqlBook.pdf", "sha256": pdf_sha, "size_bytes": len(pdf_bytes)}]}),
        encoding="utf-8",
    )
    return {
        "ws": ws,
        "cat_tree": cat_tree,
        "cat_map": cat_map,
        "snaps": snaps,
        "vt_cache": tmp_path / ".vt.json",
    }


def test_audit_tree_fast_track_never_silently_skips_track_audit(tmp_path: Path) -> None:
    """EC-30 회귀 방지: `audit --tree --fast --track --strict`가 트랙 스캐폴드/IR 결함을 반드시 포착한다."""
    env = _seed_audit_workspace(tmp_path, break_track=True, break_tree=False)
    buf = io.StringIO()
    with patch.object(cli, "console", Console(file=buf, color_system=None, force_terminal=False, width=140)):
        rc = cli.main([
            "audit",
            "--tree",
            "--fast",
            "--track",
            "--strict",
            "--workspace-dir",
            str(env["ws"]),
            "--snapshots-dir",
            str(env["snaps"]),
            "--category-tree",
            str(env["cat_tree"]),
            "--content-map",
            str(env["cat_map"]),
        ])
    output = buf.getvalue()
    assert rc == 1
    assert "category_tree.yaml 분류 그래프" in output
    assert "트랙 점검 실패 (databases)" in output


_PW1_AUDIT_COMBINATIONS = (
    (False, False, False, False, False),
    (False, False, True, True, True),
    (False, True, False, True, True),
    (False, True, True, False, False),
    (True, False, False, True, False),
    (True, False, True, False, True),
    (True, True, False, False, True),
    (True, True, True, True, False),
)


@pytest.mark.parametrize(("tree", "fast", "track", "strict", "no_color"), _PW1_AUDIT_COMBINATIONS)
def test_pairwise_audit_flag_combinations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tree: bool,
    fast: bool,
    track: bool,
    strict: bool,
    no_color: bool,
) -> None:
    """[Pairwise PW-1] audit 5대 플래그 2-way 쌍대 조합이 예측 가능한 종료 코드와 출력을 반환한다."""
    env = _seed_audit_workspace(tmp_path, break_track=False, break_tree=True)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "1")
    else:
        monkeypatch.delenv("NO_COLOR", raising=False)

    argv = [
        "audit",
        "--workspace-dir",
        str(env["ws"]),
        "--snapshots-dir",
        str(env["snaps"]),
        "--category-tree",
        str(env["cat_tree"]),
        "--content-map",
        str(env["cat_map"]),
        "--vt-cache",
        str(env["vt_cache"]),
    ]
    if tree:
        argv.append("--tree")
    if fast:
        argv.append("--fast")
    if track:
        argv.append("--track")
    if strict:
        argv.append("--strict")

    buf = io.StringIO()
    err_buf = io.StringIO()
    with (
        patch.object(cli, "console", Console(file=buf, color_system=None, force_terminal=False, width=140)),
        patch.object(cli, "error_console", Console(file=err_buf, color_system=None, force_terminal=False, width=140)),
    ):
        rc = cli.main(argv)

    expected_rc = 1 if (strict and tree) else 0
    assert rc == expected_rc
    assert err_buf.getvalue() == ""
    if track:
        assert "트랙 무결성 통과" in buf.getvalue()


def test_classify_honors_lazy_facade_and_context_overrides_and_non_shadowing(tmp_path: Path) -> None:
    """[파사드 오버라이드 + 비섀도잉 회귀] classify가 CATEGORY_TREE_FILE/CONTENT_CATEGORY_MAP_FILE·직접 패치를 지연 해석한다."""
    parser = cli.build_parser()
    parsed = parser.parse_args(["classify"])
    assert parsed.category_tree is None
    assert parsed.content_map is None

    env = _seed_audit_workspace(tmp_path, break_track=False, break_tree=False)
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    # 1) 파사드 오버라이드: classify가 command_dispatcher.CATEGORY_TREE_FILE/CONTENT_CATEGORY_MAP_FILE을 반영한다
    with (
        patch.object(cli, "SNAPSHOTS_DIR", str(env["snaps"])),
        patch.object(cli, "CATEGORY_TREE_FILE", str(env["cat_tree"])),
        patch.object(cli, "CONTENT_CATEGORY_MAP_FILE", str(env["cat_map"])),
        patch.object(cli, "console", Console(file=out_buf, color_system=None, force_terminal=False, width=140)),
        patch.object(cli, "error_console", Console(file=err_buf, color_system=None, force_terminal=False, width=140)),
    ):
        rc = cli.main(["classify", "--strict"])
    assert rc == 0, err_buf.getvalue()
    assert "SqlBook.pdf" in out_buf.getvalue()

    # 2) getattr(cli, 'SNAPSHOTS_DIR') 읽기 후에도 vars(cli)가 오염되지 않아 핸들러 직접 패치가 섀도잉되지 않는다
    _ = cli.SNAPSHOTS_DIR
    assert "SNAPSHOTS_DIR" not in vars(cli)
    out_buf2 = io.StringIO()
    with (
        patch.object(ach, "SNAPSHOTS_DIR", str(env["snaps"])),
        patch.object(ach, "CATEGORY_TREE_FILE", str(env["cat_tree"])),
        patch.object(ach, "CONTENT_CATEGORY_MAP_FILE", str(env["cat_map"])),
    ):
        ctx = CliRuntimeContext(console=Console(file=out_buf2, color_system=None, force_terminal=False, width=140))
        rc2 = cli.main(["classify", "--strict"], runtime_context=ctx)
    assert rc2 == 0
    assert "SqlBook.pdf" in out_buf2.getvalue()

    # 3) 명시적 WorkspaceSettings 주입 (전역 패치 0건)
    out_buf3 = io.StringIO()
    injected_settings = WorkspaceSettings.from_env(
        env={
            "DOCTREE_SNAPSHOTS_DIR": str(env["snaps"]),
            "DOCTREE_CATEGORY_TREE_FILE": str(env["cat_tree"]),
            "DOCTREE_CONTENT_CATEGORY_MAP_FILE": str(env["cat_map"]),
        },
        base_dir=tmp_path,
    )
    injected_ctx = CliRuntimeContext(
        settings=injected_settings,
        console=Console(file=out_buf3, color_system=None, force_terminal=False, width=140),
    )
    assert cli.main(["classify", "--strict"], runtime_context=injected_ctx) == 0
    assert "SqlBook.pdf" in out_buf3.getvalue()


def test_audit_track_detects_script_drift_and_handlers_are_boundary_guarded(tmp_path: Path) -> None:
    """audit --track이 정준 스크립트 드리프트를 탐지하며 classify/audit 핸들러 모두 @boundary_guarded로 보호된다."""
    for handler in (cmd_audit, cmd_classify):
        assert getattr(handler, "is_boundary_guarded", False) is True

    env = _seed_audit_workspace(tmp_path / "drift_ws", break_track=False, break_tree=False)
    (env["ws"] / "databases" / "scripts" / "run.sh").write_text("#!/usr/bin/env bash\necho drifted\n", encoding="utf-8")
    out_buf = io.StringIO()
    with patch.object(cli, "console", Console(file=out_buf, color_system=None, force_terminal=False, width=160)):
        rc_drift = cli.main([
            "audit",
            str(env["ws"] / "databases"),
            "--track",
            "--strict",
            "--snapshots-dir", str(env["snaps"]),
            "--vt-cache", str(env["vt_cache"]),
        ])
    assert rc_drift == 1
    assert "트랙 점검 실패 (databases)" in out_buf.getvalue()

    # Round 3 회귀: audit --help의 자가진단 시나리오 건수가 런타임(정상 1 + 고의 결함 8 = 9종)과 일치한다
    from doctree.drive_sync.workspace_tree_auditor import run_tree_auditor_self_check

    help_text = cli.build_parser().parse_args(["help", "audit"]).topic_parsers[("audit",)].format_help()
    passed, self_check_cases = run_tree_auditor_self_check()
    assert passed is True and len(self_check_cases) == 9
    assert "9종 시나리오" in help_text
    assert "정상 1종 + 8종 고의 결함(총 9종 시나리오)" in help_text


def test_audit_forwards_vt_api_key_flag_and_env_override_to_auditors(tmp_path: Path) -> None:
    """[Round 4 변이 회귀] audit가 --vt-api-key 및 VIRUSTOTAL_API_KEY 컨텍스트 값을 audit_drive_records/audit_local_pdfs에 전달한다."""
    from doctree.pdf_threat_audit import threat_intel_client as tic

    env = _seed_audit_workspace(tmp_path / "vt_fwd", break_track=False, break_tree=False)
    base_argv = [
        "audit",
        "--workspace-dir",
        str(env["ws"]),
        "--snapshots-dir",
        str(env["snaps"]),
        "--vt-cache",
        str(env["vt_cache"]),
    ]

    # 1) 명시적 --vt-api-key 전달
    with (
        patch.object(tic, "audit_drive_records", return_value=(0, [])) as mock_drive_audit,
        patch.object(tic, "audit_local_pdfs", return_value=[]) as mock_local_audit,
    ):
        assert cli.main([*base_argv, "--vt-api-key", "explicit-vt-key"]) == 0
    assert mock_drive_audit.call_args.kwargs["api_key"] == "explicit-vt-key"
    assert mock_local_audit.call_args.kwargs["api_key"] == "explicit-vt-key"

    # 2) --vt-api-key 생략 시 VIRUSTOTAL_API_KEY 컨텍스트/설정 폴백 전달, 빈 문자열은 None 정규화
    with (
        patch.object(tic, "audit_drive_records", return_value=(0, [])) as mock_drive_env,
        patch.object(tic, "audit_local_pdfs", return_value=[]) as mock_local_env,
    ):
        ctx_key = CliRuntimeContext(overrides={"VIRUSTOTAL_API_KEY": "env-vt-key"})
        assert cli.main(base_argv, runtime_context=ctx_key) == 0
    assert mock_drive_env.call_args.kwargs["api_key"] == "env-vt-key"
    assert mock_local_env.call_args.kwargs["api_key"] == "env-vt-key"

    with (
        patch.object(tic, "audit_drive_records", return_value=(0, [])) as mock_drive_empty,
        patch.object(tic, "audit_local_pdfs", return_value=[]) as mock_local_empty,
    ):
        ctx_empty = CliRuntimeContext(overrides={"VIRUSTOTAL_API_KEY": ""})
        assert cli.main(base_argv, runtime_context=ctx_empty) == 0
    assert mock_drive_empty.call_args.kwargs["api_key"] is None
    assert mock_local_empty.call_args.kwargs["api_key"] is None


def test_audit_round5_vt_error_fail_closed_and_vt_api_key_file_security(tmp_path: Path) -> None:
    """[Round 5 CWE-636/214/732 회귀] VT 조회 오류 시 --strict 종료 1·stderr 출력, --vt-api-key 경고 및 --vt-api-key-file(0600)을 검증한다."""
    from doctree.pdf_threat_audit import threat_intel_client as tic

    env = _seed_audit_workspace(tmp_path / "vt_err_ws", break_track=False, break_tree=False)
    pdf_path = env["ws"] / "databases" / "contents" / "SqlBook" / "SqlBook.pdf"

    # 1) VT 네트워크 장애 시 audit --strict는 exit 1을 반환하고 stderr에 VT 조회 오류를 출력한다
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=160),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=160),
    )
    with patch.object(tic._VT_SAFE_OPENER, "open", side_effect=OSError("network unreachable")):  # noqa: SLF001
        rc = cli.main(
            [
                "audit",
                str(pdf_path),
                "--snapshots-dir",
                str(env["snaps"]),
                "--vt-cache",
                str(env["vt_cache"]),
                "--vt-api-key",
                "test-key",
                "--strict",
            ],
            runtime_context=ctx,
        )
    assert rc == 1
    assert "VT 조회 0건" in out_buf.getvalue()
    assert "오류 1건" in out_buf.getvalue()
    assert "VT 조회 오류" in err_buf.getvalue()
    assert "--vt-api-key CLI 인자는" in err_buf.getvalue()

    # 2) --vt-api-key-file은 0600일 때만 허용하고 0644이면 거부한다
    key_file = tmp_path / "vt.key"
    key_file.write_text("file-vt-secret\n", encoding="utf-8")
    key_file.chmod(0o644)
    err_perm = io.StringIO()
    ctx_perm = CliRuntimeContext(error_console=Console(file=err_perm, color_system=None, force_terminal=False, width=160))
    rc_perm = cli.main(
        [
            "audit",
            str(pdf_path),
            "--snapshots-dir",
            str(env["snaps"]),
            "--vt-cache",
            str(env["vt_cache"]),
            "--vt-api-key-file",
            str(key_file),
        ],
        runtime_context=ctx_perm,
    )
    assert rc_perm == 1
    assert "권한이 과도" in err_perm.getvalue()

    key_file.chmod(0o600)
    with (
        patch.object(tic, "audit_drive_records", return_value=(0, [])) as mock_drive_file,
        patch.object(tic, "audit_local_pdfs", return_value=[]) as mock_local_file,
    ):
        rc_ok = cli.main(
            [
                "audit",
                str(pdf_path),
                "--snapshots-dir",
                str(env["snaps"]),
                "--vt-cache",
                str(env["vt_cache"]),
                "--vt-api-key-file",
                str(key_file),
            ],
            runtime_context=ctx,
        )
    assert rc_ok == 0
    assert mock_drive_file.call_args.kwargs["api_key"] == "file-vt-secret"
    assert mock_local_file.call_args.kwargs["api_key"] == "file-vt-secret"


def test_audit_r5b_self_check_corpus_map_and_track_dedup_branches(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] self-check·local_corpus_map·트랙 중복/비-트랙·빈 --vt-api-key 분기를 검증한다."""
    import argparse

    explicit_map = tmp_path / "explicit.yaml"
    default_map = tmp_path / "default_map.yaml"
    ctx_map = CliRuntimeContext(overrides={"LOCAL_CORPUS_MAP_FILE": default_map})
    ns_explicit = argparse.Namespace(local_corpus_map=explicit_map, workspace_dir=None)
    assert ach._resolve_local_corpus_map_for_audit(ns_explicit, ctx_map) == explicit_map  # noqa: SLF001
    ns_default = argparse.Namespace(local_corpus_map=None, workspace_dir=None)
    assert ach._resolve_local_corpus_map_for_audit(ns_default, ctx_map) is None  # noqa: SLF001
    default_map.write_text("schema_version: 1\n", encoding="utf-8")
    assert ach._resolve_local_corpus_map_for_audit(ns_default, ctx_map) == default_map  # noqa: SLF001
    ns_custom_ws = argparse.Namespace(local_corpus_map=None, workspace_dir=tmp_path)
    assert ach._resolve_local_corpus_map_for_audit(ns_custom_ws, ctx_map) is None  # noqa: SLF001

    buf_sc = io.StringIO()
    ctx_pass = CliRuntimeContext(
        console=Console(file=buf_sc, color_system=None, force_terminal=False, width=140),
        overrides={"run_tree_auditor_self_check": lambda: (True, ())},
    )
    assert cli.main(["audit", "--self-check"], runtime_context=ctx_pass) == 0
    ctx_fail = CliRuntimeContext(
        console=Console(file=buf_sc, color_system=None, force_terminal=False, width=140),
        overrides={"run_tree_auditor_self_check": lambda: (False, ())},
    )
    assert cli.main(["audit", "--self-check"], runtime_context=ctx_fail) == 1

    non_track = tmp_path / "plain_dir"
    non_track.mkdir()
    buf_trk, err_trk = io.StringIO(), io.StringIO()
    ctx_trk = CliRuntimeContext(
        console=Console(file=buf_trk, color_system=None, force_terminal=False, width=140),
        error_console=Console(file=err_trk, color_system=None, force_terminal=False, width=140),
    )
    assert ach._run_track_audit([non_track, non_track / "a.pdf"], ctx_trk) is False  # noqa: SLF001
    ns_empty_key = argparse.Namespace(vt_api_key="", vt_api_key_file=None)
    assert ach._resolve_vt_api_key(ns_empty_key, ctx_trk) == ""  # noqa: SLF001
    assert err_trk.getvalue() == ""


def test_audit_r5b_vt_findings_routing_and_sha256_prefix_boundary() -> None:
    """[Round 5b 변이 회귀] VT 드라이브·로컬 경고/오류 스트림 분리 및 sha256[:16] 경계를 검증한다."""
    from doctree.pdf_threat_audit.pdf_audit_models import LocalPdfAudit, VerdictStatus, VtVerdict

    out_buf, err_buf = io.StringIO(), io.StringIO()
    out_c = Console(file=out_buf, color_system=None, force_terminal=False, width=160)
    err_c = Console(file=err_buf, color_system=None, force_terminal=False, width=160)
    sha = "0123456789abcdef" + ("f" * 48)
    v_mal = VtVerdict(sha256=sha, status=VerdictStatus.MALICIOUS, malicious=2)
    v_err = VtVerdict(sha256=sha, status=VerdictStatus.ERROR, detail="timeout")
    ach._report_vt_drive_findings(  # noqa: SLF001
        [({"name": "bad.pdf"}, v_mal), ({"name": "err.pdf"}, v_err)],
        out_c,
        err_c,
    )
    assert "[드라이브 VT 경고] bad.pdf" in out_buf.getvalue() and "err.pdf" not in out_buf.getvalue()
    assert "[드라이브 VT 조회 오류] err.pdf" in err_buf.getvalue() and "bad.pdf" not in err_buf.getvalue()

    out_l, err_l = io.StringIO(), io.StringIO()
    out_lc = Console(file=out_l, color_system=None, force_terminal=False, width=160)
    err_lc = Console(file=err_l, color_system=None, force_terminal=False, width=160)
    audits = [
        LocalPdfAudit("/p/err.pdf", sha, True, True, (), v_err),
        LocalPdfAudit("/p/mal.pdf", sha, True, True, (), v_mal),
        LocalPdfAudit("/p/js.pdf", sha, True, True, ("/JavaScript",), None),
    ]
    ach._report_local_audit_findings(audits, lambda _a: ["reason"], out_lc, err_lc)  # noqa: SLF001
    assert f"sha256={sha[:16]}..." in err_l.getvalue() and "/p/mal.pdf" not in err_l.getvalue()
    assert f"[로컬 PDF 주의] /p/mal.pdf (sha256={sha[:16]}..." in out_l.getvalue()
    assert "[로컬 PDF 주의] /p/js.pdf" in out_l.getvalue() and "/p/err.pdf" not in out_l.getvalue()

