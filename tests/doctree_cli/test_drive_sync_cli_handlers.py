# ---
# title: test_drive_sync_cli_handlers
# description: drive_sync_cli_handlers(sync·pull·organize) 단위·경계 오류·CliRuntimeContext 주입 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] drive_cli_handlers에서 분리된 sync·pull·organize CLI 핸들러의 3-Way 동기화 비교,
#   pull 인자 조합 검증, organize dry-run/apply 및 @boundary_guarded 계약을 독립 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 경계 검증, 『리팩터링 2판』 Extract Module 검증.
# [동작] 입력: 격리 워크스페이스·스냅샷·CliRuntimeContext → 처리: sync/pull/organize 실행 → 출력: 종료 코드·stdout/stderr 단언.
# [확인] pytest tests/doctree_cli/test_drive_sync_cli_handlers.py 통과.
# [한계] 실제 Drive PDF 다운로드 호출은 모킹으로 대체한다.
"""`drive_sync_cli_handlers.py` sync·pull·organize 서브커맨드 단위·통합 테스트."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.doctree_cli.cli_runtime import CliRuntimeContext
from doctree.doctree_cli.drive_sync_cli_handlers import cmd_organize, cmd_pull, cmd_sync


def test_drive_sync_handlers_sync_organize_and_pull_validation(tmp_path: Path) -> None:
    """sync·organize dry-run/apply와 pull 인자 충돌·단일 배치 흐름을 CliRuntimeContext로 검증한다."""
    for handler in (cmd_sync, cmd_pull, cmd_organize):
        assert getattr(handler, "is_boundary_guarded", False) is True

    ws = tmp_path / "ws"
    contents_dir = ws / "databases" / "contents"
    contents_dir.mkdir(parents=True)
    pdf_bytes = b"%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n"
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
    (contents_dir / "Tuning.pdf").write_bytes(pdf_bytes)

    snaps = tmp_path / "snaps"
    snaps.mkdir()
    (snaps / "2026-12-12.json").write_text(
        json.dumps({
            "count": 1,
            "records": [
                {"id": "f1", "name": "Tuning.pdf", "sha256": pdf_sha, "size_bytes": len(pdf_bytes)},
            ],
        }),
        encoding="utf-8",
    )

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    runtime_ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=140),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=140),
    )

    assert cli.main(["sync", "--workspace-dir", str(ws), "--snapshots-dir", str(snaps)], runtime_context=runtime_ctx) == 0
    assert "Tuning.pdf" in out_buf.getvalue()
    assert err_buf.getvalue() == ""

    assert cli.main(["organize", "databases", "--workspace-dir", str(ws)], runtime_context=runtime_ctx) == 0
    assert (contents_dir / "Tuning.pdf").is_file()
    assert cli.main(["organize", "databases", "--apply", "--workspace-dir", str(ws), "--cache-file", str(tmp_path / ".cache.json")], runtime_context=runtime_ctx) == 0
    assert (contents_dir / "Tuning" / "Tuning.pdf").is_file()

    # pull 인자 충돌 검증
    assert cli.main(["pull", "--missing", "query", "databases"], runtime_context=runtime_ctx) == 1
    assert "--missing 모드에서는" in err_buf.getvalue()

    err_buf.truncate(0)
    err_buf.seek(0)
    assert cli.main(["pull", "--apply"], runtime_context=runtime_ctx) == 1
    assert "--missing 모드에서만" in err_buf.getvalue()

    err_buf.truncate(0)
    err_buf.seek(0)
    assert cli.main(["pull"], runtime_context=runtime_ctx) == 1
    assert "모두 지정하거나" in err_buf.getvalue()

    # 단일 pull 성공 (모킹 드라이브 주입)
    fake_drive = MagicMock()
    fake_drive.service.files.return_value.get_media.return_value.execute.return_value = pdf_bytes
    pull_ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=140),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=140),
        overrides={"build_drive": lambda: fake_drive},
    )
    target_proj = ws / "handcrafted-python"
    (target_proj / "contents").mkdir(parents=True)
    rc_pull = cli.main(
        ["pull", "f1", "handcrafted-python", "--workspace-dir", str(ws), "--snapshots-dir", str(snaps)],
        runtime_context=pull_ctx,
    )
    assert rc_pull == 0
    assert (target_proj / "contents" / "Tuning" / "Tuning.pdf").is_file()


def test_drive_sync_build_active_drive_default_factory() -> None:
    """_build_active_drive 기본 build_drive 호출 분기(:65)를 검증한다."""
    from doctree.doctree_cli import drive_sync_cli_handlers

    fake_drive = MagicMock()
    with patch.object(drive_sync_cli_handlers, "build_drive", return_value=fake_drive) as mock_build:
        assert drive_sync_cli_handlers._build_active_drive(CliRuntimeContext()) is fake_drive  # noqa: SLF001
        assert mock_build.call_count == 1


def test_drive_sync_r5b_sync_corpus_and_pull_validation_guards(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] --sync-corpus 분기·pull 단독 인자/미인증 거부·pull 파서 등록을 검증한다."""
    from doctree.drive_sync import local_corpus_auditor as lca

    help_ns = cli.build_parser().parse_args(["help", "pull"])
    assert help_ns.topic_parsers[("pull",)] is not None

    ws = tmp_path / "ws"
    book_dir = ws / "databases" / "contents" / "Tuning"
    book_dir.mkdir(parents=True)
    pdf_bytes = b"%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n"
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
    (book_dir / "Tuning.pdf").write_bytes(pdf_bytes)
    snaps = tmp_path / "snaps"
    snaps.mkdir()
    (snaps / "2026-12-12.json").write_text(
        json.dumps({"count": 1, "records": [{"id": "f1", "name": "Tuning.pdf", "sha256": pdf_sha, "size_bytes": len(pdf_bytes)}]}),
        encoding="utf-8",
    )

    out_buf, err_buf = io.StringIO(), io.StringIO()
    ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=160),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=160),
    )
    corpus_map = tmp_path / "corpus.yaml"
    with patch.object(lca, "discover_and_sync_local_corpus_map", return_value=[{"id": "c1"}]) as mock_sync_corpus:
        assert cli.main(["sync", "--workspace-dir", str(ws), "--snapshots-dir", str(snaps)], runtime_context=ctx) == 0
        mock_sync_corpus.assert_not_called()
        rc_sc = cli.main(
            ["sync", "--sync-corpus", "--local-corpus-map", str(corpus_map), "--workspace-dir", str(ws), "--snapshots-dir", str(snaps)],
            runtime_context=ctx,
        )
        assert rc_sc == 0 and mock_sync_corpus.call_count == 1
        assert "databases/Tuning" in mock_sync_corpus.call_args.args[1]

    err_buf.truncate(0)
    err_buf.seek(0)
    assert cli.main(["pull", "--missing", "only_q"], runtime_context=ctx) == 1
    assert "--missing 모드에서는" in err_buf.getvalue()
    err_buf.truncate(0)
    err_buf.seek(0)
    assert cli.main(["pull", "only_q"], runtime_context=ctx) == 1
    assert "모두 지정하거나" in err_buf.getvalue()
    assert cli.main(["pull", "--track", "databases"], runtime_context=ctx) == 1
    unauth_ctx = CliRuntimeContext(
        console=Console(file=out_buf, color_system=None, force_terminal=False, width=160),
        error_console=Console(file=err_buf, color_system=None, force_terminal=False, width=160),
        overrides={"build_drive": lambda: MagicMock(service=None)},
    )
    assert cli.main(["pull", "f1", "databases", "--workspace-dir", str(ws), "--snapshots-dir", str(snaps)], runtime_context=unauth_ctx) == 1


def test_drive_sync_r5b_local_corpus_phase_path_part_boundaries(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] _sync_local_corpus_phase 3파트(포함)·2파트(제외)·비-contents(제외) 경계를 검증한다."""
    import argparse
    from types import SimpleNamespace

    from doctree.doctree_cli import drive_sync_cli_handlers as dsch
    from doctree.drive_sync import local_corpus_auditor as lca

    ctx = CliRuntimeContext(console=Console(file=io.StringIO(), color_system=None, force_terminal=False, width=160))
    edge_groups = [
        SimpleNamespace(
            local_entries=(
                SimpleNamespace(relative_path="databases/contents/Flat.pdf"),
                SimpleNamespace(relative_path="databases/contents"),
                SimpleNamespace(relative_path="databases/other/Ignore.pdf"),
            )
        )
    ]
    with patch.object(lca, "discover_and_sync_local_corpus_map", return_value=[]) as mock_edge_sync:
        dsch._sync_local_corpus_phase(  # noqa: SLF001
            argparse.Namespace(local_corpus_map=tmp_path / "corpus.yaml"),
            tmp_path,
            edge_groups,
            ctx,
        )
    assert mock_edge_sync.call_args.args[1] == frozenset({"databases/Flat.pdf"})


def test_drive_sync_r5b_single_pull_sha16_and_missing_pull_apply(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] 단일 pull sha256[:16] 출력 및 --missing dry-run/apply 진행 콜백을 검증한다."""
    from types import SimpleNamespace
    from typing import Any

    from doctree.drive_sync import workspace_tree_auditor as wta

    ws = tmp_path / "ws"
    (ws / "other_proj" / "contents").mkdir(parents=True)
    pdf_bytes = b"%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF\n"
    pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
    snaps = tmp_path / "snaps"
    snaps.mkdir()
    (snaps / "2026-12-12.json").write_text(
        json.dumps({"count": 1, "records": [{"id": "f1", "name": "Tuning.pdf", "sha256": pdf_sha, "size_bytes": len(pdf_bytes)}]}),
        encoding="utf-8",
    )
    cat_tree, cat_map = tmp_path / "tree.yaml", tmp_path / "map.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n  - id: databases\n    name: DB\n    subcategories:\n      - id: databases.sql\n        name: SQL\n",
        encoding="utf-8",
    )
    cat_map.write_text(
        "schema_version: 1\ncontents:\n  - file_id: f1\n    title: Tuning\n    category_id: databases.sql\n",
        encoding="utf-8",
    )

    fake_drive = MagicMock()
    fake_drive.service.files.return_value.get_media.return_value.execute.return_value = pdf_bytes
    pull_out, err_buf = io.StringIO(), io.StringIO()
    out_c = Console(file=pull_out, color_system=None, force_terminal=False, width=160)
    err_c = Console(file=err_buf, color_system=None, force_terminal=False, width=160)
    pull_ctx = CliRuntimeContext(console=out_c, error_console=err_c, overrides={"build_drive": lambda: fake_drive})
    unauth_ctx = CliRuntimeContext(console=out_c, error_console=err_c, overrides={"build_drive": lambda: MagicMock(service=None)})
    assert cli.main(["pull", "f1", "other_proj", "--workspace-dir", str(ws), "--snapshots-dir", str(snaps)], runtime_context=pull_ctx) == 0
    assert f"(sha256={pdf_sha[:16]}...)" in pull_out.getvalue()

    fake_item = SimpleNamespace(name="Tuning.pdf", size_bytes=50 * 1024 * 1024, dest_rel_path="databases/contents/Tuning/Tuning.pdf")
    fake_plan = SimpleNamespace(items=(fake_item,))
    missing_base = [
        "pull", "--missing", "--workspace-dir", str(ws), "--snapshots-dir", str(snaps),
        "--category-tree", str(cat_tree), "--content-map", str(cat_map),
    ]

    def _exec_with_cb(_drv: object, _recs: object, _plan: object, *, options: Any) -> None:
        assert options.on_progress is not None
        options.on_progress(1, 1, fake_item)

    with (
        patch.object(wta, "plan_missing_pulls", return_value=fake_plan) as mock_plan_missing,
        patch.object(wta, "execute_missing_pulls", side_effect=_exec_with_cb) as mock_exec_missing,
        patch.object(wta, "format_missing_pull_plan", return_value="PLAN_OK\n"),
    ):
        assert cli.main(missing_base, runtime_context=pull_ctx) == 0
        assert mock_plan_missing.call_args.args[1] == {"f1": "databases.sql"}
        mock_exec_missing.assert_not_called()
        assert cli.main([*missing_base, "--apply"], runtime_context=unauth_ctx) == 1
        assert cli.main([*missing_base, "--apply"], runtime_context=pull_ctx) == 0
        assert mock_exec_missing.call_count == 1
        assert "[1/1] Tuning.pdf (50.0 MiB)" in pull_out.getvalue()

