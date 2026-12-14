# ---
# title: test_workspace_tree_auditor
# description: 81개 세부분야-17개 트랙 매핑·미배치 일괄 다운로드(pull --missing)·8대 트리 감사·자가진단 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-04'
# updated_date: '2026-12-12'
# ---
# [왜] fast==full 차분(DT-2)·메타모픽(MR-2) 판정 동등성, 9종 자가진단 및 부분 pull 캐시 보존을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, 『소프트웨어 아키텍처 The Hard Parts』 Ch.2, ISO 32000-1.
# [동작] 4단 중첩·.PDF·손상·권한거부(0o000) PDF에 대한 fast/full 차분, 자가진단, 장애 주입 및 PBT를 실행한다.
# [확인] pytest tests/drive_sync/test_workspace_tree_auditor.py 통과.
# [한계] root 권한 실행 환경에서는 chmod 0o000 읽기 거부 검사가 자동 건너뛰어진다.
"""`workspace_tree_auditor.py` 및 CLI(`pull --missing`, `audit --tree`, `audit --self-check`) 전수 테스트."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from rich.console import Console

from doctree.content_taxonomy.category_classifier import load_catalog
from doctree.doctree_cli import command_dispatcher as cli
from doctree.drive_sync.workspace_tree_auditor import (
    ALL_HANDCRAFTED_TRACKS,
    SUBCATEGORY_TO_TRACK,
    MissingPullOptions,
    SelfCheckCaseResult,
    TreeAuditInputs,
    TreeViolation,
    TreeViolationKind,
    audit_workspace_book_tree,
    execute_missing_pulls,
    format_missing_pull_plan,
    format_self_check_report,
    format_tree_audit_report,
    plan_missing_pulls,
    resolve_target_track,
    run_tree_auditor_self_check,
)
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import CATEGORY_TREE_FILE

ROOT = Path(__file__).resolve().parents[2]


def _pdf_bytes(tag: str) -> tuple[bytes, str]:
    raw = f"%PDF-1.7\n1 0 obj << /Tag ({tag}) >> endobj\n%%EOF\n".encode()
    return raw, hashlib.sha256(raw).hexdigest()


def test_subcategory_to_track_covers_all_81_real_subcategories() -> None:
    """실제 config/category_tree.yaml의 81개 세부분야 전체가 17개 handcrafted 트랙으로 빠짐없이 매핑된다."""
    catalog = load_catalog(CATEGORY_TREE_FILE, ROOT / "config" / "content_category_map.example.yaml")
    real_subs = {sub.id for cat in catalog.categories for sub in cat.subcategories}
    assert len(real_subs) == 81
    assert real_subs == set(SUBCATEGORY_TO_TRACK.keys())
    assert len(ALL_HANDCRAFTED_TRACKS) == 17
    assert resolve_target_track("databases.sql") == "databases"
    with pytest.raises(ClassificationError, match="트랙 매핑이 정의되지 않은"):
        resolve_target_track("nonexistent.category")


def test_plan_missing_pulls_deduplication_filtering_and_errors(tmp_path: Path) -> None:
    """해시 중복 제거, 트랙 필터, 무해시 fallback 및 미분류/잘못된 트랙 오류를 검증한다."""
    ws = tmp_path / "ws"
    b_match, sha_match = _pdf_bytes("matched")
    (ws / "databases" / "contents" / "Matched").mkdir(parents=True)
    (ws / "databases" / "contents" / "Matched" / "Matched.pdf").write_bytes(b_match)

    _, sha_dup = _pdf_bytes("dup_arxiv")
    records = [
        {"id": "f0", "name": "Matched.pdf", "sha256": sha_match, "size_bytes": len(b_match)},
        {"id": "f1", "name": "2312.00752v2.pdf", "sha256": sha_dup, "size_bytes": 100},
        {"id": "f2", "name": "Copy of 2312.00752v2.pdf", "sha256": sha_dup, "size_bytes": 100},
        {"id": "f3", "name": "NoSha.pdf", "sha256": "", "size_bytes": 50},
        {"id": "f4", "name": "MathBook.pdf", "sha256": "9" * 64, "size_bytes": 200},
    ]
    assigns = {
        "f0": "databases.sql",
        "f1": "papers.ai-ml",
        "f2": "papers.ai-ml",
        "f3": "databases.sql",
        "f4": "mathematics.linear-algebra",
    }

    full_plan = plan_missing_pulls(records, assigns, options=MissingPullOptions(workspace_dir=ws))
    assert full_plan.already_matched_count == 1
    assert len(full_plan.items) == 3
    assert full_plan.total_bytes == 350

    db_plan = plan_missing_pulls(
        records,
        assigns,
        options=MissingPullOptions(workspace_dir=ws, track_filter="databases"),
    )
    assert [it.file_id for it in db_plan.items] == ["f3"]

    with pytest.raises(ClassificationError, match="등록되지 않은 트랙 필터"):
        plan_missing_pulls(records, assigns, options=MissingPullOptions(workspace_dir=ws, track_filter="unknown-track"))
    with pytest.raises(ClassificationError, match="미분류 도서는 자동 트랙 배정"):
        plan_missing_pulls(records, {"f0": "databases.sql"}, options=MissingPullOptions(workspace_dir=ws))


def test_execute_missing_pulls_retry_resume_and_formatting(tmp_path: Path) -> None:
    """일괄 다운로드 진행 콜백·재시도·기존 해시 일치 시 스킵·캐시 갱신·리포트 생략 표기를 검증한다."""
    ws = tmp_path / "ws"
    cache_file = tmp_path / "cache.json"
    b1, sha1 = _pdf_bytes("book1")
    b2, sha2 = _pdf_bytes("book2")

    # b1은 이미 디스크에 동일 해시로 존재 -> 네트워크 호출 없이 즉시 통과해야 함
    pre_dir = ws / "databases" / "contents" / "Book1"
    pre_dir.mkdir(parents=True)
    (pre_dir / "Book1.pdf").write_bytes(b1)
    # b2는 손상된 바이트가 미리 존재 -> 해시 불일치이므로 다시 다운로드해야 함
    pre_dir2 = ws / "databases" / "contents" / "Book2"
    pre_dir2.mkdir(parents=True)
    (pre_dir2 / "Book2.pdf").write_bytes(b"stale")

    records = [
        {"id": "id1", "name": "Book1.pdf", "sha256": sha1, "size_bytes": len(b1)},
        {"id": "id2", "name": "Book2.pdf", "sha256": sha2, "size_bytes": len(b2)},
    ]
    assigns = {"id1": "databases.sql", "id2": "databases.sql"}
    plan = plan_missing_pulls(records, assigns, options=MissingPullOptions(workspace_dir=ws))
    assert len(plan.items) == 1
    # Book1은 이미 존재하므로 plan에는 Book2만 남음; 강제로 두 항목 모두 실행 검증하기 위해 Book1 제거 후 재계획 후 복원
    (pre_dir / "Book1.pdf").unlink()
    plan_both = plan_missing_pulls(records, assigns, options=MissingPullOptions(workspace_dir=ws))
    (pre_dir / "Book1.pdf").write_bytes(b1)

    seen_progress: list[int] = []
    drive = MagicMock()
    drive.service = MagicMock()
    # id2 첫 시도 네트워크 실패 -> 1회 자동 재시도 성공
    drive.service.files.return_value.get_media.return_value.execute.side_effect = [
        RuntimeError("transient error"),
        b2,
    ]
    saved = execute_missing_pulls(
        drive,
        records,
        plan_both,
        options=MissingPullOptions(
            workspace_dir=ws,
            cache_path=cache_file,
            on_progress=lambda idx, _tot, _it: seen_progress.append(idx),
        ),
    )
    assert len(saved) == 2
    assert seen_progress == [1, 2]
    assert (pre_dir2 / "Book2.pdf").read_bytes() == b2
    assert cache_file.is_file()

    # 빈 계획 및 on_progress=None, cache_path=None 분기
    empty_plan = plan_missing_pulls([], {}, options=MissingPullOptions(workspace_dir=ws))
    assert execute_missing_pulls(drive, [], empty_plan, options=MissingPullOptions(workspace_dir=ws)) == ()


def test_format_missing_pull_plan_truncates_over_five_items(tmp_path: Path) -> None:
    """트랙당 6권 이상일 때 `... 외 N권` 요약 줄이 출력된다."""
    ws = tmp_path / "ws"
    records = [
        {"id": f"id{i}", "name": f"Book{i}.pdf", "sha256": f"{i:064x}", "size_bytes": 1024}
        for i in range(1, 8)
    ]
    assigns = {f"id{i}": "databases.sql" for i in range(1, 8)}
    plan = plan_missing_pulls(records, assigns, options=MissingPullOptions(workspace_dir=ws))
    txt = format_missing_pull_plan(plan, applied=False)
    assert "대상 7권" in txt
    assert "... 외 2권" in txt


def test_audit_workspace_book_tree_secondary_tracks_and_report_truncation(tmp_path: Path) -> None:
    """보조 허용 트랙 인정, contents 없는 트랙 안전 처리 및 25건 초과 리포트 생략을 검증한다."""
    ws = tmp_path / "ws"
    b_algo, sha_algo = _pdf_bytes("py_algo")
    (ws / "handcrafted-python" / "contents" / "PyAlgo").mkdir(parents=True)
    (ws / "handcrafted-python" / "contents" / "PyAlgo" / "PyAlgo.pdf").write_bytes(b_algo)
    # contents 폴더가 없는 트랙 디렉터리도 안전하게 통과해야 함
    (ws / "math" / "practice").mkdir(parents=True)

    inputs = TreeAuditInputs(
        records=({"id": "a1", "name": "PyAlgo.pdf", "sha256": sha_algo},),
        subcategory_ids=("cs.algorithms",),
        assignments_by_id={"a1": "cs.algorithms"},
        workspace_dir=ws,
    )
    rep = audit_workspace_book_tree(inputs)
    assert rep.is_clean
    assert "✅ category_tree.yaml 분류 그래프 검증 통과" in format_tree_audit_report(rep)

    many_violations = tuple(
        TreeViolation(TreeViolationKind.MISSING_DRIVE_BOOK, f"Book{i}.pdf", "미배치")
        for i in range(30)
    )
    big_rep = TreeAuditInputs(records=(), subcategory_ids=(), assignments_by_id={}, workspace_dir=ws)
    base_rep = audit_workspace_book_tree(big_rep)
    noisy = type(base_rep)(
        total_snapshot_books=30,
        matched_books=0,
        checked_tracks=2,
        checked_local_pdfs=1,
        violations=many_violations,
    )
    rendered = format_tree_audit_report(noisy)
    assert "❌ category_tree.yaml 분류 그래프 위반 감지" in rendered
    assert "... 외 5건" in rendered


def test_self_check_all_nine_scenarios_and_failure_formatting() -> None:
    """내장 결함 주입 자가진단 9종 시나리오 전수 통과 및 실패 리포트 포매팅을 검증한다."""
    ok, results = run_tree_auditor_self_check()
    assert ok is True
    assert len(results) == 9
    assert all(r.passed for r in results)
    ok_txt = format_self_check_report(ok, results)
    assert "✅ 검증기 자가진단 통과 (9/9 시나리오 정확 판정)" in ok_txt

    failed_case = SelfCheckCaseResult("broken_case", TreeViolationKind.WRONG_TRACK, passed=False)
    fail_txt = format_self_check_report(False, (failed_case,))
    assert "❌ 검증기 자가진단 실패 (0/1 시나리오 정확 판정)" in fail_txt
    assert "[FAIL] broken_case" in fail_txt


def _write_test_catalog_and_snapshot(
    base: Path,
    sha_present: str,
    sha_missing: str,
) -> tuple[Path, Path, Path]:
    cat_tree = base / "category_tree.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n  - id: databases\n    name: DB\n"
        "    subcategories:\n      - id: databases.sql\n        name: SQL\n",
        encoding="utf-8",
    )
    cat_map = base / "content_map.yaml"
    cat_map.write_text(
        "schema_version: 1\ncontents:\n"
        "  - file_id: f1\n    title: Present\n    category_id: databases.sql\n"
        "  - file_id: f2\n    title: Missing\n    category_id: databases.sql\n",
        encoding="utf-8",
    )
    snaps = base / "snapshots"
    snaps.mkdir()
    (snaps / "2026-12-04.json").write_text(
        json.dumps(
            {
                "count": 2,
                "records": [
                    {"id": "f1", "name": "Present.pdf", "sha256": sha_present, "size_bytes": 40},
                    {"id": "f2", "name": "Missing.pdf", "sha256": sha_missing, "size_bytes": 40},
                ],
            }
        ),
        encoding="utf-8",
    )
    return cat_tree, cat_map, snaps


def test_cli_pull_missing_and_validation_errors(tmp_path: Path) -> None:
    """CLI `doctree pull --missing [--apply]` 및 잘못된 플래그 조합 오류를 검증한다."""
    ws = tmp_path / "ws"
    b1, sha1 = _pdf_bytes("present")
    b2, sha2 = _pdf_bytes("missing")
    (ws / "databases" / "contents" / "Present").mkdir(parents=True)
    (ws / "databases" / "contents" / "Present" / "Present.pdf").write_bytes(b1)
    cat_tree, cat_map, snaps = _write_test_catalog_and_snapshot(tmp_path, sha1, sha2)
    common = [
        "--snapshots-dir", str(snaps),
        "--workspace-dir", str(ws),
        "--category-tree", str(cat_tree),
        "--content-map", str(cat_map),
    ]

    buf = io.StringIO()
    test_console = Console(file=buf, width=120, force_terminal=False, color_system=None)
    with patch.object(cli, "console", test_console):
        for bad_argv in (
            ["pull", "q1"],
            ["pull", "q1", "databases", "--apply"],
            ["pull", "q1", "--missing"],
        ):
            assert cli.main(bad_argv) == 1

        assert cli.main(["pull", "--missing", *common]) == 0
        assert not (ws / "databases" / "contents" / "Missing" / "Missing.pdf").exists()

        with patch("doctree.doctree_cli.command_dispatcher.build_drive", return_value=MagicMock(service=None)):
            assert cli.main(["pull", "--missing", "--apply", *common]) == 1

        fake_drive = MagicMock()
        fake_drive.service.files.return_value.get_media.return_value.execute.return_value = b2
        with patch("doctree.doctree_cli.command_dispatcher.build_drive", return_value=fake_drive):
            assert cli.main(["pull", "--missing", "--apply", *common]) == 0
            # 이미 모두 받아진 뒤 재실행 시 Drive 호출 없이 0권 완료
            assert cli.main(["pull", "--missing", "--apply", *common]) == 0
    assert (ws / "databases" / "contents" / "Missing" / "Missing.pdf").read_bytes() == b2


def test_cli_audit_self_check_and_tree_strict(tmp_path: Path) -> None:
    """CLI `doctree audit --self-check` 및 `doctree audit --tree [--strict]` 종료 코드를 검증한다."""
    ws = tmp_path / "ws"
    b1, sha1 = _pdf_bytes("present")
    b2, sha2 = _pdf_bytes("missing")
    (ws / "databases" / "contents" / "Present").mkdir(parents=True)
    (ws / "databases" / "contents" / "Present" / "Present.pdf").write_bytes(b1)
    cat_tree, cat_map, snaps = _write_test_catalog_and_snapshot(tmp_path, sha1, sha2)
    common = [
        "--snapshots-dir", str(snaps),
        "--workspace-dir", str(ws),
        "--category-tree", str(cat_tree),
        "--content-map", str(cat_map),
        "--vt-api-key", "",
    ]

    buf = io.StringIO()
    test_console = Console(file=buf, width=120, force_terminal=False, color_system=None)
    with patch.object(cli, "console", test_console):
        assert cli.main(["audit", "--self-check"]) == 0
        with patch(
            "doctree.doctree_cli.command_dispatcher.run_tree_auditor_self_check",
            return_value=(False, ()),
        ):
            assert cli.main(["audit", "--self-check"]) == 1

        # Missing.pdf 미배치 상태: 캐시 없는 --fast(캐시 미스) -> 일반 --tree(캐시 생성) -> --fast --strict(캐시 히트)
        assert cli.main(["audit", "--tree", "--fast", *common]) == 0
        assert cli.main(["audit", "--tree", *common]) == 0
        assert cli.main(["audit", "--tree", "--fast", "--strict", *common]) == 1
        assert cli.main(["audit", "--tree", "--strict", *common]) == 1

        # Missing.pdf 배치 후 --tree --strict 및 --fast(캐시 미스/히트, .ocr/디렉터리 필터 포함) 통과(0)
        (ws / "databases" / "contents" / ".ocr").mkdir()
        (ws / "databases" / "contents" / ".ocr" / "Hidden.pdf").write_bytes(b1)
        (ws / "databases" / "contents" / "DirNamed.pdf").mkdir()
        (ws / "databases" / "contents" / "Missing").mkdir(parents=True)
        (ws / "databases" / "contents" / "Missing" / "Missing.pdf").write_bytes(b2)
        cache_f = tmp_path / "fast_cache.json"
        assert cli.main(["audit", "--tree", "--strict", "--cache-file", str(cache_f), *common]) == 0
        assert cli.main(["audit", "--tree", "--fast", "--strict", "--cache-file", str(cache_f), *common]) == 0


@settings(max_examples=25, deadline=None)
@given(
    missing_flags=st.lists(st.booleans(), min_size=1, max_size=6),
)
def test_property_fuzz_plan_and_audit_conservation(
    missing_flags: list[bool],
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """임의 배치 부분집합에서 matched + missing_drive_book == 전체 도서 수이며, 배치 완료 후 위반은 0건이다."""
    ws = tmp_path_factory.mktemp("fuzz_tree")
    records: list[dict[str, Any]] = []
    assigns: dict[str, str] = {}
    for idx, is_missing in enumerate(missing_flags):
        raw, sha = _pdf_bytes(f"fuzz_{idx}")
        fid = f"fid_{idx}"
        records.append({"id": fid, "name": f"Book{idx}.pdf", "sha256": sha, "size_bytes": len(raw)})
        assigns[fid] = "databases.sql"
        if not is_missing:
            bdir = ws / "databases" / "contents" / f"Book{idx}"
            bdir.mkdir(parents=True, exist_ok=True)
            (bdir / f"Book{idx}.pdf").write_bytes(raw)

    plan = plan_missing_pulls(records, assigns, options=MissingPullOptions(workspace_dir=ws))
    assert len(plan.items) == sum(missing_flags)
    rep = audit_workspace_book_tree(
        TreeAuditInputs(
            records=tuple(records),
            subcategory_ids=("databases.sql",),
            assignments_by_id=assigns,
            workspace_dir=ws,
        )
    )
    assert rep.matched_books + len(plan.items) == len(records)
    assert len(rep.violations) == sum(missing_flags)


def test_differential_dt2_and_metamorphic_mr2_fast_vs_full_parity(tmp_path: Path) -> None:
    """[Differential DT-2 + Metamorphic MR-2] fast==full 판정 동등성(4단 중첩·.PDF·손상·0o000)을 검증한다."""
    import os

    ws = tmp_path / "ws"
    b1, sha1 = _pdf_bytes("deep_ok")
    b2, sha2 = _pdf_bytes("upper_ext")
    deep_dir = ws / "databases" / "contents" / "a" / "b" / "c" / "DeepOk"
    deep_dir.mkdir(parents=True)
    (deep_dir / "DeepOk.pdf").write_bytes(b1)
    upper_dir = ws / "databases" / "contents" / "UpperBook"
    upper_dir.mkdir(parents=True)
    (upper_dir / "UpperBook.PDF").write_bytes(b2)
    corrupt_dir = ws / "databases" / "contents" / "CorruptBook"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "CorruptBook.pdf").write_bytes(b"NOT_A_PDF_AT_ALL")
    locked_pdf = ws / "databases" / "contents" / "LockedBook" / "LockedBook.pdf"
    locked_pdf.parent.mkdir(parents=True)
    locked_pdf.write_bytes(b1)
    locked_pdf.chmod(0o000)

    records = (
        {"id": "f1", "name": "DeepOk.pdf", "sha256": sha1, "size_bytes": len(b1)},
        {"id": "f2", "name": "UpperBook.PDF", "sha256": sha2, "size_bytes": len(b2)},
    )
    assigns = {"f1": "databases.sql", "f2": "databases.sql"}
    cache_file = tmp_path / "tree_cache.json"

    try:
        full_rep = audit_workspace_book_tree(
            TreeAuditInputs(records, ("databases.sql",), assigns, ws, fast_mode=False, cache_path=cache_file)
        )
        fast_rep = audit_workspace_book_tree(
            TreeAuditInputs(records, ("databases.sql",), assigns, ws, fast_mode=True, cache_path=cache_file)
        )
        assert fast_rep.matched_books == full_rep.matched_books == 2
        assert {(v.kind, v.target) for v in fast_rep.violations} == {(v.kind, v.target) for v in full_rep.violations}
        assert any(v.kind == TreeViolationKind.CORRUPT_LOCAL_PDF for v in fast_rep.violations)
        if os.geteuid() != 0:
            assert any("LockedBook.pdf" in v.target for v in fast_rep.violations)
        # fast 모드는 캐시를 쓰지 않고(persist_cache=False), full 모드는 단일 디렉터리 탐색으로 캐시를 저장한다
        from doctree.drive_sync import workspace_sync_engine as wse
        from doctree.drive_sync.local_corpus_auditor import ViolationCode

        assert TreeViolationKind is ViolationCode
        fresh_fast_cache = tmp_path / "fast_should_not_exist.json"
        with patch.object(wse, "discover_local_pdfs", wraps=wse.discover_local_pdfs) as spy_discover:
            audit_workspace_book_tree(
                TreeAuditInputs(records, ("databases.sql",), assigns, ws, fast_mode=True, cache_path=fresh_fast_cache)
            )
            assert spy_discover.call_count == 1
            assert not fresh_fast_cache.exists()
            audit_workspace_book_tree(
                TreeAuditInputs(records, ("databases.sql",), assigns, ws, fast_mode=False, cache_path=fresh_fast_cache)
            )
            assert spy_discover.call_count == 2
            assert fresh_fast_cache.is_file()
    finally:
        locked_pdf.chmod(0o644)


def test_fault_injection_partial_pull_preserves_hash_cache_in_finally(tmp_path: Path) -> None:
    """[Fault Injection] execute_missing_pulls가 2번째 도서에서 중단되어도 1번째 성공분 해시 캐시가 finally에서 저장된다."""
    from doctree.drive_sync.workspace_sync_engine import load_local_contents_cache
    from doctree.drive_sync.workspace_tree_auditor import execute_missing_pulls
    from doctree.runtime_env.boundary_errors import DriveListError

    ws_pull = tmp_path / "ws_pull"
    p1_bytes, p1_sha = _pdf_bytes("pull_one")
    p2_bytes, p2_sha = _pdf_bytes("pull_two")
    pull_records = (
        {"id": "p1", "name": "PullOne.pdf", "sha256": p1_sha, "size_bytes": len(p1_bytes)},
        {"id": "p2", "name": "PullTwo.pdf", "sha256": p2_sha, "size_bytes": len(p2_bytes)},
    )
    pull_assigns = {"p1": "databases.sql", "p2": "databases.sql"}
    pull_cache = tmp_path / "pull_cache.json"
    plan = plan_missing_pulls(pull_records, pull_assigns, options=MissingPullOptions(workspace_dir=ws_pull))

    fake_drive = MagicMock()
    call_idx = 0

    def _get_media(**kwargs: Any) -> MagicMock:
        nonlocal call_idx
        assert "fileId" in kwargs
        call_idx += 1
        req = MagicMock()
        if call_idx == 1:
            req.execute.return_value = p1_bytes
        else:
            req.execute.side_effect = OSError("network dropped on 2nd book")
        return req

    fake_drive.service.files.return_value.get_media.side_effect = _get_media
    with pytest.raises(DriveListError, match="network dropped"):
        execute_missing_pulls(
            fake_drive,
            pull_records,
            plan,
            options=MissingPullOptions(workspace_dir=ws_pull, cache_path=pull_cache),
        )
    saved_cache = load_local_contents_cache(pull_cache)
    assert any(entry.get("sha256") == p1_sha for entry in saved_cache.values())

