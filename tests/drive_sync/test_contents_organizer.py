# ---
# title: test_contents_organizer
# description: doctree organize (contents/*.pdf 자동 폴더 정리) 단위·보안 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-21'
# updated_date: '2026-11-21'
# ---
"""`contents_organizer.py`의 경로 검증·미리보기·원자적 이동·캐시 갱신 테스트."""
from __future__ import annotations

import json
import unicodedata
from pathlib import Path

import pytest

from doctree.drive_sync.contents_organizer import (
    apply_contents_relocation,
    format_relocation_plan,
    plan_contents_relocation,
    resolve_project_dir,
)
from doctree.runtime_env.boundary_errors import ClassificationError


def test_resolve_project_dir_validation_and_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """절대 경로, 워크스페이스 상대 경로, CWD 상대 경로 및 탈출 차단을 검증한다."""
    ws = tmp_path / "ws"
    ws.mkdir()
    proj = ws / "handcrafted-python"
    (proj / "contents").mkdir(parents=True)

    assert resolve_project_dir(proj, workspace_dir=ws) == proj.resolve()
    assert resolve_project_dir("handcrafted-python", workspace_dir=ws) == proj.resolve()

    local_cwd_proj = tmp_path / "cwd_proj"
    (local_cwd_proj / "contents").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    assert resolve_project_dir("cwd_proj", workspace_dir=ws) == local_cwd_proj.resolve()

    outside = tmp_path / "outside"
    outside.mkdir()
    escape_link = ws / "escape_link"
    escape_link.symlink_to(outside)

    for bad_input in ("", "bad\\path", "bad\x00path", "../escape", "escape_link"):
        with pytest.raises(ClassificationError):
            resolve_project_dir(bad_input, workspace_dir=ws)


def test_plan_and_apply_contents_relocation(tmp_path: Path) -> None:
    """충돌 없는 PDF만 이동하고 충돌/비-PDF/하위 디렉토리는 보존하며 캐시를 갱신한다."""
    ws = tmp_path / "ws"
    ws.mkdir()
    missing_contents = ws / "no_contents"
    missing_contents.mkdir()
    with pytest.raises(ClassificationError, match="contents/"):
        plan_contents_relocation("no_contents", workspace_dir=ws)

    proj = ws / "handcrafted-python"
    contents = proj / "contents"
    contents.mkdir(parents=True)

    nfd_name = unicodedata.normalize("NFD", "파이썬책.pdf")
    (contents / nfd_name).write_bytes(b"%PDF-1.4\n%BookA\n")
    (contents / "notes.txt").write_text("ignore", encoding="utf-8")
    (contents / "BookC").mkdir()

    # BookB는 이미 대상 파일이 존재하므로 충돌 처리
    (contents / "BookB.pdf").write_bytes(b"%PDF-1.4\n%RootConflict\n")
    (contents / "BookB").mkdir()
    (contents / "BookB" / "BookB.pdf").write_bytes(b"%PDF-1.4\n%Existing\n")

    plan = plan_contents_relocation(proj, workspace_dir=ws)
    assert len(plan.moves) == 1
    assert len(plan.conflicts) == 1
    preview = format_relocation_plan(plan, applied=False)
    assert "옮길 PDF 1개 · 충돌 1개" in preview
    assert "--apply" in preview
    assert "⚠️ 충돌 건너뜀" in preview

    cache_path = tmp_path / "local_contents.json"
    applied = apply_contents_relocation(proj, workspace_dir=ws, cache_path=cache_path)
    assert len(applied.moves) == 1
    assert not (contents / nfd_name).exists()
    nfc_stem = unicodedata.normalize("NFC", "파이썬책")
    assert (contents / nfc_stem / f"{nfc_stem}.pdf").is_file()
    # 충돌 파일은 건드리지 않고, 캐시는 갱신됨
    assert (contents / "BookB.pdf").is_file()
    cached = json.loads(cache_path.read_text(encoding="utf-8"))
    assert f"handcrafted-python/contents/{nfc_stem}/{nfc_stem}.pdf" in cached

    done_report = format_relocation_plan(applied, applied=True)
    assert "이동 완료 1개 · 충돌 1개" in done_report
    assert "--apply" not in done_report

    # 다시 실행 시 이동할 항목 0개 → cache_path 미재작성 분기도 커버
    cache_path.unlink()
    second = apply_contents_relocation(proj, workspace_dir=ws, cache_path=cache_path)
    assert len(second.moves) == 0
    assert not cache_path.exists()
