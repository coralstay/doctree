# ---
# title: test_track_manifest
# description: .doctree-track.yaml 매니페스트 로더 및 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-21'
# updated_date: '2026-11-21'
# ---
"""`track_manifest.py`의 `.doctree-track.yaml` 파싱·검증·오류 분기 테스트."""
from __future__ import annotations

from pathlib import Path

import pytest

from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.track_manifest import (
    TRACK_MANIFEST_FILENAME,
    TrackManifest,
    TrackRunnerConfig,
    load_track_manifest,
)


def test_load_track_manifest_returns_none_when_absent(tmp_path: Path) -> None:
    """`.doctree-track.yaml`이 없으면 None을 반환한다."""
    assert load_track_manifest(tmp_path) is None


def test_load_track_manifest_minimal_and_full(tmp_path: Path) -> None:
    """필수 필드만 있는 최소 설정과 모든 선택 필드를 채운 설정을 모두 파싱한다."""
    minimal_dir = tmp_path / "minimal"
    minimal_dir.mkdir()
    (minimal_dir / TRACK_MANIFEST_FILENAME).write_text(
        "schema_version: 1\ntrack: python\ntarget_lang: PYTHON\n",
        encoding="utf-8",
    )
    minimal = load_track_manifest(minimal_dir)
    assert minimal == TrackManifest(
        track="python",
        target_lang="python",
        content_langs=("python",),
        cli_entrypoint="",
        docs_in_readme=False,
        gitignore_entries=(),
        runner=TrackRunnerConfig(),
    )

    full_dir = tmp_path / "full"
    full_dir.mkdir()
    (full_dir / TRACK_MANIFEST_FILENAME).write_text(
        "schema_version: 1\n"
        "track: databases\n"
        "target_lang: sql\n"
        "content_langs:\n  - sql\n  - python\n"
        "cli_entrypoint: /scripts/hc/\n"
        "docs_in_readme: true\n"
        "gitignore_entries:\n  - /practice/*/\n"
        "runner:\n"
        "  compile_check:\n    - sqlite3\n"
        "  run:\n    - python3\n"
        "  test:\n    - pytest\n",
        encoding="utf-8",
    )
    full = load_track_manifest(full_dir)
    assert full == TrackManifest(
        track="databases",
        target_lang="sql",
        content_langs=("sql", "python"),
        cli_entrypoint="scripts/hc",
        docs_in_readme=True,
        gitignore_entries=("/practice/*/",),
        runner=TrackRunnerConfig(
            compile_check=("sqlite3",),
            run=("python3",),
            test=("pytest",),
        ),
    )
    assert full.runner.compile_check == ("sqlite3",)
    assert full.runner.run == ("python3",)
    assert full.runner.test == ("pytest",)


def test_load_track_manifest_rejects_invalid_bool_and_runner(tmp_path: Path) -> None:
    """비-불리언 docs_in_readme, 알 수 없는 runner 키 및 잘못된 목록 값을 거부한다."""
    bad_bool_dir = tmp_path / "bad_bool"
    bad_bool_dir.mkdir()
    (bad_bool_dir / TRACK_MANIFEST_FILENAME).write_text(
        "schema_version: 1\ntrack: python\ntarget_lang: python\ndocs_in_readme: 'yes'\n",
        encoding="utf-8",
    )
    with pytest.raises(ClassificationError, match="불리언"):
        load_track_manifest(bad_bool_dir)

    bad_runner_dir = tmp_path / "bad_runner"
    bad_runner_dir.mkdir()
    (bad_runner_dir / TRACK_MANIFEST_FILENAME).write_text(
        "schema_version: 1\ntrack: python\ntarget_lang: python\nrunner:\n  unknown: [x]\n",
        encoding="utf-8",
    )
    with pytest.raises(ClassificationError):
        load_track_manifest(bad_runner_dir)
