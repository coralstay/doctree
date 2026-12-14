# ---
# title: test_atomic_io
# description: POSIX 원자적 I/O·FileMode 충돌 차단·심볼릭 링크 교체·배타 락·SHA-256 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] atomic_io 분리 후 FileMode 권한 열거형·상충 불리언 플래그 거부·원자적 쓰기/심링크 교체·fd 누수 방지·배타 락·SHA-256 계약을 검증한다.
#   참고: 『데이터 중심 어플리케이션 설계』 Ch.3·Ch.7, 『굳코드 배드코드』 Ch.3, 『레거시코드활용전략』,
#   ISO/IEC/IEEE 29119-4 Clause 5.2.3, Papadakis et al. (2019), POSIX.1-2024.
# [동작] FileMode 4종, 상충 플래그 ValueError, 심링크 디렉터리 충돌 거부, file_lock 및 compute_sha256 검증을 수행한다.
# [확인] pytest tests/runtime_env/test_atomic_io.py 통과.
# [한계] NFS 등 원격 파일시스템 락 동작은 범위 밖이다.
"""POSIX 원자적 I/O 유틸리티(doctree.runtime_env.atomic_io) 단위 테스트."""
from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import patch

import pytest

from doctree.runtime_env.atomic_io import (
    FileMode,
    atomic_replace_symlink,
    atomic_write_bytes,
    atomic_write_text,
    build_temp_prefix,
    compute_sha256,
    file_lock,
)
from doctree.runtime_env.boundary_errors import SnapshotStorageError


def test_atomic_write_file_modes_and_conflicting_flags_rejected(tmp_path: Path) -> None:
    """FileMode 열거형 및 단일 플래그 권한 적용과 상충 플래그 조합의 ValueError 거부를 검증한다."""
    for file_mode, expected_bits in (
        (FileMode.STANDARD, 0o644),
        (FileMode.READONLY, 0o444),
        (FileMode.EXECUTABLE, 0o755),
        (FileMode.SECRET, 0o600),
    ):
        target = tmp_path / f"mode_{file_mode.name.lower()}.txt"
        assert atomic_write_text(target, "hello\n", mode=file_mode) == target
        assert (target.stat().st_mode & 0o777) == expected_bits

    default_file = tmp_path / "default_flag.txt"
    assert atomic_write_bytes(default_file, b"d\n") == default_file
    assert (default_file.stat().st_mode & 0o777) == 0o644

    exec_file = tmp_path / "exec_flag.sh"
    assert atomic_write_text(exec_file, "#!/bin/sh\n", executable=True) == exec_file
    assert (exec_file.stat().st_mode & 0o777) == 0o755

    ro_file = tmp_path / "ro_flag.txt"
    assert atomic_write_text(ro_file, "r\n", readonly=True) == ro_file
    assert (ro_file.stat().st_mode & 0o777) == 0o444

    secret_file = tmp_path / "secret_flag.txt"
    assert atomic_write_text(secret_file, "s\n", secret=True) == secret_file
    assert (secret_file.stat().st_mode & 0o777) == 0o600

    with pytest.raises(ValueError, match="동시에 하나만"):
        atomic_write_text(tmp_path / "bad1.txt", "x", secret=True, executable=True)
    with pytest.raises(ValueError, match="동시에 하나만"):
        atomic_write_text(tmp_path / "bad2.txt", "x", executable=True, readonly=True)
    with pytest.raises(ValueError, match="mode 인자"):
        atomic_write_bytes(tmp_path / "bad3.bin", b"x", mode=FileMode.SECRET, readonly=True)


def test_atomic_replace_symlink_file_lock_and_sha256(tmp_path: Path) -> None:
    """원자적 심볼릭 링크 교체, 디렉터리 충돌 거부, 배타 락, 청크 SHA-256 계산을 검증한다."""
    v1 = tmp_path / "v1"
    v2 = tmp_path / "v2"
    v1.mkdir()
    v2.mkdir()
    link = tmp_path / "current"
    assert atomic_replace_symlink(link, "v1") == link
    assert link.is_symlink() and link.readlink().name == "v1"
    assert atomic_replace_symlink(link, "v2") == link
    assert link.readlink().name == "v2"

    dir_collision = tmp_path / "real_dir"
    dir_collision.mkdir()
    with pytest.raises(SnapshotStorageError, match="일반 디렉터리"):
        atomic_replace_symlink(dir_collision, "v1")

    with (
        patch.object(Path, "replace", side_effect=OSError("rename fail")),
        pytest.raises(OSError, match="rename fail"),
    ):
        atomic_replace_symlink(link, "v1")
    assert not list(tmp_path.glob(".*.tmp"))

    with file_lock(tmp_path / ".test.lock") as lock_file:
        assert lock_file.is_file()

    sample = tmp_path / "sample.bin"
    payload = b"doctree-sha256-payload"
    sample.write_bytes(payload)
    assert compute_sha256(sample, chunk_size=4) == hashlib.sha256(payload).hexdigest()
    assert compute_sha256(sample, chunk_size=1) == hashlib.sha256(payload).hexdigest()
    assert compute_sha256(sample) == hashlib.sha256(payload).hexdigest()
    for bad_chunk in (0, -1, True):
        with pytest.raises(ValueError, match="chunk_size"):
            compute_sha256(sample, chunk_size=bad_chunk)  # type: ignore[arg-type]


def test_build_temp_prefix_sanitization_and_fdopen_failure_closes_fd(tmp_path: Path) -> None:
    """[변이 회귀] build_temp_prefix 화이트리스트 정화·길이 경계 및 os.fdopen 실패 시 fd 누수 방지 정리를 검증한다."""
    import os

    unsafe_name = "../a/b;c$d\x00name_x-1.txt"
    expected_digest = hashlib.sha256(unsafe_name.encode("utf-8", errors="replace")).hexdigest()[:10]
    prefix = build_temp_prefix(unsafe_name)
    assert prefix == f"...abcdname_x-1.txt.{expected_digest}.{os.getpid()}."
    assert "/" not in prefix and ";" not in prefix and "$" not in prefix and "\x00" not in prefix

    only_unsafe = "///;;;$$$"
    only_unsafe_digest = hashlib.sha256(only_unsafe.encode("utf-8")).hexdigest()[:10]
    assert build_temp_prefix(only_unsafe) == f".file.{only_unsafe_digest}.{os.getpid()}."

    long_name = "a" * 30
    long_digest = hashlib.sha256(long_name.encode("utf-8")).hexdigest()[:10]
    assert build_temp_prefix(long_name) == f".{'a' * 24}.{long_digest}.{os.getpid()}."

    # os.fdopen 실패 시 아직 닫히지 않은 fd를 os.close로 닫고 임시 파일을 삭제한다
    real_close = os.close
    closed_fds: list[int] = []

    def _spy_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    with (
        patch("os.fdopen", side_effect=OSError("fdopen failed")),
        patch("os.close", side_effect=_spy_close),
        pytest.raises(OSError, match="fdopen failed"),
    ):
        atomic_write_bytes(tmp_path / "fd_fail.bin", b"data")
    assert len(closed_fds) == 1
    assert not list(tmp_path.glob(".*.tmp"))

    # os.fdopen 성공 후 replace 실패 시에는 os.close를 중복 호출하지 않는다
    closed_fds.clear()
    with (
        patch.object(Path, "replace", side_effect=OSError("replace failed")),
        patch("os.close", side_effect=_spy_close),
        pytest.raises(OSError, match="replace failed"),
    ):
        atomic_write_bytes(tmp_path / "replace_fail.bin", b"data")
    assert closed_fds == []
    assert not list(tmp_path.glob(".*.tmp"))


def test_atomic_io_round5_fchmod_nofollow_lock_and_secret_permissions(tmp_path: Path) -> None:
    """[Round 5 CWE-59/367/732 회귀] file_lock O_NOFOLLOW·0600 생성, fchmod 원자성, enforce_secret_file_permissions를 검증한다."""
    import os

    from doctree.runtime_env.atomic_io import enforce_secret_file_permissions

    # 1) 끊어진 심볼릭 링크를 가리키는 락 파일은 O_NOFOLLOW로 거부되며 외부 파일을 생성하지 않는다
    outside_target = tmp_path / "created_outside_via_lock.txt"
    evil_lock = tmp_path / ".dangling.lock"
    evil_lock.symlink_to(outside_target)
    with pytest.raises(OSError), file_lock(evil_lock):
        pass
    assert not outside_target.exists()

    # 2) 정상 락 파일은 0600(소유자 전용)으로 생성된다
    normal_lock = tmp_path / ".private.lock"
    with file_lock(normal_lock):
        assert (normal_lock.stat().st_mode & 0o777) == 0o600

    # 3) atomic_write_bytes는 close 이후 pathname chmod가 아닌 fd 기반 fchmod를 사용한다
    with patch("os.fchmod", wraps=os.fchmod) as spy_fchmod:
        atomic_write_bytes(tmp_path / "fchmod_check.bin", b"ok", secret=True)
        spy_fchmod.assert_called_once()

    # 4) enforce_secret_file_permissions: 미존재·디렉터리·0600 통과, 0644 자동 강화/거부, 심링크 거부
    enforce_secret_file_permissions(tmp_path / "missing.env")
    sub_dir = tmp_path / "dir_not_file"
    sub_dir.mkdir()
    enforce_secret_file_permissions(sub_dir)

    world_secret = tmp_path / "secret.env"
    world_secret.write_text("KEY=1\n", encoding="utf-8")
    world_secret.chmod(0o644)
    with pytest.raises(PermissionError, match="권한이 과도"):
        enforce_secret_file_permissions(world_secret, reject_insecure=True)
    enforce_secret_file_permissions(world_secret, reject_insecure=False)
    assert (world_secret.stat().st_mode & 0o777) == 0o600
    enforce_secret_file_permissions(world_secret, reject_insecure=True)

    sym_secret = tmp_path / "sym.env"
    sym_secret.symlink_to(world_secret)
    with pytest.raises(PermissionError, match="심볼릭 링크"):
        enforce_secret_file_permissions(sym_secret)
