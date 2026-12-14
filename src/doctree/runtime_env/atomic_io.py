# ---
# title: atomic_io
# description: POSIX 원자적 파일 쓰기·심볼릭 링크 교체·배타 파일 락(flock)·SHA-256 청크 해시 유틸리티
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-14'
# ---
# [왜] workspace_settings.py에서 POSIX 파일시스템 원자 I/O·락·해시 책임을 분리해 단일 책임 원칙(SRP)과
#   FF-06 import 상한을 충족하고, 상충하는 권한 불리언 플래그(secret+executable 등)의 무음 무시를 FileMode로 차단한다.
#   참고: 『클린 소프트웨어』 SRP/ISP, 『데이터 중심 어플리케이션 설계』 Ch.3·Ch.7(원자적 교체·격리),
#   『리팩터링 2판』 Extract Module, POSIX.1-2024 rename(2)/fsync(2)/fchmod(2)/open(O_NOFOLLOW)/flock(2),
#   CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   CWE-367 (https://cwe.mitre.org/data/definitions/367.html),
#   CWE-732 (https://cwe.mitre.org/data/definitions/732.html).
# [동작] 입력: 대상 경로·바이트/텍스트·FileMode(또는 단일 권한 플래그) → 처리: mkstemp(O_EXCL)+fsync+chmod+replace,
#   무작위 임시 심링크 교체, fcntl.flock 배타 락, 1MiB 청크 SHA-256 계산 → 출력: 대상 Path 또는 64자리 hex.
# [확인] tests/runtime_env/test_atomic_io.py 단위·권한 충돌 거부·동시성(CC-1) 테스트 통과.
# [한계] fcntl.flock 기반 배타 락은 동일 호스트 POSIX 파일시스템 프로세스 간 동기화를 보장하며 NFS는 제외한다.
"""POSIX 원자적 파일 쓰기, 심볼릭 링크 교체, 배타 파일 락 및 SHA-256 해시 유틸리티."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import secrets
import stat
import sys
import unicodedata
from collections.abc import Iterator
from enum import IntEnum
from pathlib import Path
from typing import Any

from doctree.runtime_env.boundary_errors import SnapshotStorageError

__all__ = [
    "FileMode",
    "PathLike",
    "atomic_replace_symlink",
    "atomic_write_bytes",
    "atomic_write_text",
    "build_temp_prefix",
    "compute_sha256",
    "enforce_secret_file_permissions",
    "file_lock",
    "normalize_nfc",
]

PathLike = str | Path


def normalize_nfc(value: Any = "") -> str:
    """임의 입력을 문자열로 변환하고 유니코드 완성형(NFC)으로 정규화한다 (None만 빈 문자열로 치환)."""
    text = "" if value is None else str(value)
    return unicodedata.normalize("NFC", text)


class FileMode(IntEnum):  # ---- 1
    """원자적 파일 쓰기에 적용할 POSIX 권한 모드 열거형."""

    __slots__ = ()

    STANDARD = 0o644
    READONLY = 0o444
    EXECUTABLE = 0o755
    SECRET = 0o600


def build_temp_prefix(target_name: str) -> str:
    """255바이트 파일명 한도를 넘지 않는 PID 포함 임시 파일 접두사를 생성한다."""
    digest = hashlib.sha256(target_name.encode("utf-8", errors="replace")).hexdigest()[:10]
    safe_head = "".join(ch for ch in target_name[:24] if ch.isalnum() or ch in "._-") or "file"
    return f".{safe_head}.{digest}.{os.getpid()}."


def _resolve_file_mode(
    *,
    mode: FileMode | None,
    executable: bool,
    readonly: bool,
    secret: bool,
) -> int:
    active_flags = sum((bool(executable), bool(readonly), bool(secret)))
    if mode is not None:
        if active_flags:
            raise ValueError("mode 인자와 executable/readonly/secret 플래그는 동시에 지정할 수 없습니다.")
        return int(mode)
    if active_flags > 1:
        raise ValueError("executable, readonly, secret 플래그는 동시에 하나만 지정할 수 있습니다.")
    if secret:
        return int(FileMode.SECRET)
    if executable:
        return int(FileMode.EXECUTABLE)
    if readonly:
        return int(FileMode.READONLY)
    return int(FileMode.STANDARD)


def atomic_write_bytes(  # ---- 2
    target: PathLike,
    data: bytes,
    *,
    mode: FileMode | None = None,
    executable: bool = False,
    readonly: bool = False,
    secret: bool = False,
) -> Path:
    """PID+무작위 고유 임시 파일(mkstemp O_EXCL)에 fsync 후 os.replace로 바이트를 원자적으로 기록한다."""
    resolved_mode = _resolve_file_mode(
        mode=mode,
        executable=executable,
        readonly=readonly,
        secret=secret,
    )
    import tempfile

    path = Path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_temp_path = tempfile.mkstemp(
        dir=path.parent,
        prefix=build_temp_prefix(path.name),
        suffix=".tmp",
    )
    temp_path = Path(raw_temp_path)
    fd_closed = False
    try:
        with os.fdopen(fd, "wb") as temp_stream:
            fd_closed = True
            temp_stream.write(data)
            temp_stream.flush()
            os.fsync(temp_stream.fileno())
            os.fchmod(temp_stream.fileno(), resolved_mode)
        temp_path.replace(path)
    except BaseException:
        if not fd_closed:
            os.close(fd)
        temp_path.unlink(missing_ok=True)
        raise
    return path


def atomic_write_text(
    target: PathLike,
    content: str,
    *,
    mode: FileMode | None = None,
    executable: bool = False,
    readonly: bool = False,
    secret: bool = False,
) -> Path:
    """대상 파일 경로에 고유 임시 파일과 fsync+replace를 거쳐 UTF-8 텍스트를 원자적으로 기록한다."""
    return atomic_write_bytes(
        target,
        content.encode("utf-8"),
        mode=mode,
        executable=executable,
        readonly=readonly,
        secret=secret,
    )


def atomic_replace_symlink(link_path: PathLike, target: str) -> Path:  # ---- 3
    """PID+무작위 임시 심볼릭 링크를 생성한 뒤 단일 rename(2)으로 심볼릭 링크를 원자적 교체한다."""
    link = Path(link_path)
    if link.exists() and not link.is_symlink() and link.is_dir():
        raise SnapshotStorageError(f"심볼릭 링크 위치에 일반 디렉터리가 존재합니다: {link}")
    link.parent.mkdir(parents=True, exist_ok=True)
    temp_link = link.parent / f"{build_temp_prefix(link.name)}{secrets.token_hex(6)}.tmp"
    try:
        temp_link.symlink_to(target)
        temp_link.replace(link)
    except BaseException:
        temp_link.unlink(missing_ok=True)
        raise
    return link


@contextlib.contextmanager
def file_lock(lock_path: PathLike) -> Iterator[Path]:  # ---- 4
    """지정 경로에 심볼릭 링크를 차단(O_NOFOLLOW)한 0600 락 파일로 POSIX flock 배타 락(LOCK_EX)을 획득한다."""
    resolved_lock = Path(lock_path)
    resolved_lock.parent.mkdir(parents=True, exist_ok=True)
    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(resolved_lock, open_flags, int(FileMode.SECRET))
    with os.fdopen(lock_fd, "a+", encoding="utf-8") as lock_stream:
        fcntl.flock(lock_stream.fileno(), fcntl.LOCK_EX)
        try:
            yield resolved_lock
        finally:
            fcntl.flock(lock_stream.fileno(), fcntl.LOCK_UN)


def enforce_secret_file_permissions(path: PathLike, *, reject_insecure: bool = False) -> None:  # ---- 5
    """비밀 파일(.env·credentials.json·token.json·키 파일)의 심볼릭 링크 및 과도한 그룹/기타 권한(CWE-732)을 점검한다."""
    secret_path = Path(path)
    try:
        file_stat = os.lstat(secret_path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(file_stat.st_mode):
        raise PermissionError(f"비밀 파일이 심볼릭 링크입니다: {secret_path}")
    if not stat.S_ISREG(file_stat.st_mode):
        return
    perms = stat.S_IMODE(file_stat.st_mode)
    if perms & 0o077 == 0:
        return
    if reject_insecure:
        raise PermissionError(f"비밀 파일 권한이 과도합니다(0{perms:o}, 0600 필요): {secret_path}")
    print(f"[보안 경고] 비밀 파일 권한을 0{perms:o} -> 0600으로 자동 강화합니다: {secret_path}", file=sys.stderr)
    os.chmod(secret_path, int(FileMode.SECRET))


def compute_sha256(path: PathLike, chunk_size: int = 1024 * 1024) -> str:  # ---- 6
    """로컬 파일의 SHA-256 해시(64자리 소문자 hex)를 청크 단위로 계산한다."""
    if type(chunk_size) is not int or chunk_size <= 0:
        raise ValueError("chunk_size는 1 이상의 정수여야 합니다.")
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while chunk := stream.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


# ======== 노트 ========
# 1 상호 배타 파일 권한 열거형
#   설명: secret=True와 executable=True 같은 상충 조합의 무음 무시를 방지하기 위해 FileMode 열거형을 도입하고 중복 플래그를 ValueError로 차단한다.
#   참고: 『굳코드 배드코드』 Ch.3(잘못된 상태 표현 불가), CWE-732
# 2 고유 임시 파일 원자적 쓰기
#   설명: mkstemp(O_EXCL)로 PID+무작위 임시 파일을 생성하고 fsync 후 os.replace로 교체한다.
#   참고: 『데이터 중심 어플리케이션 설계』 Ch.3, POSIX.1-2024 rename(2)/fsync(2), CWE-367
# 3 원자적 심볼릭 링크 교체
#   설명: PID+무작위 임시 링크를 만든 뒤 단일 rename으로 교체해 정적 임시 파일명 경합을 원천 차단한다.
#   참고: POSIX.1-2024 rename(2), CWE-367
# 4 배타 파일 락
#   설명: fcntl.flock(LOCK_EX)으로 레지스트리·인덱스·캐시 Read-Modify-Write의 Lost Update를 막는다.
#   참고: 『데이터 중심 어플리케이션 설계』 Ch.7
# 5 비밀 파일 권한 검사·강화 (CWE-732)
#   설명: 심볼릭 링크 비밀 파일을 거부하고 그룹/기타 읽기 권한(mode & 0o077) 발견 시 0600으로 자동 강화하거나 reject_insecure=True에서 즉시 거부한다.
#   관련: CWE-732 (https://cwe.mitre.org/data/definitions/732.html), OWASP ASVS v5.0
# 6 SHA-256 청크 계산
#   설명: 대용량 PDF를 1MiB씩 읽어 일정 메모리를 유지하며 type(...) is not int로 bool을 차단한다.
