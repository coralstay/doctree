# ---
# title: archive_installer
# description: tar 아카이브 보안 전개(경로·하드링크·심링크·압축폭탄 방어) 및 동일 파일시스템 원자적 버전 설치기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] release_manager에서 tar 아카이브 검증·동일 파일시스템 스테이징·백업/롤백·current 심링크 원자 교체 책임을
#   독립 모듈로 분리해 FF-06 import 상한(<=15)과 변경 축 분리(SRP/CCP)를 달성한다.
#   참고: 『클린 소프트웨어』 SRP·CCP, 『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-06),
#   『데이터 중심 어플리케이션 설계』 Ch.3·Ch.7, PEP 706 (https://peps.python.org/pep-0706/),
#   CWE-22 (https://cwe.mitre.org/data/definitions/22.html),
#   CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   CWE-367 (https://cwe.mitre.org/data/definitions/367.html),
#   CWE-409 (https://cwe.mitre.org/data/definitions/409.html),
#   OWASP ASVS v5.0 V5.2.5/V5.3.3 (https://github.com/OWASP/ASVS),
#   NIST SP 800-218 SSDF PW.8 (https://csrc.nist.gov/publications/detail/sp/800-218/final),
#   『실용주의 프로그래머』 Ch.4(단정적 프로그래밍).
# [동작] 입력: tarball URL·패키지 디렉터리·정제 버전명·다운로더 → 처리: 배타 락 아래 package_dir 내부 스테이징,
#   SHA-256 계산, tar 경로·링크·용량 검증 후 data 필터 전개, 백업 보존·실패 롤백·current 심링크 교체 → 출력: TarInstallResult.
# [확인] pytest tests/reference_hub/test_archive_installer.py (경로/하드링크/심링크 이탈·압축폭탄·실패 롤백).
# [한계] 대상 package_dir와 스테이징 디렉터리는 동일 파일시스템에 위치해야 rename 원자성이 보장된다.
"""tar 아카이브 보안 전개 및 동일 파일시스템 원자적 버전 디렉터리·current 심링크 설치기."""
from __future__ import annotations

import os
import re
import secrets
import shutil
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from doctree.runtime_env.atomic_io import atomic_replace_symlink, compute_sha256, file_lock
from doctree.runtime_env.boundary_errors import SnapshotStorageError

__all__ = [
    "TarInstallResult",
    "install_tarball_release",
    "safe_extract_tar",
]

_MAX_TAR_MEMBERS: Final[int] = 100_000
_MAX_TAR_EXTRACTED_BYTES: Final[int] = 2 * 1024 * 1024 * 1024
_VALID_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_VALID_VERSION_DIR_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}\Z")


@dataclass(frozen=True, slots=True)
class TarInstallResult:
    """단일 tarball 아카이브 스테이징 전개 및 원자적 current 교체 결과."""

    version_dir: Path
    sha256: str
    extracted_files: int


def _validate_tar_member(member: tarfile.TarInfo, destination_dir: Path) -> None:  # ---- 1
    destination_resolved = destination_dir.resolve()
    member_path = (destination_dir / member.name).resolve()
    if not member_path.is_relative_to(destination_resolved):
        raise ValueError(f"안전하지 않은 tar 경로 이탈 탐지: {member.name}")
    if member.islnk():
        link_target = (destination_dir / member.linkname).resolve()
        if not link_target.is_relative_to(destination_resolved):
            raise ValueError(f"안전하지 않은 tar 하드링크 이탈 탐지: {member.name} -> {member.linkname}")
    elif member.issym():
        link_target = (member_path.parent / member.linkname).resolve()
        if not link_target.is_relative_to(destination_resolved):
            raise ValueError(f"안전하지 않은 tar 심볼릭 링크 이탈 탐지: {member.name} -> {member.linkname}")


def _validate_tar_members_and_budget(
    members: list[tarfile.TarInfo],
    destination_dir: Path,
    max_total_bytes: int,
) -> None:
    total_bytes = 0
    for member in members:
        _validate_tar_member(member, destination_dir)
        total_bytes += max(0, member.size)
        if total_bytes > max_total_bytes:
            raise ValueError(f"tar 아카이브 전개 용량 상한({max_total_bytes}B) 초과")


def safe_extract_tar(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_members: int = _MAX_TAR_MEMBERS,
    max_total_bytes: int = _MAX_TAR_EXTRACTED_BYTES,
) -> int:
    """tar 아카이브를 경로·링크·항목 수·용량 상한 검증 후 PEP 706 data 필터로 안전하게 전개한다."""
    try:
        with tarfile.open(archive_path, "r:*") as tar_archive:
            members = tar_archive.getmembers()
            if len(members) > max_members:
                raise ValueError(f"tar 아카이브 항목 수 상한({max_members}) 초과: {len(members)}")
            _validate_tar_members_and_budget(members, dest_dir, max_total_bytes)
            tar_archive.extractall(dest_dir, members=members, filter="data")
    except tarfile.TarError as exc:
        raise SnapshotStorageError(f"tar 아카이브를 안전하게 전개할 수 없습니다 ({archive_path.name}): {exc}") from exc
    return sum(1 for entry in dest_dir.rglob("*") if entry.is_file())


def _validate_install_names(slug: str, version_dir_name: str, package_dir: Path) -> Path:  # ---- 2
    if not isinstance(slug, str) or not _VALID_SLUG_RE.fullmatch(slug):
        raise ValueError(f"안전하지 않은 패키지 슬러그입니다: {slug!r}")
    if (
        not isinstance(version_dir_name, str)
        or not _VALID_VERSION_DIR_RE.fullmatch(version_dir_name)
        or version_dir_name.lower() == "current"
        or ".." in version_dir_name
    ):
        raise ValueError(f"안전하지 않은 버전 디렉터리 이름입니다: {version_dir_name!r}")
    if package_dir.is_symlink():
        raise ValueError(f"패키지 디렉터리가 심볼릭 링크입니다: {package_dir}")
    return package_dir.resolve() / version_dir_name


def _remove_path(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def _validate_extracted_symlinks(source_root: Path) -> None:
    source_resolved = source_root.resolve()
    for dirpath, dirnames, filenames in os.walk(source_root, followlinks=False):
        current_dir = Path(dirpath)
        for entry_name in (*dirnames, *filenames):
            entry = current_dir / entry_name
            if not entry.is_symlink():
                continue
            raw_target = entry.readlink()
            if raw_target.is_absolute() or not entry.resolve().is_relative_to(source_resolved):
                raise ValueError(f"안전하지 않은 tar 심볼릭 링크 이탈 탐지: {entry_name} -> {raw_target}")


def _rollback_version_dir(version_dir: Path, backup_dir: Path | None) -> None:
    if version_dir.is_symlink() or version_dir.exists():
        _remove_path(version_dir)
    if backup_dir is not None:
        backup_dir.rename(version_dir)


def _select_extracted_source_root(extract_root: Path) -> Path:
    top_entries = [entry for entry in extract_root.iterdir() if not entry.name.startswith(".")]
    if len(top_entries) == 1 and top_entries[0].is_dir() and not top_entries[0].is_symlink():
        return top_entries[0]
    return extract_root


def _install_extracted_tree(extract_root: Path, package_dir: Path, version_dir_name: str) -> Path:  # ---- 3
    version_dir = _validate_install_names("pkg", version_dir_name, package_dir)
    extracted_source_root = _select_extracted_source_root(extract_root)
    _validate_extracted_symlinks(extracted_source_root)
    backup_dir: Path | None = None
    if version_dir.is_symlink() or version_dir.exists():
        backup_dir = package_dir / f".backup-{version_dir_name}-{os.getpid()}-{secrets.token_hex(4)}"
        version_dir.rename(backup_dir)
    try:
        extracted_source_root.rename(version_dir)
        atomic_replace_symlink(package_dir / "current", version_dir_name)
    except BaseException:
        _rollback_version_dir(version_dir, backup_dir)
        raise
    if backup_dir is not None:
        _remove_path(backup_dir)
    return package_dir / version_dir_name


def install_tarball_release(
    slug: str,
    package_dir: Path,
    version_dir_name: str,
    tarball_url: str,
    downloader: Callable[[str, Path], None],
) -> TarInstallResult:
    """배타 락 아래 tarball을 스테이징 전개하고 실패 시 기존 버전을 복원하며 current 심링크를 교체한다."""
    _validate_install_names(slug, version_dir_name, package_dir)
    package_dir.mkdir(parents=True, exist_ok=True)
    with (
        file_lock(package_dir / ".sync.lock"),
        tempfile.TemporaryDirectory(dir=package_dir, prefix=f".stage-{slug}-") as temp_dir,
    ):
        temp_path = Path(temp_dir)
        archive_file = temp_path / "release.tar.gz"
        extract_root = temp_path / "extract"
        extract_root.mkdir()
        downloader(tarball_url, archive_file)
        sha256 = compute_sha256(archive_file)
        file_count = safe_extract_tar(archive_file, extract_root)
        version_dir = _install_extracted_tree(extract_root, package_dir, version_dir_name)
    return TarInstallResult(version_dir=version_dir, sha256=sha256, extracted_files=file_count)


# ======== 노트 ========
# 1 Tar 하드링크·심볼릭 링크·압축 폭탄 방어
#   설명: 하드링크는 destination_dir 기준, 심볼릭 링크는 부모 디렉터리 기준으로 이탈을 검사하며 항목 수와 전개 바이트 상한을 적용한다.
#   관련: PEP 706 (https://peps.python.org/pep-0706/), CWE-22 (https://cwe.mitre.org/data/definitions/22.html), CWE-409 (https://cwe.mitre.org/data/definitions/409.html)
# 2 공개 API 슬러그·버전 디렉터리 경계 검증
#   설명: install_tarball_release 호출 시 단일 세그먼트·비-current·패키지 루트 소속을 사전 강제한다.
#   관련: OWASP ASVS v5.0 V5.2.5/V5.3.3 (https://github.com/OWASP/ASVS), 『실용주의 프로그래머』 Ch.4
# 3 동일 파일시스템 스테이징·스트립 후 심링크 재검증 및 백업 롤백
#   설명: 최상위 심볼릭 링크 승격을 금지하고 스트립 후 루트 기준으로 내부 심링크를 재검증하며, 심링크를 포함한 백업/롤백을 안전하게 처리한다.
#   관련: 『데이터 중심 어플리케이션 설계』 Ch.3·Ch.7, CWE-59 (https://cwe.mitre.org/data/definitions/59.html), CWE-367 (https://cwe.mitre.org/data/definitions/367.html)
