# ---
# title: test_archive_installer
# description: reference_hub.archive_installer 단위 테스트 (tar 경로/링크/압축폭탄 방어 및 실패 롤백)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] tar 아카이브의 경로·하드링크·심볼릭 링크 탈출, 항목/바이트 폭탄·음수/0바이트 클램핑,
#   숨김 점파일 필터링, FIFO 특수 파일, 반환 계약 및 심링크 교체 실패 롤백을 독립적으로 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISTQB CTFL v4.0.1 §4.3, Papadakis et al. (2019).
# [동작] 인메모리 tar.gz 픽스처와 실패 주입 모킹으로 safe_extract_tar 및 install_tarball_release를 단언한다.
# [확인] pytest tests/reference_hub/test_archive_installer.py 통과.
# [한계] 네트워크 다운로드 경로는 test_https_transport.py에서 검증한다.
from __future__ import annotations

import io
import tarfile
from pathlib import Path
from unittest import mock

import pytest

from doctree.reference_hub import archive_installer as installer
from doctree.reference_hub.archive_installer import install_tarball_release, safe_extract_tar
from doctree.runtime_env.boundary_errors import SnapshotStorageError


def _write_tar(dest: Path, files: dict[str, bytes], *, symlinks: dict[str, str] | None = None) -> None:
    with tarfile.open(dest, "w:gz") as tf:
        for name, content in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
        for link_name, target in (symlinks or {}).items():
            sinfo = tarfile.TarInfo(name=link_name)
            sinfo.type = tarfile.SYMTYPE
            sinfo.linkname = target
            tf.addfile(sinfo)


@pytest.mark.unit
def test_safe_extract_tar_limits_and_escape_blocks(tmp_path: Path) -> None:
    """tar 항목/바이트 상한, 경로/하드링크/심볼릭 링크 이탈, 손상·FIFO 아카이브 차단을 검증한다."""
    tar_two = tmp_path / "two.tar.gz"
    _write_tar(tar_two, {"a.txt": b"1", "b.txt": b"2"})
    assert safe_extract_tar(tar_two, tmp_path / "out_ok", max_members=2, max_total_bytes=2) == 2

    with pytest.raises(ValueError, match="항목 수 상한"):
        safe_extract_tar(tar_two, tmp_path / "out_m", max_members=1)
    with pytest.raises(ValueError, match="전개 용량 상한"):
        safe_extract_tar(tar_two, tmp_path / "out_b", max_total_bytes=1)

    esc_tar = tmp_path / "esc.tar.gz"
    _write_tar(esc_tar, {"../escape.txt": b"x"})
    with pytest.raises(ValueError, match="경로 이탈"):
        safe_extract_tar(esc_tar, tmp_path / "out_esc")

    sym_tar = tmp_path / "sym.tar.gz"
    _write_tar(sym_tar, {"p/a.txt": b"x"}, symlinks={"p/bad": "../../../../etc/passwd"})
    with pytest.raises(ValueError, match="심볼릭 링크 이탈"):
        safe_extract_tar(sym_tar, tmp_path / "out_sym")

    hl_tar = tmp_path / "hl.tar.gz"
    with tarfile.open(hl_tar, "w:gz") as tf:
        info = tarfile.TarInfo(name="pkg/hard")
        info.type = tarfile.LNKTYPE
        info.linkname = "../../etc/passwd"
        tf.addfile(info)
    with pytest.raises(ValueError, match="하드링크 이탈"):
        safe_extract_tar(hl_tar, tmp_path / "out_hl")

    bad_tar = tmp_path / "corrupt.tar.gz"
    bad_tar.write_bytes(b"not a tar")
    with pytest.raises(SnapshotStorageError, match="tar 아카이브"):
        safe_extract_tar(bad_tar, tmp_path / "out_corrupt")

    fifo_tar = tmp_path / "fifo.tar"
    with tarfile.open(fifo_tar, "w") as tf:
        finfo = tarfile.TarInfo(name="pkg/myfifo")
        finfo.type = tarfile.FIFOTYPE
        tf.addfile(finfo)
    with pytest.raises(SnapshotStorageError, match="tar 아카이브"):
        safe_extract_tar(fifo_tar, tmp_path / "out_fifo")


@pytest.mark.unit
def test_install_tarball_release_atomic_swap_and_rollback(tmp_path: Path) -> None:
    """설치 후 반환 계약(version_dir/sha256), 점파일 무시·다중/단일 엔트리 및 실패 롤백을 검증한다."""
    import hashlib

    pkg_dir = tmp_path / ".opensource" / "demo"
    captured_sha: list[str] = []

    def _dl_with_dotfile(_u: str, dest: Path) -> None:
        _write_tar(dest, {".DS_Store": b"mac", "demo-1.0/README.md": b"v1"})
        captured_sha.append(hashlib.sha256(dest.read_bytes()).hexdigest())

    res1 = install_tarball_release("demo", pkg_dir, "v1.0", "https://example.com/v1.tar.gz", _dl_with_dotfile)
    assert res1.version_dir == pkg_dir / "v1.0"
    assert res1.sha256 == captured_sha[0]
    assert res1.extracted_files == 2
    assert (pkg_dir / "current" / "README.md").read_bytes() == b"v1"
    assert not (pkg_dir / "current" / "demo-1.0").exists()

    # 평탄/다중 최상위 엔트리 및 단일 최상위 파일 tarball 전개 검증 (len(top_entries) == 1 and is_dir)
    res_flat = install_tarball_release(
        "demo",
        pkg_dir,
        "v2.0",
        "https://example.com/v2.tar.gz",
        lambda _u, d: _write_tar(d, {"a.txt": b"1", "b.txt": b"2"}),
    )
    assert res_flat.version_dir == pkg_dir / "v2.0"
    assert (pkg_dir / "current" / "a.txt").read_bytes() == b"1"
    res_solo = install_tarball_release(
        "demo",
        pkg_dir,
        "v2.1",
        "https://example.com/v21.tar.gz",
        lambda _u, d: _write_tar(d, {"solo.txt": b"only"}),
    )
    assert res_solo.version_dir == pkg_dir / "v2.1"
    assert (pkg_dir / "current" / "solo.txt").read_bytes() == b"only"

    with (
        mock.patch.object(installer, "atomic_replace_symlink", side_effect=OSError("swap failed")),
        pytest.raises(OSError, match="swap failed"),
    ):
        install_tarball_release(
            "demo",
            pkg_dir,
            "v1.0",
            "https://example.com/v1.tar.gz",
            lambda _u, d: _write_tar(d, {"demo-1.0/README.md": b"broken"}),
        )
    assert (pkg_dir / "v1.0" / "README.md").read_bytes() == b"v1"
    assert not list(pkg_dir.glob(".backup-*"))


@pytest.mark.unit
def test_archive_installer_zero_and_negative_size_clamping_and_default_limits(tmp_path: Path) -> None:
    """[변이 회귀] 0바이트 디렉터리/파일 경계, 음수 TarInfo 크기 0 클램핑 및 기본 상한 상수를 검증한다."""
    assert installer._MAX_TAR_MEMBERS == 100_000  # noqa: SLF001
    assert installer._MAX_TAR_EXTRACTED_BYTES == 2 * 1024 * 1024 * 1024  # noqa: SLF001

    # 0바이트 디렉터리 + 0바이트 파일 + 2바이트 파일이 max_total_bytes=2에서 통과 (max(0,...) -> max(1,...) 변이 킬)
    zero_tar = tmp_path / "zero_members.tar.gz"
    with tarfile.open(zero_tar, "w:gz") as tf:
        d_info = tarfile.TarInfo(name="pkg")
        d_info.type = tarfile.DIRTYPE
        d_info.size = 0
        tf.addfile(d_info)
        z_info = tarfile.TarInfo(name="pkg/empty.txt")
        z_info.size = 0
        tf.addfile(z_info, io.BytesIO(b""))
        f_info = tarfile.TarInfo(name="pkg/two.txt")
        f_info.size = 2
        tf.addfile(f_info, io.BytesIO(b"ab"))
    assert safe_extract_tar(zero_tar, tmp_path / "out_zero", max_members=3, max_total_bytes=2) == 2

    # 음수 크기 TarInfo는 0으로 클램핑되어 후속 정상 파일 크기를 상쇄하지 못한다 (max(0,...) -> max(-1,...) 변이 킬)
    neg_info = tarfile.TarInfo(name="pkg/neg.bin")
    neg_info.size = -5
    two_info = tarfile.TarInfo(name="pkg/two.bin")
    two_info.size = 2
    dest_clamp = tmp_path / "clamp"
    dest_clamp.mkdir()
    installer._validate_tar_members_and_budget([neg_info, two_info], dest_clamp, max_total_bytes=2)  # noqa: SLF001
    with pytest.raises(ValueError, match="전개 용량 상한"):
        installer._validate_tar_members_and_budget([neg_info, two_info], dest_clamp, max_total_bytes=1)  # noqa: SLF001


@pytest.mark.unit
def test_archive_installer_round5_strip_symlink_escape_self_link_and_api_traversal(tmp_path: Path) -> None:
    """[Round 5 CWE-22/59/367 회귀] strip 후 심링크 탈출, 최상위 심링크 승격 금지, 깨진 심링크 백업·롤백, 공개 API 경로 순회를 검증한다."""
    pkg_dir = tmp_path / ".opensource" / "demo"

    # 1) strip-components 후 심볼릭 링크 탈출(top/escape -> .., top/lock_ref -> ../.sync.lock) 차단
    with pytest.raises(ValueError, match="심볼릭 링크 이탈"):
        install_tarball_release(
            "demo",
            pkg_dir,
            "v1.0.0",
            "https://example.com/escape.tar.gz",
            lambda _u, d: _write_tar(
                d,
                {"top/README.md": b"ok"},
                symlinks={"top/escape": "..", "top/lock_ref": "../.sync.lock"},
            ),
        )
    assert not (pkg_dir / "v1.0.0").exists()

    # 2) 단일 최상위 심링크(pkg -> .)는 승격되지 않고 실제 디렉터리로 설치되며 롤백도 안전하다
    res_sym = install_tarball_release(
        "demo",
        pkg_dir,
        "v1.0.0",
        "https://example.com/topsym.tar.gz",
        lambda _u, d: _write_tar(d, {}, symlinks={"pkg": "."}),
    )
    assert res_sym.version_dir.is_dir()
    assert not res_sym.version_dir.is_symlink()

    # 3) 기존 version_dir 위치에 깨진 심볼릭 링크가 있어도 정상 교체하고 백업 심링크를 정리하며 실패 시 심링크를 복원한다
    broken_v2 = pkg_dir / "v2.0.0"
    broken_v2.symlink_to("nonexistent-target")
    with (
        mock.patch.object(installer, "atomic_replace_symlink", side_effect=OSError("swap boom")),
        pytest.raises(OSError, match="swap boom"),
    ):
        install_tarball_release(
            "demo",
            pkg_dir,
            "v2.0.0",
            "https://example.com/v2.tar.gz",
            lambda _u, d: _write_tar(d, {"top/README.md": b"v2"}),
        )
    assert broken_v2.is_symlink()
    assert not list(pkg_dir.glob(".backup-*"))

    res_v2 = install_tarball_release(
        "demo",
        pkg_dir,
        "v2.0.0",
        "https://example.com/v2.tar.gz",
        lambda _u, d: _write_tar(d, {"top/README.md": b"v2"}),
    )
    assert res_v2.version_dir.is_dir() and not res_v2.version_dir.is_symlink()
    assert not list(pkg_dir.glob(".backup-*"))

    # 4) 공개 API slug / version_dir_name 순회·current 충돌 및 심링크 package_dir 차단
    for bad_slug in ("../evil", "a/b", ".hidden", ""):
        with pytest.raises(ValueError, match="슬러그"):
            install_tarball_release(bad_slug, pkg_dir, "v1.0.0", "https://example.com/a.tgz", lambda _u, _d: None)
    for bad_ver in ("../escaped_out", "a/b", "current", "CURRENT", ".hidden", "v1..2", ""):
        with pytest.raises(ValueError, match="버전 디렉터리"):
            install_tarball_release("demo", pkg_dir, bad_ver, "https://example.com/a.tgz", lambda _u, _d: None)

    outside = tmp_path / "outside_pkg"
    outside.mkdir()
    sym_pkg = tmp_path / "sym_pkg"
    sym_pkg.symlink_to(outside)
    with pytest.raises(ValueError, match="심볼릭 링크"):
        install_tarball_release("demo", sym_pkg, "v1.0.0", "https://example.com/a.tgz", lambda _u, _d: None)

    # 5) _validate_extracted_symlinks 절대경로 심링크 직접 차단 검증
    abs_root = tmp_path / "abs_stage"
    abs_root.mkdir()
    (abs_root / "abs_link").symlink_to(abs_root)
    with pytest.raises(ValueError, match="심볼릭 링크 이탈"):
        installer._validate_extracted_symlinks(abs_root)  # noqa: SLF001

    # 6) _rollback_version_dir 심링크 version_dir 안전 제거 검증
    sym_ver = tmp_path / "sym_ver_rollback"
    sym_ver.symlink_to(".")
    installer._rollback_version_dir(sym_ver, None)  # noqa: SLF001
    assert not sym_ver.is_symlink()
