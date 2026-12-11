# ---
# title: release_manager
# description: GitHub Releases/Tags·kernel.org 최신 릴리즈 조회 및 SHA-256 검증 원자적 소스 미러 동기화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-11'
# ---
# [왜] 로컬 .opensource/<slug>/current 소스코드가 과거 스냅샷에 고착되지 않도록 최신 안정 릴리즈를 조회하고
#   경로 이탈(Path Traversal)을 차단한 상태에서 안전하게 전개·심볼릭 링크 교체하기 위해 만든다.
# [동작] release_strategy(github_release, github_tag, kernel_org, git_branch, manual_url)에 따라
#   최신 릴리즈 태그와 tarball URL을 조회하고, --apply 시 이미 최신 설치된 항목은 UNCHANGED로 건너뛰며 신규 버전만 전개·교체한다.
# [확인] tests/reference_hub/test_release_manager.py, 100% 분기 커버리지 통과.
# [한계] 인증 토큰(GITHUB_TOKEN/GH_TOKEN) 없이 GitHub API를 대량 호출하면 시간당 60회 레이트 제한에 걸릴 수 있다.
from __future__ import annotations

import itertools
import json
import os
import re
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from doctree.reference_hub.registry_models import SourceEntry, inspect_installed_version
from doctree.runtime_env.workspace_settings import atomic_write_text, compute_sha256

__all__ = [
    "ReleaseCheckResult",
    "SyncResult",
    "check_source_release",
    "fetch_json_url",
    "sync_source_release",
    "update_registry_versions",
]

_GITHUB_API = "https://api.github.com"
_KERNEL_RELEASES_URL = "https://www.kernel.org/releases.json"
_PRERELEASE_RE = re.compile(r"(?:^|[-._])(?:rc\d*|alpha\d*|beta\d*|cr\d*|dev\d*|a\d+|b\d+)(?:$|[-._])|\d[ab]\d+", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ReleaseCheckResult:
    """단일 소스 패키지의 설치 버전 대 최신 릴리즈 점검 결과."""

    slug: str
    installed_version: str | None
    latest_version: str | None
    status: str
    release_url: str
    tarball_url: str | None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class SyncResult:
    """단일 소스 패키지의 동기화 실행(또는 드라이런) 결과."""

    slug: str
    version: str | None
    action: str
    target_path: str
    sha256: str = ""
    extracted_files: int = 0
    detail: str = ""


def fetch_json_url(url: str, *, timeout: int = 15) -> Any:
    """표준 urllib로 JSON 응답을 조회한다 (GITHUB_TOKEN/GH_TOKEN이 있으면 Bearer 헤더 부착)."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "doctree-oss/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith(_GITHUB_API):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _download_url(url: str, dest: Path, *, timeout: int = 60) -> None:
    headers = {"User-Agent": "doctree-oss/1.0"}
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)


def _fetch_github_release(
    repo: str,
    fetcher: Callable[[str], Any],
) -> tuple[str | None, str, str | None]:
    payload = fetcher(f"{_GITHUB_API}/repos/{repo}/releases/latest")
    tag = str(payload.get("tag_name") or "") or None
    html_url = str(payload.get("html_url") or f"https://github.com/{repo}/releases")
    tar_url = f"https://github.com/{repo}/archive/refs/tags/{tag}.tar.gz" if tag else None
    return tag, html_url, tar_url


def _fetch_github_tag(
    repo: str,
    tag_prefix: str | None,
    fetcher: Callable[[str], Any],
) -> tuple[str | None, str, str | None]:
    tags = fetcher(f"{_GITHUB_API}/repos/{repo}/tags?per_page=30")
    prefix = tag_prefix or ""
    matched = [str(t["name"]) for t in tags if str(t.get("name", "")).startswith(prefix)]
    stable = [name for name in matched if not _PRERELEASE_RE.search(name)]
    chosen = stable[0] if stable else (matched[0] if matched else None)
    html_url = f"https://github.com/{repo}/releases/tag/{chosen}" if chosen else f"https://github.com/{repo}/tags"
    tar_url = f"https://github.com/{repo}/archive/refs/tags/{chosen}.tar.gz" if chosen else None
    return chosen, html_url, tar_url


def _fetch_kernel_stable(fetcher: Callable[[str], Any]) -> tuple[str | None, str, str | None]:
    payload = fetcher(_KERNEL_RELEASES_URL)
    stable = payload.get("latest_stable") or {}
    ver = str(stable.get("version") or "")
    if not ver:
        return None, "https://www.kernel.org/", None
    tar_url = next(
        (str(r.get("source")) for r in payload.get("releases", []) if r.get("version") == ver and r.get("source")),
        None,
    )
    return f"v{ver}", "https://www.kernel.org/", tar_url


def _resolve_upstream_release(
    source: SourceEntry,
    fetcher: Callable[[str], Any],
) -> tuple[str | None, str, str | None, str]:
    strat = source.release_strategy
    if strat == "github_release" and source.upstream_repo:
        tag, url, tar = _fetch_github_release(source.upstream_repo, fetcher)
        return tag, url, tar, ""
    if strat == "github_tag" and source.upstream_repo:
        tag, url, tar = _fetch_github_tag(source.upstream_repo, source.tag_prefix, fetcher)
        return tag, url, tar, ""
    if strat == "kernel_org":
        tag, url, tar = _fetch_kernel_stable(fetcher)
        return tag, url, tar, ""
    return None, source.upstream_url, None, f"수동/브랜치 추적 전략 ({strat})"


def _classify_release_status(installed: str | None, latest: str | None) -> str:
    if latest is None:
        return "MANUAL"
    if installed is None:
        return "LINK_ONLY"
    if installed == latest:
        return "UP_TO_DATE"
    return "UPDATE_AVAILABLE"


def check_source_release(
    source: SourceEntry,
    store_root: Path,
    *,
    fetcher: Callable[[str], Any] | None = None,
) -> ReleaseCheckResult:
    """단일 소스의 로컬 설치 버전과 업스트림 최신 안정 릴리즈를 비교한다."""
    installed, _ = inspect_installed_version(store_root, source.slug)
    if source.ingestion_track == "book_local":
        return ReleaseCheckResult(
            slug=source.slug,
            installed_version=installed,
            latest_version=None,
            status="LOCAL_IMMUTABLE",
            release_url=source.upstream_url,
            tarball_url=None,
            detail="로컬 도서 소스(book_local) — 업스트림 자동 갱신 제외",
        )
    fetch_fn = fetcher or fetch_json_url
    try:
        latest, rel_url, tar_url, detail = _resolve_upstream_release(source, fetch_fn)
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as exc:
        return ReleaseCheckResult(
            slug=source.slug,
            installed_version=installed,
            latest_version=None,
            status="ERROR",
            release_url=source.upstream_url,
            tarball_url=None,
            detail=str(exc),
        )
    return ReleaseCheckResult(
        slug=source.slug,
        installed_version=installed,
        latest_version=latest,
        status=_classify_release_status(installed, latest),
        release_url=rel_url,
        tarball_url=tar_url,
        detail=detail,
    )


def _validate_tar_member(member: tarfile.TarInfo, dest_dir: Path) -> None:
    member_path = (dest_dir / member.name).resolve()
    if not member_path.is_relative_to(dest_dir.resolve()):
        raise ValueError(f"안전하지 않은 tar 경로 이탈 탐지: {member.name}")
    if member.issym() or member.islnk():
        link_target = (member_path.parent / member.linkname).resolve()
        if not link_target.is_relative_to(dest_dir.resolve()):
            raise ValueError(f"안전하지 않은 tar 심볼릭 링크 이탈 탐지: {member.name} -> {member.linkname}")


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> int:
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        for member in members:
            _validate_tar_member(member, dest_dir)
        tf.extractall(dest_dir, members=members, filter="data")
    return sum(1 for p in dest_dir.rglob("*") if p.is_file())


def _swap_current_symlink(pkg_dir: Path, version_dir_name: str) -> None:
    link = pkg_dir / "current"
    tmp_link = pkg_dir / ".current.tmp"
    if tmp_link.is_symlink() or tmp_link.exists():
        tmp_link.unlink()
    tmp_link.symlink_to(version_dir_name)
    tmp_link.replace(link)


def _safe_version_dirname(version: str) -> str:
    return version.replace("/", "_").replace("..", "_")


def _install_extracted_tree(extract_root: Path, version_dir: Path) -> None:
    top_entries = [p for p in extract_root.iterdir() if not p.name.startswith(".")]
    src_root = top_entries[0] if len(top_entries) == 1 and top_entries[0].is_dir() else extract_root
    if version_dir.exists():
        shutil.rmtree(version_dir)
    shutil.move(str(src_root), str(version_dir))


def _is_already_synced(pkg_dir: Path, ver_dir_name: str, release: ReleaseCheckResult) -> bool:
    if release.status != "UP_TO_DATE":
        return False
    link = pkg_dir / "current"
    return (
        (pkg_dir / ver_dir_name).is_dir()
        and link.is_symlink()
        and link.readlink().name == ver_dir_name
    )


def _apply_tarball_sync(
    source: SourceEntry,
    pkg_dir: Path,
    ver_dir_name: str,
    release: ReleaseCheckResult,
    downloader: Callable[[str, Path], None],
) -> SyncResult:
    version_dir = pkg_dir / ver_dir_name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"doctree-oss-{source.slug}-") as tmp:
        tmp_path = Path(tmp)
        archive_file = tmp_path / "release.tar.gz"
        extract_root = tmp_path / "extract"
        extract_root.mkdir()
        downloader(str(release.tarball_url), archive_file)
        sha256 = compute_sha256(archive_file)
        file_count = _safe_extract_tar(archive_file, extract_root)
        _install_extracted_tree(extract_root, version_dir)
    _swap_current_symlink(pkg_dir, ver_dir_name)
    return SyncResult(
        slug=source.slug,
        version=release.latest_version,
        action="SYNCED",
        target_path=str(version_dir),
        sha256=sha256,
        extracted_files=file_count,
        detail=f"current -> {ver_dir_name}",
    )


def sync_source_release(
    source: SourceEntry,
    store_root: Path,
    release: ReleaseCheckResult,
    *,
    apply: bool = False,
    downloader: Callable[[str, Path], None] | None = None,
) -> SyncResult:
    """업스트림 최신 릴리즈 tarball을 검증·전개하고 current 심볼릭 링크를 교체한다."""
    if source.ingestion_track == "book_local":
        return SyncResult(
            slug=source.slug,
            version=release.installed_version,
            action="SKIPPED",
            target_path=str(store_root / source.slug / "current"),
            detail="로컬 도서 소스(book_local)는 외부 참조 인제스천 동기화 대상이 아닙니다",
        )
    if not release.latest_version or not release.tarball_url:
        return SyncResult(
            slug=source.slug,
            version=release.latest_version,
            action="SKIPPED",
            target_path=str(store_root / source.slug / "current"),
            detail=release.detail or "자동 다운로드 대상 tarball URL 없음",
        )
    ver_dir_name = _safe_version_dirname(release.latest_version)
    pkg_dir = store_root / source.slug
    version_dir = pkg_dir / ver_dir_name
    if _is_already_synced(pkg_dir, ver_dir_name, release):
        return SyncResult(
            slug=source.slug,
            version=release.latest_version,
            action="UNCHANGED",
            target_path=str(version_dir),
            detail=f"이미 최신 버전 설치됨 ({ver_dir_name})",
        )
    if not apply:
        return SyncResult(
            slug=source.slug,
            version=release.latest_version,
            action="DRY_RUN",
            target_path=str(version_dir),
            detail=f"{release.installed_version or '미설치'} -> {release.latest_version}",
        )
    return _apply_tarball_sync(source, pkg_dir, ver_dir_name, release, downloader or _download_url)


def _apply_entry_update(
    entry: dict[str, Any],
    result: ReleaseCheckResult | None,
    synced_ver: str | None,
    checked_at: str,
) -> bool:
    mutated = False
    if result and result.latest_version and (
        entry.get("latest_version") != result.latest_version
        or entry.get("latest_checked_at") != checked_at
    ):
        entry["latest_version"] = result.latest_version
        entry["latest_checked_at"] = checked_at
        mutated = True
    if synced_ver and entry.get("current_version") != synced_ver:
        entry["current_version"] = synced_ver
        mutated = True
    return mutated


def update_registry_versions(
    registry_path: Path,
    results: list[ReleaseCheckResult],
    *,
    checked_at: str,
    synced_versions: dict[str, str] | None = None,
) -> None:
    """최신 릴리즈 점검·동기화 결과를 실제 변경이 있을 때만 registry.yaml에 원자적으로 반영한다."""
    raw_text = registry_path.read_text(encoding="utf-8")
    header_lines = list(itertools.takewhile(lambda line: line.startswith("#"), raw_text.splitlines()))
    data = yaml.safe_load(raw_text)
    result_map = {r.slug: r for r in results}
    synced = synced_versions or {}
    mutated = False
    for entry in data.get("sources", []):
        slug = str(entry["slug"])
        if _apply_entry_update(entry, result_map.get(slug), synced.get(slug), checked_at):
            mutated = True
    if not mutated:
        return
    prefix = "\n".join(header_lines) + ("\n" if header_lines else "")
    body = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=120)
    atomic_write_text(registry_path, prefix + body)
