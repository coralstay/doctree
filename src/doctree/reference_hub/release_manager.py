# ---
# title: release_manager
# description: GitHub Releases/Tags·kernel.org 최신 릴리즈 조회, 동기화 조율 및 레지스트리 버전 갱신기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] 23개 import의 4책임 거대 모듈을 https_transport·archive_installer·registry_models로 변경 축별 분해해
#   FF-06 상한(<=15)을 준수하고, 슬러그·경로 격리와 버전명 정제의 중복·예외 불일치를 단일 원천으로 통합한다.
#   참고: 『클린 소프트웨어』 SRP·SDP·CCP, 『리팩터링 2판』 Divergent Change·Extract Module,
#   『Building Evolutionary Architectures 2판』 Ch.2(Fitness Functions · arch-fitness.py FF-06),
#   『Fundamentals of Software Architecture』 Ch.3(Ce/Ca/I),
#   ISO/IEC 25010:2023 Maintainability (https://www.iso.org/standard/78176.html),
#   CWE-22 (https://cwe.mitre.org/data/definitions/22.html),
#   CWE-59 (https://cwe.mitre.org/data/definitions/59.html),
#   CWE-918 (https://cwe.mitre.org/data/definitions/918.html),
#   RFC 3986 §3.2.2/§3.3/§5.2.4 (https://datatracker.ietf.org/doc/html/rfc3986),
#   OWASP ASVS v5.0 V5.2.5/V5.3.2 (https://github.com/OWASP/ASVS),
#   『굳코드 배드코드』 Ch.2(방어적 계약 검증).
# [동작] 입력: SourceEntry·저장소 루트·선택적 fetcher/downloader → 처리: 업스트림 릴리즈 전략 해석,
#   registry_models 경로 격리·정제 버전 비교, archive_installer 원자 설치, 배타 락 YAML 갱신 → 출력: ReleaseCheckResult·SyncResult.
# [확인] pytest tests/reference_hub/test_release_manager.py (릴리즈 전략·멱등성·경로 격리·상태머신·동시성).
# [한계] 인증 토큰(GITHUB_TOKEN/GH_TOKEN) 없이 GitHub API를 대량 호출하면 시간당 60회 레이트 제한에 걸릴 수 있다.
"""업스트림 릴리즈 조회·동기화 조율 및 레지스트리 버전 원자적 갱신."""
from __future__ import annotations

import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import yaml

from doctree.reference_hub.archive_installer import install_tarball_release
from doctree.reference_hub.https_transport import (
    HTTP_FETCH_ERRORS,
    download_https_file,
    fetch_json_url,
    validate_https_url,
)
from doctree.reference_hub.registry_models import (
    SourceEntry,
    inspect_installed_version,
    resolve_confined_package_dir,
    safe_version_dirname,
)
from doctree.runtime_env.atomic_io import atomic_write_text, file_lock
from doctree.runtime_env.yaml_schema import read_strict_yaml

__all__ = [
    "ReleaseCheckResult",
    "SyncResult",
    "check_source_release",
    "fetch_json_url",
    "safe_version_dirname",
    "sync_source_release",
    "update_registry_versions",
]

_GITHUB_API: Final[str] = "https://api.github.com"
_KERNEL_RELEASES_URL: Final[str] = "https://www.kernel.org/releases.json"
_KERNEL_ORG_ALLOWED_HOSTS: Final[frozenset[str]] = frozenset({"cdn.kernel.org", "www.kernel.org"})
_VALID_UPSTREAM_REPO_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_PRERELEASE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[-._])(?:rc\d*|alpha\d*|beta\d*|cr\d*|dev\d*|a\d+|b\d+)(?:$|[-._])|\d[ab]\d+",
    re.IGNORECASE,
)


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


def _validate_github_repo(repo: str) -> str:
    if not _VALID_UPSTREAM_REPO_RE.fullmatch(repo) or any(part in (".", "..") for part in repo.split("/")):
        raise ValueError(f"안전하지 않은 GitHub 저장소 식별자입니다: {repo!r}")
    return repo


_DISALLOWED_TAG_CHARS: Final[frozenset[str]] = frozenset("?#\\%;")


def _has_unsafe_tag_chars(tag: str) -> bool:
    return (
        not tag
        or not tag.isprintable()
        or ".." in tag
        or tag.startswith("/")
        or tag.endswith("/")
        or any(ch.isspace() or ch in _DISALLOWED_TAG_CHARS for ch in tag)
    )


def _validate_and_quote_tag(tag: str) -> str:
    if _has_unsafe_tag_chars(tag):
        raise ValueError(f"안전하지 않은 원격 릴리즈 태그명입니다: {tag!r}")
    segments = tag.split("/")
    if any(not seg or seg in (".", "..") for seg in segments):
        raise ValueError(f"안전하지 않은 원격 릴리즈 태그명입니다: {tag!r}")
    return "/".join(urllib.parse.quote(seg, safe="") for seg in segments)


def _validate_github_html_url(raw_url: str | None, repo: str) -> str:
    if not raw_url:
        return f"https://github.com/{repo}/releases"
    parsed = validate_https_url(raw_url)
    if parsed.hostname != "github.com" or parsed.port not in (None, 443):
        raise ValueError(f"허용되지 않은 GitHub 릴리즈 URL입니다: {raw_url!r}")
    return raw_url


def _fetch_github_release(
    repo: str,
    fetcher: Callable[[str], Any],
) -> tuple[str | None, str, str | None]:
    safe_repo = _validate_github_repo(repo)
    payload = fetcher(f"{_GITHUB_API}/repos/{safe_repo}/releases/latest")
    tag = str(payload.get("tag_name") or "") or None
    quoted_tag = _validate_and_quote_tag(tag) if tag else None
    html_url = _validate_github_html_url(str(payload.get("html_url") or "") or None, safe_repo)
    tarball_url = f"https://github.com/{safe_repo}/archive/refs/tags/{quoted_tag}.tar.gz" if quoted_tag else None
    return tag, html_url, tarball_url


def _fetch_github_tag(
    repo: str,
    tag_prefix: str | None,
    fetcher: Callable[[str], Any],
) -> tuple[str | None, str, str | None]:
    safe_repo = _validate_github_repo(repo)
    tags = fetcher(f"{_GITHUB_API}/repos/{safe_repo}/tags?per_page=30")
    prefix = tag_prefix or ""
    matched = [str(tag_item["name"]) for tag_item in tags if str(tag_item.get("name", "")).startswith(prefix)]
    stable = [name for name in matched if not _PRERELEASE_RE.search(name)]
    chosen = stable[0] if stable else (matched[0] if matched else None)
    quoted = _validate_and_quote_tag(chosen) if chosen else None
    html_url = f"https://github.com/{safe_repo}/releases/tag/{quoted}" if quoted else f"https://github.com/{safe_repo}/tags"
    tarball_url = f"https://github.com/{safe_repo}/archive/refs/tags/{quoted}.tar.gz" if quoted else None
    return chosen, html_url, tarball_url


def _fetch_kernel_stable(fetcher: Callable[[str], Any]) -> tuple[str | None, str, str | None]:
    payload = fetcher(_KERNEL_RELEASES_URL)
    stable = payload.get("latest_stable") or {}
    version = str(stable.get("version") or "")
    if not version:
        return None, "https://www.kernel.org/", None
    _validate_and_quote_tag(version)
    tarball_url = next(
        (
            str(release_item.get("source"))
            for release_item in payload.get("releases", [])
            if release_item.get("version") == version and release_item.get("source")
        ),
        None,
    )
    if tarball_url is not None:
        parsed = validate_https_url(tarball_url)
        if parsed.hostname not in _KERNEL_ORG_ALLOWED_HOSTS or parsed.port not in (None, 443):
            raise ValueError(f"허용되지 않은 kernel.org 아카이브 호스트입니다: {tarball_url!r}")
    return f"v{version}", "https://www.kernel.org/", tarball_url


def _resolve_upstream_release(  # ---- 1
    source: SourceEntry,
    fetcher: Callable[[str], Any],
) -> tuple[str | None, str, str | None, str]:
    release_strategy = source.release_strategy
    if release_strategy == "github_release" and source.upstream_repo:
        tag, release_url, tarball_url = _fetch_github_release(source.upstream_repo, fetcher)
        return tag, release_url, tarball_url, ""
    if release_strategy == "github_tag" and source.upstream_repo:
        tag, release_url, tarball_url = _fetch_github_tag(source.upstream_repo, source.tag_prefix, fetcher)
        return tag, release_url, tarball_url, ""
    if release_strategy == "kernel_org":
        tag, release_url, tarball_url = _fetch_kernel_stable(fetcher)
        return tag, release_url, tarball_url, ""
    return None, source.upstream_url, None, f"수동/브랜치 추적 전략 ({release_strategy})"


def _classify_release_status(installed: str | None, latest: str | None) -> str:
    if latest is None:
        return "MANUAL"
    if installed is None:
        return "LINK_ONLY"
    if installed in {latest, safe_version_dirname(latest)}:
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
    active_fetcher = fetcher or fetch_json_url
    try:
        latest, release_url, tarball_url, detail = _resolve_upstream_release(source, active_fetcher)
    except (*HTTP_FETCH_ERRORS, OSError, ValueError, KeyError, TypeError) as exc:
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
        release_url=release_url,
        tarball_url=tarball_url,
        detail=detail,
    )


def _is_already_synced(package_dir: Path, version_dir_name: str, release: ReleaseCheckResult) -> bool:
    if release.status != "UP_TO_DATE":
        return False
    target_dir = package_dir / version_dir_name
    link = package_dir / "current"
    if not (target_dir.is_dir() and not target_dir.is_symlink() and link.is_symlink()):
        return False
    return link.readlink() == Path(version_dir_name) and link.resolve() == target_dir.resolve()


def sync_source_release(  # ---- 2
    source: SourceEntry,
    store_root: Path,
    release: ReleaseCheckResult,
    *,
    apply: bool = False,
    downloader: Callable[[str, Path], None] | None = None,
) -> SyncResult:
    """업스트림 최신 릴리즈 tarball을 검증·전개하고 current 심볼릭 링크를 원자적으로 교체한다."""
    package_dir = resolve_confined_package_dir(store_root, source.slug)
    if source.ingestion_track == "book_local":
        return SyncResult(
            slug=source.slug,
            version=release.installed_version,
            action="SKIPPED",
            target_path=str(package_dir / "current"),
            detail="로컬 도서 소스(book_local)는 외부 참조 인제스천 동기화 대상이 아닙니다",
        )
    if not release.latest_version or not release.tarball_url:
        return SyncResult(
            slug=source.slug,
            version=release.latest_version,
            action="SKIPPED",
            target_path=str(package_dir / "current"),
            detail=release.detail or "자동 다운로드 대상 tarball URL 없음",
        )
    version_dir_name = safe_version_dirname(release.latest_version)
    version_dir = package_dir / version_dir_name
    if _is_already_synced(package_dir, version_dir_name, release):
        return SyncResult(
            slug=source.slug,
            version=release.latest_version,
            action="UNCHANGED",
            target_path=str(version_dir),
            detail=f"이미 최신 버전 설치됨 ({version_dir_name})",
        )
    if not apply:
        return SyncResult(
            slug=source.slug,
            version=release.latest_version,
            action="DRY_RUN",
            target_path=str(version_dir),
            detail=f"{release.installed_version or '미설치'} -> {release.latest_version}",
        )
    validate_https_url(release.tarball_url)
    installed = install_tarball_release(
        source.slug,
        package_dir,
        version_dir_name,
        release.tarball_url,
        downloader or download_https_file,
    )
    return SyncResult(
        slug=source.slug,
        version=release.latest_version,
        action="SYNCED",
        target_path=str(installed.version_dir),
        sha256=installed.sha256,
        extracted_files=installed.extracted_files,
        detail=f"current -> {version_dir_name}",
    )


def _leading_comment_lines(raw_text: str) -> list[str]:
    comments: list[str] = []
    for line in raw_text.splitlines():
        if not line.startswith("#"):
            break
        comments.append(line)
    return comments


def _apply_entry_update(
    entry: dict[str, Any],
    result: ReleaseCheckResult | None,
    synced_version: str | None,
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
    if synced_version and entry.get("current_version") != synced_version:
        entry["current_version"] = synced_version
        mutated = True
    return mutated


def update_registry_versions(  # ---- 3
    registry_path: Path,
    results: list[ReleaseCheckResult],
    *,
    checked_at: str,
    synced_versions: dict[str, str] | None = None,
) -> None:
    """최신 릴리즈 점검·동기화 결과를 배타 락 아래에서 실제 변경이 있을 때만 registry.yaml에 원자적으로 반영한다."""
    lock_file = registry_path.parent / f".{registry_path.name}.lock"
    with file_lock(lock_file):
        raw_text = registry_path.read_text(encoding="utf-8")
        header_lines = _leading_comment_lines(raw_text)
        data = read_strict_yaml(registry_path)
        result_map = {result.slug: result for result in results}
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


# ======== 노트 ========
# 1 업스트림 릴리즈 전략 해석
#   설명: github_release·github_tag(프리릴리즈 제외)·kernel_org 전략을 분기하며 전송 계층은 https_transport에 위임한다.
#   관련: src/doctree/reference_hub/https_transport.py, 『클린 소프트웨어』 SRP
# 2 단일 경로 격리·원자 설치 위임
#   설명: registry_models.resolve_confined_package_dir로 NFC·경로 탈출을 검증하고 archive_installer에 전개·롤백을 위임한다.
#   관련: src/doctree/reference_hub/registry_models.py, src/doctree/reference_hub/archive_installer.py, CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
# 3 배타 락 레지스트리 갱신
#   설명: 동시 check/sync 실행 시 registry.yaml Read-Modify-Write Lost Update를 방지하고 변경 없을 때 디스크 쓰기를 생략한다.
#   관련: src/doctree/runtime_env/atomic_io.py (file_lock), 『데이터 중심 어플리케이션 설계』 Ch.7
