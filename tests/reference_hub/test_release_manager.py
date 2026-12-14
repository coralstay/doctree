# ---
# title: test_release_manager
# description: reference_hub.release_manager 단위 테스트 (릴리즈 전략·프리릴리즈 필터·tar 경로 이탈 차단·원자적 동기화)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] GitHub Releases/Tags·kernel.org 조회, 프리릴리즈 제외, 최신 태그 선택·tarball SSRF 차단, 경로 이탈 차단, UNCHANGED 멱등성 및 무변이 레지스트리 보존을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC/IEEE 29119-4:2021, Papadakis et al. (2019).
# [동작] 모킹 HTTP 응답·인메모리 tar.gz 아카이브·Hypothesis 무작위 입력으로 정상·오류·공격·멱등 시나리오를 단언한다.
# [확인] pytest tests/reference_hub/test_release_manager.py --cov=doctree.reference_hub.release_manager --cov-branch 100% 통과.
# [한계] 실제 GitHub API 호출은 모킹으로 대체한다.
from __future__ import annotations

import io
import tarfile
import tempfile
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from doctree.reference_hub import (
    ReleaseCheckResult,
    SourceEntry,
    check_source_release,
    fetch_json_url,
    safe_version_dirname,
    sync_source_release,
    update_registry_versions,
)
from doctree.reference_hub.archive_installer import safe_extract_tar
from doctree.reference_hub.https_transport import SafeHttpsRedirectHandler, download_https_file
from doctree.runtime_env.boundary_errors import ClassificationError


def _make_source(
    slug: str,
    strategy: str,
    *,
    repo: str | None = None,
    prefix: str | None = None,
) -> SourceEntry:
    return SourceEntry(
        slug=slug,
        name=slug,
        category="databases",
        release_strategy=strategy,
        upstream_repo=repo,
        tag_prefix=prefix,
        upstream_url=f"https://github.com/{repo}" if repo else "https://example.com/",
        official_docs=(),
        standards=(),
        tracks=(),
        current_version=None,
        latest_version=None,
        latest_checked_at=None,
        local_path=f".opensource/{slug}/current",
        doc_paths=(),
    )


def _make_tar_gz(dest: Path, files: dict[str, bytes], *, symlinks: dict[str, str] | None = None) -> None:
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


class _DummyResp:
    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> _DummyResp:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


class _FakeOpener:
    def __init__(self, payload: bytes, captured: list[dict[str, str]] | None = None) -> None:
        self._payload = payload
        self._captured = captured

    def open(self, req: Any, timeout: int = 15) -> _DummyResp:
        assert timeout > 0
        if self._captured is not None:
            self._captured.append(dict(req.header_items()))
        return _DummyResp(self._payload)


@pytest.mark.unit
def test_fetch_json_and_download_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, str]] = []
    opener: Any = _FakeOpener(b'{"tag_name": "v1.0.0"}', captured)

    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    assert fetch_json_url("https://api.github.com/repos/a/b/releases/latest", opener=opener)["tag_name"] == "v1.0.0"
    assert captured[-1]["Authorization"] == "Bearer tok"

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    fetch_json_url("https://www.kernel.org/releases.json", opener=opener)
    assert "Authorization" not in captured[-1]

    dest = tmp_path / "dl.bin"
    download_https_file("https://example.com/a.tar.gz", dest, opener=opener)
    assert dest.read_bytes() == b'{"tag_name": "v1.0.0"}'


@pytest.mark.unit
def test_check_source_release_strategies_and_prerelease_filter(tmp_path: Path) -> None:
    store = tmp_path / ".opensource"
    (store / "pg" / "REL_17_2").mkdir(parents=True)
    (store / "pg" / "current").symlink_to("REL_17_2")

    pg = _make_source("pg", "github_tag", repo="postgres/postgres", prefix="REL_")
    # Prerelease skipped in favor of newest stable tag among >=2 stable tags
    r_upd = check_source_release(
        pg,
        store,
        fetcher=lambda _u: [{"name": "REL_18_0_RC1"}, {"name": "REL_17_4"}, {"name": "REL_17_3"}],
    )
    assert r_upd.latest_version == "REL_17_4"
    assert r_upd.status == "UPDATE_AVAILABLE"
    assert r_upd.release_url == "https://github.com/postgres/postgres/releases/tag/REL_17_4"
    # Fallback to newest prerelease when only prereleases exist
    r_pre = check_source_release(
        pg,
        store,
        fetcher=lambda _u: [{"name": "REL_18_0_RC2"}, {"name": "REL_18_0_RC1"}],
    )
    assert r_pre.latest_version == "REL_18_0_RC2"
    # UP_TO_DATE
    r_ok = check_source_release(pg, store, fetcher=lambda _u: [{"name": "REL_17_2"}])
    assert r_ok.status == "UP_TO_DATE"
    # No matching tag -> fallback /tags URL
    r_none = check_source_release(pg, store, fetcher=lambda _u: [{"name": "other"}])
    assert r_none.status == "MANUAL"
    assert r_none.release_url == "https://github.com/postgres/postgres/tags"

    vk = _make_source("vk", "github_release", repo="valkey-io/valkey")
    r_link = check_source_release(
        vk,
        store,
        fetcher=lambda _u: {"tag_name": "9.0.0", "html_url": "https://github.com/valkey-io/valkey/releases/tag/9.0.0"},
    )
    assert r_link.status == "LINK_ONLY"

    def boom(_u: str) -> Any:
        raise urllib.error.URLError("offline")

    assert check_source_release(vk, store, fetcher=boom).status == "ERROR"

    kern = _make_source("linux", "kernel_org")
    k_ok = {
        "latest_stable": {"version": "6.12.9"},
        "releases": [{"version": "6.12.9", "source": "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.9.tar.xz"}],
    }
    assert check_source_release(kern, store, fetcher=lambda _u: k_ok).latest_version == "v6.12.9"
    assert check_source_release(kern, store, fetcher=lambda _u: {}).status == "MANUAL"

    man = _make_source("doc", "manual_url", repo="org/manual-repo")
    assert (
        check_source_release(
            man,
            store,
            fetcher=lambda _u: (_ for _ in ()).throw(AssertionError("manual_url must not call fetcher")),
        ).status
        == "MANUAL"
    )

    # book_local source MUST NOT invoke network fetcher and MUST stay LOCAL_IMMUTABLE
    book_store = tmp_path / ".book-sources"
    (book_store / "pro-spring" / "main-abc").mkdir(parents=True)
    (book_store / "pro-spring" / "current").symlink_to("main-abc")
    book_src = SourceEntry(
        slug="pro-spring",
        name="Pro Spring",
        category="java-spring",
        release_strategy="github_release",
        upstream_repo="Apress/Pro-Spring-7",
        tag_prefix=None,
        upstream_url="https://github.com/Apress/Pro-Spring-7",
        official_docs=(),
        standards=(),
        tracks=("handcrafted-java",),
        current_version="main-abc",
        latest_version=None,
        latest_checked_at=None,
        local_path=".book-sources/pro-spring/current",
        doc_paths=(),
        ingestion_track="book_local",
    )

    def must_not_call(_u: str) -> Any:
        raise AssertionError("book_local must never trigger upstream network calls")

    book_chk = check_source_release(book_src, book_store, fetcher=must_not_call)
    assert book_chk.status == "LOCAL_IMMUTABLE"
    assert book_chk.installed_version == "main-abc"
    assert book_chk.tarball_url is None

    # sync_source_release MUST refuse even with apply=True and a synthetic tarball URL
    fake_rel = ReleaseCheckResult("pro-spring", "main-abc", "v9.9.9", "UPDATE_AVAILABLE", book_src.upstream_url, "https://x/t.tgz")
    book_sync = sync_source_release(
        book_src,
        book_store,
        fake_rel,
        apply=True,
        downloader=lambda _u, _d: (_ for _ in ()).throw(AssertionError("must not download book_local")),
    )
    assert book_sync.action == "SKIPPED"
    assert (book_store / "pro-spring" / "current").readlink().name == "main-abc"


@pytest.mark.unit
def test_sync_source_release_security_and_registry_update(tmp_path: Path) -> None:
    store = tmp_path / ".opensource"
    src = _make_source("valkey", "github_release", repo="valkey-io/valkey")

    no_tar = ReleaseCheckResult("valkey", None, None, "MANUAL", src.upstream_url, None)
    assert sync_source_release(src, store, no_tar).action == "SKIPPED"

    rel = ReleaseCheckResult("valkey", None, "9.0.0", "LINK_ONLY", src.upstream_url, "https://example.com/v9.tar.gz")
    assert sync_source_release(src, store, rel, apply=False).action == "DRY_RUN"

    def dl_good(_url: str, dest: Path) -> None:
        _make_tar_gz(dest, {"valkey-9.0.0/README.md": b"ok"}, symlinks={"valkey-9.0.0/link.md": "README.md"})

    res = sync_source_release(src, store, rel, apply=True, downloader=dl_good)
    assert res.action == "SYNCED"
    assert res.target_path == str(store / "valkey" / "9.0.0")
    assert res.extracted_files == 2
    assert (store / "valkey" / "current" / "README.md").read_text(encoding="utf-8") == "ok"

    # GD-13: apply=True 시 비-HTTPS tarball_url은 downloader 호출 전 즉시 ValueError로 차단된다
    for bad_tarball in ("http://evil.example/v9.tar.gz", "file:///etc/passwd"):
        bad_rel = ReleaseCheckResult("valkey", None, "9.0.9", "LINK_ONLY", src.upstream_url, bad_tarball)
        with pytest.raises(ValueError, match="비-HTTPS"):
            sync_source_release(
                src,
                store,
                bad_rel,
                apply=True,
                downloader=lambda _u, _d: (_ for _ in ()).throw(AssertionError("must not download non-HTTPS")),
            )

    (store / "valkey" / ".current.tmp").write_text("stale", encoding="utf-8")

    def dl_flat(_url: str, dest: Path) -> None:
        _make_tar_gz(dest, {"a.txt": b"1", "b.txt": b"2"})

    res2 = sync_source_release(src, store, rel, apply=True, downloader=dl_flat)
    assert res2.action == "SYNCED"
    assert (store / "valkey" / "current" / "a.txt").read_text(encoding="utf-8") == "1"

    # 이미 최신 버전이 current에 설치된 UP_TO_DATE 상태는 다운로더를 호출하지 않고 UNCHANGED를 반환한다.
    up_to_date = ReleaseCheckResult("valkey", "9.0.0", "9.0.0", "UP_TO_DATE", src.upstream_url, "https://example.com/v9.tar.gz")
    res_unchanged = sync_source_release(
        src,
        store,
        up_to_date,
        apply=True,
        downloader=lambda _u, _d: (_ for _ in ()).throw(AssertionError("must not re-download UP_TO_DATE")),
    )
    assert res_unchanged.action == "UNCHANGED"

    with pytest.raises(ValueError, match="경로 이탈"):
        sync_source_release(
            src, store, rel, apply=True, downloader=lambda _u, d: _make_tar_gz(d, {"../escape.txt": b"x"})
        )
    with pytest.raises(ValueError, match="심볼릭 링크 이탈"):
        sync_source_release(
            src,
            store,
            rel,
            apply=True,
            downloader=lambda _u, d: _make_tar_gz(d, {"p/a.txt": b"x"}, symlinks={"p/bad": "../../../../etc/passwd"}),
        )

    reg_hdr = tmp_path / "reg.yaml"
    reg_hdr.write_text("# comment\n" + yaml.safe_dump({"sources": [{"slug": "valkey"}]}), encoding="utf-8")
    update_registry_versions(reg_hdr, [rel], checked_at="2026-12-10", synced_versions={"valkey": "9.0.0"})
    parsed = yaml.safe_load(reg_hdr.read_text(encoding="utf-8"))
    assert parsed["sources"][0]["current_version"] == "9.0.0"

    # 동일 입력으로 재호출 시 0바이트·동일 mtime 멱등성을 보장한다.
    hdr_bytes = reg_hdr.read_bytes()
    hdr_mtime = reg_hdr.stat().st_mtime_ns
    update_registry_versions(reg_hdr, [rel], checked_at="2026-12-10", synced_versions={"valkey": "9.0.0"})
    assert reg_hdr.read_bytes() == hdr_bytes
    assert reg_hdr.stat().st_mtime_ns == hdr_mtime

    # 변경 사항이 없는 no-header 파일은 디스크를 건드리지 않으며, 실제 변경이 있으면 헤더 없이 저장한다.
    reg_no_hdr = tmp_path / "no_hdr.yaml"
    reg_no_hdr.write_text(yaml.safe_dump({"sources": [{"slug": "other"}]}), encoding="utf-8")
    no_hdr_mtime = reg_no_hdr.stat().st_mtime_ns
    update_registry_versions(reg_no_hdr, [rel], checked_at="2026-12-10")
    assert reg_no_hdr.stat().st_mtime_ns == no_hdr_mtime

    reg_no_hdr_mut = tmp_path / "no_hdr_mut.yaml"
    reg_no_hdr_mut.write_text(yaml.safe_dump({"sources": [{"slug": "valkey"}]}), encoding="utf-8")
    update_registry_versions(reg_no_hdr_mut, [rel], checked_at="2026-12-10")
    assert yaml.safe_load(reg_no_hdr_mut.read_text(encoding="utf-8"))["sources"][0]["latest_version"] == "9.0.0"
    assert not reg_no_hdr_mut.read_text(encoding="utf-8").startswith("#")


@pytest.mark.unit
@settings(max_examples=60, deadline=None)
@given(
    slug=st.from_regex(r"[A-Za-z0-9][A-Za-z0-9._-]{0,20}", fullmatch=True),
    version=st.text(min_size=1, max_size=30),
    apply_flag=st.booleans(),
)
def test_property_release_manager_book_local_immutable_and_safe_dirname(
    slug: str,
    version: str,
    apply_flag: bool,
) -> None:
    """임의 버전 문자열은 경로 이탈 없이 정제되고, book_local 소스는 항상 SKIPPED·무변이 불변식을 지킨다."""
    safe_dir = safe_version_dirname(version)
    assert "/" not in safe_dir
    assert ".." not in safe_dir
    assert safe_version_dirname(safe_dir) == safe_dir

    with tempfile.TemporaryDirectory() as tmp:
        book_store = Path(tmp) / ".book-sources"
        book_src = SourceEntry(
            slug=slug,
            name=slug,
            category="books",
            release_strategy="github_release",
            upstream_repo="org/repo",
            tag_prefix=None,
            upstream_url="https://github.com/org/repo",
            official_docs=(),
            standards=(),
            tracks=(),
            current_version="v1",
            latest_version=None,
            latest_checked_at=None,
            local_path=f".book-sources/{slug}/current",
            doc_paths=(),
            ingestion_track="book_local",
        )
        chk = check_source_release(book_src, book_store, fetcher=lambda _u: (_ for _ in ()).throw(AssertionError("net")))
        assert chk.status == "LOCAL_IMMUTABLE"
        res = sync_source_release(
            book_src,
            book_store,
            chk,
            apply=apply_flag,
            downloader=lambda _u, _d: (_ for _ in ()).throw(AssertionError("dl")),
        )
        assert res.action == "SKIPPED"
        assert not book_store.exists()


@pytest.mark.unit
def test_release_manager_security_ssrf_token_host_and_download_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GITHUB_TOKEN 정확한 호스트 격리, 비-HTTPS/자격증명 SSRF 차단, 다운로드 상한 및 버전명 정제를 검증한다."""
    captured: list[dict[str, str]] = []
    opener: Any = _FakeOpener(b'{"ok": true}', captured)

    monkeypatch.setenv("GITHUB_TOKEN", "secret-tok")
    fetch_json_url("https://api.github.com.evil.tld/repos/a/b", opener=opener)
    assert "Authorization" not in captured[-1]
    fetch_json_url("https://api.github.com:443/repos/a/b", opener=opener)
    assert captured[-1]["Authorization"] == "Bearer secret-tok"

    for bad_url in (
        "file:///etc/passwd",
        "http://api.github.com/repos/a/b",
        "https://user:pass@api.github.com/repos/a/b",
        "https://onlyuser@api.github.com/repos/a/b",
        "https:///no-host",
    ):
        with pytest.raises(ValueError, match=r"비-HTTPS|자격 증명"):
            fetch_json_url(bad_url)

    exact_dest = tmp_path / "exact_64.tar.gz"
    download_https_file("https://example.com/exact.tar.gz", exact_dest, max_bytes=64, opener=_FakeOpener(b"X" * 64))
    assert exact_dest.read_bytes() == b"X" * 64

    big_dest = tmp_path / "too_big.tar.gz"
    with pytest.raises(ValueError, match=r"크기 상한.*초과"):
        download_https_file("https://example.com/big.tar.gz", big_dest, max_bytes=64, opener=_FakeOpener(b"X" * 65))
    assert not big_dest.exists()

    assert safe_version_dirname("current") == "v-current"
    assert safe_version_dirname("CURRENT") == "v-current"
    assert safe_version_dirname("///") != "v-current"
    for dangerous_ver in (".", "..", "current", "CURRENT", "///", "..."):
        safe = safe_version_dirname(dangerous_ver)
        assert safe not in {".", "..", "current", ""}
        assert safe_version_dirname(safe) == safe


@pytest.mark.unit
def test_release_manager_upstream_edge_cases_and_registry_timestamp_update(tmp_path: Path) -> None:
    """html_url 폴백, kernel_org 복수 엔트리, github_tag repo=None, SKIPPED/dry-run 및 checked_at 갱신을 검증한다."""
    gh_src = _make_source("gh", "github_release", repo="org/repo")
    gh_no_html = check_source_release(gh_src, tmp_path / "s_empty", fetcher=lambda _u: {"tag_name": "v1.2.3"})
    assert gh_no_html.release_url == "https://github.com/org/repo/releases"

    kern_src = _make_source("linux", "kernel_org", repo=None)
    kern_res = check_source_release(
        kern_src,
        tmp_path / "s_empty",
        fetcher=lambda _u: {
            "latest_stable": {"version": "6.12.1"},
            "releases": [
                {"version": "6.11.0", "source": "https://cdn.kernel.org/6.11.0.tar.xz"},
                {"version": "6.12.1", "source": None},
                {"version": "6.12.1", "source": "https://cdn.kernel.org/6.12.1.tar.xz"},
            ],
        },
    )
    assert kern_res.tarball_url == "https://cdn.kernel.org/6.12.1.tar.xz"

    tag_no_repo = _make_source("tagless", "github_tag", repo=None)
    assert check_source_release(tag_no_repo, tmp_path / "s_empty", fetcher=lambda _u: []).status == "MANUAL"

    skip_no_url = sync_source_release(
        gh_src,
        tmp_path / "s_empty",
        ReleaseCheckResult("gh", None, "v1.2.3", "LINK_ONLY", gh_src.upstream_url, None, detail=""),
        apply=True,
    )
    assert skip_no_url.action == "SKIPPED"
    assert skip_no_url.detail == "자동 다운로드 대상 tarball URL 없음"
    skip_custom_detail = sync_source_release(
        gh_src,
        tmp_path / "s_empty",
        ReleaseCheckResult("gh", None, "v1.2.3", "LINK_ONLY", gh_src.upstream_url, None, detail="custom-why"),
        apply=True,
    )
    assert skip_custom_detail.detail == "custom-why"

    dry_uninstalled = sync_source_release(
        gh_src,
        tmp_path / "s_empty",
        ReleaseCheckResult("gh", None, "v1.2.3", "LINK_ONLY", gh_src.upstream_url, "https://example.com/a.tgz"),
        apply=False,
    )
    assert "미설치" in dry_uninstalled.detail
    dry_installed = sync_source_release(
        gh_src,
        tmp_path / "s_empty",
        ReleaseCheckResult("gh", "v1.0.0", "v1.2.3", "UPDATE_AVAILABLE", gh_src.upstream_url, "https://example.com/a.tgz"),
        apply=False,
    )
    assert "v1.0.0 -> v1.2.3" in dry_installed.detail

    reg_ts = tmp_path / "reg_ts.yaml"
    reg_ts.write_text(
        "# header\nsources:\n"
        "  - slug: gh\n    latest_version: v1.2.3\n    latest_checked_at: '2026-12-01'\n    current_version: v1.0.0\n",
        encoding="utf-8",
    )
    update_registry_versions(
        reg_ts,
        [ReleaseCheckResult("gh", "v1.0.0", "v1.2.3", "UPDATE_AVAILABLE", gh_src.upstream_url, None)],
        checked_at="2026-12-12",
    )
    assert "2026-12-12" in reg_ts.read_text(encoding="utf-8")


@pytest.mark.unit
def test_release_manager_tar_limits_hardlink_and_backup_rollback(tmp_path: Path) -> None:
    """하드링크/심볼릭링크 이탈 차단 및 tar 멤버·바이트 한도를 검증한다."""
    store = tmp_path / ".opensource"
    src = _make_source("valkey", "github_release", repo="valkey-io/valkey")
    rel = ReleaseCheckResult("valkey", None, "9.0.1", "LINK_ONLY", src.upstream_url, "https://example.com/v9.tar.gz")

    def dl_hardlink_escape(_u: str, dest: Path) -> None:
        with tarfile.open(dest, "w:gz") as tf:
            info = tarfile.TarInfo(name="pkg/hard")
            info.type = tarfile.LNKTYPE
            info.linkname = "../../etc/passwd"
            tf.addfile(info)

    with pytest.raises(ValueError, match="하드링크 이탈"):
        sync_source_release(src, store, rel, apply=True, downloader=dl_hardlink_escape)

    with pytest.raises(ValueError, match="심볼릭 링크 이탈"):
        sync_source_release(
            src,
            store,
            rel,
            apply=True,
            downloader=lambda _u, d: _make_tar_gz(d, {"pkg/a.txt": b"1"}, symlinks={"pkg/abs": "/etc/passwd"}),
        )

    def dl_with_dir_file_and_safe_hardlink(_u: str, dest: Path) -> None:
        with tarfile.open(dest, "w:gz") as tf:
            d_info = tarfile.TarInfo(name="pkg")
            d_info.type = tarfile.DIRTYPE
            tf.addfile(d_info)
            f_info = tarfile.TarInfo(name="pkg/ok.txt")
            f_info.size = 2
            tf.addfile(f_info, io.BytesIO(b"ok"))
            hl_info = tarfile.TarInfo(name="pkg/ok_link.txt")
            hl_info.type = tarfile.LNKTYPE
            hl_info.linkname = "pkg/ok.txt"
            tf.addfile(hl_info)

    ok_res = sync_source_release(src, store, rel, apply=True, downloader=dl_with_dir_file_and_safe_hardlink)
    assert ok_res.action == "SYNCED"
    assert (store / "valkey" / "current" / "ok.txt").read_bytes() == b"ok"
    assert (store / "valkey" / "current" / "ok_link.txt").read_bytes() == b"ok"

    tar_two_files = tmp_path / "two.tar.gz"
    _make_tar_gz(tar_two_files, {"a.txt": b"1", "b.txt": b"2"})
    assert safe_extract_tar(tar_two_files, tmp_path / "ext_exact_m", max_members=2) == 2
    with pytest.raises(ValueError, match="항목 수 상한"):
        safe_extract_tar(tar_two_files, tmp_path / "ext1", max_members=1)

    tar_big = tmp_path / "big.tar.gz"
    _make_tar_gz(tar_big, {"a.txt": b"12345"})
    assert safe_extract_tar(tar_big, tmp_path / "ext_exact_b", max_total_bytes=5) == 1
    with pytest.raises(ValueError, match="전개 용량 상한"):
        safe_extract_tar(tar_big, tmp_path / "ext2", max_total_bytes=2)


@pytest.mark.unit
def test_release_manager_single_file_tarball_and_failure_rollbacks(tmp_path: Path) -> None:
    """단일 최상위 파일 tarball 전개, UP_TO_DATE 심링크 누락 재동기화 및 교체/신규 실패 롤백을 검증한다."""
    from doctree.reference_hub import archive_installer as ai

    store = tmp_path / ".opensource"
    src = _make_source("valkey", "github_release", repo="valkey-io/valkey")
    rel = ReleaseCheckResult("valkey", None, "9.0.1", "LINK_ONLY", src.upstream_url, "https://example.com/v9.tar.gz")
    sync_source_release(src, store, rel, apply=True, downloader=lambda _u, d: _make_tar_gz(d, {"pkg/ok.txt": b"ok"}))

    single_file_rel = ReleaseCheckResult("valkey", "9.0.1", "9.0.3", "UP_TO_DATE", src.upstream_url, "https://example.com/v903.tgz")
    (store / "valkey" / "9.0.3").mkdir(parents=True, exist_ok=True)
    res_single = sync_source_release(
        src,
        store,
        single_file_rel,
        apply=True,
        downloader=lambda _u, d: _make_tar_gz(d, {"only_top_file.txt": b"solo"}),
    )
    assert res_single.action == "SYNCED"
    assert (store / "valkey" / "current" / "only_top_file.txt").read_bytes() == b"solo"

    with (
        mock.patch.object(ai, "atomic_replace_symlink", side_effect=OSError("symlink fail")),
        pytest.raises(OSError, match="symlink fail"),
    ):
        sync_source_release(
            src,
            store,
            rel,
            apply=True,
            downloader=lambda _u, d: _make_tar_gz(d, {"pkg/new.txt": b"new"}),
        )
    assert (store / "valkey" / "9.0.1" / "ok.txt").read_bytes() == b"ok"

    fresh_rel = ReleaseCheckResult("valkey", "9.0.1", "9.0.2", "UPDATE_AVAILABLE", src.upstream_url, "https://example.com/v902.tar.gz")
    with (
        mock.patch.object(Path, "rename", side_effect=OSError("rename fail")),
        pytest.raises(OSError, match="rename fail"),
    ):
        sync_source_release(
            src,
            store,
            fresh_rel,
            apply=True,
            downloader=lambda _u, d: _make_tar_gz(d, {"pkg/new2.txt": b"new2"}),
        )
    assert not (store / "valkey" / "9.0.2").exists()


@pytest.mark.unit
def test_stateful_oss_release_sync_machine() -> None:
    """[Stateful] RuleBasedStateMachine으로 반복 릴리즈 동기화 시 current 심링크 및 스테이징 잔여물 0건 불변식을 검증한다."""
    import shutil

    from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test

    class ReferenceHubOssStateMachine(RuleBasedStateMachine):
        def __init__(self) -> None:
            super().__init__()
            self.root = Path(tempfile.mkdtemp())
            self.store = self.root / ".opensource"
            self.src = _make_source("valkey", "github_release", repo="valkey-io/valkey")
            self.expected_version: str | None = None

        def teardown(self) -> None:
            shutil.rmtree(self.root, ignore_errors=True)

        @rule(ver=st.sampled_from(["v1.0.0", "v1.1.0", "v2.0.0"]), apply_flag=st.booleans())
        def rule_sync_version(self, ver: str, apply_flag: bool) -> None:
            status = "UP_TO_DATE" if self.expected_version == ver else "UPDATE_AVAILABLE"
            chk = ReleaseCheckResult("valkey", self.expected_version, ver, status, self.src.upstream_url, "https://example.com/t.tgz")
            res = sync_source_release(
                self.src,
                self.store,
                chk,
                apply=apply_flag,
                downloader=lambda _u, d: _make_tar_gz(d, {f"pkg-{ver}/VER.txt": ver.encode()}),
            )
            if apply_flag and status != "UP_TO_DATE":
                assert res.action == "SYNCED"
                self.expected_version = ver

        @invariant()
        def invariant_current_symlink_valid_and_clean(self) -> None:
            slug_dir = self.store / "valkey"
            if self.expected_version is None:
                return
            current_link = slug_dir / "current"
            assert current_link.is_symlink()
            assert (current_link / "VER.txt").read_text(encoding="utf-8") == self.expected_version
            assert not list(slug_dir.glob(".stage-*"))
            assert not list(slug_dir.glob(".backup-*"))

    run_state_machine_as_test(
        ReferenceHubOssStateMachine,
        settings=settings(max_examples=15, stateful_step_count=8, deadline=None),
    )


@pytest.mark.unit
def test_concurrent_cc2_oss_release_sync(tmp_path: Path) -> None:
    """[Concurrency CC-2] 동일 슬러그에 대한 6개 동시 sync_source_release 호출이 파일 락으로 직렬화되어 모두 성공한다."""
    import concurrent.futures

    concurrent_store = tmp_path / "cc2_store"
    src = _make_source("sqlite", "github_release", repo="sqlite/sqlite")

    def _worker(idx: int) -> str:
        ver = f"3.48.{idx}"
        chk = ReleaseCheckResult("sqlite", None, ver, "UPDATE_AVAILABLE", src.upstream_url, "https://example.com/s.tgz")
        res = sync_source_release(
            src,
            concurrent_store,
            chk,
            apply=True,
            downloader=lambda _u, d: _make_tar_gz(d, {f"sqlite-{ver}/VERSION": ver.encode()}),
        )
        return res.action

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        actions = list(pool.map(_worker, range(6)))
    assert all(action == "SYNCED" for action in actions)
    current = concurrent_store / "sqlite" / "current"
    assert current.is_symlink()
    assert (current / "VERSION").is_file()


@pytest.mark.unit
def test_release_manager_redirect_security_and_bounded_json() -> None:
    """[RFC 9110 + CWE-200/918 회귀] 리다이렉트 HTTPS·자격증명 검증, 비-GitHub Authorization 제거 및 JSON 상한을 검증한다."""
    import urllib.request

    from doctree.reference_hub.https_transport import _SAFE_HTTPS_OPENER

    handler = SafeHttpsRedirectHandler()
    orig_req = urllib.request.Request(
        "https://api.github.com/repos/a/b",
        headers={"Authorization": "Bearer SECRET"},
    )
    for bad_redirect in (
        "http://169.254.169.254/latest/meta-data/",
        "http://api.github.com/downgraded",
        "ftp://evil.example/file",
        "https://user:pass@evil.example/x",
    ):
        with pytest.raises(ValueError, match=r"비-HTTPS|자격 증명"):
            handler.redirect_request(orig_req, None, 302, "Found", {}, bad_redirect)

    cross_req = handler.redirect_request(
        orig_req, None, 302, "Found", {}, "https://objects.githubusercontent.com/tarball"
    )
    assert cross_req is not None
    assert "Authorization" not in dict(cross_req.header_items())

    same_req = handler.redirect_request(orig_req, None, 302, "Found", {}, "https://api.github.com/repos/a/c")
    assert same_req is not None
    assert dict(same_req.header_items())["Authorization"] == "Bearer SECRET"

    with mock.patch.object(_SAFE_HTTPS_OPENER, "open", return_value=_DummyResp(b'{"ok": true}')) as mock_open:
        assert fetch_json_url("https://api.github.com/repos/a/b") == {"ok": True}
        mock_open.assert_called_once()

    with pytest.raises(ValueError, match=r"JSON 응답 크기 상한.*초과"):
        fetch_json_url(
            "https://api.github.com/repos/a/b",
            max_bytes=32,
            opener=_FakeOpener(b"{" + b" " * 64 + b"}"),
        )


@pytest.mark.unit
def test_release_manager_tar_http_errors_cwe22_and_sanitized_tag_idempotency(tmp_path: Path) -> None:
    """[CWE-22 + PEP 706 + 멱등성 회귀] HTTPException/TarError 경계, 탈출 slug/심링크 차단 및 정제 태그 2회 멱등성을 검증한다."""
    import http.client

    from doctree.runtime_env.boundary_errors import SnapshotStorageError

    src = _make_source("demo", "github_release", repo="org/demo")
    for http_exc in (http.client.IncompleteRead(b"partial"), http.client.BadStatusLine("BAD")):
        res_err = check_source_release(src, tmp_path / "st", fetcher=lambda _u, e=http_exc: (_ for _ in ()).throw(e))
        assert res_err.status == "ERROR"

    bad_tar = tmp_path / "corrupt.tar.gz"
    bad_tar.write_bytes(b"not a valid tar archive")
    with pytest.raises(SnapshotStorageError, match="tar 아카이브"):
        safe_extract_tar(bad_tar, tmp_path / "out_bad")

    fifo_tar = tmp_path / "fifo.tar"
    with tarfile.open(fifo_tar, "w") as tf:
        fifo_info = tarfile.TarInfo(name="demo-1.0/myfifo")
        fifo_info.type = tarfile.FIFOTYPE
        tf.addfile(fifo_info)
    with pytest.raises(SnapshotStorageError, match="tar 아카이브"):
        safe_extract_tar(fifo_tar, tmp_path / "out_fifo")

    store = tmp_path / ".opensource"
    store.mkdir()
    escape_src = _make_source("..", "github_release", repo="org/demo")
    rel = ReleaseCheckResult("..", None, "v1.0", "LINK_ONLY", "https://github.com/org/demo", "https://example.com/a.tgz")
    with pytest.raises(ClassificationError, match="슬러그"):
        sync_source_release(escape_src, store, rel, apply=True)

    outside_dir = tmp_path / "outside_pkg"
    outside_dir.mkdir()
    (store / "sympkg").symlink_to(outside_dir)
    sym_src = _make_source("sympkg", "github_release", repo="org/demo")
    with pytest.raises(ClassificationError, match="이탈"):
        sync_source_release(sym_src, store, rel, apply=True)

    for tag in ("module/v1.2.3", "current"):
        slug = f"idem-{tag.replace('/', '-')}"
        idem_src = _make_source(slug, "github_release", repo="org/idem")
        gh_url = f"https://github.com/org/idem/releases/tag/{tag}"
        chk1 = check_source_release(idem_src, store, fetcher=lambda _u, t=tag, u=gh_url: {"tag_name": t, "html_url": u})
        assert chk1.status == "LINK_ONLY"
        res1 = sync_source_release(
            idem_src,
            store,
            chk1,
            apply=True,
            downloader=lambda _u, d: _make_tar_gz(d, {"pkg/README.md": b"ok"}),
        )
        assert res1.action == "SYNCED"

        chk2 = check_source_release(idem_src, store, fetcher=lambda _u, t=tag, u=gh_url: {"tag_name": t, "html_url": u})
        assert chk2.status == "UP_TO_DATE"
        res2 = sync_source_release(
            idem_src,
            store,
            chk2,
            apply=True,
            downloader=lambda _u, _d: (_ for _ in ()).throw(AssertionError("must not re-download")),
        )
        assert res2.action == "UNCHANGED"

    # 주석 줄로만 구성된 레지스트리 헤더 추출(:279->283 루프 정상 종료)
    from doctree.reference_hub.release_manager import _leading_comment_lines

    assert _leading_comment_lines("# line1\n# line2\n") == ["# line1", "# line2"]


@pytest.mark.unit
def test_release_manager_round5_ssrf_tag_traversal_and_escaped_current_resync(tmp_path: Path) -> None:
    """[Round 5 CWE-22/59/918 회귀] 악성 tag_name/upstream_repo/html_url/kernel.org 호스트 차단 및 탈출 current 재동기화를 검증한다."""
    store = tmp_path / ".opensource"

    # 1) 원격 tag_name 경로 순회·프래그먼트·이중 슬래시 차단 및 html_url javascript: URI 거부
    gh_src = _make_source("demo", "github_release", repo="trusted/repo")
    for bad_tag in (
        "../../../../attacker/evil/archive/refs/heads/main#",
        "/leading-slash",
        "bad?query=1",
        "bad//double",
        "a/./b",
    ):
        err_res = check_source_release(gh_src, store, fetcher=lambda _u, t=bad_tag: {"tag_name": t})
        assert err_res.status == "ERROR"

    js_html = check_source_release(
        gh_src,
        store,
        fetcher=lambda _u: {"tag_name": "v1.0.0", "html_url": "javascript:alert(1)"},
    )
    assert js_html.status == "ERROR"
    evil_html = check_source_release(
        gh_src,
        store,
        fetcher=lambda _u: {"tag_name": "v1.0.0", "html_url": "https://evil.example/releases/v1.0.0"},
    )
    assert evil_html.status == "ERROR"

    # 2) upstream_repo 경로 순회 및 비허용 kernel_org 아카이브 호스트(IMDS) 차단
    evil_repo_src = _make_source("evilrepo", "github_release", repo="../../user?")
    assert check_source_release(evil_repo_src, store, fetcher=lambda _u: {}).status == "ERROR"
    dot_repo_src = _make_source("dotrepo", "github_tag", repo="org/..")
    assert check_source_release(dot_repo_src, store, fetcher=lambda _u: []).status == "ERROR"

    kern_src = _make_source("linux", "kernel_org")
    imds_kernel = {
        "latest_stable": {"version": "6.12.9"},
        "releases": [{"version": "6.12.9", "source": "https://169.254.169.254/latest/meta-data/"}],
    }
    assert check_source_release(kern_src, store, fetcher=lambda _u: imds_kernel).status == "ERROR"
    evil_host_kernel = {
        "latest_stable": {"version": "6.12.9"},
        "releases": [{"version": "6.12.9", "source": "https://evil.example/linux.tar.xz"}],
    }
    assert check_source_release(kern_src, store, fetcher=lambda _u: evil_host_kernel).status == "ERROR"
    no_tarball_kernel = {"latest_stable": {"version": "6.12.9"}, "releases": []}
    no_tarball_res = check_source_release(kern_src, store, fetcher=lambda _u: no_tarball_kernel)
    assert no_tarball_res.latest_version == "v6.12.9" and no_tarball_res.tarball_url is None

    # 3) _is_already_synced: current 누락 또는 외부 디렉터리(/tmp/.../v1.0.0)를 가리킬 때 UNCHANGED로 속지 않고 재동기화한다
    outside_secret = tmp_path / "outside_secret" / "v1.0.0"
    outside_secret.mkdir(parents=True)
    pkg_dir = store / "demo"
    (pkg_dir / "v1.0.0").mkdir(parents=True)
    fake_up_to_date = ReleaseCheckResult(
        "demo", "v1.0.0", "v1.0.0", "UP_TO_DATE", gh_src.upstream_url, "https://example.com/v1.tar.gz"
    )
    assert sync_source_release(gh_src, store, fake_up_to_date, apply=False).action == "DRY_RUN"
    (pkg_dir / "current").symlink_to(outside_secret)
    resync = sync_source_release(
        gh_src,
        store,
        fake_up_to_date,
        apply=True,
        downloader=lambda _u, d: _make_tar_gz(d, {"demo-1.0/README.md": b"safe"}),
    )
    assert resync.action == "SYNCED"
    assert (pkg_dir / "current").readlink() == Path("v1.0.0")
    assert (pkg_dir / "current").resolve() == (pkg_dir / "v1.0.0").resolve()


@pytest.mark.unit
def test_release_manager_r5b_port443_pinning_and_relative_current_symlink_guard(tmp_path: Path) -> None:
    """[Round 5b 변이 회귀] GitHub/kernel.org 포트 443 고정·절대경로 current 심링크 거부·SyncOutcome 기본값을 검증한다."""
    from doctree.reference_hub import release_manager as rm

    assert rm.SyncResult("s", None, "DRY_RUN", "").extracted_files == 0
    ok_gh = "https://github.com:443/org/demo/releases/tag/v1"
    assert rm._validate_github_html_url(ok_gh, "org/demo") == ok_gh  # noqa: SLF001
    for bad_port in (442, 444):
        with pytest.raises(ValueError, match="GitHub"):
            rm._validate_github_html_url(f"https://github.com:{bad_port}/org/demo/releases", "org/demo")  # noqa: SLF001

    kern_src = _make_source("linux", "kernel_org")
    store = tmp_path / ".opensource"
    ok_kernel = {
        "latest_stable": {"version": "6.12.9"},
        "releases": [{"version": "6.12.9", "source": "https://cdn.kernel.org:443/pub/linux.tar.xz"}],
    }
    assert check_source_release(kern_src, store, fetcher=lambda _u: ok_kernel).status == "LINK_ONLY"
    for bad_port in (442, 444):
        bad_kernel = {
            "latest_stable": {"version": "6.12.9"},
            "releases": [{"version": "6.12.9", "source": f"https://cdn.kernel.org:{bad_port}/pub/linux.tar.xz"}],
        }
        assert check_source_release(kern_src, store, fetcher=lambda _u, p=bad_kernel: p).status == "ERROR"

    # current가 동일 디렉터리를 가리키더라도 절대경로 심링크면 _is_already_synced는 False를 반환해야 한다
    pkg_dir = store / "demo"
    ver_dir = pkg_dir / "v1.0.0"
    ver_dir.mkdir(parents=True)
    (pkg_dir / "current").symlink_to(ver_dir.resolve())
    rel_up = ReleaseCheckResult("demo", "v1.0.0", "v1.0.0", "UP_TO_DATE", "https://github.com/org/demo", None)
    assert rm._is_already_synced(pkg_dir, "v1.0.0", rel_up) is False  # noqa: SLF001



