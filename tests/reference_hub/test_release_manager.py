# ---
# title: test_release_manager
# description: reference_hub.release_manager 단위 테스트 (릴리즈 전략·프리릴리즈 필터·tar 경로 이탈 차단·원자적 동기화)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-11'
# ---
# [왜] GitHub Releases/Tags·kernel.org 조회, 프리릴리즈 제외, 경로 이탈 차단, UNCHANGED 멱등성 및 무변이 레지스트리 보존을 검증한다.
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
    sync_source_release,
    update_registry_versions,
)
from doctree.reference_hub.release_manager import _download_url, _safe_version_dirname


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


@pytest.mark.unit
def test_fetch_json_and_download_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, str]] = []

    def fake_urlopen(req: Any, timeout: int = 15) -> _DummyResp:
        assert timeout > 0
        captured.append(dict(req.header_items()))
        return _DummyResp(b'{"tag_name": "v1.0.0"}')

    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
        assert fetch_json_url("https://api.github.com/repos/a/b/releases/latest")["tag_name"] == "v1.0.0"
        assert captured[-1]["Authorization"] == "Bearer tok"

        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        monkeypatch.delenv("GH_TOKEN", raising=False)
        fetch_json_url("https://www.kernel.org/releases.json")
        assert "Authorization" not in captured[-1]

        dest = tmp_path / "dl.bin"
        _download_url("https://example.com/a.tar.gz", dest)
        assert dest.read_bytes() == b'{"tag_name": "v1.0.0"}'


@pytest.mark.unit
def test_check_source_release_strategies_and_prerelease_filter(tmp_path: Path) -> None:
    store = tmp_path / ".opensource"
    (store / "pg" / "REL_17_2").mkdir(parents=True)
    (store / "pg" / "current").symlink_to("REL_17_2")

    pg = _make_source("pg", "github_tag", repo="postgres/postgres", prefix="REL_")
    # Prerelease skipped in favor of stable tag
    r_upd = check_source_release(pg, store, fetcher=lambda _u: [{"name": "REL_18_0_RC1"}, {"name": "REL_17_4"}])
    assert r_upd.latest_version == "REL_17_4"
    assert r_upd.status == "UPDATE_AVAILABLE"
    # Fallback to prerelease when only prerelease exists
    r_pre = check_source_release(pg, store, fetcher=lambda _u: [{"name": "REL_18_0_RC1"}])
    assert r_pre.latest_version == "REL_18_0_RC1"
    # UP_TO_DATE
    r_ok = check_source_release(pg, store, fetcher=lambda _u: [{"name": "REL_17_2"}])
    assert r_ok.status == "UP_TO_DATE"
    # No matching tag
    r_none = check_source_release(pg, store, fetcher=lambda _u: [{"name": "other"}])
    assert r_none.status == "MANUAL"

    vk = _make_source("vk", "github_release", repo="valkey-io/valkey")
    r_link = check_source_release(vk, store, fetcher=lambda _u: {"tag_name": "9.0.0", "html_url": "https://x"})
    assert r_link.status == "LINK_ONLY"

    def boom(_u: str) -> Any:
        raise urllib.error.URLError("offline")

    assert check_source_release(vk, store, fetcher=boom).status == "ERROR"

    kern = _make_source("linux", "kernel_org")
    k_ok = {"latest_stable": {"version": "6.12.9"}, "releases": [{"version": "6.12.9", "source": "https://k/6.12.9.tar.xz"}]}
    assert check_source_release(kern, store, fetcher=lambda _u: k_ok).latest_version == "v6.12.9"
    assert check_source_release(kern, store, fetcher=lambda _u: {}).status == "MANUAL"

    man = _make_source("doc", "manual_url")
    assert check_source_release(man, store, fetcher=lambda _u: {}).status == "MANUAL"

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
    assert res.extracted_files == 2
    assert (store / "valkey" / "current" / "README.md").read_text(encoding="utf-8") == "ok"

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
    safe_dir = _safe_version_dirname(version)
    assert "/" not in safe_dir
    assert ".." not in safe_dir
    assert _safe_version_dirname(safe_dir) == safe_dir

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
