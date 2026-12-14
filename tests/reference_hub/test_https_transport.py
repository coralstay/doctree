# ---
# title: test_https_transport
# description: reference_hub.https_transport 단위 테스트 (SSRF·리다이렉트 토큰 보호·전역 urlopen 비우회·크기 상한)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] HTTPS 전송·리다이렉트 가드가 전역 urllib.request.urlopen 래핑에도 무력화되지 않고
#   비-HTTPS·자격증명 URL·비-443 포트·unredirected_hdrs 토큰 유출·GH_TOKEN 폴백·크기 상한 경계를 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, ISO/IEC/IEEE 29119-4:2021, Papadakis et al. (2019), RFC 9110 §15.4, CWE-200/918.
# [동작] 명시 주입 OpenerDirector와 전역 urlopen 래핑 스파이를 결합해 헤더·리다이렉트·스트리밍 한도를 단언한다.
# [확인] pytest tests/reference_hub/test_https_transport.py 통과.
# [한계] 실제 원격 TLS 소켓 연결은 제외하고 OpenerDirector·RedirectHandler 계약을 검증한다.
from __future__ import annotations

import io
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from doctree.reference_hub.https_transport import (
    SafeHttpsRedirectHandler,
    download_https_file,
    fetch_json_url,
    validate_https_url,
)


class _DummyResponse:
    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> _DummyResponse:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


class _FakeOpener(urllib.request.OpenerDirector):
    def __init__(self, payload: bytes) -> None:
        super().__init__()
        self.payload = payload
        self.captured_headers: list[dict[str, str]] = []
        self.captured_timeouts: list[Any] = []

    def open(self, fullurl: Any, data: Any = None, timeout: Any = None) -> Any:  # noqa: ARG002
        assert timeout is not None and timeout > 0
        self.captured_headers.append(dict(fullurl.header_items()))
        self.captured_timeouts.append(timeout)
        return _DummyResponse(self.payload)


@pytest.mark.unit
def test_https_transport_opener_injection_and_no_global_urlopen_bypass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """전역 urllib.request.urlopen을 래핑해도 _SAFE_HTTPS_OPENER를 우회하지 않으며 명시 opener 주입을 지원한다."""
    fake_opener = _FakeOpener(b'{"tag_name": "v2.0.0"}')
    monkeypatch.setenv("GITHUB_TOKEN", "secret-tok")

    assert fetch_json_url("https://api.github.com/repos/a/b/releases/latest", opener=fake_opener)["tag_name"] == "v2.0.0"
    assert fake_opener.captured_headers[-1]["Authorization"] == "Bearer secret-tok"
    assert fake_opener.captured_timeouts[-1] == 15

    fetch_json_url("https://api.github.com.evil.tld/repos/a/b", opener=fake_opener)
    assert "Authorization" not in fake_opener.captured_headers[-1]

    fetch_json_url("https://api.github.com:443/repos/a/b", opener=fake_opener)
    assert fake_opener.captured_headers[-1]["Authorization"] == "Bearer secret-tok"

    # GD-09: 비-443 포트(8443)에는 Authorization 헤더를 부착하지 않는다
    fetch_json_url("https://api.github.com:8443/repos/a/b", opener=fake_opener)
    assert "Authorization" not in fake_opener.captured_headers[-1]

    # GD-11: GITHUB_TOKEN 미설정 시 GH_TOKEN으로 폴백한다
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("GH_TOKEN", "gh-fallback-tok")
    fetch_json_url("https://api.github.com/repos/a/b", opener=fake_opener)
    assert fake_opener.captured_headers[-1]["Authorization"] == "Bearer gh-fallback-tok"

    # 전역 urlopen이 래핑되어 있어도 기본 경로는 반드시 _SAFE_HTTPS_OPENER.open을 호출해야 한다
    bypass_called = False

    def _wrapped_urlopen(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal bypass_called
        bypass_called = True
        return _DummyResponse(b'{"bypassed": true}')

    with (
        mock.patch("urllib.request.urlopen", side_effect=_wrapped_urlopen),
        mock.patch.object(
            urllib.request.OpenerDirector,
            "open",
            return_value=_DummyResponse(b'{"safe": true}'),
        ) as mock_safe_open,
    ):
        assert fetch_json_url("https://example.com/data.json") == {"safe": True}
        mock_safe_open.assert_called_once()
        assert bypass_called is False

    dest = tmp_path / "dl.bin"
    dl_opener = _FakeOpener(b"X" * 32)
    download_https_file("https://example.com/archive.tar.gz", dest, opener=dl_opener, max_bytes=32)
    assert dest.read_bytes() == b"X" * 32
    assert dl_opener.captured_timeouts == [60]

    too_big = tmp_path / "too_big.bin"
    with pytest.raises(ValueError, match=r"다운로드 크기 상한.*초과"):
        download_https_file("https://example.com/big.tar.gz", too_big, opener=_FakeOpener(b"X" * 33), max_bytes=32)
    assert not too_big.exists()

    # 정확히 max_bytes 길이 JSON은 통과, max_bytes+1 길이는 초과 거부 (> vs >= 변이 킬)
    exact_json = b'{"tag":"' + (b"x" * 22) + b'"}'
    assert len(exact_json) == 32
    assert fetch_json_url("https://api.github.com/repos/a/b", opener=_FakeOpener(exact_json), max_bytes=32) == {
        "tag": "x" * 22
    }
    with pytest.raises(ValueError, match=r"JSON 응답 크기 상한.*초과"):
        fetch_json_url("https://api.github.com/repos/a/b", opener=_FakeOpener(b"{" + b" " * 31 + b"}"), max_bytes=32)

    # GD-12: download_https_file 직접 호출 시 비-HTTPS/file URL을 오프너 호출 전 즉시 차단한다
    for bad_dl in ("http://example.com/a.tar.gz", "file:///etc/passwd"):
        with pytest.raises(ValueError, match="비-HTTPS"):
            download_https_file(bad_dl, tmp_path / "blocked.bin", opener=_FakeOpener(b"never"))

    # 기본 상한 상수 계약 검증
    from doctree.reference_hub import https_transport as ht

    assert ht._DOWNLOAD_CHUNK_BYTES == 64 * 1024  # noqa: SLF001
    assert ht._MAX_JSON_RESPONSE_BYTES == 10 * 1024 * 1024  # noqa: SLF001
    assert ht._MAX_TARBALL_BYTES == 512 * 1024 * 1024  # noqa: SLF001


@pytest.mark.unit
def test_https_transport_url_validation_and_redirect_token_stripping() -> None:
    """비-HTTPS/자격증명 URL 차단 및 리다이렉트 시 비-api.github.com Authorization 제거를 검증한다."""
    for bad_url in (
        "file:///etc/passwd",
        "http://api.github.com/repos/a/b",
        "https://user:pass@api.github.com/repos/a/b",
        "https://onlyuser@api.github.com/repos/a/b",
        "https://:secret@api.github.com/repos/a/b",
        "https:///no-host",
    ):
        with pytest.raises(ValueError, match=r"비-HTTPS|자격 증명"):
            validate_https_url(bad_url)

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

    # GD-09: 비-443 포트 리다이렉트 시 Authorization 제거
    non443_req = handler.redirect_request(orig_req, None, 302, "Found", {}, "https://api.github.com:8443/repos/a/c")
    assert non443_req is not None
    assert "Authorization" not in dict(non443_req.header_items())

    # GD-10: request.unredirected_hdrs에 저장된 Authorization 헤더도 교차 호스트 리다이렉트 시 제거된다
    unredir_req = urllib.request.Request("https://api.github.com/repos/a/b")
    unredir_req.add_unredirected_header("Authorization", "Bearer UNREDIR_SECRET")
    stripped_unredir = handler.redirect_request(
        unredir_req, None, 302, "Found", {}, "https://objects.githubusercontent.com/tarball"
    )
    assert stripped_unredir is not None
    assert "Authorization" not in dict(stripped_unredir.header_items())
    assert "Authorization" not in stripped_unredir.unredirected_hdrs

    # PEP 570 위치 전용 계약·PEP 257 독스트링 및 stdlib http_error_302 연동 검증
    import inspect

    sig = inspect.signature(SafeHttpsRedirectHandler.redirect_request)
    non_self_params = [param for name, param in sig.parameters.items() if name != "self"]
    assert len(non_self_params) == 6
    assert all(param.kind is inspect.Parameter.POSITIONAL_ONLY for param in non_self_params)
    assert SafeHttpsRedirectHandler.redirect_request.__doc__

    captured: list[urllib.request.Request] = []

    class _StubParent:
        def open(self, req: urllib.request.Request, timeout: Any = None) -> str:  # noqa: ARG002
            captured.append(req)
            return "ok"

    handler.add_parent(_StubParent())
    orig_req.timeout = 10
    result = handler.http_error_302(
        orig_req,
        io.BytesIO(b""),
        302,
        "Found",
        {"location": "https://objects.githubusercontent.com/release.tar.gz"},
    )
    assert result == "ok" and len(captured) == 1
    assert "Authorization" not in dict(captured[0].header_items())


@pytest.mark.unit
def test_https_transport_round5_ssrf_private_ips_invalid_ports_and_dns_guard() -> None:
    """[Round 5 CWE-918 회귀] 루프백·사설·IMDS·IPv4-mapped IPv6·localhost·비정상 포트·DNS 사설 해석 차단을 검증한다."""
    import socket

    from doctree.reference_hub import https_transport as ht

    handler = SafeHttpsRedirectHandler()
    orig_req = urllib.request.Request("https://api.github.com/repos/a/b", headers={"Authorization": "Bearer TOK"})

    for ssrf_url in (
        "https://127.0.0.1/admin",
        "https://[::1]:8443/internal",
        "https://[::ffff:127.0.0.1]/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/secret",
        "https://localhost/health",
        "https://sub.localhost/health",
        "https://printer.local/status",
        "https://example.com:0/bad-port",
        "https://example.com:99999/bad-port",
        "https://example.com/has space",
        "https://example.com/ctrl\x07",
    ):
        with pytest.raises(ValueError):
            validate_https_url(ssrf_url)
        with pytest.raises(ValueError):
            handler.redirect_request(orig_req, None, 302, "Found", {}, ssrf_url)

    # 공인 IP 리터럴(예: 1.1.1.1)은 validate_https_url 통과
    assert validate_https_url("https://1.1.1.1/dns-query").hostname == "1.1.1.1"

    # DNS 해석 시 사설/IMDS IP로 풀리는 호스트는 연결 전 차단된다
    public_handler = ht._SafePublicHttpsHandler()  # noqa: SLF001
    fake_addrinfo_private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
    with (
        mock.patch.object(socket, "getaddrinfo", return_value=fake_addrinfo_private),
        pytest.raises(ValueError, match="내부·사설 IP"),
    ):
        public_handler.https_open(urllib.request.Request("https://rebind.example/meta"))

    fake_addrinfo_public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    with (
        mock.patch.object(socket, "getaddrinfo", return_value=fake_addrinfo_public),
        mock.patch.object(urllib.request.HTTPSHandler, "https_open", return_value=_DummyResponse(b"{}")) as super_open,
    ):
        public_handler.https_open(urllib.request.Request("https://example.com/ok"))
        super_open.assert_called_once()


@pytest.mark.unit
def test_https_transport_r5b_port_boundaries_ipv6_scope_dns_args_and_read_limit() -> None:
    """[Round 5b 변이 회귀] 포트 1/65535 경계·IPv6 스코프(%en0) SSRF·DNS(host, 443) 인자·max_bytes+1 읽기를 검증한다."""
    import socket

    from doctree.reference_hub import https_transport as ht

    assert validate_https_url("https://example.com:1/min-port").port == 1
    assert validate_https_url("https://example.com:65535/max-port").port == 65535

    public_handler = ht._SafePublicHttpsHandler()  # noqa: SLF001
    scoped_ipv6 = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%en0", 443, 0, 0))]
    with (
        mock.patch.object(socket, "getaddrinfo", return_value=scoped_ipv6),
        pytest.raises(ValueError, match="내부·사설 IP"),
    ):
        public_handler.https_open(urllib.request.Request("https://scoped.example/meta"))

    fake_public = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    with (
        mock.patch.object(socket, "getaddrinfo", return_value=fake_public) as mock_gai,
        mock.patch.object(urllib.request.HTTPSHandler, "https_open", return_value=_DummyResponse(b"{}")),
    ):
        public_handler.https_open(urllib.request.Request("https://example.com/ok"))
    mock_gai.assert_called_once_with("example.com", 443, type=socket.SOCK_STREAM)

    read_sizes: list[int] = []

    class _SpyResponse(_DummyResponse):
        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return super().read(size)

    class _SpyOpener(urllib.request.OpenerDirector):
        def open(self, fullurl: Any, data: Any = None, timeout: Any = None) -> _SpyResponse:  # noqa: ARG002
            return _SpyResponse(b'{"ok":true}')

    assert ht.fetch_json_url("https://example.com/api", max_bytes=16, opener=_SpyOpener()) == {"ok": True}
    assert read_sizes == [17]

