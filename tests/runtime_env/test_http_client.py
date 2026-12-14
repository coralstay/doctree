# ---
# title: test_http_client
# description: 공용 JSON HTTP GET 클라이언트(http_client.py)의 중립 404·크기 상한·URL 스킴/자격증명 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] boundary_errors에서 분리된 execute_json_http_get이 VirusTotal 문구('미등록 해시') 없이 중립적
#   JsonHttpResponse('HTTP 404')를 반환하고 10MiB 경계·비-HTTP/빈 호스트·단일 자격증명 URL을 차단함을 검증한다.
#   참고: 『만들면서 배우는 클린아키텍처』 Ch.4, 『유닛 테스팅 단위 테스트』 Ch.4,
#   ISO/IEC/IEEE 29119-4 Clause 5.2.3, Papadakis et al. (2019), RFC 9110 §15, RFC 3629, CWE-918.
# [동작] 200 객체·200 배열 오류·404 중립 응답·503·소켓 예외·10MiB+1 초과·file://·자격증명 URL을 단언한다.
# [확인] pytest tests/runtime_env/test_http_client.py 통과.
# [한계] 실제 외부 네트워크 대신 주입 urlopen 대역으로 경계 계약을 검증한다.
"""공용 JSON HTTP GET 클라이언트(doctree.runtime_env.http_client) 단위 테스트."""
from __future__ import annotations

import io
from urllib import error as urllib_error

from doctree.runtime_env.http_client import JsonHttpResponse, execute_json_http_get


class _FakeHttpResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def test_execute_json_http_get_returns_typed_neutral_responses() -> None:
    """정상 200, 비객체 JSON, 중립 HTTP 404/503, 소켓 예외, 스킴·자격증명·10MiB 초과 차단을 검증한다."""
    res_ok = execute_json_http_get(
        "https://example.com/api",
        {"Accept": "application/json"},
        service_name="GitHub API",
        urlopen=lambda _req, timeout=10.0: _FakeHttpResp(b'{"ok": true}') if timeout else _FakeHttpResp(b"{}"),
    )
    assert res_ok == JsonHttpResponse(body={"ok": True}, status_code=200, error_detail="")
    assert res_ok.ok is True

    res_arr = execute_json_http_get(
        "https://example.com/api",
        {},
        service_name="GitHub API",
        urlopen=lambda _req, timeout=10.0: _FakeHttpResp(b"[1, 2, 3]") if timeout else _FakeHttpResp(b"[]"),
    )
    assert res_arr.ok is False and res_arr.body is None and "JSON 객체가 아닙니다" in res_arr.error_detail

    def _raise_404(_req, timeout=10.0):
        assert timeout > 0
        raise urllib_error.HTTPError("https://api.github.com", 404, "Not Found", {}, None)

    res_404 = execute_json_http_get("https://api.github.com/x", {}, service_name="GitHub API", urlopen=_raise_404)
    assert res_404 == JsonHttpResponse(body=None, status_code=404, error_detail="HTTP 404")
    assert "미등록 해시" not in res_404.error_detail

    def _raise_503(_req, timeout=10.0):
        assert timeout > 0
        raise urllib_error.HTTPError("https://example.com", 503, "Unavailable", {}, None)

    assert execute_json_http_get("https://example.com", {}, urlopen=_raise_503) == JsonHttpResponse(
        body=None, status_code=503, error_detail="HTTP 503"
    )

    def _raise_net(_req, timeout=10.0):
        assert timeout > 0
        raise OSError("connection refused")

    assert execute_json_http_get("https://example.com", {}, urlopen=_raise_net) == JsonHttpResponse(
        body=None, status_code=None, error_detail="connection refused"
    )

    res_scheme = execute_json_http_get("file:///etc/passwd", {}, service_name="TestAPI")
    assert res_scheme.body is None and "지원하지 않는 URL 스킴입니다" in res_scheme.error_detail

    res_cred = execute_json_http_get("https://user:secret@example.com/api", {}, service_name="TestAPI")
    assert res_cred.body is None and "자격 증명" in res_cred.error_detail

    oversized = b'{"x":"' + (b"a" * (10 * 1024 * 1024 + 8)) + b'"}'
    res_big = execute_json_http_get(
        "https://example.com/big",
        {},
        service_name="TestAPI",
        urlopen=lambda _req, timeout=10.0: _FakeHttpResp(oversized) if timeout else _FakeHttpResp(b"{}"),
    )
    assert res_big.body is None and "상한" in res_big.error_detail


def test_http_client_security_guards_ok_invariant_and_exact_10mib_boundary() -> None:
    """[ISO 29119-4 경계·변이 회귀] SSRF 스킴/호스트 분기, 단일 자격증명, ok 불변식, 기본 timeout 및 정확 10MiB 경계를 검증한다."""
    # 1) JsonHttpResponse.ok 불변식 (and vs or 변이 킬)
    assert JsonHttpResponse(body=None, status_code=200, error_detail="").ok is False
    assert JsonHttpResponse(body={"a": 1}, status_code=200, error_detail="err").ok is False
    assert JsonHttpResponse(body={"a": 1}, status_code=200, error_detail="").ok is True

    # 2) SSRF 스킴·호스트 개별 분기 (or vs and 변이 킬) 및 http 허용·커스텀 status·기본 timeout=10.0
    for bad_scheme_or_host in ("ftp://evil.example/a", "file://localhost/etc/passwd", "https:///path", "http:///path"):
        res_bad = execute_json_http_get(bad_scheme_or_host, {}, service_name="TestAPI")
        assert res_bad.ok is False and res_bad.body is None and "스킴" in res_bad.error_detail

    # 3) 사용자명 단독 / 비밀번호 단독 URL 자격증명 차단 (or vs and 변이 킬)
    for cred_url in ("https://secret_token@example.com/api", "https://:secret@example.com/api"):
        res_cred = execute_json_http_get(cred_url, {}, service_name="TestAPI")
        assert res_cred.ok is False and res_cred.body is None and "자격 증명" in res_cred.error_detail

    captured_timeouts: list[float] = []

    def _ok_201(_req, timeout=0.0):
        captured_timeouts.append(timeout)
        resp = _FakeHttpResp(b'{"v": 1}')
        resp.status = 201  # type: ignore[attr-defined]
        return resp

    res_http_blocked = execute_json_http_get("http://example.com/api", {}, urlopen=_ok_201)
    assert res_http_blocked.ok is False and "스킴" in res_http_blocked.error_detail

    res_http = execute_json_http_get(
        "http://example.com/api",
        {},
        urlopen=_ok_201,
        allow_insecure_http=True,
    )
    assert res_http == JsonHttpResponse(body={"v": 1}, status_code=201, error_detail="")
    assert captured_timeouts == [10.0]

    # 4) 정확히 10 MiB(10*1024*1024B) 유효 JSON은 통과, 10 MiB + 1B는 초과 거부 (> vs >= 및 상수 변이 킬)
    limit = 10 * 1024 * 1024
    exact_payload = b'{"x":"' + (b"a" * (limit - 8)) + b'"}'
    assert len(exact_payload) == limit
    res_exact = execute_json_http_get(
        "https://example.com/exact",
        {},
        urlopen=lambda _req, timeout=10.0: _FakeHttpResp(exact_payload) if timeout == 10.0 else _FakeHttpResp(b"{}"),
    )
    assert res_exact.ok is True and res_exact.status_code == 200 and len(res_exact.body["x"]) == limit - 8

    over_by_one = b'{"x":"' + (b"a" * (limit - 7)) + b'"}'
    assert len(over_by_one) == limit + 1
    res_over = execute_json_http_get(
        "https://example.com/over",
        {},
        urlopen=lambda _req, timeout=10.0: _FakeHttpResp(over_by_one) if timeout == 10.0 else _FakeHttpResp(b"{}"),
    )
    assert res_over.ok is False and res_over.body is None and "상한" in res_over.error_detail


def test_http_client_round5_ssrf_userinfo_redaction_redirect_and_dns_guards() -> None:
    """[Round 5 CWE-918/532 회귀] 자격증명 마스킹, 사설·IMDS·로컬호스트 차단, 3xx 리다이렉트 거부 및 DNS 사설 IP 차단을 검증한다."""
    import socket
    from unittest.mock import patch
    from urllib import request as urllib_request

    from doctree.runtime_env import http_client as hc

    # 1) 자격증명 포함 URL의 error_detail에 평문 비밀번호가 노출되지 않는다
    cred_res = execute_json_http_get("https://admin:SuperSecretPass999@api.example.com/v1", {})
    assert cred_res.ok is False
    assert "SuperSecretPass999" not in cred_res.error_detail
    assert "admin" not in cred_res.error_detail
    assert "자격 증명" in cred_res.error_detail

    # 2) 기본 HTTPS 전용 + 사설/루프백/IMDS/로컬호스트/비정상 포트/제어문자 차단
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8080/internal",
        "https://[::1]:8080/admin",
        "https://[::ffff:127.0.0.1]/admin",
        "https://10.0.0.1/secret",
        "https://localhost/secret",
        "https://svc.local/secret",
        "https://example.com:99999/bad",
        "https://example.com:0/bad",
        "https://example.com/has space",
    ):
        res = execute_json_http_get(bad_url, {"X-apikey": "VT_SECRET"})
        assert res.ok is False and res.body is None, bad_url

    # 3) 공인 IP 리터럴 및 allow_private_hosts=True 허용 확인
    ok_ip = execute_json_http_get(
        "https://1.1.1.1/api",
        {},
        urlopen=lambda _r, timeout=10.0: _FakeHttpResp(b'{"ip":1}') if timeout > 0 else _FakeHttpResp(b"{}"),
    )
    assert ok_ip.ok is True
    ok_priv = execute_json_http_get(
        "http://127.0.0.1:8080/api",
        {},
        urlopen=lambda _r, timeout=10.0: _FakeHttpResp(b'{"local":1}') if timeout > 0 else _FakeHttpResp(b"{}"),
        allow_insecure_http=True,
        allow_private_hosts=True,
    )
    assert ok_priv.ok is True

    # 4) 기본 무리다이렉트 핸들러는 302 리다이렉트를 무조건 차단한다
    no_redir = hc._NoRedirectHandler()  # noqa: SLF001
    req = urllib_request.Request("https://www.virustotal.com/api/v3/files/a", headers={"x-apikey": "SECRET"})
    try:
        no_redir.redirect_request(req, None, 302, "Found", {}, "http://attacker.invalid/steal")
        raise AssertionError("redirect must be blocked")
    except ValueError as exc:
        assert "리다이렉트" in str(exc)

    # 5) _PublicIpHttpsHandler는 DNS가 사설/IMDS IP로 해석되면 연결 전 차단하고 공인 IP면 통과한다
    pub_handler = hc._PublicIpHttpsHandler()  # noqa: SLF001
    with patch.object(
        socket, "getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
    ):
        try:
            pub_handler.https_open(urllib_request.Request("https://rebind.example/v1"))
            raise AssertionError("private DNS ip must be blocked")
        except ValueError as exc:
            assert "사설 IP" in str(exc)

    with (
        patch.object(
            socket, "getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        ),
        patch.object(urllib_request.HTTPSHandler, "https_open", return_value=_FakeHttpResp(b'{"ok":true}')) as super_open,
    ):
        pub_handler.https_open(urllib_request.Request("https://example.com/v1"))
        super_open.assert_called_once()

    # 6) allow_private_hosts=True 기본 opener 사용 경로도 에러를 안전 반환한다
    with patch.object(hc._PRIVATE_NO_REDIRECT_OPENER, "open", return_value=_FakeHttpResp(b'{"ok":1}')):  # noqa: SLF001
        res_priv_default = execute_json_http_get(
            "http://127.0.0.1:9999/test",
            {},
            allow_insecure_http=True,
            allow_private_hosts=True,
        )
    assert res_priv_default.ok is True
