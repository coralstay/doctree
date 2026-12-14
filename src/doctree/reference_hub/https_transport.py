# ---
# title: https_transport
# description: reference_hub 전용 HTTPS 스킴 검증·리다이렉트 토큰 보호·크기 상한 JSON/스트리밍 다운로드 전송 계층
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] release_manager에서 HTTPS 전송·SSRF/리다이렉트 토큰 방어 책임을 분리하고,
#   전역 urllib.request.urlopen 변조 시 SafeHttpsRedirectHandler가 무력화되는 우회 구멍을 명시적 opener DI로 제거한다.
#   참고: 『만들면서 배우는 클린아키텍처』 DIP, 『클린 소프트웨어』 SRP,
#   RFC 3986 §3.2.2(https://datatracker.ietf.org/doc/html/rfc3986),
#   RFC 9110 §15.4(https://datatracker.ietf.org/doc/html/rfc9110),
#   CWE-200(https://cwe.mitre.org/data/definitions/200.html),
#   CWE-918(https://cwe.mitre.org/data/definitions/918.html),
#   OWASP ASVS v5.0 V5.3.2(https://github.com/OWASP/ASVS),
#   NIST SP 800-218 SSDF PW.8(https://csrc.nist.gov/publications/detail/sp/800-218/final),
#   『굳코드 배드코드』 Ch.2.
# [동작] 입력: HTTPS URL·선택적 OpenerDirector·크기 상한 → 처리: 스킴/자격증명 검증,
#   api.github.com 정확 호스트에만 Authorization 부착, 리다이렉트 시 비-GitHub Authorization 제거,
#   바이트 상한 스트리밍 읽기 → 출력: 파싱된 JSON 또는 로컬 파일 저장.
# [확인] pytest tests/reference_hub/test_https_transport.py (urlopen 래핑 비우회·리다이렉트 토큰 제거·크기 상한).
# [한계] 프록시 인증·사용자 정의 CA 번들 주입은 호출 측이 OpenerDirector를 직접 구성해 전달해야 한다.
"""reference_hub HTTPS 전송·리다이렉트 보안 가드 및 크기 상한 JSON/스트리밍 다운로더."""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Final

__all__ = [
    "HTTP_FETCH_ERRORS",
    "SafeHttpsRedirectHandler",
    "download_https_file",
    "fetch_json_url",
    "validate_https_url",
]

HTTP_FETCH_ERRORS: Final[tuple[type[BaseException], ...]] = (
    urllib.error.URLError,
    http.client.HTTPException,
)
_GITHUB_API_HOST: Final[str] = "api.github.com"
_DOWNLOAD_CHUNK_BYTES: Final[int] = 64 * 1024
_MAX_JSON_RESPONSE_BYTES: Final[int] = 10 * 1024 * 1024
_MAX_TARBALL_BYTES: Final[int] = 512 * 1024 * 1024


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _validate_public_hostname(hostname: str, url: str) -> None:
    lowered = hostname.rstrip(".").lower()
    if lowered == "localhost" or lowered.endswith((".localhost", ".local")):
        raise ValueError(f"내부·로컬 호스트로의 HTTPS 요청은 허용되지 않습니다: {url!r}")
    try:
        ip_obj = ipaddress.ip_address(lowered)
    except ValueError:
        return
    if _is_disallowed_ip(ip_obj):
        raise ValueError(f"내부·사설 IP로의 HTTPS 요청은 허용되지 않습니다: {url!r}")


def _validate_resolved_public_ips(hostname: str, port: int, url: str) -> None:
    for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM):
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if _is_disallowed_ip(ipaddress.ip_address(raw_ip)):
            raise ValueError(f"내부·사설 IP로 해석되는 호스트로의 요청은 허용되지 않습니다: {url!r}")


def validate_https_url(url: str) -> urllib.parse.SplitResult:  # ---- 1
    """HTTPS 스킴·공개 호스트·유효 포트·자격증명 미포함을 검증해 파싱 결과를 반환한다."""
    if not url or not url.isprintable() or any(ch.isspace() for ch in url):
        raise ValueError(f"안전하지 않은 비-HTTPS URL은 허용되지 않습니다: {url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"안전하지 않은 비-HTTPS URL은 허용되지 않습니다: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError(f"URL에 자격 증명을 포함할 수 없습니다: https://***@{parsed.hostname}")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"유효하지 않은 포트 번호입니다: {url!r}")
    _validate_public_hostname(parsed.hostname, url)
    return parsed


def _is_exact_github_api_url(parsed: urllib.parse.SplitResult) -> bool:  # ---- 2
    return parsed.scheme == "https" and parsed.hostname == _GITHUB_API_HOST and parsed.port in (None, 443)


def _strip_authorization_headers(request: urllib.request.Request) -> None:
    for header_map in (request.headers, request.unredirected_hdrs):
        for key in [header_key for header_key in header_map if header_key.lower() == "authorization"]:
            del header_map[key]


class SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """리다이렉트 대상 URL의 HTTPS·자격증명 검증 및 비-GitHub API 호스트 Authorization 제거를 강제한다."""

    __slots__ = ()

    def redirect_request(  # ---- 3
        self,
        request: urllib.request.Request,
        response_stream: Any,
        code: int,
        message: str,
        headers: Any,
        new_url: str,
        /,
    ) -> urllib.request.Request | None:
        """리다이렉트 대상 URL의 HTTPS·자격증명을 검증하고 비-GitHub API 호스트 Authorization 헤더를 제거한다.

        표준 라이브러리 `HTTPRedirectHandler.http_error_302`의 위치 인자 호출 계약에 맞춰
        6개 위치 전용 인자(`/`)를 받으며, FF-05 축약 파라미터(`fp`) 게이트와의 충돌을 방지한다.
        """
        parsed = validate_https_url(new_url)
        redirected = super().redirect_request(request, response_stream, code, message, headers, new_url)
        if redirected is not None and not _is_exact_github_api_url(parsed):
            _strip_authorization_headers(redirected)
        return redirected


class _SafePublicHttpsHandler(urllib.request.HTTPSHandler):
    """소켓 연결 전 DNS 해석 IP가 공인 대역인지 재검증하는 HTTPS 핸들러."""

    __slots__ = ()

    def https_open(self, req: urllib.request.Request) -> Any:
        parsed = validate_https_url(req.full_url)
        _validate_resolved_public_ips(parsed.hostname or "", parsed.port or 443, req.full_url)
        return super().https_open(req)


_SAFE_HTTPS_OPENER: Final[urllib.request.OpenerDirector] = urllib.request.build_opener(
    _SafePublicHttpsHandler(),
    SafeHttpsRedirectHandler(),
)


def _open_https_request(  # ---- 4
    request: urllib.request.Request,
    *,
    timeout: int,
    opener: urllib.request.OpenerDirector | None = None,
) -> Any:
    active_opener = opener if opener is not None else _SAFE_HTTPS_OPENER
    return active_opener.open(request, timeout=timeout)


def fetch_json_url(
    url: str,
    *,
    timeout: int = 15,
    max_bytes: int = _MAX_JSON_RESPONSE_BYTES,
    opener: urllib.request.OpenerDirector | None = None,
) -> Any:
    """안전 리다이렉트 핸들러와 크기 상한으로 HTTPS JSON 응답을 조회한다 (정확한 api.github.com 호스트에만 Bearer 토큰 부착)."""
    parsed = validate_https_url(url)
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "doctree-oss/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and _is_exact_github_api_url(parsed):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with _open_https_request(request, timeout=timeout, opener=opener) as response:
        raw_bytes = response.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"JSON 응답 크기 상한({max_bytes}B)을 초과했습니다: {url}")
    return json.loads(raw_bytes.decode("utf-8"))


def _copy_bounded_stream(
    response: Any,
    output_stream: Any,
    *,
    url: str,
    max_bytes: int,
) -> None:
    total_written = 0
    while chunk := response.read(_DOWNLOAD_CHUNK_BYTES):
        total_written += len(chunk)
        if total_written > max_bytes:
            raise ValueError(f"다운로드 크기 상한({max_bytes}B)을 초과했습니다: {url}")
        output_stream.write(chunk)


def download_https_file(
    url: str,
    dest: Path,
    *,
    timeout: int = 60,
    max_bytes: int = _MAX_TARBALL_BYTES,
    opener: urllib.request.OpenerDirector | None = None,
) -> None:
    """HTTPS URL을 바이트 상한 아래 dest에 스트리밍 저장하며 중단·초과 시 불완전 파일을 삭제한다."""
    validate_https_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": "doctree-oss/1.0"})
    try:
        with _open_https_request(request, timeout=timeout, opener=opener) as response, dest.open("wb") as output_stream:
            _copy_bounded_stream(response, output_stream, url=url, max_bytes=max_bytes)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise


# ======== 노트 ========
# 1 HTTPS 전용 URL 검증
#   설명: file://·http://·자격증명 포함 URL을 차단해 SSRF와 로컬 파일 읽기를 막는다.
#   관련: CWE-918 (https://cwe.mitre.org/data/definitions/918.html), RFC 9110 §15.4 (https://datatracker.ietf.org/doc/html/rfc9110)
# 2 정확한 GitHub API 호스트 일치
#   설명: api.github.com.evil.tld 같은 도메인 접두사 위장으로 GITHUB_TOKEN이 유출되지 않도록 hostname 정확 일치를 강제한다.
#   관련: RFC 3986 §3.2.2 (https://datatracker.ietf.org/doc/html/rfc3986), CWE-200 (https://cwe.mitre.org/data/definitions/200.html)
# 3 위치 전용 리다이렉트 시그니처 호환성
#   설명: urllib.request.HTTPRedirectHandler.http_error_302는 redirect_request를 위치 인자 6개로 호출한다. arch-fitness.py FF-05가 축약 파라미터 'fp'를 금지하므로 PEP 570 위치 전용(/) 인자로 계약을 명확히 고정한다.
#   관련: PEP 570 (https://peps.python.org/pep-0570/), 『굳코드 배드코드』 Ch.6(놀라움 방지)
# 4 전역 urlopen 스니핑 제거
#   설명: 전역 urllib.request.urlopen 패치에 의존하지 않고 항상 _SAFE_HTTPS_OPENER(또는 명시 주입 opener)를 사용해 리다이렉트 가드 우회를 원천 차단한다.
#   관련: 『만들면서 배우는 클린아키텍처』 DIP
