# ---
# title: http_client
# description: URL 스킴·자격증명·10MiB 상한 검증 및 타입 안전한 JsonHttpResponse를 반환하는 HTTP GET 클라이언트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 순수 예외 계층인 boundary_errors.py에서 HTTP 클라이언트를 분리해 도메인 결합과 VirusTotal 전용 404 문구 누수
#   ('미등록 해시')를 제거하고, 익명 3-튜플 대신 불변 JsonHttpResponse 데이터클래스로 명확한 반환 계약을 제공한다.
#   참고: 『만들면서 배우는 클린아키텍처』 Ch.4(Clean Boundaries), 『클린 소프트웨어』 SRP/DIP,
#   『리팩터링 2판』 Extract Module·Introduce Parameter Object,
#   RFC 9110 §15(https://datatracker.ietf.org/doc/html/rfc9110), RFC 3629 UTF-8,
#   RFC 3986 §3.2.1(https://www.rfc-editor.org/rfc/rfc3986),
#   CWE-200/CWE-319/CWE-532/CWE-918(https://cwe.mitre.org/data/definitions/918.html),
#   OWASP ASVS v5.0 V5.3.2(https://github.com/OWASP/ASVS), 『굳코드 배드코드』 Ch.4.
# [동작] 입력: URL·헤더·타임아웃·선택적 urlopen → 처리: http/https 스킴 및 자격증명 차단, 10MiB+1바이트 상한 읽기,
#   JSON 객체 검증 및 중립적 HTTP 상태 코드('HTTP 404' 등) 기록 → 출력: JsonHttpResponse.
# [확인] tests/runtime_env/test_http_client.py 단위·10MiB 초과·자격증명 차단·404 중립 메시지 테스트 통과.
# [한계] 커스텀 urlopen 모킹 주입 시 리다이렉트 추적 및 TLS 검증은 주입된 callable의 구현을 따른다.
"""URL 스킴·크기 상한 검증 기반 공용 JSON HTTP GET 클라이언트."""
from __future__ import annotations

import ipaddress
import json
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

__all__ = [
    "JsonHttpResponse",
    "build_no_redirect_https_opener",
    "execute_json_http_get",
]

_MAX_HTTP_RESPONSE_BYTES: Final[int] = 10 * 1024 * 1024  # ---- 1


@dataclass(frozen=True, slots=True)
class JsonHttpResponse:  # ---- 2
    """외부 REST API JSON GET 호출의 불변 결과 객체."""

    body: dict[str, Any] | None
    status_code: int | None
    error_detail: str = ""

    @property
    def ok(self) -> bool:
        """유효한 JSON 객체 본문을 오류 없이 수신했는지 반환한다."""
        return self.body is not None and not self.error_detail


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


def _check_public_host(hostname: str, service_name: str) -> str | None:
    lowered = hostname.rstrip(".").lower()
    if lowered == "localhost" or lowered.endswith((".localhost", ".local")):
        return f"{service_name} 내부·로컬 호스트 요청은 허용되지 않습니다: {lowered}"
    try:
        ip_obj = ipaddress.ip_address(lowered)
    except ValueError:
        return None
    if _is_disallowed_ip(ip_obj):
        return f"{service_name} 내부·사설 IP 요청은 허용되지 않습니다: {lowered}"
    return None


def _validate_resolved_public_ips(hostname: str, port: int) -> None:
    for _, _, _, _, sockaddr in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM):
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if _is_disallowed_ip(ipaddress.ip_address(raw_ip)):
            raise ValueError(f"내부·사설 IP로 해석되는 호스트 요청은 허용되지 않습니다: {hostname}")


class _NoRedirectHandler(urllib_request.HTTPRedirectHandler):
    """교차 출처·다운그레이드 리다이렉트 및 비밀 헤더 유출을 원천 차단하는 무리다이렉트 핸들러."""

    __slots__ = ()

    def redirect_request(
        self,
        request: urllib_request.Request,
        response_stream: Any,
        code: int,
        message: str,
        headers: Any,
        new_url: str,
        /,
    ) -> urllib_request.Request | None:
        del request, response_stream, message, headers, new_url
        raise ValueError(f"HTTP 리다이렉트는 보안상 허용되지 않습니다 (HTTP {code}).")


class _PublicIpHttpsHandler(urllib_request.HTTPSHandler):
    """소켓 연결 직전 DNS 해석 IP가 공인 대역인지 검증하는 HTTPS 핸들러."""

    __slots__ = ()

    def https_open(self, req: urllib_request.Request) -> Any:
        parsed = urllib_parse.urlsplit(req.full_url)
        _validate_resolved_public_ips(parsed.hostname or "", parsed.port or 443)
        return super().https_open(req)


def build_no_redirect_https_opener(*, allow_private_hosts: bool = False) -> urllib_request.OpenerDirector:
    """리다이렉트를 전면 차단하고(기본: 공인 IP만 허용) 안전한 OpenerDirector를 생성한다."""
    if allow_private_hosts:
        return urllib_request.build_opener(_NoRedirectHandler())
    return urllib_request.build_opener(_PublicIpHttpsHandler(), _NoRedirectHandler())


_DEFAULT_SAFE_OPENER: Final[urllib_request.OpenerDirector] = build_no_redirect_https_opener()
_PRIVATE_NO_REDIRECT_OPENER: Final[urllib_request.OpenerDirector] = build_no_redirect_https_opener(
    allow_private_hosts=True
)


def _parse_validated_url_parts(url: str, service_name: str) -> tuple[urllib_parse.SplitResult | None, int | None, str | None]:
    if not url or not url.isprintable() or any(ch.isspace() for ch in url):
        return None, None, f"{service_name} 지원하지 않는 URL 스킴입니다."
    try:
        parsed = urllib_parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return None, None, f"{service_name} 유효하지 않은 URL 포트 형식입니다."
    return parsed, port, None


def _validate_http_get_url(
    url: str,
    service_name: str,
    *,
    allow_insecure_http: bool = False,
    allow_private_hosts: bool = False,
) -> str | None:
    parsed, port, parse_error = _parse_validated_url_parts(url, service_name)
    if parse_error is not None or parsed is None:
        return parse_error
    allowed_schemes = ("https", "http") if allow_insecure_http else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.hostname or port == 0:
        return f"{service_name} 지원하지 않는 URL 스킴입니다: {parsed.scheme}://{parsed.hostname or ''}"
    if parsed.username or parsed.password:
        return f"{service_name} URL에 자격 증명을 포함할 수 없습니다: {parsed.scheme}://***@{parsed.hostname}"
    if not allow_private_hosts:
        return _check_public_host(parsed.hostname, service_name)
    return None


def _decode_bounded_json_response(
    response: Any,
    service_name: str,
) -> JsonHttpResponse:
    raw_bytes = response.read(_MAX_HTTP_RESPONSE_BYTES + 1)
    if len(raw_bytes) > _MAX_HTTP_RESPONSE_BYTES:
        return JsonHttpResponse(
            body=None,
            status_code=None,
            error_detail=f"{service_name} 응답 크기 상한({_MAX_HTTP_RESPONSE_BYTES}B)을 초과했습니다.",
        )
    body = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(body, dict):
        return JsonHttpResponse(
            body=None,
            status_code=None,
            error_detail=f"{service_name} 응답 형식 오류: JSON 객체가 아닙니다.",
        )
    raw_status = getattr(response, "status", None)
    status_code = raw_status if isinstance(raw_status, int) else 200
    return JsonHttpResponse(body=body, status_code=status_code, error_detail="")


def execute_json_http_get(  # ---- 3
    url: str,
    headers: Mapping[str, str],
    *,
    timeout: float = 10.0,
    service_name: str = "API",
    urlopen: Any = None,
    allow_insecure_http: bool = False,
    allow_private_hosts: bool = False,
) -> JsonHttpResponse:
    """외부 웹/REST API GET 요청 및 예외 처리를 중립적 JsonHttpResponse로 반환한다."""
    if url_error := _validate_http_get_url(
        url,
        service_name,
        allow_insecure_http=allow_insecure_http,
        allow_private_hosts=allow_private_hosts,
    ):
        return JsonHttpResponse(body=None, status_code=None, error_detail=url_error)
    default_opener = _PRIVATE_NO_REDIRECT_OPENER.open if allow_private_hosts else _DEFAULT_SAFE_OPENER.open
    opener = default_opener if urlopen is None else urlopen
    try:
        request = urllib_request.Request(url, headers=dict(headers), method="GET")
        with opener(request, timeout=timeout) as response:
            return _decode_bounded_json_response(response, service_name)
    except urllib_error.HTTPError as exc:
        return JsonHttpResponse(body=None, status_code=exc.code, error_detail=f"HTTP {exc.code}")
    except Exception as exc:
        return JsonHttpResponse(body=None, status_code=None, error_detail=str(exc))


# ======== 노트 ========
# 1 응답 크기 상한
#   설명: 10MiB+1바이트 읽기로 멀티바이트 UTF-8 절단 없이 크기 초과를 명시적으로 탐지한다.
#   참고: RFC 3629 (https://datatracker.ietf.org/doc/html/rfc3629)
# 2 불변 응답 밸류 타입
#   설명: 위치 결합(3-튜플)을 제거하고 도메인 무관 HTTP 상태 코드와 오류 상세를 명확한 필드로 노출한다.
# 3 도메인 중립 HTTP GET 실행
#   설명: HTTP 404를 특정 도메인 문구로 변조하지 않고 'HTTP 404'로 반환해 각 도메인 어댑터가 자체 의미를 부여하게 한다.
#   참고: RFC 9110 §15 (https://datatracker.ietf.org/doc/html/rfc9110), CWE-918
