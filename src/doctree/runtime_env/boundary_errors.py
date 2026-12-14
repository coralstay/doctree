# ---
# title: boundary_errors
# description: 외부 입출력·런타임 4대 경계의 통합 예외 계층 및 저수준 예외 승격기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 외부 경계(터미널·네트워크·파일시스템·시계)의 저수준 예외를 단일 경계 예외 계층으로 정규화하고,
#   HTTP 클라이언트는 http_client.py로 분리해 모든 도메인 모듈이 의존하는 순수 무의존 리프 예외 모듈을 유지한다.
#   참고: 『굳코드 배드코드』 Ch.4(오류 처리 일관성), 『만들면서 배우는 클린아키텍처』 Ch.4(Clean Boundaries),
#   『클린 소프트웨어』 SRP/ADP.
# [동작] ExternalBoundary(4종)·BoundaryKind(6종)·DoctreeBoundaryError 예외 계층과 coerce_boundary_error 승격기를 제공한다.
# [확인] tests/runtime_env/test_boundary_errors.py 단위·경계·비순환 import 테스트 통과.
# [한계] 이 모듈은 예외 모델과 포매팅만 담당하며 실제 HTTP 요청은 runtime_env.http_client에 위임한다.
"""외부 입출력·런타임 경계 통합 예외 계층 및 저수준 예외 승격기."""
from __future__ import annotations

import json
from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "AUTH_MISSING_MESSAGE",
    "BOUNDARY_TO_EXTERNAL",
    "SNAPSHOT_PRESERVED_NOTICE",
    "BoundaryKind",
    "ClassificationError",
    "DoctreeBoundaryError",
    "DriveAuthError",
    "DriveListError",
    "ExternalBoundary",
    "SecurityAuditError",
    "SnapshotStorageError",
    "coerce_boundary_error",
]


class ExternalBoundary(StrEnum):  # ---- 1
    """프로세스가 외부 세계와 데이터를 주고받는 4대 물리·런타임 경계면."""

    PROCESS_TERMINAL = "process_terminal"
    NETWORK_API = "network_api"
    FILESYSTEM = "filesystem"
    SYSTEM_CLOCK = "system_clock"


class BoundaryKind(StrEnum):
    """예외가 발생한 세부 경계면 식별자."""

    AUTH = "auth"
    DRIVE_API = "drive_api"
    THREAT_INTEL_API = "threat_intel_api"
    FILESYSTEM = "filesystem"
    TAXONOMY = "taxonomy"
    SECURITY_AUDIT = "security_audit"


BOUNDARY_TO_EXTERNAL: Final[Mapping[BoundaryKind, ExternalBoundary]] = MappingProxyType(  # ---- 2
    {
        BoundaryKind.AUTH: ExternalBoundary.NETWORK_API,
        BoundaryKind.DRIVE_API: ExternalBoundary.NETWORK_API,
        BoundaryKind.THREAT_INTEL_API: ExternalBoundary.NETWORK_API,
        BoundaryKind.FILESYSTEM: ExternalBoundary.FILESYSTEM,
        BoundaryKind.TAXONOMY: ExternalBoundary.FILESYSTEM,
        BoundaryKind.SECURITY_AUDIT: ExternalBoundary.FILESYSTEM,
    }
)


_BOUNDARY_PREFIX: Final[Mapping[BoundaryKind, str]] = MappingProxyType(
    {
        BoundaryKind.AUTH: "구글 드라이브 인증 실패",
        BoundaryKind.DRIVE_API: "드라이브 목록 조회 실패",
        BoundaryKind.THREAT_INTEL_API: "위협 인텔리전스 API 요청 실패",
        BoundaryKind.FILESYSTEM: "파일 입출력 실패",
        BoundaryKind.TAXONOMY: "분류 검증 실패",
        BoundaryKind.SECURITY_AUDIT: "보안 감사 실패",
    }
)

AUTH_MISSING_MESSAGE: Final[str] = (
    "구글 드라이브 인증에 실패했거나 credentials.json / token.json이 없습니다. "
    "`doctree auth`를 먼저 실행하세요."
)
SNAPSHOT_PRESERVED_NOTICE: Final[str] = "기존 스냅샷은 그대로 두었습니다."
_RAW_DETAIL_BOUNDARIES: Final[frozenset[BoundaryKind]] = frozenset(  # ---- 3
    {BoundaryKind.AUTH, BoundaryKind.SECURITY_AUDIT}
)


class DoctreeBoundaryError(Exception):  # ---- 4
    """doctree의 모든 외부 경계면 예외의 최상위 기반 클래스."""

    __slots__ = ()
    default_boundary: BoundaryKind = BoundaryKind.FILESYSTEM

    def __init__(
        self,
        detail: str,
        *,
        boundary: BoundaryKind | None = None,
        preserve_snapshot: bool = False,
    ) -> None:
        super().__init__(detail)
        self.detail = str(detail)
        self.boundary: BoundaryKind = boundary or self.default_boundary
        self.preserve_snapshot: bool = preserve_snapshot

    @property
    def external_boundary(self) -> ExternalBoundary:
        """이 예외가 속한 상위 4대 외부 경계면(ExternalBoundary)을 반환한다."""
        return BOUNDARY_TO_EXTERNAL[self.boundary]

    def format_error(self) -> str:  # ---- 5
        """경계면 종류에 맞는 일관된 한국어 에러 메시지를 반환한다."""
        if self.boundary in _RAW_DETAIL_BOUNDARIES:
            return self.detail
        prefix = _BOUNDARY_PREFIX[self.boundary]
        if self.detail.startswith(f"{prefix}:"):
            return self.detail
        return f"{prefix}: {self.detail}"


class DriveAuthError(DoctreeBoundaryError, RuntimeError):  # ---- 6
    """구글 드라이브 OAuth 2.0 / 서비스 계정 인증 경계 실패."""

    __slots__ = ()
    default_boundary = BoundaryKind.AUTH

    def __init__(
        self,
        detail: str = AUTH_MISSING_MESSAGE,
        *,
        preserve_snapshot: bool = False,
    ) -> None:
        super().__init__(detail, boundary=BoundaryKind.AUTH, preserve_snapshot=preserve_snapshot)


class DriveListError(DoctreeBoundaryError, RuntimeError):
    """구글 드라이브 API 목록 조회(files.list) 경계 실패."""

    __slots__ = ()
    default_boundary = BoundaryKind.DRIVE_API


class ClassificationError(DoctreeBoundaryError, ValueError):
    """분류 체계 YAML 설정·스냅샷 스키마·엄격 모드 미분류 검증 경계 실패."""

    __slots__ = ()
    default_boundary = BoundaryKind.TAXONOMY


class SnapshotStorageError(DoctreeBoundaryError, OSError):
    """로컬 스냅샷·설정·캐시·PDF 파일시스템 입출력 경계 실패."""

    __slots__ = ()
    default_boundary = BoundaryKind.FILESYSTEM


class SecurityAuditError(DoctreeBoundaryError, RuntimeError):
    """위협 인텔리전스 해시 대조 또는 로컬 PDF 보안 감사 차단 경계 실패."""

    __slots__ = ()
    default_boundary = BoundaryKind.SECURITY_AUDIT


def coerce_boundary_error(  # ---- 7
    error: BaseException,
    *,
    default_boundary: BoundaryKind = BoundaryKind.FILESYSTEM,
    preserve_snapshot: bool = False,
) -> DoctreeBoundaryError:
    """임의의 저수준 예외(OSError, JSONDecodeError, ValueError 등)를 DoctreeBoundaryError로 승격한다."""
    if isinstance(error, DoctreeBoundaryError):
        if preserve_snapshot and not error.preserve_snapshot:
            error.preserve_snapshot = True
        return error
    if isinstance(error, json.JSONDecodeError):
        return ClassificationError(
            f"JSON 파싱 오류: {error}",
            preserve_snapshot=preserve_snapshot,
        )
    return DoctreeBoundaryError(
        str(error),
        boundary=default_boundary,
        preserve_snapshot=preserve_snapshot,
    )


# ======== 노트 ========
# 1 4대 외부 경계면
#   설명: 터미널·네트워크·파일시스템·시스템 시계 4개 경계로 예외를 귀속시킨다.
# 2 세부 경계 -> 외부 경계 매핑
#   설명: BoundaryKind(세부)를 ExternalBoundary(상위 4대)로 올리는 불변 매핑이다.
# 3 원문 그대로 출력하는 경계
#   설명: AUTH, SECURITY_AUDIT는 상세 메시지 자체가 완결된 안내문이라 접두사를 붙이지 않는다.
# 4 예외 계층의 최상위
#   설명: boundary, detail, preserve_snapshot을 한 구조로 들고 format_error()로 메시지를 통일한다.
# 5 메시지 접두사 규칙
#   설명: 이미 '<접두사>:'로 시작하는 detail에는 접두사를 중복 부착하지 않는다.
# 6 인증 실패 기본 메시지
#   설명: 자격 증명 파일 부재 시 `doctree auth` 안내를 제공하며 비밀 값은 담지 않는다.
# 7 저수준 예외 승격
#   설명: OSError/JSON 오류 등을 DoctreeBoundaryError로 바꿔 CLI 종료 코드 처리를 단일화한다.
