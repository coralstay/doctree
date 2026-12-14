# ---
# title: lazy_loader
# description: PEP 562 패키지 지연 로딩(__getattr__) 공통 해석기 리프 모듈
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 패키지 __init__.py가 workspace_settings를 즉시 import하면 boundary_errors -> runtime_env ->
#   workspace_settings -> boundary_errors 재진입 순환 참조가 발생하고 dotenv/subprocess가 조기 적재되므로,
#   형제 모듈 의존성이 0인 표준 라이브러리 전용 리프 모듈로 지연 해석기를 분리한다.
#   참고: 『클린 소프트웨어』 ADP(비순환 의존성 원칙), 『Fluent Python』 PEP 562(https://peps.python.org/pep-0562/),
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.2(Evolutionary Fitness Functions).
# [동작] 입력: package_name, package_globals, exports 매핑, 속성 이름 → 처리: exports 조회 후
#   importlib.import_module로 하위 모듈을 1회 적재하고 package_globals에 캐싱 → 출력: 속성 값 또는 AttributeError.
# [확인] tests/runtime_env/test_lazy_loader.py 단위·비순환 import 서브프로세스 검증 통과.
# [한계] 동적 __getattr__ 특성상 정적 분석 도구는 각 패키지의 __all__ 선언을 기준으로 공개 API를 판별한다.
"""PEP 562 패키지 지연 로딩(__getattr__) 공통 해석기 (무의존 리프 모듈)."""
from __future__ import annotations

import importlib
from collections.abc import Mapping
from typing import Any

__all__ = ["resolve_lazy_attribute"]


def resolve_lazy_attribute(  # ---- 1
    package_name: str,
    package_globals: dict[str, Any],
    exports: Mapping[str, str],
    name: str,
) -> Any:
    """PEP 562 패키지 지연 로딩(__getattr__) 공통 해석기: 최초 접근 시 하위 모듈을 로드하고 캐싱한다."""
    submodule_name = exports.get(name)
    if submodule_name is None:
        raise AttributeError(f"module {package_name!r} has no attribute {name!r}")
    module = importlib.import_module(f"{package_name}.{submodule_name}")
    value = getattr(module, name)
    package_globals[name] = value
    return value


# ======== 노트 ========
# 1 형제 모듈 무의존 PEP 562 해석기
#   설명: 표준 라이브러리(importlib, collections.abc)만 import하므로 어떤 도메인 패키지도
#   초기화 시점에 workspace_settings나 dotenv를 끌어오지 않는다.
#   참고: PEP 562 (https://peps.python.org/pep-0562/)
