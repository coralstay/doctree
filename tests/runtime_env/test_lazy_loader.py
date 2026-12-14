# ---
# title: test_lazy_loader
# description: PEP 562 지연 로더(lazy_loader.py) 단위 및 비순환 import 서브프로세스 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] lazy_loader 리프 모듈 분리로 boundary_errors import 시 재진입 순환 import와 dotenv/subprocess 조기 적재가
#   완전히 사라졌음을 서브프로세스 수준에서 회귀 검증한다.
#   참고: 『클린 소프트웨어』 ADP, PEP 562 (https://peps.python.org/pep-0562/).
# [동작] resolve_lazy_attribute 캐싱·미등록 속성 AttributeError 및 새 파이썬 서브프로세스 import 훅 추적을 실행한다.
# [확인] pytest tests/runtime_env/test_lazy_loader.py 통과.
# [한계] 서브프로세스 검증은 현재 PYTHONPATH 환경의 src/doctree를 기준으로 수행한다.
"""PEP 562 지연 로더(doctree.runtime_env.lazy_loader) 단위 및 비순환 import 회귀 테스트."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from types import MappingProxyType

import pytest

from doctree.runtime_env.lazy_loader import resolve_lazy_attribute

ROOT = Path(__file__).resolve().parents[2]


def test_resolve_lazy_attribute_caches_and_rejects_unknown() -> None:
    """최초 접근 시 하위 모듈 속성을 로드해 globals에 캐싱하고 없는 속성은 AttributeError를 발생시킨다."""
    pkg_globals: dict[str, object] = {}
    exports = MappingProxyType({"BoundaryKind": "boundary_errors"})
    loaded = resolve_lazy_attribute("doctree.runtime_env", pkg_globals, exports, "BoundaryKind")
    assert pkg_globals["BoundaryKind"] is loaded

    with pytest.raises(AttributeError, match="no attribute 'missing_symbol'"):
        resolve_lazy_attribute("doctree.runtime_env", pkg_globals, exports, "missing_symbol")


def test_boundary_errors_import_has_zero_reentrant_cycle_and_no_eager_settings() -> None:
    """새 프로세스에서 boundary_errors를 import할 때 재진입 사이클과 workspace_settings/dotenv/subprocess 조기 적재가 0건이다."""
    probe = (
        "import importlib._bootstrap as b, json, sys\n"
        "stack, reentrant = [], []\n"
        "orig = b._find_and_load\n"
        "def hook(name, imp):\n"
        "    if name.startswith('doctree'):\n"
        "        if name in stack:\n"
        "            reentrant.append(name)\n"
        "        stack.append(name)\n"
        "    try:\n"
        "        return orig(name, imp)\n"
        "    finally:\n"
        "        if name.startswith('doctree'):\n"
        "            stack.pop()\n"
        "b._find_and_load = hook\n"
        "import doctree.runtime_env.boundary_errors\n"
        "print(json.dumps({\n"
        "    'reentrant': reentrant,\n"
        "    'dotenv': 'dotenv' in sys.modules,\n"
        "    'subprocess': 'subprocess' in sys.modules,\n"
        "    'workspace_settings': 'doctree.runtime_env.workspace_settings' in sys.modules,\n"
        "}))\n"
    )
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    result = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    import json

    payload = json.loads(result.stdout)
    assert payload == {
        "reentrant": [],
        "dotenv": False,
        "subprocess": False,
        "workspace_settings": False,
    }
