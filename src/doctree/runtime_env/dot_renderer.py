# ---
# title: dot_renderer
# description: Graphviz DOT 레이블 정화 및 벡터 SVG 원자적 렌더링(폴백 시 False 반환) 유틸리티
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] workspace_settings.py에서 Graphviz subprocess 의존성을 분리해 비관련 모듈의 subprocess 적재를 차단하고,
#   dot 실행 실패 시 폴백 SVG를 기록하면서 True를 반환하던 기만적 반환값을 False로 바로잡는다.
#   참고: 『클린 소프트웨어』 SRP/ISP, 『굳코드 배드코드』 Ch.3(정직한 반환 계약), 『리팩터링 2판』 Extract Module.
# [동작] 입력: DOT 소스 문자열·출력 SVG 경로·dot 바이너리 → 처리: record 레이블 이스케이프 또는 dot -Tsvg 실행,
#   성공 시 읽기 전용(FileMode.READONLY) SVG 기록 후 True, 실패 시 폴백 SVG 기록 후 False 반환 → 출력: bool.
# [확인] tests/runtime_env/test_dot_renderer.py 단위·폴백 False 반환·Hypothesis 레이블 멱등성 테스트 통과.
# [한계] 실제 벡터 다이어그램 렌더링은 로컬 Graphviz(dot) 설치를 전제로 하며 미설치 시 폴백 SVG를 생성한다.
"""Graphviz DOT record 레이블 이스케이프 및 SVG 원자적 렌더링 유틸리티."""
from __future__ import annotations

import subprocess
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from doctree.runtime_env.atomic_io import FileMode, atomic_write_text
from doctree.runtime_env.workspace_settings import normalize_nfc

__all__ = [
    "render_dot_to_svg",
    "sanitize_dot_label",
]

_FALLBACK_SVG: Final[str] = (
    '<?xml version="1.0" encoding="UTF-8" standalone="no"?>\n'
    '<svg xmlns="http://www.w3.org/2000/svg" width="320" height="80">\n'
    '  <text x="10" y="40" font-family="Menlo" font-size="11">DOT Fallback SVG</text>\n'
    "</svg>\n"
)
_DOT_RECORD_ESCAPE_TABLE: Final[Mapping[int, str]] = MappingProxyType(
    str.maketrans(
        {
            '"': "'",
            "{": "(",
            "}": ")",
            "<": "[",
            ">": "]",
            "|": "/",
            "\\": "/",
            "`": "'",
        }
    )
)


def sanitize_dot_label(value: Any = "") -> str:  # ---- 1
    """Graphviz DOT record 레이블 내부 구분자(|, {, }, <, >)·따옴표·비출력 제어문자를 안전하게 치환한다."""
    translated = normalize_nfc(value).translate(_DOT_RECORD_ESCAPE_TABLE)
    return "".join(ch if ch.isprintable() else " " for ch in translated)


def render_dot_to_svg(dot_source: str, svg_path: Path, *, dot_bin: str = "dot") -> bool:  # ---- 2
    """Graphviz(dot -Tsvg)로 DOT 코드를 SVG로 원자적 저장한다 (실패 시 폴백 SVG 기록 후 False 반환)."""
    try:
        completed = subprocess.run(
            [dot_bin, "-Tsvg"],
            input=dot_source,
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if completed.returncode == 0 and "<svg" in completed.stdout:
            atomic_write_text(svg_path, completed.stdout, mode=FileMode.READONLY)
            return True
    except (OSError, subprocess.SubprocessError):
        pass

    atomic_write_text(svg_path, _FALLBACK_SVG, mode=FileMode.READONLY)
    return False


# ======== 노트 ========
# 1 DOT 레이블 이스케이프
#   설명: Graphviz record 구분자와 제어문자를 치환해 레이블 주입을 막는다.
# 2 정직한 SVG 렌더 폴백 계약
#   설명: dot 실행이 실패하면 폴백 SVG를 원자적으로 기록하되 호출자가 실패를 판별할 수 있도록 False를 반환한다.
#   참고: 『굳코드 배드코드』 Ch.3
