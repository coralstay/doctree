# ---
# title: test_dot_renderer
# description: Graphviz DOT 레이블 정화 및 실패 시 False 반환 SVG 렌더링 계약 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] render_dot_to_svg가 dot 실행 실패 시 폴백 SVG를 기록하면서 True를 반환하던 거짓 성공 결함과
#   반환코드/SVG 본문 결합 분기·출력 가능 경계 문자 보존 계약을 회귀 차단한다.
#   참고: 『굳코드 배드코드』 Ch.3(정직한 반환 계약), 『클린 소프트웨어』 SRP,
#   『유닛 테스팅 단위 테스트』 Ch.5, Papadakis et al. (2019), ISTQB CTFL v4.0.1 §4.3.
# [동작] 성공 모킹(True), 부재 바이너리/비정상 종료 폴백(False + fallback SVG 작성), sanitize_dot_label 멱등성을 검증한다.
# [확인] pytest tests/runtime_env/test_dot_renderer.py 통과.
# [한계] 실제 Graphviz 바이너리 테스트 대신 subprocess.run 모킹과 미존재 바이너리로 빠르게 검증한다.
"""Graphviz DOT 렌더링 유틸리티(doctree.runtime_env.dot_renderer) 단위 테스트."""
from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

from doctree.runtime_env.dot_renderer import render_dot_to_svg, sanitize_dot_label


def test_sanitize_dot_label_strips_delimiters_and_controls() -> None:
    """record 구분자·따옴표·제어문자가 안전하게 치환되고 인쇄 가능 경계 문자와 멱등성을 보존한다."""
    sanitized = sanitize_dot_label('A|{B}<C>"\\`\x00\n\u200b')
    assert sanitized == "A/(B)[C]'/'   "
    assert sanitize_dot_label(sanitized) == sanitized
    assert sanitize_dot_label("~ \u2027¡!") == "~ \u2027¡!"
    assert sanitize_dot_label("\x00\x1f\x7f\x9f\xa0\u2028\u2029") == "       "


def test_render_dot_to_svg_returns_false_on_fallback_and_true_on_success(tmp_path: Path) -> None:
    """dot 실패·비정상 종료·비-SVG 출력 시 폴백 SVG 기록 후 False, 성공 시 timeout=10으로 SVG 기록 후 True를 반환한다."""
    failed_svg = tmp_path / "fallback.svg"
    ok_missing = render_dot_to_svg("digraph G { a -> b; }", failed_svg, dot_bin="/nonexistent/dot_binary_xyz")
    assert ok_missing is False
    assert failed_svg.is_file()
    assert "DOT Fallback SVG" in failed_svg.read_text(encoding="utf-8")
    assert (failed_svg.stat().st_mode & 0o777) == 0o444

    ok_svg = tmp_path / "good.svg"
    fake_proc = subprocess.CompletedProcess(["dot", "-Tsvg"], 0, stdout="<svg><g/></svg>\n", stderr="")
    with patch("subprocess.run", return_value=fake_proc) as mock_run:
        assert render_dot_to_svg("digraph G { a -> b; }", ok_svg) is True
    assert mock_run.call_args.kwargs["timeout"] == 10
    assert "<svg><g/></svg>" in ok_svg.read_text(encoding="utf-8")

    # returncode == 0 이지만 stdout에 <svg가 없는 경우 -> False + 폴백 SVG (and -> or 변이 킬)
    non_svg_path = tmp_path / "non_svg.svg"
    proc_no_svg = subprocess.CompletedProcess(["dot", "-Tsvg"], 0, stdout="plain text", stderr="")
    with patch("subprocess.run", return_value=proc_no_svg):
        assert render_dot_to_svg("digraph G { a -> b; }", non_svg_path) is False
    assert "DOT Fallback SVG" in non_svg_path.read_text(encoding="utf-8")

    # returncode == 1 이면서 stdout에 <svg가 포함된 경우 -> False + 폴백 SVG (and -> or 변이 킬)
    bad_rc_path = tmp_path / "bad_rc.svg"
    proc_bad_rc = subprocess.CompletedProcess(["dot", "-Tsvg"], 1, stdout="<svg><g/></svg>\n", stderr="err")
    with patch("subprocess.run", return_value=proc_bad_rc):
        assert render_dot_to_svg("digraph G { a -> b; }", bad_rc_path) is False
    assert "DOT Fallback SVG" in bad_rc_path.read_text(encoding="utf-8")
