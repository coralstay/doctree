# ---
# title: test_snippet_registry
# description: snippet 추출·검증 레지스트리·마크다운 내보내기의 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 실습 코드 내 [[snippet]] / @snippet 추출·SHA-256 검증·레거시 키 호환·상태 삼각측량·YAML 인젝션 차단·내보내기가
#   임의 유니코드 입력에서도 결정적이고 무크래시임을 검증한다.
#   참고: 『테스트 주도 개발』, ISTQB CTFL v4.0.1 §4.3, Papadakis et al. (2019).
# [동작] 스니펫 레지스트리 생애주기, CLI 출력, 그리고 Hypothesis 임의 유니코드 마커·파일 추출 프로퍼티를 단언한다.
# [확인] pytest tests/content_taxonomy/test_snippet_registry.py --cov=doctree.content_taxonomy.snippet_registry --cov-branch 100% 통과.
# [한계] 실제 블로그 원격 배포가 아니라 로컬 tips/posts/ 마크다운 생성까지만 검증한다.
"""[[snippet]] / @snippet 추출, SHA-256 인간 검증 레지스트리 및 마크다운·블로그 내보내기(snippet_registry.py) 테스트."""
from __future__ import annotations

import io
import json
import shutil
import tempfile
import unicodedata
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule, run_state_machine_as_test
from rich.console import Console

from doctree.content_taxonomy.snippet_registry import (
    SnippetStatus,
    _extract_snippets_from_file,
    _extract_symbol_name,
    _parse_marker_description,
    export_snippets_blog_posts,
    export_snippets_markdown,
    format_snippets_report,
    load_snippet_registry,
    save_snippet_registry,
    scan_project_snippets,
    sync_snippet_registry,
    verify_snippet,
)
from doctree.doctree_cli import command_dispatcher as cli
from doctree.runtime_env.boundary_errors import ClassificationError


def test_marker_parsing_symbol_extraction_and_registry_io(tmp_path: Path):
    """[[snippet]] / @snippet 마커 파싱, 심볼 추출 폴백, 레지스트리 로드·저장 예외 분기를 검증한다."""
    assert _parse_marker_description("int regular_code = 1;") is None
    assert _parse_marker_description("[[snippet]]") == ""
    assert _parse_marker_description('[[snippet("RAII 소멸자")]]') == "RAII 소멸자"
    assert _parse_marker_description("@snippet") == ""
    assert _parse_marker_description('@snippet("인덱스 스캔")') == "인덱스 스캔"
    assert _parse_marker_description("/* @snippet 블록 주석 설명 */") == "블록 주석 설명"

    # 예약어(main/if)만 있거나 기호만 있을 때 fallback 및 기본값("snippet") 반환 검증
    assert _extract_symbol_name("int main() { if (true) {} return 0; }", "___") == "snippet"
    assert _extract_symbol_name("SELECT 1;", "01_쿼리_기본") == "01_쿼리_기본"

    # 지원하지 않는 확장자 및 마커 없는 파일 분기
    txt_file = tmp_path / "notes.txt"
    txt_file.write_text("[[snippet]]\n", encoding="utf-8")
    assert _extract_snippets_from_file(txt_file, tmp_path) == []

    no_marker_py = tmp_path / "plain.py"
    no_marker_py.write_text("def f():\n    return 1\n", encoding="utf-8")
    assert _extract_snippets_from_file(no_marker_py, tmp_path) == []

    # load_snippet_registry 오류 분기 (미존재, 깨진 JSON, 잘못된 스키마, 비사전 항목 필터링)
    assert load_snippet_registry(tmp_path / "missing.json") == {}
    bad_reg = tmp_path / "bad.json"
    bad_reg.write_text("{corrupt", encoding="utf-8")
    assert load_snippet_registry(bad_reg) == {}
    bad_reg.write_text(json.dumps({"snippets": []}), encoding="utf-8")
    assert load_snippet_registry(bad_reg) == {}
    bad_reg.write_text(json.dumps({"snippets": {"bad": 123, "ok": {"status": "VERIFIED"}}}), encoding="utf-8")
    assert load_snippet_registry(bad_reg) == {"ok": {"status": "VERIFIED"}}

    # 존재하지 않는 경로 스캔 시 빈 튜플 반환
    assert scan_project_snippets(tmp_path / "non_existent_project") == ()


def test_snippet_lifecycle_pending_verified_outdated_and_exports(tmp_path: Path):
    """스니펫 스캔(PENDING_REVIEW) -> 인간 검증(VERIFIED) -> 코드 수정(OUTDATED) -> 마크다운·블로그 내보내기를 검증한다."""
    proj = tmp_path / "handcrafted-cpp"
    kata_dir = proj / "practice" / "01_Memory" / "01_RAII"
    kata_dir.mkdir(parents=True)
    (proj / "tips").mkdir(parents=True)

    # tips/ 내부 파일은 스캔 대상에서 제외되는지 확인하기 위한 더미 파일
    (proj / "tips" / "ignored.py").write_text("# @snippet ignored\ndef ignored(): pass\n", encoding="utf-8")
    (kata_dir / "README.md").write_text("# non-code file\n", encoding="utf-8")

    cpp_file = kata_dir / "main.cpp"
    cpp_file.write_text(
        '// [[snippet("RAII 스마트 포인터 래퍼")]]\n'
        "// content=prof_cpp | chapter=01_Memory | section=01_RAII | pages=1p\n"
        "struct ScopedBuffer {\n"
        "    int size;\n"
        "};\n\n"
        '[[snippet("인라인 덧셈")]] int fast_add(int a, int b) { return a + b; }\n'
        "// @snippet\n",
        encoding="utf-8",
    )

    # 1) 최초 스캔 (practice/ 폴더 직접 전달 및 프로젝트 루트 전달 모두 지원)
    reg_path = proj / "tips" / "snippets_registry.json"
    assert not reg_path.exists() and len(scan_project_snippets(proj / "practice")) == 3
    recs = sync_snippet_registry(proj)
    assert reg_path.is_file() and json.loads(reg_path.read_text(encoding="utf-8"))["schema_version"] == 1
    assert len(recs) == 3 and recs[0].symbol == "ScopedBuffer" and "content=prof_cpp" not in recs[0].code
    assert recs[0].description == "RAII 스마트 포인터 래퍼" and recs[0].status == SnippetStatus.PENDING_REVIEW
    assert recs[1].symbol == "fast_add" and recs[1].description == "인라인 덧셈" and recs[2].code == "// @snippet"

    # 빈 verified_sha256 레지스트리 엔트리와 대조 시 PENDING_REVIEW 유지 검증
    save_snippet_registry(reg_path, recs)
    assert scan_project_snippets(proj)[0].status == SnippetStatus.PENDING_REVIEW

    # 2) 검증 전 블로그 내보내기: 기본값은 미검증 발행 차단, include_unverified=True일 때만 폴백 내보내기
    with pytest.raises(ClassificationError, match="검증 완료\\(VERIFIED\\)된 스니펫이 없습니다"):
        export_snippets_blog_posts(proj, date_prefix="2026-10-30")
    pre_posts = export_snippets_blog_posts(proj, date_prefix="2026-10-30", include_unverified=True)
    assert len(pre_posts) == 3

    # 3) 인간 검증 승인 (verify_snippet: 심볼명 지정 및 오류 분기)
    with pytest.raises(ClassificationError, match="검증할 스니펫 심볼 또는 설명을 지정하세요"):
        verify_snippet(proj, "   ")
    with pytest.raises(ClassificationError, match="검증할 스니펫을 찾을 수 없습니다"):
        verify_snippet(proj, "non_existent_symbol")

    verified = verify_snippet(proj, "ScopedBuffer", reviewer="coralstay", verified_at="2026-10-30")
    assert len(verified) == 1 and verified[0].status == SnippetStatus.VERIFIED
    assert verified[0].reviewer == "coralstay" and verified[0].verified_at == "2026-10-30"

    # 4) 검증 후 블로그 내보내기 시 VERIFIED 스니펫만 선택되어 내보내짐 (reviewer/verified_at 포함)
    verified_posts = export_snippets_blog_posts(proj, tmp_path / "custom_posts", date_prefix="2026-10-30")
    assert len(verified_posts) == 1 and verified_posts[0].name == "2026-10-30-scopedbuffer.md"
    verified_post_text = verified_posts[0].read_text(encoding="utf-8")
    assert 'status: "VERIFIED"' in verified_post_text and 'reviewer: "coralstay"' in verified_post_text
    assert 'reviewer: "pending"' in pre_posts[0].read_text(encoding="utf-8")

    # 5) 검증된 스니펫의 코드를 수정하면 자동으로 OUTDATED로 강등되며 재동기화해도 OUTDATED가 유지됨
    cpp_file.write_text(
        '// [[snippet("RAII 스마트 포인터 래퍼")]]\n'
        "struct ScopedBuffer {\n"
        "    int size;\n"
        "    int capacity;\n"
        "};\n\n"
        '[[snippet("인라인 덧셈")]] int fast_add(int a, int b) { return a + b; }\n',
        encoding="utf-8",
    )
    after_edit = sync_snippet_registry(proj)
    assert after_edit[0].status == SnippetStatus.OUTDATED
    after_resync = sync_snippet_registry(proj)
    assert after_resync[0].status == SnippetStatus.OUTDATED

    # 6) 마크다운 대시보드(tips/snippets.md) 및 리포트 포매팅 검증 (검증자/날짜/미검증/쿼리 포함·제외 단언)
    md_path = export_snippets_markdown(proj)
    assert md_path == proj / "tips" / "snippets.md"
    md_text = md_path.read_text(encoding="utf-8")
    assert "`OUTDATED` 1" in md_text and "`PENDING_REVIEW` 1" in md_text
    assert "- 검증 정보: `coralstay` (2026-10-30)" in md_text and "- 검증 정보: `미검증` (-)" in md_text
    full_report = format_snippets_report(after_resync)
    assert "OUTDATED 1" in full_report and "reviewer=coralstay (2026-10-30)" in full_report
    query_report = format_snippets_report(after_resync, query="fast_add")
    assert "총 1개" in query_report and "fast_add" in query_report and "ScopedBuffer" not in query_report


def test_standalone_sql_snippet_and_empty_blog_export(tmp_path: Path):
    """practice/ 하위 폴더가 없는 일반 디렉터리 스캔 및 빈 프로젝트 블로그 내보내기 예외를 검증한다."""
    standalone_dir = tmp_path / "standalone_snippets"
    standalone_dir.mkdir()
    (standalone_dir / "query.sql").write_text(
        "-- @snippet 인덱스 힌트 쿼리\nSELECT /*+ INDEX(t idx_t) */ id FROM users t;\n",
        encoding="utf-8",
    )
    sql_recs = scan_project_snippets(standalone_dir)
    assert len(sql_recs) == 1
    assert sql_recs[0].language == "sql"
    assert sql_recs[0].symbol == "users"

    empty_proj = tmp_path / "empty_proj"
    empty_proj.mkdir()
    with pytest.raises(ClassificationError, match="블로그 포스트로 내보낼 스니펫이 없습니다"):
        export_snippets_blog_posts(empty_proj)


def test_cli_snippet_subcommand(tmp_path: Path):
    """CLI `doctree snippet` 서브커맨드의 조회·검증·마크다운/블로그 내보내기 및 오류 분기를 검증한다."""
    proj = tmp_path / "handcrafted-python"
    kata_dir = proj / "practice" / "01_Ch" / "01_Sec"
    kata_dir.mkdir(parents=True)
    (kata_dir / "main.py").write_text(
        '# @snippet("피보나치 메모이제이션")\n'
        "def fib_memo(n: int) -> int:\n"
        "    return n if n <= 1 else fib_memo(n - 1) + fib_memo(n - 2)\n",
        encoding="utf-8",
    )

    buf = io.StringIO()
    test_console = Console(file=buf, width=120, force_terminal=False, color_system=None)

    with patch.object(cli, "console", test_console):
        # 1) 기본 목록 및 상태 출력
        assert cli.main(["snippet", "--path", str(proj), "--list", "--status"]) == 0
        assert "PENDING_REVIEW 1" in buf.getvalue()

        # 2) --verify 인간 검증 승인
        buf.truncate(0)
        buf.seek(0)
        assert cli.main(["snippet", "--path", str(proj), "--verify", "fib_memo", "--reviewer", "coralstay"]) == 0
        assert "✅ 스니펫 인간 검증 완료" in buf.getvalue()

        # 3) --export 및 --export-blog 실행
        buf.truncate(0)
        buf.seek(0)
        assert cli.main(["snippet", "--path", str(proj), "--export", "--export-blog", "--status"]) == 0
        out = buf.getvalue()
        assert "📝 스니펫 마크다운 대시보드 내보내기 완료:" in out
        assert "📰 기술 블로그 포스트 내보내기 완료 (1건):" in out
        assert "VERIFIED 1" in out
        assert (proj / "tips" / "snippets.md").is_file()
        assert list((proj / "tips" / "posts").glob("*-fib_memo.md"))

        # 4) 존재하지 않는 심볼 --verify 시 종료 코드 1
        assert cli.main(["snippet", "--path", str(proj), "--verify", "unknown_sym"]) == 1


@settings(max_examples=60, deadline=None)
@given(
    desc=st.text(
        alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters='"\'\r\n\\'),
        max_size=40,
    ),
    func_suffix=st.from_regex(r"[a-zA-Z0-9_]{1,16}", fullmatch=True),
)
@example(desc="한글 NFD \u1100\u1161 설명", func_suffix="solve_1")
def test_property_fuzz_snippet_marker_nfc_and_symbol_invariants(desc: str, func_suffix: str) -> None:
    """임의 설명 문자열(NFD 포함)과 함수 접미사에 대해 마커 설명 NFC 정규화 및 심볼 추출 불변식을 검증한다."""
    cpp_attr_line = f'[[snippet("{desc}")]]'
    decorator_line = f'@snippet("{desc}")'
    parsed_attr = _parse_marker_description(cpp_attr_line)
    parsed_dec = _parse_marker_description(decorator_line)
    assert parsed_attr is not None
    assert parsed_attr == parsed_dec
    assert unicodedata.is_normalized("NFC", parsed_attr)

    sym = _extract_symbol_name(f"def kata_{func_suffix}():\n    return 1\n", desc)
    assert sym == f"kata_{func_suffix}"


@settings(max_examples=60, deadline=None)
@given(
    raw_line=st.text(max_size=80),
    raw_code=st.text(max_size=120),
    raw_desc=st.text(max_size=40),
)
def test_property_fuzz_snippet_helpers_arbitrary_unicode_no_crash(
    raw_line: str,
    raw_code: str,
    raw_desc: str,
) -> None:
    """임의 유니코드·제어문자 입력에 대해 마커 파싱·심볼 추출·파일 스캔이 결정적이고 무크래시이며 NFC를 유지한다."""
    parsed = _parse_marker_description(raw_line)
    assert _parse_marker_description(raw_line) == parsed
    if parsed is not None:
        assert unicodedata.is_normalized("NFC", parsed)

    sym = _extract_symbol_name(raw_code, raw_desc)
    assert _extract_symbol_name(raw_code, raw_desc) == sym
    assert unicodedata.is_normalized("NFC", sym)

    safe_code = raw_code.encode("utf-8", errors="ignore").decode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sample = root / "practice" / "book" / "ch1" / "sec1" / "main.py"
        sample.parent.mkdir(parents=True)
        sample.write_text(safe_code, encoding="utf-8")
        first = _extract_snippets_from_file(sample, root)
        second = _extract_snippets_from_file(sample, root)
        assert first == second


def test_snippet_yaml_injection_collision_and_symlink_escape(tmp_path: Path) -> None:
    """[Adversarial] YAML frontmatter 주입 차단, 중복 심볼 충돌 회피 및 외부 심링크 격리를 검증한다."""
    import yaml

    proj = tmp_path / "sec_proj"
    d1 = proj / "practice" / "01_A" / "01_S"
    d2 = proj / "practice" / "02_B" / "01_S"
    d1.mkdir(parents=True)
    d2.mkdir(parents=True)

    (d1 / "a.py").write_text(
        '# @snippet 안전: "인용" & key: value\ndef shared_fn() -> int:\n    return 1\n',
        encoding="utf-8",
    )
    (d2 / "b.py").write_text(
        '# @snippet("두 번째 구현")\ndef shared_fn() -> int:\n    return 2\n',
        encoding="utf-8",
    )
    outside = tmp_path / "outside_secret.py"
    outside.write_text('# @snippet("외부비밀")\ndef leaked_secret() -> int:\n    return 99\n', encoding="utf-8")
    (d1 / "escape.py").symlink_to(outside)

    synced = sync_snippet_registry(proj)
    assert all(rec.symbol != "leaked_secret" for rec in synced)
    assert len(synced) == 2

    with pytest.raises(ClassificationError, match=r"VERIFIED|내보낼"):
        export_snippets_blog_posts(proj, tmp_path / "posts_closed")

    posts = export_snippets_blog_posts(proj, tmp_path / "posts_optin", include_unverified=True)
    assert len(posts) == 2
    assert len({p.name for p in posts}) == 2
    parsed_frontmatters = [yaml.safe_load(p.read_text(encoding="utf-8").split("---\n")[1]) for p in posts]
    assert all(isinstance(fm, dict) and "key" not in fm and "admin" not in fm for fm in parsed_frontmatters)
    assert any(fm["title"] == 'shared_fn — 안전: "인용" & key: value' for fm in parsed_frontmatters)

    # 실제 개행 + 키 주입 페이로드("desc\nadmin: true")도 YAML 프런트매터에서 단일 문자열 값으로 격리된다
    from doctree.content_taxonomy.snippet_registry import _yaml_quoted

    raw_payload = "desc\nadmin: true"
    injected = yaml.safe_load(f"title: {_yaml_quoted(raw_payload)}\n")
    assert injected == {"title": raw_payload} and "admin" not in injected


class _SnippetLifecycleStateMachine(RuleBasedStateMachine):
    def __init__(self) -> None:
        super().__init__()
        self.root = Path(tempfile.mkdtemp())
        self.src = self.root / "practice" / "01_Ch" / "01_Sec" / "main.py"
        self.src.parent.mkdir(parents=True)
        self.ver = 1
        self._write_src()
        self.expected_status = SnippetStatus.PENDING_REVIEW
        sync_snippet_registry(self.root)

    def _write_src(self) -> None:
        self.src.write_text(
            f'# @snippet("버전 {self.ver}")\ndef stateful_fn() -> int:\n    return {self.ver}\n',
            encoding="utf-8",
        )

    def teardown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    @rule()
    def rule_verify(self) -> None:
        verify_snippet(self.root, "stateful_fn", reviewer="qa")
        self.expected_status = SnippetStatus.VERIFIED

    @rule()
    def rule_edit_code(self) -> None:
        self.ver += 1
        self._write_src()
        sync_snippet_registry(self.root)
        if self.expected_status == SnippetStatus.VERIFIED:
            self.expected_status = SnippetStatus.OUTDATED

    @rule()
    def rule_resync_without_edit(self) -> None:
        sync_snippet_registry(self.root)

    @invariant()
    def invariant_status_matches_model(self) -> None:
        recs = sync_snippet_registry(self.root)
        assert len(recs) == 1
        assert recs[0].status == self.expected_status


def test_stateful_snippet_lifecycle_machine() -> None:
    """[Stateful] PENDING_REVIEW -> VERIFIED -> OUTDATED -> VERIFIED 수명주기 상태 머신을 검증한다."""
    run_state_machine_as_test(
        _SnippetLifecycleStateMachine,
        settings=settings(max_examples=15, stateful_step_count=8, deadline=None),
    )


def test_snippet_mixed_include_unverified_ts_js_sh_and_duplicate_same_file_symbols(tmp_path: Path) -> None:
    """[조건식·확장자·동일 파일 중복 심볼 회귀] 혼합 상태 include_unverified=True, .ts/.tsx/.js/.sh 스캔 및 동일 파일 중복 심볼 분리를 검증한다."""
    from doctree.content_taxonomy.snippet_registry import SnippetRecord, _select_blog_slug

    proj = tmp_path / "mixed_proj"
    book_dir = proj / "practice" / "book"
    book_dir.mkdir(parents=True)

    # 1) 혼합 상태(VERIFIED + PENDING_REVIEW)에서 include_unverified=True가 미검증 스니펫을 누락하지 않는다
    (book_dir / "mixed.py").write_text(
        "# @snippet verified_fn\ndef verified_fn():\n    return 1\n\n"
        "# @snippet pending_fn\ndef pending_fn():\n    return 2\n",
        encoding="utf-8",
    )
    verify_snippet(proj, "verified_fn", reviewer="qa", verified_at="2026-12-12")
    verified_only = export_snippets_blog_posts(proj, tmp_path / "posts_v", date_prefix="2026-12-12", include_unverified=False)
    assert [p.name for p in verified_only] == ["2026-12-12-verified_fn.md"]
    all_posts = export_snippets_blog_posts(proj, tmp_path / "posts_all", date_prefix="2026-12-12", include_unverified=True)
    assert {p.name for p in all_posts} == {"2026-12-12-verified_fn.md", "2026-12-12-pending_fn.md"}

    # 2) .ts, .tsx, .js, .sh 파일 스니펫 추출 지원
    ts_proj = tmp_path / "ts_proj"
    ts_dir = ts_proj / "practice" / "web"
    ts_dir.mkdir(parents=True)
    (ts_dir / "main.ts").write_text("// @snippet ts_fn\nexport function ts_fn(x: number): number { return x + 1; }\n", encoding="utf-8")
    (ts_dir / "comp.tsx").write_text("// @snippet view_fn\nexport function view_fn() { return null; }\n", encoding="utf-8")
    (ts_dir / "util.js").write_text("// @snippet js_fn\nfunction js_fn() { return 1; }\n", encoding="utf-8")
    (ts_dir / "run.sh").write_text("# @snippet sh_fn\nfunction sh_fn() { echo ok; }\n", encoding="utf-8")
    ts_recs = scan_project_snippets(ts_proj)
    assert {(r.symbol, r.language) for r in ts_recs} == {
        ("ts_fn", "typescript"),
        ("view_fn", "tsx"),
        ("js_fn", "javascript"),
        ("sh_fn", "bash"),
    }

    # 3) 동일 파일 내 중복 심볼(helper L1, L4) 고유 키 분리·검증 보존·블로그 파일명 충돌 0건
    dup_proj = tmp_path / "dup_proj"
    dup_dir = dup_proj / "practice" / "book"
    dup_dir.mkdir(parents=True)
    (dup_dir / "main.py").write_text(
        "# @snippet first helper\ndef helper():\n    return 1\n\n"
        "# @snippet second helper\ndef helper():\n    return 2\n",
        encoding="utf-8",
    )
    recs = sync_snippet_registry(dup_proj)
    assert len(recs) == 2
    assert [r.registry_key for r in recs] == ["practice/book/main.py::helper", "practice/book/main.py::helper#2"]
    verify_snippet(dup_proj, "practice/book/main.py::helper", reviewer="qa", verified_at="2026-12-12")
    resynced = sync_snippet_registry(dup_proj)
    assert [r.status for r in resynced] == [SnippetStatus.VERIFIED, SnippetStatus.PENDING_REVIEW]
    dup_posts = export_snippets_blog_posts(dup_proj, tmp_path / "dup_posts", date_prefix="2026-12-12", include_unverified=True)
    assert len(dup_posts) == 2
    assert len({p.name for p in dup_posts}) == 2

    # 4) _select_blog_slug은 동일 키/줄번호 합성 충돌에서도 절대 중복 슬러그를 반환하지 않는다
    synthetic = SnippetRecord("helper", "d", "a.py", 1, "python", "pass", "0" * 64)
    used: set[str] = set()
    s1 = _select_blog_slug(synthetic, used)
    s2 = _select_blog_slug(synthetic, used)
    s3 = _select_blog_slug(synthetic, used)
    assert len({s1, s2, s3}) == 3


def test_snippet_registry_dynamic_kst_date_and_file_lock_rmw(tmp_path: Path) -> None:
    """[동시성·매직 날짜 제거 회귀] verify_snippet/export_snippets_blog_posts 기본 날짜는 동적 KST 오늘이며 RMW는 file_lock으로 직렬화된다."""
    from datetime import datetime

    from doctree.content_taxonomy import snippet_registry as sr
    from doctree.runtime_env.workspace_settings import KST

    proj = tmp_path / "locked_proj"
    book_dir = proj / "practice" / "book"
    book_dir.mkdir(parents=True)
    (book_dir / "main.py").write_text(
        "# @snippet locked_fn\ndef locked_fn() -> int:\n    return 7\n",
        encoding="utf-8",
    )

    lock_paths: list[Path] = []
    real_lock = sr.file_lock

    def _spy_lock(path: Path):
        lock_paths.append(Path(path))
        return real_lock(path)

    expected_today = datetime.now(KST).strftime("%Y-%m-%d")
    with patch.object(sr, "file_lock", side_effect=_spy_lock):
        synced = sync_snippet_registry(proj)
        assert len(synced) == 1
        verified = verify_snippet(proj, "locked_fn", reviewer="qa")
        assert verified[0].verified_at == expected_today
        assert verified[0].verified_at != "2026-10-30"
        posts = export_snippets_blog_posts(proj, tmp_path / "posts_dynamic")
        assert posts[0].name.startswith(f"{expected_today}-")

    expected_lock = proj / "tips" / ".snippets_registry.json.lock"
    assert len(lock_paths) >= 3
    assert all(p == expected_lock for p in lock_paths)


def test_snippet_triangulation_legacy_bare_key_and_empty_sync_guards(tmp_path: Path) -> None:
    """[Round 4 변이 회귀] 1 VERIFIED·2 PENDING·1 OUTDATED 삼각측량, 레거시 bare 심볼 조회(:220), 빈 프로젝트/삭제 후 동기화(:348)를 검증한다."""
    import hashlib

    # 1) 4개 스니펫 삼각측량 (1 VERIFIED, 2 PENDING_REVIEW, 1 OUTDATED) -> == OUTDATED vs != OUTDATED 변이 킬
    proj = tmp_path / "tri_proj"
    d = proj / "practice" / "ch1"
    d.mkdir(parents=True)
    src = d / "main.py"
    src.write_text(
        "# @snippet s_ver\ndef s_ver():\n    return 1\n\n"
        "# @snippet s_out\ndef s_out():\n    return 2\n\n"
        "# @snippet s_pend_a\ndef s_pend_a():\n    return 3\n\n"
        "# @snippet s_pend_b\ndef s_pend_b():\n    return 4\n",
        encoding="utf-8",
    )
    verify_snippet(proj, "s_ver", reviewer="qa", verified_at="2026-12-12")
    verify_snippet(proj, "s_out", reviewer="qa", verified_at="2026-12-12")
    src.write_text(
        "# @snippet s_ver\ndef s_ver():\n    return 1\n\n"
        "# @snippet s_out\ndef s_out():\n    return 222\n\n"
        "# @snippet s_pend_a\ndef s_pend_a():\n    return 3\n\n"
        "# @snippet s_pend_b\ndef s_pend_b():\n    return 4\n",
        encoding="utf-8",
    )
    recs = sync_snippet_registry(proj)
    report = format_snippets_report(recs)
    assert "총 4개 (VERIFIED 1 · PENDING_REVIEW 2 · OUTDATED 1)" in report
    assert "s_ver" in report and "reviewer=qa (2026-12-12)" in report

    # 2) 레거시 bare 심볼 키 조회(:220): occurrence==1만 매칭되고 동일 파일 occurrence==2에는 상속되지 않는다
    leg_proj = tmp_path / "legacy_proj"
    leg_dir = leg_proj / "practice" / "ch1"
    leg_dir.mkdir(parents=True)
    code1 = "def legacy_fn():\n    return 10"
    (leg_dir / "main.py").write_text(
        f"# @snippet first\n{code1}\n\n# @snippet second\n{code1}\n",
        encoding="utf-8",
    )
    leg_reg = leg_proj / "tips" / "snippets_registry.json"
    leg_reg.parent.mkdir(parents=True)
    leg_reg.write_text(
        json.dumps({
            "schema_version": 1,
            "snippets": {
                "legacy_fn": {
                    "verified_sha256": hashlib.sha256(code1.encode("utf-8")).hexdigest(),
                    "verified_at": "2026-11-01",
                    "reviewer": "legacy_qa",
                }
            },
        }),
        encoding="utf-8",
    )
    leg_recs = scan_project_snippets(leg_proj)
    assert [r.status for r in leg_recs] == [SnippetStatus.VERIFIED, SnippetStatus.PENDING_REVIEW]
    assert leg_recs[0].reviewer == "legacy_qa" and leg_recs[0].verified_at == "2026-11-01"

    # 3) 빈 프로젝트 sync는 레지스트리 파일을 생성하지 않고, 기존 레지스트리가 있으면 모든 스니펫 삭제 시 비워서 저장한다(:348)
    empty_proj = tmp_path / "no_snippets_proj"
    (empty_proj / "practice").mkdir(parents=True)
    assert sync_snippet_registry(empty_proj) == ()
    assert not (empty_proj / "tips" / "snippets_registry.json").exists()

    src.unlink()
    assert sync_snippet_registry(proj) == ()
    assert json.loads((proj / "tips" / "snippets_registry.json").read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "snippets": {},
    }


def test_r5_snippet_date_prefix_traversal_and_tips_symlink_escape(tmp_path: Path) -> None:
    """[Round 5 보안 회귀] date_prefix 경로 탈출·절대경로 주입 및 tips/ 심링크 외부 쓰기를 차단한다."""
    proj = tmp_path / "sproj"
    kata = proj / "practice" / "ch1"
    kata.mkdir(parents=True)
    (kata / "main.py").write_text("# @snippet myfunc\ndef myfunc() -> int:\n    return 1\n", encoding="utf-8")
    verify_snippet(proj, "myfunc", reviewer="qa", verified_at="2026-12-12")

    posts_dir = tmp_path / "posts_out"
    for bad_prefix in ("../../../escaped_rel", str(tmp_path / "abs_pwned"), "2026-12-12/sub", "2026-12-12\\sub"):
        with pytest.raises(ClassificationError, match="블로그 날짜 접두사"):
            export_snippets_blog_posts(proj, posts_dir, date_prefix=bad_prefix)
    assert not (tmp_path / "escaped_rel-myfunc.md").exists()
    assert not (tmp_path / "abs_pwned-myfunc.md").exists()

    # 커스텀 out_path / posts_dir / post_path 심링크 차단
    outside_tips = tmp_path / "outside_tips"
    outside_tips.mkdir()
    sym_out = tmp_path / "sym_snippets.md"
    sym_out.symlink_to(outside_tips / "escaped.md")
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        export_snippets_markdown(proj, out_path=sym_out)

    sym_posts = tmp_path / "sym_posts"
    sym_posts.symlink_to(outside_tips)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        export_snippets_blog_posts(proj, posts_dir=sym_posts, date_prefix="2026-12-12")

    posts_dir.mkdir()
    (posts_dir / "2026-12-12-myfunc.md").symlink_to(outside_tips / "escaped_post.md")
    with pytest.raises(ClassificationError, match="심볼릭 링크 포스트"):
        export_snippets_blog_posts(proj, posts_dir=posts_dir, date_prefix="2026-12-12")

    # tips/ 자체가 심링크인 프로젝트는 sync/export/scan 모두 차단
    sym_proj = tmp_path / "sym_tips_proj"
    (sym_proj / "practice" / "ch1").mkdir(parents=True)
    (sym_proj / "practice" / "ch1" / "main.py").write_text("# @snippet fn1\ndef fn1(): pass\n", encoding="utf-8")
    (sym_proj / "tips").symlink_to(outside_tips)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        sync_snippet_registry(sym_proj)
    with pytest.raises(ClassificationError, match="심볼릭 링크"):
        export_snippets_markdown(sym_proj)
    assert not (outside_tips / "snippets_registry.json").exists()
    assert not (outside_tips / "snippets.md").exists()




