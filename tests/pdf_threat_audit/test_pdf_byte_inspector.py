# ---
# title: test_pdf_byte_inspector
# description: PDF 바이트 검사기(위험 태그·무결성)의 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] ISO 32000-1 #XX 16진 우회, % 주석 우회, /ObjStm·/FlateDecode 은닉, 압축 폭탄, 청크 경계 차분 및 AST 변이 내성을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4, Papadakis et al. (2019)(DOI:10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4:2021, ISO 32000-1(https://pdfa.org/resource/iso-32000-pdf/), CWE-409/CWE-693.
# [동작] 경계값·Metamorphic(MR-1)·Differential(DT-1)·Hypothesis PBT·렉서/스트림 보안 가드 회귀 테스트를 실행한다.
# [확인] pytest tests/pdf_threat_audit/test_pdf_byte_inspector.py 통과.
# [한계] 암호화(Encrypted) PDF 또는 비-Flate 필터(LZW/JBIG2) 압축 스트림은 정적 바이트 검사 범위 밖이다.
"""로컬 PDF 바이트 정적 무결성 및 위험 태그 검사기(doctree.pdf_threat_audit.pdf_byte_inspector) 단위 테스트."""
import dataclasses
import hashlib
from pathlib import Path

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from doctree.pdf_threat_audit.pdf_byte_inspector import (
    DANGEROUS_PDF_TAGS,
    LocalPdfAudit,
    compute_sha256,
    discover_local_pdfs,
    inspect_pdf_bytes,
)
from doctree.pdf_threat_audit.threat_intel_client import VerdictStatus, VtVerdict


def _make_pdf(path: Path, body: bytes = b"1 0 obj << /Type /Catalog >> endobj\n", valid: bool = True) -> str:
    content = (b"%PDF-1.7\n" + body + b"\n%%EOF\n") if valid else b"NOT A PDF"
    path.write_bytes(content)
    return hashlib.sha256(content).hexdigest()


def test_compute_sha256_and_clean_pdf_inspection(tmp_path):
    pdf = tmp_path / "clean.pdf"
    expected_sha = _make_pdf(pdf)

    # 작은 chunk_size로 여러 번 나눠 읽어도 동일한 SHA-256 해시를 반환해야 한다
    assert compute_sha256(pdf, chunk_size=7) == expected_sha
    header_ok, eof_ok, tags = inspect_pdf_bytes(pdf)
    assert (header_ok, eof_ok, tags) == (True, True, ())


def test_inspect_pdf_size_boundaries_and_partial_corruption(tmp_path):
    # 존재하지 않는 경로 및 디렉터리 경로는 예외 없이 즉시 (False, False, ()) 반환
    assert inspect_pdf_bytes(tmp_path / "missing.pdf") == (False, False, ())
    assert inspect_pdf_bytes(tmp_path) == (False, False, ())

    # 경계값: 0바이트 및 7바이트(< 8) 파일은 즉시 (False, False, ()) 반환
    empty_pdf = tmp_path / "empty.pdf"
    empty_pdf.write_bytes(b"")
    assert inspect_pdf_bytes(empty_pdf) == (False, False, ())

    seven_bytes = tmp_path / "seven.pdf"
    seven_bytes.write_bytes(b"%PDF-1.")
    assert inspect_pdf_bytes(seven_bytes) == (False, False, ())

    # 경계값: 7바이트 위험 태그 페이로드는 _MIN_PDF_BYTE_SIZE(8) 미만으로 스킵되고, 8바이트는 스캔된다 (8->7 변이 킬)
    seven_tagged = tmp_path / "seven_tagged.pdf"
    seven_tagged.write_bytes(b"/S /JS ")
    assert inspect_pdf_bytes(seven_tagged) == (False, False, ())

    eight_tagged = tmp_path / "eight_tagged.pdf"
    eight_tagged.write_bytes(b"/S /JS  ")
    assert inspect_pdf_bytes(eight_tagged) == (False, False, ("/JS",))

    # 경계값: 정확히 8바이트(== 8) 파일은 헤더 검사를 수행한다 (< 8 vs <= 8 뮤테이션 검증)
    eight_bytes = tmp_path / "eight.pdf"
    eight_bytes.write_bytes(b"%PDF-1.7")
    assert inspect_pdf_bytes(eight_bytes) == (True, False, ())

    # 헤더만 있고 %%EOF가 없는 손상 파일
    no_eof = tmp_path / "no_eof.pdf"
    no_eof.write_bytes(b"%PDF-1.7\n1 0 obj <<>> endobj\n")
    assert inspect_pdf_bytes(no_eof) == (True, False, ())

    # %%EOF만 있고 %PDF- 헤더가 없는 손상 파일
    no_header = tmp_path / "no_header.pdf"
    no_header.write_bytes(b"CORRUPT_HEADER\n1 0 obj <<>> endobj\n%%EOF\n")
    assert inspect_pdf_bytes(no_header) == (False, True, ())


def test_inspect_pdf_detects_all_dangerous_tags_and_rejects_lookalikes(tmp_path):
    mal_pdf = tmp_path / "exploit.pdf"
    _make_pdf(
        mal_pdf,
        body=(
            b"1 0 obj << /OpenAction << /S /JavaScript /S /JS (app.launchURL) >> "
            b"/Launch (cmd.exe) /EmbeddedFiles <<>> /RichMedia <<>> /XFA [] >> endobj"
        ),
    )

    header_ok, eof_ok, tags = inspect_pdf_bytes(mal_pdf)
    assert header_ok is True
    assert eof_ok is True
    assert tags == ("/JavaScript", "/JS", "/Launch", "/EmbeddedFiles", "/RichMedia", "/XFA")

    # 접두사만 같고 뒤에 영숫자/밑줄이 이어지는 정상 식별자나 압축 이미지 스트림 내 우연 바이트('/JS', '/XFA\xed')는 오탐하지 않는다
    benign_pdf = tmp_path / "benign_lookalikes.pdf"
    _make_pdf(
        benign_pdf,
        body=(
            b"stream\n\x89\x50/JS\x00\xff\xc9/XFA\xed\xc4\xab/XFA'\xae\nendstream\n"
            b"<< /JavaScriptEngine 1 /S /JScript /LaunchPad 2 /EmbeddedFilesList 3 /RichMediaPlayer 4 /XFA_Form 5 >>"
        ),
    )
    assert inspect_pdf_bytes(benign_pdf) == (True, True, ())


def test_inspect_pdf_detects_tag_split_across_1mb_chunk_boundary(tmp_path):
    """1MB(1048576B) 청크 경계에 걸쳐 쪼개진 위험 태그('/Java' + 'Script')도 슬라이딩 윈도우로 탐지한다."""
    chunk_boundary_pdf = tmp_path / "split_boundary.pdf"
    prefix = b"%PDF-1.7\n/Launch "
    # 첫 번째 1MB 청크의 끝부분에 b"/Java"가 위치하고 두 번째 청크 시작에 b"Script\n"이 오도록 패딩
    pad_len = (1024 * 1024) - len(prefix) - len(b"/Java")
    payload = prefix + (b"A" * pad_len) + b"/JavaScript\n/Launch\n%%EOF\n"
    chunk_boundary_pdf.write_bytes(payload)

    header_ok, eof_ok, tags = inspect_pdf_bytes(chunk_boundary_pdf)
    assert header_ok is True
    assert eof_ok is True
    assert tags == ("/JavaScript", "/Launch")


@pytest.mark.parametrize(
    "header,eof,tags,verdict,expected_safe",
    [
        (True, True, (), None, True),
        (False, True, (), None, False),
        (True, False, (), None, False),
        (True, True, ("/Launch",), None, False),
        (True, True, (), VtVerdict(sha256="a", status=VerdictStatus.CLEAN), True),
        (True, True, (), VtVerdict(sha256="a", status=VerdictStatus.NOT_FOUND), True),
        (True, True, (), VtVerdict(sha256="a", status=VerdictStatus.MALICIOUS, malicious=1), False),
        (True, True, (), VtVerdict(sha256="a", status=VerdictStatus.SUSPICIOUS, suspicious=1), False),
    ],
)
def test_local_pdf_audit_is_safe_truth_table_and_immutability(header, eof, tags, verdict, expected_safe):
    audit = LocalPdfAudit(
        path="/tmp/test.pdf",
        sha256="a" * 64,
        valid_pdf_header=header,
        valid_pdf_eof=eof,
        dangerous_tags=tags,
        vt_verdict=verdict,
    )
    assert audit.is_safe is expected_safe
    with pytest.raises(dataclasses.FrozenInstanceError):
        audit.path = "/tmp/mutated.pdf"  # type: ignore[misc]


def test_discover_local_pdfs_deduplicates_and_skips_missing_or_non_pdf(tmp_path):
    sub = tmp_path / "contents"
    sub.mkdir()
    pdf1 = sub / "a_sample.pdf"
    pdf2 = sub / "b_upper.PDF"
    txt = sub / "ignore.txt"
    nested_dir = sub / "nested.pdf"  # 디렉터리 이름이 .pdf여도 파일이 아니면 제외
    nested_dir.mkdir()

    _make_pdf(pdf1)
    _make_pdf(pdf2)
    txt.write_text("not a pdf", encoding="utf-8")

    missing_root = tmp_path / "non_existent_root"
    # 동일 파일 직접 경로 중복 전달 + 상위 폴더 전달 시에도 중복 없이 정렬된 목록 반환
    found = discover_local_pdfs([missing_root, pdf1, pdf1, txt, sub])
    assert found == [pdf1, pdf2]


@settings(max_examples=80, deadline=None)
@given(
    delim=st.sampled_from([b" ", b"\n", b"\r", b"\t", b"/", b"(", b"<", b"[", b">"]),
    ident_suffix=st.from_regex(r"\A[A-Za-z0-9_]{1,12}\Z", fullmatch=True),
    valid_header=st.booleans(),
    valid_eof=st.booleans(),
    tags=st.lists(
        st.sampled_from([label for _, label in DANGEROUS_PDF_TAGS]),
        max_size=3,
        unique=True,
    ).map(tuple),
    vt_verdict=st.builds(
        VtVerdict,
        sha256=st.just("a" * 64),
        status=st.sampled_from(list(VerdictStatus)),
        malicious=st.integers(min_value=0, max_value=3),
        suspicious=st.integers(min_value=0, max_value=3),
    ),
)
@example(
    delim=b"(",
    ident_suffix="Engine_1",
    valid_header=True,
    valid_eof=True,
    tags=(),
    vt_verdict=VtVerdict(sha256="a" * 64, status=VerdictStatus.CLEAN, malicious=1, suspicious=0),
)
def test_property_fuzz_local_pdf_audit_and_tag_regex_invariants(
    delim: bytes,
    ident_suffix: str,
    valid_header: bool,
    valid_eof: bool,
    tags: tuple[str, ...],
    vt_verdict: VtVerdict,
) -> None:
    """DANGEROUS_PDF_TAGS 정규식의 구분자 탐지·식별자 접미어 오탐 배제 및 LocalPdfAudit.is_safe 불변식을 검증한다."""
    suffix_bytes = ident_suffix.encode("ascii")
    for pattern, label in DANGEROUS_PDF_TAGS:
        raw_variants = (b"/S /JS", b"/S/JS") if label == "/JS" else (label.encode("ascii"),)
        for raw_tag in raw_variants:
            assert pattern.search(b"<< " + raw_tag + delim + b">>") is not None
            assert pattern.search(b"<< " + raw_tag + suffix_bytes + b" >>") is None

    audit = LocalPdfAudit(
        path="/tmp/fuzz.pdf",
        sha256="a" * 64,
        valid_pdf_header=valid_header,
        valid_pdf_eof=valid_eof,
        dangerous_tags=tags,
        vt_verdict=vt_verdict,
    )
    expected_vt_safe = (
        vt_verdict.status not in (VerdictStatus.MALICIOUS, VerdictStatus.SUSPICIOUS, VerdictStatus.ERROR)
        and vt_verdict.malicious == 0
        and vt_verdict.suspicious == 0
    )
    assert audit.is_safe is (valid_header and valid_eof and not tags and expected_vt_safe)


def test_pdf_header_and_tail_window_exact_boundaries(tmp_path: Path) -> None:
    """1024바이트 헤더 창·65536바이트 꼬리 창 경계값(Off-by-One) 및 주석 패딩 메타모픽 불변성을 검증한다."""
    # 1) %PDF- 헤더가 정확히 1024바이트 창 내부 끝(offset 1019..1024)에 걸친 경우 -> True
    header_in = tmp_path / "header_in.pdf"
    header_in.write_bytes(b"X" * 1019 + b"%PDF-1.7\n%%EOF\n")
    assert inspect_pdf_bytes(header_in)[:2] == (True, True)

    # 2) %PDF- 헤더가 1020바이트 오프셋에서 시작해 1024바이트 창에서 1바이트 잘린 경우 -> False
    header_out = tmp_path / "header_out.pdf"
    header_out.write_bytes(b"X" * 1020 + b"%PDF-1.7\n%%EOF\n")
    assert inspect_pdf_bytes(header_out)[:2] == (False, True)

    # 3) %%EOF가 마지막 65536바이트 창 내부 시작점에 위치한 경우 -> True
    tail_in = tmp_path / "tail_in.pdf"
    tail_in.write_bytes(b"%PDF-1.7\n" + b"%%EOF" + b"A" * (65536 - 5))
    assert inspect_pdf_bytes(tail_in)[:2] == (True, True)

    # 4) %%EOF가 마지막 65536바이트 창 밖으로 1바이트 밀려난 경우 -> False
    tail_out = tmp_path / "tail_out.pdf"
    tail_out.write_bytes(b"%PDF-1.7\n" + b"%%EOF" + b"A" * (65536 - 4))
    assert inspect_pdf_bytes(tail_out)[:2] == (True, False)

    # 5) 메타모픽 관계: 무해한 PDF 주석(% comment) 패딩 시 판정 불변, 위험 태그(/S /JS) 삽입 시에만 unsafe 전이
    base_pdf = tmp_path / "base.pdf"
    padded_pdf = tmp_path / "padded.pdf"
    tagged_pdf = tmp_path / "tagged.pdf"
    _make_pdf(base_pdf, body=b"1 0 obj << /Type /Page >> endobj")
    _make_pdf(padded_pdf, body=b"% benign comment\n1 0 obj << /Type /Page >> endobj\n% footer comment")
    _make_pdf(tagged_pdf, body=b"% benign comment\n1 0 obj << /S /JS (alert) >> endobj")
    assert inspect_pdf_bytes(base_pdf) == inspect_pdf_bytes(padded_pdf) == (True, True, ())
    assert inspect_pdf_bytes(tagged_pdf) == (True, True, ("/JS",))


def test_pdf_hex_escape_comment_bypass_objstm_flate_and_zip_bomb(tmp_path: Path) -> None:
    """[Adversarial + Metamorphic MR-1] ISO 32000-1 #XX 16진 우회, % 주석 우회, /ObjStm·/FlateDecode 은닉 및 압축 폭탄 상한을 검증한다."""
    import zlib

    # 1) #XX 16진 이스케이프 우회 5종 탐지
    obfuscated_cases = [
        (b"<< /J#61vaScript (alert) >>", ("/JavaScript",)),
        (b"<< /L#61unch << /F (cmd.exe) >> >>", ("/Launch",)),
        (b"<< /S /J#53 (x) >>", ("/JS",)),
        (b"<< /#58FA 1 0 R >>", ("/XFA",)),
        (b"<< /Embedded#46iles 2 0 R >>", ("/EmbeddedFiles",)),
    ]
    for idx, (payload, expected_tags) in enumerate(obfuscated_cases):
        pdf = tmp_path / f"hex_{idx}.pdf"
        _make_pdf(pdf, body=payload)
        assert inspect_pdf_bytes(pdf) == (True, True, expected_tags)

    # 2) % 주석 삽입으로 /S와 /JS 분리 우회 차단
    comment_bypass = tmp_path / "comment_bypass.pdf"
    _make_pdf(comment_bypass, body=b"<< /S % sneaky comment\n /JS (evil) >>")
    assert inspect_pdf_bytes(comment_bypass) == (True, True, ("/JS",))

    # 3) /ObjStm 전용, /FlateDecode 전용, 비압축(둘 다 없음) 스트림 분기 각각 검증 (Mutation L105 kill)
    compressed = zlib.compress(b"1 0 obj << /JavaScript (hidden) /Launch (sh) >> endobj")
    objstm_only_pdf = tmp_path / "objstm_only.pdf"
    _make_pdf(
        objstm_only_pdf,
        body=b"1 0 obj << /Type /ObjStm >>\nstream\n" + compressed + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(objstm_only_pdf) == (True, True, ("/JavaScript", "/Launch"))

    flate_only_pdf = tmp_path / "flate_only.pdf"
    _make_pdf(
        flate_only_pdf,
        body=b"1 0 obj << /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(flate_only_pdf) == (True, True, ("/JavaScript", "/Launch"))

    raw_unfiltered_pdf = tmp_path / "unfiltered_stream.pdf"
    _make_pdf(
        raw_unfiltered_pdf,
        body=b"1 0 obj << /Length 99 >>\nstream\n" + compressed + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(raw_unfiltered_pdf) == (True, True, ())

    # 4) 압축 폭탄 + 스트림 예산 소진(remaining_budget == 0) 경계 및 전체 파일 크기 경계(<= vs <) 검증
    from unittest import mock

    from doctree.pdf_threat_audit import pdf_byte_inspector as inspector

    bomb_stream = zlib.compress(b"\x00" * (20 * 1024 * 1024))
    bomb_pdf = tmp_path / "zipbomb.pdf"
    _make_pdf(
        bomb_pdf,
        body=b"1 0 obj << /Filter /FlateDecode >>\nstream\n" + bomb_stream + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(bomb_pdf) == (True, True, ())

    # 정확히 예산(remaining_budget == 0)에 도달한 뒤 2번째 스트림의 /JavaScript는 스캔 중단되어야 함 (Mutation L101 kill)
    first_plain = b"A" * 32
    s1 = zlib.compress(first_plain)
    s2 = zlib.compress(b"<< /JavaScript (after_budget) >>")
    two_streams_pdf = tmp_path / "two_streams.pdf"
    _make_pdf(
        two_streams_pdf,
        body=(
            b"1 0 obj << /Filter /FlateDecode >>\nstream\n" + s1 + b"\nendstream\nendobj\n"
            b"2 0 obj << /Filter /FlateDecode >>\nstream\n" + s2 + b"\nendstream\nendobj"
        ),
    )
    with mock.patch.object(inspector, "_MAX_TOTAL_DECODE_BYTES", len(first_plain)):
        assert inspect_pdf_bytes(two_streams_pdf) == (True, True, ())

    # 전체 파일 스트림 스캔 상한 정확 경계(file_size == limit -> 스캔, file_size == limit + 1 -> 스킵) (Mutation L132 kill)
    exact_size = flate_only_pdf.stat().st_size
    with mock.patch.object(inspector, "_MAX_WHOLE_FILE_STREAM_SCAN_BYTES", exact_size):
        assert inspect_pdf_bytes(flate_only_pdf) == (True, True, ("/JavaScript", "/Launch"))
    with mock.patch.object(inspector, "_MAX_WHOLE_FILE_STREAM_SCAN_BYTES", exact_size - 1):
        assert inspect_pdf_bytes(flate_only_pdf) == (True, True, ())


def test_differential_dt1_streaming_chunk_sizes_match_inmemory_oracle(tmp_path: Path) -> None:
    """[Differential DT-1 + Metamorphic MR-1] 다양한 청크 크기(13B..1MiB) 스트리밍 스캔 결과가 순수 인메모리 참조 오라클과 100% 일치한다."""
    from unittest import mock

    from doctree.pdf_threat_audit import pdf_byte_inspector as inspector

    body = (
        b"0" * 50
        + b"<< /S   % inline\n /J#53 (1) /L#61unch (2) /Rich#4dedia 3 0 R >>"
        + b"1" * 70
    )
    sample_pdf = tmp_path / "diff_sample.pdf"
    _make_pdf(sample_pdf, body=body)

    # 순수 인메모리 참조 오라클 (독립 #XX 디코딩 + % 주석 제거 구현)
    import re

    raw = sample_pdf.read_bytes()
    uncommented = re.sub(rb"%[^\r\n]*", b" ", raw)
    normalized = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), uncommented)
    oracle_tags = tuple(label for pattern, label in DANGEROUS_PDF_TAGS if pattern.search(normalized))
    assert oracle_tags == ("/JS", "/Launch", "/RichMedia")

    # 청크 경계를 의도적으로 극단적으로 줄여도 경계 겹침 덕분에 오라클과 100% 일치
    for chunk_size in (13, 64, 4096, 1024 * 1024):
        with mock.patch.object(inspector, "_TAG_SCAN_CHUNK_BYTES", chunk_size):
            header_ok, eof_ok, tags = inspect_pdf_bytes(sample_pdf)
            assert (header_ok, eof_ok, tags) == (True, True, oracle_tags)


def test_pdf_regression_hex25_literal_percent_nul_whitespace_and_lexer_branches(tmp_path: Path) -> None:
    """[CWE-693 회귀] #25 이름 이스케이프, 리터럴/16진 문자열 내 '%', NUL 공백 및 주석 렉서 전 분기를 검증한다."""
    cases = [
        ("bypass_hex25.pdf", b"<< /Dummy /X#25 /JavaScript (alert(1)) /Launch (calc) >>", ("/JavaScript", "/Launch")),
        ("bypass_str_pct.pdf", b"<< /Title (100% safe) /S /JS (alert(1)) /JavaScript (x) >>", ("/JavaScript", "/JS")),
        ("bypass_nul_ws.pdf", b"<< /S\x00/JS (alert(1)) >>", ("/JS",)),
        ("zero_ws_js.pdf", b"<< /S/JS (alert(1)) >>", ("/JS",)),
        (
            "nested_escaped_str.pdf",
            b"<< /Title (a (inner \\) x) 100% outer) /JavaScript (evil) /S %comment\n /JS (x) >>",
            ("/JavaScript", "/JS"),
        ),
        ("empty_literal_str.pdf", b"<< /Title () /S %comment\n /JS (x) >>", ("/JS",)),
        ("immediate_nested_str.pdf", b"<< /Title ((inner) 100% outer) /JavaScript (evil) >>", ("/JavaScript",)),
        ("hex_str_pct.pdf", b"<< /ID <41%42> /JavaScript (x) >>", ("/JavaScript",)),
        ("non_hex_angle.pdf", b"<< /A < /S %comment\r /JS (x) > >>", ("/JS",)),
        ("stream_stray_paren.pdf", b"stream\n(unclosed\nendstream\n<< /S %comment\n /JS (x) >>", ("/JS",)),
        ("unclosed_stream_kw.pdf", b"stream\n<< /S %comment\n /JS (x) >>", ("/JS",)),
    ]
    for filename, body, expected in cases:
        pdf = tmp_path / filename
        _make_pdf(pdf, body=body)
        assert inspect_pdf_bytes(pdf) == (True, True, expected), filename

    # EOF까지 개행 없는 주석 및 미닫힘 리터럴 문자열 경계 분기
    eof_comment = tmp_path / "eof_comment.pdf"
    eof_comment.write_bytes(b"%PDF-1.7\n<< /JavaScript (x) >> % trailing")
    assert inspect_pdf_bytes(eof_comment) == (True, False, ("/JavaScript",))

    unclosed_str = tmp_path / "unclosed_str.pdf"
    unclosed_str.write_bytes(b"%PDF-1.7\n<< /Title (unclosed % still string >>\n%%EOF\n")
    assert inspect_pdf_bytes(unclosed_str) == (True, True, ())

    # 문자열 내부에만 '%'가 있고 %PDF-/%%EOF 주석이 전혀 없는 입력 (_strip_pdf_comments 'if not chunks' 분기 커버)
    pct_only_str = tmp_path / "pct_only_str.pdf"
    pct_only_str.write_bytes(b"12345678<< /Title (100% only) /JavaScript (evil) >>")
    assert inspect_pdf_bytes(pct_only_str) == (False, False, ("/JavaScript",))


def test_pdf_stream_header_obfuscation_corrupt_flate_budget_one_and_default_limits(tmp_path: Path) -> None:
    """[변이·보안 가드 회귀] #XX 난독화 스트림 헤더, 손상 FlateDecode, 예산==1 경계 및 기본 상한 상수를 검증한다."""
    import zlib
    from unittest import mock

    from doctree.pdf_threat_audit import pdf_byte_inspector as inspector

    # 1) 기본 바이트 상한 상수 계약 검증
    assert inspector._MIN_PDF_BYTE_SIZE == 8  # noqa: SLF001
    assert inspector._TAG_SCAN_CHUNK_BYTES == 1024 * 1024  # noqa: SLF001
    assert inspector._TAG_BOUNDARY_OVERLAP_BYTES == 4096  # noqa: SLF001
    assert inspector._STREAM_HEADER_LOOKBACK_BYTES == 512  # noqa: SLF001
    assert inspector._MAX_STREAM_DECODE_BYTES == 8 * 1024 * 1024  # noqa: SLF001
    assert inspector._MAX_TOTAL_DECODE_BYTES == 16 * 1024 * 1024  # noqa: SLF001
    assert inspector._MAX_WHOLE_FILE_STREAM_SCAN_BYTES == 64 * 1024 * 1024  # noqa: SLF001

    # 2) GD-01: #XX 16진 난독화 /Fl#61teDecode 및 /Obj#53tm 스트림 헤더 탐지
    compressed_js = zlib.compress(b"1 0 obj << /JavaScript (hidden) >> endobj")
    compressed_launch = zlib.compress(b"1 0 obj << /Launch (sh) >> endobj")
    obf_flate = tmp_path / "obf_flate.pdf"
    _make_pdf(obf_flate, body=b"<< /Filter /Fl#61teDecode >>\nstream\n" + compressed_js + b"\nendstream")
    assert inspect_pdf_bytes(obf_flate) == (True, True, ("/JavaScript",))

    obf_objstm = tmp_path / "obf_objstm.pdf"
    _make_pdf(obf_objstm, body=b"<< /Type /Obj#53tm >>\nstream\n" + compressed_launch + b"\nendstream")
    assert inspect_pdf_bytes(obf_objstm) == (True, True, ("/Launch",))

    # 오프셋 0에서 시작하는 /FlateDecode 헤더 (dictionary_start = max(0, ...) 하한 0 경계)
    zero_offset_stream = tmp_path / "zero_offset_stream.pdf"
    zero_offset_stream.write_bytes(b"/FlateDecode\nstream\n" + compressed_js + b"\nendstream")
    assert inspect_pdf_bytes(zero_offset_stream) == (False, False, ("/JavaScript",))

    # 3) GD-02: 손상된 비-zlib /FlateDecode 스트림이 예외 없이 안전 무시되고 후속 정상 스트림은 탐지된다
    assert inspector._try_decompress_flate_stream(b"not-valid-zlib-bytes", 1024) == b""  # noqa: SLF001
    corrupt_then_valid = tmp_path / "corrupt_flate.pdf"
    _make_pdf(
        corrupt_then_valid,
        body=(
            b"<< /Filter /FlateDecode >>\nstream\nCORRUPT_ZLIB_BYTES\nendstream\n"
            b"<< /Filter /FlateDecode >>\nstream\n" + compressed_js + b"\nendstream"
        ),
    )
    assert inspect_pdf_bytes(corrupt_then_valid) == (True, True, ("/JavaScript",))

    # 4) remaining_budget == 1 경계(<= 0 vs <= 1): 잔여 예산이 1바이트일 때 2번째 스트림 해제를 시도한다
    first_plain = b"A" * 32
    s1 = zlib.compress(first_plain)
    s2 = zlib.compress(b"BBBB")
    budget_one_pdf = tmp_path / "budget_one.pdf"
    _make_pdf(
        budget_one_pdf,
        body=(
            b"<< /Filter /FlateDecode >>\nstream\n" + s1 + b"\nendstream\n"
            b"<< /Filter /FlateDecode >>\nstream\n" + s2 + b"\nendstream"
        ),
    )
    with (
        mock.patch.object(inspector, "_MAX_TOTAL_DECODE_BYTES", len(first_plain) + 1),
        mock.patch.object(
            inspector,
            "_try_decompress_flate_stream",
            wraps=inspector._try_decompress_flate_stream,  # noqa: SLF001
        ) as spy_decomp,
    ):
        assert inspect_pdf_bytes(budget_one_pdf) == (True, True, ())
    assert spy_decomp.call_count == 2
    assert spy_decomp.call_args_list[1].args[1] == 1

    # 모든 위험 태그가 이미 수집된 상태에서 _scan_normalized_buffer 조기 반환(:135)
    all_tags = {label for _, label in inspector.DANGEROUS_PDF_TAGS}
    inspector._scan_normalized_buffer(b"/JavaScript", all_tags)  # noqa: SLF001
    assert len(all_tags) == len(inspector.DANGEROUS_PDF_TAGS)


def test_pdf_round5_upstream_desync_long_dict_ascii_filters_and_linear_redos(tmp_path: Path) -> None:
    """[Round 5 CWE-693/1333/400 회귀] /upstream\\n 탈동기화, >512B 스트림 사전, ASCIIHex/ASCII85/체인 필터, 50KB ReDoS(<0.1s)를 검증한다."""
    import base64
    import time
    import zlib

    from doctree.pdf_threat_audit import pdf_byte_inspector as inspector

    # 7A) /upstream\n 이름 토큰 뒤 압축 스트림 탈동기화 우회 차단
    compressed = zlib.compress(b"1 0 obj << /JavaScript (pwn) /S /JS (1) /Launch (sh) >> endobj")
    desync_stream_pdf = tmp_path / "upstream_stream.pdf"
    _make_pdf(
        desync_stream_pdf,
        body=b"<< /Name /upstream\n >>\n1 0 obj << /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(desync_stream_pdf) == (True, True, ("/JavaScript", "/JS", "/Launch"))

    # 7B) /upstream\n 뒤 주석 우회 차단
    desync_comment_pdf = tmp_path / "upstream_comment.pdf"
    _make_pdf(
        desync_comment_pdf,
        body=b"/upstream\n<< /S %hidden\n /JS (app.alert(1)) >>\nendstream\n",
    )
    assert inspect_pdf_bytes(desync_comment_pdf) == (True, True, ("/JS",))

    # 7C) 512B 초과 스트림 사전(520B /Info 패딩) 우회 차단
    long_dict_pdf = tmp_path / "long_dict.pdf"
    _make_pdf(
        long_dict_pdf,
        body=(
            b"1 0 obj << /Filter /FlateDecode /Info ("
            + (b"A" * 600)
            + b") % nested << >> comment\n /Nested << /K 1 >> >>\nstream\r\n"
            + compressed
            + b"\r\nendstream\nendobj"
        ),
    )
    assert inspect_pdf_bytes(long_dict_pdf) == (True, True, ("/JavaScript", "/JS", "/Launch"))

    # 7D) /ASCIIHexDecode, /ASCII85Decode 및 체인 필터 배열([/ASCIIHexDecode /FlateDecode]) 탐지
    hex_payload = b"<< /JavaScript (hex) /Launch (x) >>".hex().encode("ascii") + b">"
    asciihex_pdf = tmp_path / "asciihex.pdf"
    _make_pdf(
        asciihex_pdf,
        body=b"1 0 obj << /Type /ObjStm /Filter /ASCIIHexDecode >>\nstream\n" + hex_payload + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(asciihex_pdf) == (True, True, ("/JavaScript", "/Launch"))

    a85_payload = base64.a85encode(b"<< /RichMedia 1 /XFA 2 >>", adobe=True)
    ascii85_pdf = tmp_path / "ascii85.pdf"
    _make_pdf(
        ascii85_pdf,
        body=b"1 0 obj << /Filter /ASCII85Decode >>\nstream\n" + a85_payload + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(ascii85_pdf) == (True, True, ("/RichMedia", "/XFA"))

    chained_payload = zlib.compress(b"<< /EmbeddedFiles 1 >>").hex().encode("ascii")
    chained_pdf = tmp_path / "chained.pdf"
    _make_pdf(
        chained_pdf,
        body=b"1 0 obj << /Filter [/ASCIIHexDecode /FlateDecode] >>\nstream\n" + chained_payload + b"\nendstream\nendobj",
    )
    assert inspect_pdf_bytes(chained_pdf) == (True, True, ("/EmbeddedFiles",))

    # 지원 외 필터·잘못된 ASCIIHex/ASCII85·홀수 16진·비종결 주석/여분 >> 경계 분기
    assert inspector._try_decode_ascii_hex_stream(b"414", 64) == b"A@"  # noqa: SLF001
    assert inspector._try_decode_ascii_hex_stream(b"ZZZZ", 64) == b""  # noqa: SLF001
    assert inspector._try_decode_ascii85_stream(b"9jqo^", 64) == b"Man "  # noqa: SLF001
    assert inspector._try_decode_ascii85_stream(b"~~~bad~~~", 64) == b""  # noqa: SLF001
    assert inspector._apply_stream_filter(b"abc", b"/LZWDecode", 64) == b""  # noqa: SLF001
    assert inspector._trim_stream_eol(b"raw") == b"raw"  # noqa: SLF001

    stray_dict_pdf = tmp_path / "stray_dict.pdf"
    _make_pdf(
        stray_dict_pdf,
        body=b">> %comment\n<< /Filter /LZWDecode >>\nstream\nraw\nendstream\n/upstream\nstream\n%eof",
    )
    assert inspect_pdf_bytes(stray_dict_pdf) == (True, True, ())
    assert list(inspector._iter_pdf_streams(b"endstream\nstream\n%tail_without_eol")) == []  # noqa: SLF001

    # 7E) 50KB 반복 stream\n 입력에 대해 O(N) 선형 시간(<0.1s)으로 완료한다
    redos_pdf = tmp_path / "redos_50kb.pdf"
    redos_pdf.write_bytes(b"%PDF-1.7\n" + (b"stream\n" * 7500) + b"%c\n%%EOF\n")
    started = time.monotonic()
    assert inspect_pdf_bytes(redos_pdf) == (True, True, ())
    elapsed = time.monotonic() - started
    assert elapsed < 0.1, f"ReDoS regression: took {elapsed:.3f}s on 50KB input"


def test_pdf_r5b_stream_boundaries_eol_zero_gap_and_empty_fallbacks() -> None:
    """[Round 5b 변이 회귀] CRLF 트림·offset 0 경계·빈 반환 타입·무공백 >>stream/endstream<< 경계를 검증한다."""
    from doctree.pdf_threat_audit import pdf_byte_inspector as inspector

    assert inspector._trim_stream_eol(b"abc\r\n") == b"abc"  # noqa: SLF001
    assert inspector._extract_stream_filters(b"<< /Type /Page >>") == ()  # noqa: SLF001
    assert inspector._decode_stream_with_header(b"<< /Filter /LZWDecode >>", b"bad", 64) == b""  # noqa: SLF001
    assert inspector._decode_stream_with_header(b"<< /Type /Page >>", b"raw", 64) == b""  # noqa: SLF001
    assert inspector._is_stream_keyword_boundary(b"stream\n", 0) is True  # noqa: SLF001
    assert inspector._is_stream_keyword_boundary(b"xstream\n", 1) is False  # noqa: SLF001
    assert inspector._strip_pdf_comments(b"a%c\nb") == b"a \nb"  # noqa: SLF001
    assert inspector._strip_pdf_comments(b"stream\nendstream") == b"stream\nendstream"  # noqa: SLF001

    adjacent = b"<< /Filter /ASCIIHexDecode >>stream\n41\nendstream<< /Filter /ASCIIHexDecode >>stream\n42\nendstream"
    streams = list(inspector._iter_pdf_streams(adjacent))  # noqa: SLF001
    assert len(streams) == 2
    assert streams[0] == (b"<< /Filter /ASCIIHexDecode >>", b"41")
    assert streams[1] == (b"<< /Filter /ASCIIHexDecode >>", b"42")
    assert list(inspector._iter_pdf_streams(b"stream\nendstream")) == [(b"", b"")]  # noqa: SLF001
    assert list(inspector._iter_pdf_streams(b"no_streams_here")) == []  # noqa: SLF001





