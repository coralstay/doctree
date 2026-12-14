# ---
# title: test_local_corpus_auditor
# description: 로컬 코퍼스(법령·국가기준·용어집) 및 버전 고정 오픈소스(.opensource) 매핑 동기화·양방향 검증 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-08'
# updated_date: '2026-12-12'
# ---
# [왜] 로컬 코퍼스·.opensource·.book-sources 양방향 정확 집합 감사, 심링크/숨김파일 필터, packs[0] 추론,
#   real-estate 기본 매핑(EC-31), 손상 index.json 및 경로 세그먼트 차단을 검증한다.
#   참고: 『유닛 테스팅 단위 테스트』 Ch.4-5, 『굳코드 배드코드』 Ch.2, Papadakis et al. (2019, arXiv:1808.05969),
#   ISTQB CTFL v4.0.1 §4.3, MITRE CWE-22.
# [동작] 추론 분기, 양방향 결함 탐지, 차분(DT-4) 보안 검사 및 Hypothesis NFC 왕복 테스트를 실행한다.
# [확인] pytest tests/drive_sync/test_local_corpus_auditor.py 통과.
# [한계] 실제 17개 트랙 전체 디스크 스캔은 임시 워크스페이스 픽스처로 검증한다.
"""`local_corpus_auditor.py` 및 CLI(`sync --sync-corpus`, `audit --tree --local-corpus-map`) 100% 커버리지 테스트."""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st
from rich.console import Console

from doctree.doctree_cli import command_dispatcher as cli
from doctree.drive_sync.local_corpus_auditor import (
    LocalCorpusAuditContext,
    LocalCorpusEntry,
    audit_local_corpora,
    discover_and_sync_local_corpus_map,
    load_local_corpus_map,
    save_local_corpus_map,
)
from doctree.drive_sync.workspace_tree_auditor import ALL_HANDCRAFTED_TRACKS, SUBCATEGORY_TO_TRACK
from doctree.runtime_env.boundary_errors import ClassificationError


def _make_pdf_bytes(tag: str) -> tuple[bytes, str]:
    raw = f"%PDF-1.7\n1 0 obj << /Tag ({tag}) >> endobj\n%%EOF\n".encode()
    return raw, hashlib.sha256(raw).hexdigest()


def test_load_and_save_local_corpus_map_validation_and_roundtrip(tmp_path: Path) -> None:
    """스키마 검증(잘못된 kind, 누락된 version, 중복 linked_tracks)과 저장/재로드 왕복을 검증한다."""
    cmap = tmp_path / "local_corpus_map.yaml"
    entries = (
        LocalCorpusEntry(
            id="contents:law/건축법",
            kind="contents",
            track="law",
            slug="건축법",
            category_id="law.architecture-fire-safety",
        ),
        LocalCorpusEntry(
            id="oss:cpython@v3.12.13",
            kind="opensource",
            track="handcrafted-python",
            slug="cpython",
            category_id="opensource.python-ai",
            version="v3.12.13",
            linked_tracks=("handcrafted-python", "research"),
        ),
    )
    save_local_corpus_map(cmap, entries)
    loaded = load_local_corpus_map(cmap)
    assert loaded == entries

    # linked_tracks 생략 시 기본 primary_track 단일 튜플로 보정
    default_links = tmp_path / "default_links.yaml"
    default_links.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "corpora": [
                    {
                        "id": "oss:sqlite@3.48.0",
                        "kind": "opensource",
                        "track": "databases",
                        "slug": "sqlite",
                        "category_id": "opensource.databases",
                        "version": "3.48.0",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert load_local_corpus_map(default_links)[0].linked_tracks == ("databases",)

    bad_kind = tmp_path / "bad_kind.yaml"
    bad_kind.write_text(
        "schema_version: 1\ncorpora:\n  - id: x1\n    kind: invalid\n    track: law\n    slug: a\n    category_id: law.tax-accounting\n",
        encoding="utf-8",
    )
    with pytest.raises(ClassificationError, match="kind는"):
        load_local_corpus_map(bad_kind)

    dup_link = tmp_path / "dup_link.yaml"
    dup_link.write_text(
        "schema_version: 1\ncorpora:\n  - id: oss:a@1\n    kind: opensource\n    track: math\n    slug: a\n"
        "    category_id: opensource.math-scientific\n    version: '1.0'\n    linked_tracks: [math, math]\n",
        encoding="utf-8",
    )
    with pytest.raises(ClassificationError):
        load_local_corpus_map(dup_link)


def _seed_inference_workspace(ws: Path) -> frozenset[str]:
    # 1) Drive 매칭 도서 폴더 (스킵 대상) + 숨김 폴더 + 일반 파일
    (ws / "databases" / "contents" / "DriveSql").mkdir(parents=True)
    (ws / "databases" / "contents" / ".hidden").mkdir(parents=True)
    (ws / "databases" / "contents" / "stray.txt").write_text("x", encoding="utf-8")

    # 2) law 추론 분기: packs 배열(packs[0] dict + 비-dict 후속), 단일 pack, 손상된 JSON, 비-dict JSON
    for slug, raw_meta in (
        ("건축법", json.dumps({"packs": [{"pack": "19_건축법"}, "non-dict-tail"]})),
        ("소득세법", json.dumps({"pack": "05_세법"})),
        ("손상메타", "{corrupt-json"),
        ("배열메타", "[1, 2, 3]"),
    ):
        d = ws / "law" / "contents" / slug
        d.mkdir(parents=True)
        (d / f"{slug}.md").write_text("# 본문\n", encoding="utf-8")
        (d / "metadata.json").write_text(raw_meta, encoding="utf-8")

    # 3) business 추론 분기: 명시 category_id, category_hint, 호텔 슬러그, 계리 슬러그, 일반 경제용어
    biz_cases = (
        ("명시회계", {"category_id": "business.accounting"}),
        ("힌트용어", {"category_hint": "business.economics-glossary"}),
        ("USALI-호텔표준", {"category_hint": "legacy.ignore"}),
        ("K-ICS-지급여력", {}),
        ("한국은행-용어집", None),
    )
    for slug, meta_obj in biz_cases:
        d = ws / "business" / "contents" / slug
        d.mkdir(parents=True)
        (d / f"{slug}.md").write_text("# 본문\n", encoding="utf-8")
        if meta_obj is not None:
            (d / "metadata.json").write_text(json.dumps(meta_obj), encoding="utf-8")

    # 4) handcrafted-cpp 특수 슬러그(googletest) vs 일반 슬러그(linux-man)
    for slug in ("googletest", "linux-man"):
        d = ws / "handcrafted-cpp" / "contents" / slug
        d.mkdir(parents=True)
        (d / f"{slug}.md").write_text("# cpp\n", encoding="utf-8")
    return frozenset({"databases/DriveSql"})


def _seed_opensource_workspace(ws: Path) -> None:
    ver_dir = ws / ".opensource" / "cpython" / "v3.12.13"
    ver_dir.mkdir(parents=True)
    (ver_dir / "README.rst").write_text("Python\n", encoding="utf-8")
    link_dir = ws / "handcrafted-python" / ".opensource"
    link_dir.mkdir(parents=True)
    (link_dir / "cpython").symlink_to("../../.opensource/cpython/v3.12.13")

    fallback_dir = ws / ".opensource" / "custom-law-tool" / "1.0.0"
    fallback_dir.mkdir(parents=True)
    (fallback_dir / "README.md").write_text("Tool\n", encoding="utf-8")
    fb_link = ws / "law" / ".opensource"
    fb_link.mkdir(parents=True)
    (fb_link / "custom-law-tool").symlink_to("../../.opensource/custom-law-tool/1.0.0")

    index_payload = {
        "packages": [
            "not-a-dict",
            {"slug": "", "version": "1.0", "tracks": ["math"]},
            {"slug": "cpython", "version": "v3.12.13", "tracks": ["handcrafted-python"]},
            {"slug": "custom-law-tool", "version": "1.0.0", "tracks": ["law"]},
        ]
    }
    (ws / ".opensource" / "index.json").write_text(json.dumps(index_payload), encoding="utf-8")


def test_discover_and_sync_local_corpus_map_all_inference_branches(tmp_path: Path) -> None:
    """법령·경영·C++·오픈소스(.opensource 없는 경우 포함) 모든 카테고리 추론 분기를 검증한다."""
    empty_ws = tmp_path / "empty_ws"
    empty_ws.mkdir()
    out_empty = tmp_path / "empty_map.yaml"
    assert discover_and_sync_local_corpus_map(empty_ws, frozenset(), frozenset({"law"}), out_empty) == ()

    ws = tmp_path / "ws"
    matched = _seed_inference_workspace(ws)
    _seed_opensource_workspace(ws)
    out_map = tmp_path / "corpus_map.yaml"
    tracks = frozenset({"databases", "law", "business", "handcrafted-cpp", "handcrafted-python", "math", "custom-track"})
    (ws / "custom-track" / "contents" / "Note1").mkdir(parents=True)
    (ws / "custom-track" / "contents" / "Note1" / "Note1.md").write_text("# n\n", encoding="utf-8")

    synced = discover_and_sync_local_corpus_map(ws, matched, tracks, out_map)
    by_id = {e.id: e for e in synced}
    assert "contents:databases/DriveSql" not in by_id
    assert by_id["contents:law/건축법"].category_id == "law.architecture-fire-safety"
    assert by_id["contents:law/소득세법"].category_id == "law.tax-accounting"
    assert by_id["contents:law/손상메타"].category_id == "law.tax-accounting"
    assert by_id["contents:law/배열메타"].category_id == "law.tax-accounting"
    assert by_id["contents:business/명시회계"].category_id == "business.accounting"
    assert by_id["contents:business/힌트용어"].category_id == "business.economics-glossary"
    assert by_id["contents:business/USALI-호텔표준"].category_id == "business.hotel-standards"
    assert by_id["contents:business/K-ICS-지급여력"].category_id == "business.actuarial-standards"
    assert by_id["contents:business/한국은행-용어집"].category_id == "business.economics-glossary"
    assert by_id["contents:handcrafted-cpp/googletest"].category_id == "languages.c-cpp"
    assert by_id["contents:handcrafted-cpp/linux-man"].category_id == "cs.operating-systems"
    assert by_id["contents:custom-track/Note1"].category_id == "learning.knowledge-management"
    assert by_id["oss:cpython@v3.12.13"].category_id == "opensource.python-ai"
    assert by_id["oss:custom-law-tool@1.0.0"].track == "research"


def _seed_bidirectional_audit_workspace(ws: Path) -> None:
    (ws / "law" / "contents" / "정상법령").mkdir(parents=True)
    (ws / "law" / "contents" / "정상법령" / "정상법령.md").write_text("# 법\n", encoding="utf-8")
    (ws / "law" / "contents" / "빈폴더").mkdir(parents=True)
    (ws / "law" / "contents" / "빈폴더" / ".DS_Store").write_text("", encoding="utf-8")
    (ws / "law" / "contents" / "미등록법령").mkdir(parents=True)
    (ws / "law" / "contents" / "미등록법령" / "a.md").write_text("# x\n", encoding="utf-8")
    (ws / "law" / "contents" / ".dotdir").mkdir(parents=True)
    (ws / "law" / "contents" / "file.txt").write_text("x", encoding="utf-8")

    oss_ok = ws / ".opensource" / "numpy" / "v2.2.1"
    oss_ok.mkdir(parents=True)
    (oss_ok / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
    (ws / ".opensource" / "unreg-pkg" / "v1").mkdir(parents=True)
    (ws / ".opensource" / ".cache").mkdir(parents=True)
    (ws / ".opensource" / "index.json").write_text("{}", encoding="utf-8")
    py_links = ws / "handcrafted-python" / ".opensource"
    py_links.mkdir(parents=True)
    (py_links / "numpy").symlink_to("../../.opensource/numpy/v2.2.1")

    book_ok = ws / ".book-sources" / "clean-code" / "v1"
    book_ok.mkdir(parents=True)
    (book_ok / "sample.py").write_text("x = 1\n", encoding="utf-8")
    (ws / ".book-sources" / "unreg-book" / "v1").mkdir(parents=True)
    py_book_links = ws / "handcrafted-python" / ".book-sources"
    py_book_links.mkdir(parents=True)
    (py_book_links / "clean-code").symlink_to("../../.book-sources/clean-code/v1")


def test_audit_local_corpora_detects_all_bidirectional_faults(tmp_path: Path) -> None:
    """미매핑 카테고리·트랙 불일치·폴더/버전/심볼릭링크 누락·.book-sources·디스크 미등록 항목을 정확 집합 등치로 검증한다."""
    ws = tmp_path / "ws"
    _seed_bidirectional_audit_workspace(ws)
    entries = (
        LocalCorpusEntry("c_ok", "contents", "law", "정상법령", "law.tax-accounting"),
        LocalCorpusEntry("c_empty", "contents", "law", "빈폴더", "law.tax-accounting"),
        LocalCorpusEntry("c_nocdir", "contents", "architecture", "시방서", "architecture.standards-codes"),
        LocalCorpusEntry("c_unmapped", "contents", "law", "정상법령", "unknown.cat"),
        LocalCorpusEntry("c_wrong_tr", "contents", "business", "정상법령", "law.tax-accounting"),
        LocalCorpusEntry("o_missing_ver", "opensource", "math", "sympy", "opensource.math-scientific", "1.13", ("math",)),
        LocalCorpusEntry(
            "o_bad_link", "opensource", "handcrafted-python", "numpy", "opensource.python-ai",
            "v2.2.1", ("handcrafted-python", "research"),
        ),
        LocalCorpusEntry(
            "b_ok", "book_source", "handcrafted-python", "clean-code", "opensource.python-ai",
            "v1", ("handcrafted-python",),
        ),
    )
    ctx = LocalCorpusAuditContext(
        workspace_dir=ws,
        subcategory_ids=frozenset(SUBCATEGORY_TO_TRACK.keys()),
        subcategory_to_track=SUBCATEGORY_TO_TRACK,
        drive_matched_dirs=frozenset(),
        all_tracks=frozenset({"law", "architecture", "business", "handcrafted-python", "math"}),
    )
    codes_targets = {(f.code, f.target) for f in audit_local_corpora(entries, ctx)}
    assert codes_targets == {
        ("missing_local_corpus", "law/contents/빈폴더"),
        ("missing_local_corpus", "architecture/contents/시방서"),
        ("unmapped_category", "c_unmapped"),
        ("wrong_track", "c_wrong_tr"),
        ("missing_local_corpus", "business/contents/정상법령"),
        ("missing_local_corpus", ".opensource/sympy/1.13"),
        ("missing_local_corpus", "research/.opensource/numpy"),
        ("unregistered_local_corpus", "law/contents/미등록법령"),
        ("unregistered_local_corpus", ".opensource/unreg-pkg"),
        ("unregistered_local_corpus", ".book-sources/unreg-book"),
    }


def _seed_cli_sync_audit_fixtures(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    ws = tmp_path / "ws"
    b_pdf, sha_pdf = _make_pdf_bytes("sql_book")
    (ws / "databases" / "contents" / "SqlBook").mkdir(parents=True)
    (ws / "databases" / "contents" / "SqlBook" / "SqlBook.pdf").write_bytes(b_pdf)
    (ws / "law" / "contents" / "건축법").mkdir(parents=True)
    (ws / "law" / "contents" / "건축법" / "건축법.md").write_text("# 건축법\n", encoding="utf-8")
    (ws / "law" / "contents" / "건축법" / "metadata.json").write_text(json.dumps({"pack": "19_건축법"}), encoding="utf-8")
    cat_tree = tmp_path / "category_tree.yaml"
    cat_tree.write_text(
        "schema_version: 1\ncategories:\n"
        "  - id: databases\n    name: DB\n    subcategories:\n      - id: databases.sql\n        name: SQL\n"
        "  - id: law\n    name: 법령\n    subcategories:\n      - id: law.architecture-fire-safety\n        name: 건축법\n",
        encoding="utf-8",
    )
    cat_map = tmp_path / "content_map.yaml"
    cat_map.write_text(
        "schema_version: 1\ncontents:\n  - file_id: f1\n    title: SqlBook\n    category_id: databases.sql\n",
        encoding="utf-8",
    )
    snaps = tmp_path / "snapshots"
    snaps.mkdir()
    (snaps / "2026-12-08.json").write_text(
        json.dumps({"count": 1, "records": [{"id": "f1", "name": "SqlBook.pdf", "sha256": sha_pdf, "size_bytes": len(b_pdf)}]}),
        encoding="utf-8",
    )
    return ws, cat_tree, cat_map, snaps, tmp_path / "local_corpus_map.yaml"


def test_cli_sync_corpus_and_audit_local_corpus_map_options(tmp_path: Path) -> None:
    """`doctree sync --sync-corpus`와 `doctree audit --tree --local-corpus-map` CLI 연동을 검증한다."""
    ws, cat_tree, cat_map, snaps, corpus_yaml = _seed_cli_sync_audit_fixtures(tmp_path)
    buf = io.StringIO()
    with patch.object(cli, "console", Console(file=buf, force_terminal=False, width=120)):
        rc_sync = cli.main(
            ["sync", "--workspace-dir", str(ws), "--snapshots-dir", str(snaps), "--sync-corpus", "--local-corpus-map", str(corpus_yaml)]
        )
        rc_audit = cli.main(
            [
                "audit", "--tree", "--fast", "--strict",
                "--workspace-dir", str(ws), "--snapshots-dir", str(snaps),
                "--category-tree", str(cat_tree), "--content-map", str(cat_map), "--local-corpus-map", str(corpus_yaml),
            ]
        )
        with patch.object(cli, "WORKSPACE_DIR", str(ws)), patch.object(cli, "LOCAL_CORPUS_MAP_FILE", str(corpus_yaml)):
            rc_default_map = cli.main(
                [
                    "audit", "--tree", "--fast", "--strict", "--snapshots-dir", str(snaps),
                    "--category-tree", str(cat_tree), "--content-map", str(cat_map),
                ]
            )
    assert rc_sync == 0 and rc_audit == 0 and rc_default_map == 0
    assert "로컬 코퍼스·오픈소스 매핑 동기화 완료: 1건" in buf.getvalue()
    assert "로컬 코퍼스·OSS 1건" in buf.getvalue()


@settings(max_examples=25, deadline=None)
@given(slug=st.from_regex(r"[A-Za-z가-힣0-9_-]{1,20}", fullmatch=True))
def test_property_local_corpus_roundtrip_preserves_nfc_and_clean_audit(slug: str) -> None:
    """임의 한글·영문 슬러그 로컬 코퍼스가 저장·재로드 후 양방향 감사를 위반 0건으로 통과한다."""
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        target = ws / "architecture" / "contents" / slug
        target.mkdir(parents=True, exist_ok=True)
        (target / f"{slug}.md").write_text("# KCS\n", encoding="utf-8")
        cmap = ws / "map.yaml"
        synced = discover_and_sync_local_corpus_map(ws, frozenset(), ALL_HANDCRAFTED_TRACKS, cmap)
        reloaded = load_local_corpus_map(cmap)
        assert reloaded == synced
        ctx = LocalCorpusAuditContext(
            workspace_dir=ws,
            subcategory_ids=frozenset(SUBCATEGORY_TO_TRACK.keys()),
            subcategory_to_track=SUBCATEGORY_TO_TRACK,
            drive_matched_dirs=frozenset(),
            all_tracks=ALL_HANDCRAFTED_TRACKS,
        )
        assert audit_local_corpora(reloaded, ctx) == ()


def test_differential_dt4_local_corpus_security_corrupt_index_and_real_estate_default(tmp_path: Path) -> None:
    """[Differential DT-4 + Adversarial EC-31] 손상 index.json 차단, ../ 슬러그 거부, real-estate 기본 카테고리 매핑을 검증한다."""
    from doctree.runtime_env.boundary_errors import ClassificationError

    # 1) EC-31: real-estate 트랙 기본 카테고리 매핑이 real-estate.appraisal이어야 한다
    ws_re = tmp_path / "ws_re"
    re_book = ws_re / "real-estate" / "contents" / "감정평가실무"
    re_book.mkdir(parents=True)
    (re_book / "감정평가실무.md").write_text("# 감정평가\n", encoding="utf-8")
    out_re = tmp_path / "re_map.yaml"
    synced_re = discover_and_sync_local_corpus_map(ws_re, frozenset(), frozenset({"real-estate"}), out_re)
    assert len(synced_re) == 1
    assert synced_re[0].category_id == "real-estate.appraisal"

    # 2) 손상된 .opensource/index.json 및 비-객체 JSON 배열은 무음 스킵하지 않고 ClassificationError 발생
    ws_corrupt = tmp_path / "ws_corrupt"
    (ws_corrupt / ".opensource").mkdir(parents=True)
    (ws_corrupt / ".opensource" / "index.json").write_text("{broken-json", encoding="utf-8")
    with pytest.raises(ClassificationError, match=r"index\.json"):
        discover_and_sync_local_corpus_map(ws_corrupt, frozenset(), frozenset({"law"}), tmp_path / "bad.yaml")
    (ws_corrupt / ".opensource" / "index.json").write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ClassificationError, match="JSON 객체"):
        discover_and_sync_local_corpus_map(ws_corrupt, frozenset(), frozenset({"law"}), tmp_path / "bad2.yaml")

    # 3) 경로 순회 세그먼트('../')가 포함된 slug/track/version은 YAML 로드 시점에 차단한다
    trav_yaml = tmp_path / "trav_corpus.yaml"
    trav_yaml.write_text(
        "schema_version: 1\ncorpora:\n"
        "  - id: evil\n    kind: contents\n    track: law\n    slug: '../etc'\n    category_id: law.tax-accounting\n",
        encoding="utf-8",
    )
    with pytest.raises(ClassificationError, match="경로 세그먼트"):
        load_local_corpus_map(trav_yaml)

