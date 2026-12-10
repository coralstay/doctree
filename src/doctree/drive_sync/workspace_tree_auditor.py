# ---
# title: workspace_tree_auditor
# description: category_tree.yaml 분류 그래프 기반 미배치 도서 일괄 다운로드(pull --missing) 및 정합성·자가진단 검증기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-04'
# updated_date: '2026-12-04'
# ---
"""`category_tree.yaml` 분류 그래프 기반 미배치 도서 일괄 배치(`pull --missing`), 정합성 감사(`audit --tree`), 자가진단(`audit --self-check`)."""
from __future__ import annotations

import hashlib
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from doctree.drive_sync.local_corpus_auditor import (
    LocalCorpusAuditContext,
    LocalCorpusEntry,
    audit_local_corpora,
    load_local_corpus_map,
    save_local_corpus_map,
)
from doctree.drive_sync.workspace_sync_engine import (
    LocalPdfEntry,
    compare_drive_and_local,
    discover_workspace_content_dirs,
    load_local_contents_cache,
    pull_drive_pdf_to_project,
    sanitize_pdf_filename,
    scan_workspace_contents,
)
from doctree.runtime_env.boundary_errors import ClassificationError, DriveListError
from doctree.runtime_env.workspace_settings import (
    PathLike,
    compute_sha256,
    discover_local_pdfs,
    normalize_nfc,
)

__all__ = [
    "ALL_HANDCRAFTED_TRACKS",
    "SECONDARY_ALLOWED_TRACKS",
    "SUBCATEGORY_TO_TRACK",
    "MissingPullItem",
    "MissingPullOptions",
    "MissingPullPlan",
    "SelfCheckCaseResult",
    "TreeAuditInputs",
    "TreeAuditReport",
    "TreeViolation",
    "TreeViolationKind",
    "audit_workspace_book_tree",
    "execute_missing_pulls",
    "format_missing_pull_plan",
    "format_self_check_report",
    "format_toolcall_stamp",
    "format_tree_audit_report",
    "plan_missing_pulls",
    "resolve_target_track",
    "run_tree_auditor_self_check",
]

SUBCATEGORY_TO_TRACK: Final[Mapping[str, str]] = MappingProxyType({  # ---- 1
    "cs.theory": "handcrafted-cpp",
    "cs.algorithms": "handcrafted-cpp",
    "cs.operating-systems": "handcrafted-cpp",
    "cs.networks": "networking",
    "languages.java": "handcrafted-java",
    "languages.kotlin": "handcrafted-java",
    "languages.c-cpp": "handcrafted-cpp",
    "languages.python": "handcrafted-python",
    "languages.javascript-typescript": "handcrafted-ts",
    "software.clean-code": "coding-style-refactoring-principles",
    "software.object-oriented-design": "coding-style-refactoring-principles",
    "software.architecture": "software-architecture",
    "software.testing": "coding-style-refactoring-principles",
    "software.project-management": "learning",
    "web.spring-jpa": "handcrafted-java",
    "web.java-web": "handcrafted-java",
    "databases.sql": "databases",
    "databases.oracle-tuning": "databases",
    "databases.mysql-mongodb": "databases",
    "databases.certifications": "databases",
    "infrastructure.containers-cloud": "cloud-devops",
    "infrastructure.devops-observability": "cloud-devops",
    "infrastructure.linux-tools": "handcrafted-cpp",
    "ai.machine-learning": "handcrafted-python",
    "ai.llm-nlp": "handcrafted-python",
    "ai.data-analysis": "handcrafted-python",
    "ai.certifications": "handcrafted-python",
    "mathematics.discrete-logic": "math",
    "mathematics.analysis-topology": "math",
    "mathematics.linear-algebra": "math",
    "mathematics.engineering-numerical": "math",
    "mathematics.statistics": "math",
    "interviews.questions": "coding-style-refactoring-principles",
    "interviews.coding-tests": "coding-style-refactoring-principles",
    "it-certifications.information-security": "it-certifications",
    "it-certifications.linux-master": "it-certifications",
    "it-certifications.computer-fundamentals": "it-certifications",
    "real-estate.appraisal": "real-estate",
    "real-estate.development-compensation": "real-estate",
    "real-estate.law": "law",
    "architecture.certifications": "architecture",
    "architecture.construction-management": "architecture",
    "architecture.standards-codes": "architecture",
    "business.accounting": "business",
    "business.insurance-finance": "business",
    "business.management-risk": "business",
    "business.hotel-management": "business",
    "business.health-informatics": "business",
    "business.economics-glossary": "business",
    "business.actuarial-standards": "business",
    "business.hotel-standards": "business",
    "business.hotel-commerce": "business",
    "learning.knowledge-management": "learning",
    "learning.writing": "learning",
    "learning.popular-science": "learning",
    "languages-human.english-vocabulary": "learning",
    "papers.distributed-security": "research",
    "papers.ai-ml": "research",
    "papers.numerical-algorithms": "research",
    "papers.unidentified-arxiv": "research",
    "law.tax-accounting": "law",
    "law.actuarial-insurance": "law",
    "law.intellectual-property": "law",
    "law.customs-trade": "law",
    "law.appraisal-land": "law",
    "law.labor-social": "law",
    "law.civil-commercial-registry": "law",
    "law.administrative-public": "law",
    "law.architecture-fire-safety": "law",
    "law.tourism-hospitality-facility": "law",
    "law.hotel-commerce-product": "law",
    "opensource.cpp-linux": "handcrafted-cpp",
    "opensource.java-spring": "handcrafted-java",
    "opensource.python-ai": "handcrafted-python",
    "opensource.typescript-web": "handcrafted-ts",
    "opensource.databases": "databases",
    "opensource.software-testing": "coding-style-refactoring-principles",
    "opensource.devops-cloud": "cloud-devops",
    "opensource.security-crypto": "it-certifications",
    "opensource.math-scientific": "math",
    "opensource.research-code": "research",
})

SECONDARY_ALLOWED_TRACKS: Final[Mapping[str, frozenset[str]]] = MappingProxyType({
    "cs.algorithms": frozenset({"handcrafted-python"}),
    "interviews.questions": frozenset({"software-architecture", "handcrafted-java"}),
    "interviews.coding-tests": frozenset({"handcrafted-python", "handcrafted-java"}),
})

ALL_HANDCRAFTED_TRACKS: Final[frozenset[str]] = frozenset(SUBCATEGORY_TO_TRACK.values())


class TreeViolationKind(StrEnum):
    """`category_tree.yaml` 분류 그래프·로컬 코퍼스·오픈소스 정합성 8대 위반 유형."""

    UNMAPPED_CATEGORY = "unmapped_category"
    MISSING_DRIVE_BOOK = "missing_drive_book"
    WRONG_TRACK = "wrong_track"
    NON_FLAT_PDF_PATH = "non_flat_pdf_path"
    CORRUPT_LOCAL_PDF = "corrupt_local_pdf"
    ORPHAN_MIRROR_DIR = "orphan_mirror_dir"
    MISSING_LOCAL_CORPUS = "missing_local_corpus"
    UNREGISTERED_LOCAL_CORPUS = "unregistered_local_corpus"


@dataclass(frozen=True, slots=True)
class MissingPullItem:
    """일괄 다운로드(`pull --missing`) 대상 단일 도서 항목."""

    file_id: str
    name: str
    sha256: str
    size_bytes: int
    category_id: str
    target_track: str
    dest_rel_path: str


@dataclass(frozen=True, slots=True)
class MissingPullPlan:
    """미배치 도서 일괄 다운로드 계획."""

    items: tuple[MissingPullItem, ...]
    already_matched_count: int
    total_bytes: int


@dataclass(frozen=True, slots=True)
class MissingPullOptions:
    """미배치 도서 계획·다운로드 옵션."""

    workspace_dir: PathLike
    cache_path: PathLike | None = None
    track_filter: str | None = None
    on_progress: Callable[[int, int, MissingPullItem], None] | None = None


@dataclass(frozen=True, slots=True)
class TreeViolation:
    """단일 구조 위반 레코드."""

    kind: TreeViolationKind
    target: str
    detail: str


@dataclass(frozen=True, slots=True)
class TreeAuditInputs:
    """`category_tree.yaml` 분류 그래프 정합성 검증 입력 묶음."""

    records: tuple[Mapping[str, Any], ...]
    subcategory_ids: tuple[str, ...]
    assignments_by_id: Mapping[str, str]
    workspace_dir: PathLike
    cache_path: PathLike | None = None
    fast_mode: bool = False
    local_corpus_map_path: PathLike | None = None


@dataclass(frozen=True, slots=True)
class TreeAuditReport:
    """`category_tree.yaml` 분류 그래프 전수 검증 결과 리포트."""

    total_snapshot_books: int
    matched_books: int
    checked_tracks: int
    checked_local_pdfs: int
    violations: tuple[TreeViolation, ...]
    checked_local_corpora: int = 0

    @property
    def is_clean(self) -> bool:
        return len(self.violations) == 0


@dataclass(frozen=True, slots=True)
class SelfCheckCaseResult:
    """검증기 자가진단(결함 주입) 단일 케이스 판정 결과."""

    case_name: str
    expected_kind: TreeViolationKind | None
    passed: bool


def resolve_target_track(category_id: str) -> str:
    """세부분야 ID를 정준 로컬 트랙 이름으로 변환한다."""
    norm_id = normalize_nfc(category_id).strip()
    target = SUBCATEGORY_TO_TRACK.get(norm_id)
    if target is None:
        raise ClassificationError(f"트랙 매핑이 정의되지 않은 세부분야 ID입니다: {category_id!r}")
    return target


def _allowed_tracks_for(category_id: str) -> frozenset[str]:
    primary = resolve_target_track(category_id)
    return frozenset({primary}) | SECONDARY_ALLOWED_TRACKS.get(category_id, frozenset())


def _build_missing_pull_item(rec: Mapping[str, Any], assignments_by_id: Mapping[str, str]) -> MissingPullItem:
    fid = str(rec["id"])
    cat_id = assignments_by_id.get(fid)
    if not cat_id:
        raise ClassificationError(f"미분류 도서는 자동 트랙 배정할 수 없습니다: {rec.get('name')!r} ({fid})")
    track = resolve_target_track(cat_id)
    safe_pdf = sanitize_pdf_filename(None, str(rec["name"]))
    stem = safe_pdf[:-4]
    return MissingPullItem(
        file_id=fid,
        name=normalize_nfc(rec["name"]),
        sha256=str(rec.get("sha256") or "").strip().lower(),
        size_bytes=int(rec.get("size_bytes") or 0),
        category_id=cat_id,
        target_track=track,
        dest_rel_path=f"{track}/contents/{stem}/{safe_pdf}",
    )


def plan_missing_pulls(  # ---- 2
    records: Iterable[Mapping[str, Any]],
    assignments_by_id: Mapping[str, str],
    *,
    options: MissingPullOptions,
) -> MissingPullPlan:
    """로컬에 없는 드라이브 도서를 해시 중복 제거 후 담당 트랙 `contents/<도서명>/<도서명>.pdf`로 배정한다."""
    ws = Path(options.workspace_dir).resolve()
    rec_list = list(records)
    local_entries, _, _ = scan_workspace_contents(ws, cache_path=options.cache_path)
    sync = compare_drive_and_local(rec_list, local_entries)

    filter_norm = normalize_nfc(options.track_filter).strip() if options.track_filter else None
    if filter_norm and filter_norm not in ALL_HANDCRAFTED_TRACKS:
        raise ClassificationError(f"등록되지 않은 트랙 필터입니다: {options.track_filter!r}")

    seen_sha: set[str] = set()
    items: list[MissingPullItem] = []
    for rec in sync.drive_only:
        item = _build_missing_pull_item(rec, assignments_by_id)
        dedup_key = item.sha256 or item.file_id
        if dedup_key in seen_sha or (filter_norm and item.target_track != filter_norm):
            continue
        seen_sha.add(dedup_key)
        items.append(item)

    items.sort(key=lambda it: (it.target_track, it.dest_rel_path))
    total_b = sum(it.size_bytes for it in items)
    matched_cnt = sum(len(g.drive_records) for g in sync.matched)
    return MissingPullPlan(items=tuple(items), already_matched_count=matched_cnt, total_bytes=total_b)


def _pull_with_single_retry(
    drive: Any,
    rec_list: list[Mapping[str, Any]],
    item: MissingPullItem,
    ws: Path,
) -> Path:
    dest = ws / item.dest_rel_path
    if dest.is_file() and item.sha256 and compute_sha256(dest) == item.sha256:
        return dest
    try:
        _, saved = pull_drive_pdf_to_project(drive, rec_list, item.file_id, item.target_track, workspace_dir=ws)
        return saved
    except DriveListError:
        _, saved = pull_drive_pdf_to_project(drive, rec_list, item.file_id, item.target_track, workspace_dir=ws)
        return saved


def execute_missing_pulls(
    drive: Any,
    records: Iterable[Mapping[str, Any]],
    plan: MissingPullPlan,
    *,
    options: MissingPullOptions,
) -> tuple[Path, ...]:
    """수립된 미배치 도서 계획을 순서대로 다운로드하고 완료 후 워크스페이스 해시 캐시를 1회 갱신한다."""
    ws = Path(options.workspace_dir).resolve()
    rec_list = list(records)
    saved_paths: list[Path] = []
    total = len(plan.items)
    for idx, item in enumerate(plan.items, start=1):
        if options.on_progress is not None:
            options.on_progress(idx, total, item)
        saved_paths.append(_pull_with_single_retry(drive, rec_list, item, ws))
    if saved_paths and options.cache_path is not None:
        scan_workspace_contents(ws, cache_path=options.cache_path)
    return tuple(saved_paths)


def format_missing_pull_plan(plan: MissingPullPlan, *, applied: bool) -> str:
    """터미널 출력용 일괄 다운로드 계획·결과 리포트를 생성한다."""
    gib = plan.total_bytes / (1024**3)
    mode = "다운로드 완료" if applied else "배정 미리보기(Dry-run, 실제 다운로드는 --apply)"
    lines = [
        f"📚 도서 트리 일괄 배치 [{mode}]: 대상 {len(plan.items)}권 ({gib:.2f} GiB) · 기존 일치 {plan.already_matched_count}권"
    ]
    by_track: dict[str, list[MissingPullItem]] = {}
    for it in plan.items:
        by_track.setdefault(it.target_track, []).append(it)
    for track_name in sorted(by_track):
        group = by_track[track_name]
        t_gib = sum(x.size_bytes for x in group) / (1024**3)
        lines.append(f"  📁 {track_name}: {len(group)}권 ({t_gib:.2f} GiB)")
        lines.extend(f"    • {x.name} ➔ {x.dest_rel_path}" for x in group[:5])
        if len(group) > 5:
            lines.append(f"    ... 외 {len(group) - 5}권")
    return "\n".join(lines) + "\n"


def _check_catalog_completeness(
    subcategory_ids: tuple[str, ...],
    records: tuple[Mapping[str, Any], ...],
    assignments_by_id: Mapping[str, str],
) -> list[TreeViolation]:
    violations = [
        TreeViolation(TreeViolationKind.UNMAPPED_CATEGORY, sub_id, "SUBCATEGORY_TO_TRACK 매핑 누락")
        for sub_id in subcategory_ids
        if sub_id not in SUBCATEGORY_TO_TRACK
    ]
    for rec in records:
        fid = str(rec["id"])
        cat_id = assignments_by_id.get(fid)
        if not cat_id or cat_id not in SUBCATEGORY_TO_TRACK:
            violations.append(
                TreeViolation(
                    TreeViolationKind.UNMAPPED_CATEGORY,
                    normalize_nfc(rec.get("name") or fid),
                    f"미분류 또는 미매핑 세부분야 ({cat_id!r})",
                )
            )
    return violations


def _check_drive_records_placement(
    records: tuple[Mapping[str, Any], ...],
    assignments_by_id: Mapping[str, str],
    entries_by_sha: Mapping[str, list[LocalPdfEntry]],
) -> tuple[int, list[TreeViolation]]:
    matched = 0
    violations: list[TreeViolation] = []
    for rec in records:
        fid = str(rec["id"])
        cat_id = assignments_by_id.get(fid)
        if not cat_id or cat_id not in SUBCATEGORY_TO_TRACK:
            continue
        sha = str(rec.get("sha256") or "").strip().lower()
        found = entries_by_sha.get(sha, [])
        if not found:
            target_tr = SUBCATEGORY_TO_TRACK[cat_id]
            violations.append(
                TreeViolation(
                    TreeViolationKind.MISSING_DRIVE_BOOK,
                    normalize_nfc(rec.get("name") or fid),
                    f"로컬 미배치 (예상 트랙: {target_tr})",
                )
            )
            continue
        matched += 1
        allowed = _allowed_tracks_for(cat_id)
        placed_tracks = {e.relative_path.split("/", 1)[0] for e in found}
        if not (placed_tracks & allowed):
            violations.append(
                TreeViolation(
                    TreeViolationKind.WRONG_TRACK,
                    found[0].relative_path,
                    f"허용 트랙 {sorted(allowed)} 외 오배치 (실제: {sorted(placed_tracks)})",
                )
            )
    return matched, violations


def _inspect_single_local_pdf(ws: Path, pdf_path: Path) -> list[TreeViolation]:
    violations: list[TreeViolation] = []
    rel_posix = normalize_nfc(pdf_path.relative_to(ws).as_posix())
    rel_parts = pdf_path.relative_to(ws).parts
    nfc_stem = normalize_nfc(pdf_path.stem)
    is_flat_ok = (
        len(rel_parts) == 4
        and rel_parts[1] == "contents"
        and rel_parts[2] == nfc_stem
        and rel_parts[3] == f"{nfc_stem}.pdf"
    )
    if not is_flat_ok:
        violations.append(
            TreeViolation(
                TreeViolationKind.NON_FLAT_PDF_PATH,
                rel_posix,
                f"contents/<도서명>/<도서명>.pdf 평탄·NFC 규격 위반 (깊이={len(rel_parts) - 2})",
            )
        )
    size = pdf_path.stat().st_size
    with pdf_path.open("rb") as fh:
        head = fh.read(8)
        fh.seek(max(0, size - 2048))
        tail = fh.read(2048)
    if not head.startswith(b"%PDF-") or b"%%EOF" not in tail:
        violations.append(
            TreeViolation(
                TreeViolationKind.CORRUPT_LOCAL_PDF,
                rel_posix,
                "PDF 헤더(%PDF-) 또는 종료 마커(%%EOF) 손상",
            )
        )
    return violations


def _valid_book_dirs_in_track(tdir: Path) -> set[str]:
    cdir = tdir / "contents"
    if not cdir.is_dir():
        return set()
    return {normalize_nfc(p.name) for p in cdir.iterdir() if p.is_dir() and not p.name.startswith(".")}


def _check_orphan_mirror_dirs(ws: Path) -> tuple[int, list[TreeViolation]]:
    checked_tracks = 0
    violations: list[TreeViolation] = []
    for track_name in sorted(ALL_HANDCRAFTED_TRACKS):
        tdir = ws / track_name
        if not tdir.is_dir():
            continue
        checked_tracks += 1
        valid_books = _valid_book_dirs_in_track(tdir)
        for mirror_name in ("content_data", "practice"):
            mdir = tdir / mirror_name
            if not mdir.is_dir():
                continue
            orphans = [
                d.name
                for d in sorted(mdir.iterdir())
                if d.is_dir() and not d.name.startswith(".") and normalize_nfc(d.name) not in valid_books
            ]
            violations.extend(
                TreeViolation(
                    TreeViolationKind.ORPHAN_MIRROR_DIR,
                    f"{track_name}/{mirror_name}/{orp}",
                    f"contents/{orp}/ 원본 폴더 없음",
                )
                for orp in orphans
            )
    return checked_tracks, violations


def _discover_fast_workspace_pdfs(ws: Path) -> list[Path]:
    found: dict[Path, Path] = {}
    for pat in ("*/contents/*.pdf", "*/contents/*/*.pdf", "*/contents/*/*/*.pdf"):
        for p in ws.glob(pat):
            if p.is_file() and not any(part.startswith(".") for part in p.relative_to(ws).parts):
                found.setdefault(p.resolve(), p)
    return sorted(found.values(), key=lambda p: p.relative_to(ws).as_posix())


def _scan_fast_entries(ws: Path, raw_pdfs: list[Path], cache_path: PathLike | None) -> list[LocalPdfEntry]:
    prior_cache = load_local_contents_cache(cache_path)
    entries: list[LocalPdfEntry] = []
    for pdf_path in raw_pdfs:
        stat = pdf_path.stat()
        rel_path = normalize_nfc(pdf_path.resolve().relative_to(ws).as_posix())
        cached = prior_cache.get(rel_path)
        if cached is not None and cached["size_bytes"] == int(stat.st_size) and cached["mtime_ns"] == int(stat.st_mtime_ns):
            sha256 = cached["sha256"]
        else:
            sha256 = compute_sha256(pdf_path)
        entries.append(LocalPdfEntry(relative_path=rel_path, sha256=sha256))
    return entries


def _matched_drive_book_dirs(
    records: tuple[Mapping[str, Any], ...],
    entries_by_sha: Mapping[str, list[LocalPdfEntry]],
) -> frozenset[str]:
    dirs: set[str] = set()
    for rec in records:
        sha = str(rec.get("sha256") or "").strip().lower()
        for entry in entries_by_sha.get(sha, []):
            parts = Path(entry.relative_path).parts
            if len(parts) >= 3 and parts[1] == "contents":
                dirs.add(f"{parts[0]}/{normalize_nfc(parts[2])}")
    return frozenset(dirs)


def _audit_local_corpus_phase(
    ws: Path,
    inputs: TreeAuditInputs,
    entries_by_sha: Mapping[str, list[LocalPdfEntry]],
) -> tuple[int, list[TreeViolation]]:
    if inputs.local_corpus_map_path is None:
        return 0, []
    corpus_entries = load_local_corpus_map(inputs.local_corpus_map_path)
    ctx = LocalCorpusAuditContext(
        workspace_dir=ws,
        subcategory_ids=frozenset(inputs.subcategory_ids),
        subcategory_to_track=SUBCATEGORY_TO_TRACK,
        drive_matched_dirs=_matched_drive_book_dirs(inputs.records, entries_by_sha),
        all_tracks=ALL_HANDCRAFTED_TRACKS,
    )
    findings = audit_local_corpora(corpus_entries, ctx)
    violations = [TreeViolation(TreeViolationKind(f.code), f.target, f.detail) for f in findings]
    return len(corpus_entries), violations


def audit_workspace_book_tree(inputs: TreeAuditInputs) -> TreeAuditReport:  # ---- 3
    """`category_tree.yaml` 분류 그래프와 로컬 15개 트랙 전체(도서·법령·기준·용어·오픈소스)의 정합성을 전수 검사한다."""
    ws = Path(inputs.workspace_dir).resolve()
    if inputs.fast_mode:
        raw_pdfs = _discover_fast_workspace_pdfs(ws)
        local_entries = _scan_fast_entries(ws, raw_pdfs, inputs.cache_path)
    else:
        local_entries, _, _ = scan_workspace_contents(ws, cache_path=inputs.cache_path)
        raw_pdfs = [
            p
            for p in discover_local_pdfs(discover_workspace_content_dirs(ws))
            if not any(part.startswith(".") for part in p.relative_to(ws).parts)
        ]
    entries_by_sha: dict[str, list[LocalPdfEntry]] = {}
    for entry in local_entries:
        entries_by_sha.setdefault(entry.sha256, []).append(entry)

    violations = _check_catalog_completeness(inputs.subcategory_ids, inputs.records, inputs.assignments_by_id)
    matched, place_violations = _check_drive_records_placement(inputs.records, inputs.assignments_by_id, entries_by_sha)
    violations.extend(place_violations)
    for pdf_path in raw_pdfs:
        violations.extend(_inspect_single_local_pdf(ws, pdf_path))
    checked_tracks, orphan_violations = _check_orphan_mirror_dirs(ws)
    violations.extend(orphan_violations)
    checked_corpora, corpus_violations = _audit_local_corpus_phase(ws, inputs, entries_by_sha)
    violations.extend(corpus_violations)

    return TreeAuditReport(
        total_snapshot_books=len(inputs.records),
        matched_books=matched,
        checked_tracks=checked_tracks,
        checked_local_pdfs=len(raw_pdfs),
        violations=tuple(violations),
        checked_local_corpora=checked_corpora,
    )


def format_toolcall_stamp(report: TreeAuditReport, subcategory_count: int) -> str:
    """항상 눈으로 확인할 수 있는 1줄 툴콜링·그래프 일치 판정 배너를 생성한다."""
    state = "일치" if report.is_clean else "불일치"
    corpus_part = f" · 로컬 코퍼스·OSS {report.checked_local_corpora}건" if report.checked_local_corpora else ""
    return (
        f"🔧 [doctree 툴콜링 완료] category_tree.yaml 분류 그래프 {state} 확인 "
        f"(세부분야 {subcategory_count}개 · 스냅샷 {report.matched_books}/{report.total_snapshot_books}권"
        f"{corpus_part} · 트랙 {report.checked_tracks}개 · 로컬 PDF {report.checked_local_pdfs}개 · 위반 {len(report.violations)}건)\n"
    )


def format_tree_audit_report(report: TreeAuditReport) -> str:
    """터미널 출력용 `category_tree.yaml` 분류 그래프 감사 리포트를 생성한다."""
    badge = "✅ category_tree.yaml 분류 그래프 검증 통과" if report.is_clean else "❌ category_tree.yaml 분류 그래프 위반 감지"
    corpus_part = f" · 로컬 코퍼스·OSS {report.checked_local_corpora}건" if report.checked_local_corpora else ""
    lines = [
        f"{badge}: 스냅샷 {report.matched_books}/{report.total_snapshot_books}권 일치"
        f"{corpus_part} · 트랙 {report.checked_tracks}개 · 로컬 PDF {report.checked_local_pdfs}개 · 위반 {len(report.violations)}건"
    ]
    lines.extend(
        f"  [{v.kind}] {v.target} — {v.detail}"
        for v in report.violations[:25]
    )
    if len(report.violations) > 25:
        lines.append(f"  ... 외 {len(report.violations) - 25}건")
    return "\n".join(lines) + "\n"


def _seed_clean_self_check_ws(ws: Path) -> tuple[bytes, str]:
    pdf_bytes = b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\n"
    sha = hashlib.sha256(pdf_bytes).hexdigest()
    book_dir = ws / "databases" / "contents" / "TestSql"
    book_dir.mkdir(parents=True, exist_ok=True)
    (book_dir / "TestSql.pdf").write_bytes(pdf_bytes)
    (ws / "databases" / "content_data" / "TestSql").mkdir(parents=True, exist_ok=True)
    (ws / "databases" / "practice" / "TestSql").mkdir(parents=True, exist_ok=True)
    return pdf_bytes, sha


def _eval_self_check_case(
    case_name: str,
    expected: TreeViolationKind | None,
    mutator: Callable[[Path, bytes], Any],
) -> SelfCheckCaseResult:
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        pdf_bytes, sha = _seed_clean_self_check_ws(ws)
        base_rec = {"id": "f1", "name": "TestSql.pdf", "sha256": sha, "size_bytes": len(pdf_bytes)}
        default_inputs = TreeAuditInputs(
            records=(base_rec,),
            subcategory_ids=("databases.sql",),
            assignments_by_id={"f1": "databases.sql"},
            workspace_dir=ws,
        )
        res = mutator(ws, pdf_bytes)
        custom_inputs = res if isinstance(res, TreeAuditInputs) else default_inputs
        rep = audit_workspace_book_tree(custom_inputs)
        found_kinds = {v.kind for v in rep.violations}
        passed = rep.is_clean if expected is None else (expected in found_kinds)
        return SelfCheckCaseResult(case_name=case_name, expected_kind=expected, passed=passed)


def _build_local_corpus_fault_inputs(ws: Path, pdf_bytes: bytes, *, missing_mode: bool) -> TreeAuditInputs:
    sha = hashlib.sha256(pdf_bytes).hexdigest()
    cmap = ws / "local_corpus_map.yaml"
    if missing_mode:
        save_local_corpus_map(
            cmap,
            (LocalCorpusEntry("contents:law/건축법", "contents", "law", "건축법", "law.architecture-fire-safety"),),
        )
    else:
        save_local_corpus_map(cmap, ())
        unreg_dir = ws / "law" / "contents" / "미등록법령"
        unreg_dir.mkdir(parents=True)
        (unreg_dir / "미등록법령.md").write_text("# 미등록\n", encoding="utf-8")
    return TreeAuditInputs(
        records=({"id": "f1", "name": "TestSql.pdf", "sha256": sha, "size_bytes": len(pdf_bytes)},),
        subcategory_ids=("databases.sql", "law.architecture-fire-safety"),
        assignments_by_id={"f1": "databases.sql"},
        workspace_dir=ws,
        local_corpus_map_path=cmap,
    )


def run_tree_auditor_self_check() -> tuple[bool, tuple[SelfCheckCaseResult, ...]]:  # ---- 4
    """격리 샌드박스에 정상 케이스 1건 + 8대 고의 결함을 주입해 검증기 포착 능력을 자가 증명한다."""
    uk = TreeViolationKind
    cases: list[tuple[str, TreeViolationKind | None, Callable[[Path, bytes], Any]]] = [
        ("clean_canonical_tree", None, lambda _ws, _b: None),
        (
            "fault_unmapped_category",
            uk.UNMAPPED_CATEGORY,
            lambda ws, _b: TreeAuditInputs(({"id": "u1", "name": "U.pdf", "sha256": "0" * 64},), ("unknown.sub",), {}, ws),
        ),
        (
            "fault_missing_drive_book",
            uk.MISSING_DRIVE_BOOK,
            lambda ws, _b: TreeAuditInputs(({"id": "m1", "name": "M.pdf", "sha256": "f" * 64},), ("databases.sql",), {"m1": "databases.sql"}, ws),
        ),
        (
            "fault_wrong_track",
            uk.WRONG_TRACK,
            lambda ws, b: (
                (ws / "databases" / "contents" / "TestSql" / "TestSql.pdf").unlink(),
                (ws / "math" / "contents" / "TestSql").mkdir(parents=True),
                (ws / "math" / "contents" / "TestSql" / "TestSql.pdf").write_bytes(b),
            ),
        ),
        (
            "fault_nested_pdf_path",
            uk.NON_FLAT_PDF_PATH,
            lambda ws, b: (
                (ws / "databases" / "contents" / "nested" / "sub").mkdir(parents=True),
                (ws / "databases" / "contents" / "nested" / "sub" / "BadDepth.pdf").write_bytes(b),
            ),
        ),
        (
            "fault_corrupt_pdf_bytes",
            uk.CORRUPT_LOCAL_PDF,
            lambda ws, _b: (
                (ws / "databases" / "contents" / "BadFile").mkdir(parents=True),
                (ws / "databases" / "contents" / "BadFile" / "BadFile.pdf").write_bytes(b"NOT_A_PDF_NO_EOF"),
            ),
        ),
        ("fault_orphan_practice_dir", uk.ORPHAN_MIRROR_DIR, lambda ws, _b: (ws / "databases" / "practice" / "GhostBook").mkdir(parents=True)),
        ("fault_missing_local_corpus", uk.MISSING_LOCAL_CORPUS, lambda ws, b: _build_local_corpus_fault_inputs(ws, b, missing_mode=True)),
        ("fault_unregistered_local_corpus", uk.UNREGISTERED_LOCAL_CORPUS, lambda ws, b: _build_local_corpus_fault_inputs(ws, b, missing_mode=False)),
    ]
    results = tuple(_eval_self_check_case(name, exp, fn) for name, exp, fn in cases)
    return all(r.passed for r in results), results


def format_self_check_report(all_passed: bool, results: tuple[SelfCheckCaseResult, ...]) -> str:
    """자가진단(결함 주입 검증) 결과 요약 문자열을 반환한다."""
    passed_cnt = sum(1 for r in results if r.passed)
    badge = "✅ 검증기 자가진단 통과" if all_passed else "❌ 검증기 자가진단 실패"
    lines = [f"{badge} ({passed_cnt}/{len(results)} 시나리오 정확 판정)"]
    for r in results:
        mark = "PASS" if r.passed else "FAIL"
        exp_str = "정상 통과" if r.expected_kind is None else f"결함 포착:{r.expected_kind}"
        lines.append(f"  • [{mark}] {r.case_name} ({exp_str})")
    return "\n".join(lines) + "\n"


# ======== 노트 ========
# 1 세부분야 -> 트랙 고정 매핑
#   설명: category_tree.yaml의 81개 세부분야 전체를 layout.yaml의 15개 handcrafted 트랙에 1:1 대응시킨다. 파일명·폴더명으로 추측하지 않는다.
# 2 미배치 도서 일괄 계획
#   설명: 로컬에 없는 드라이브 도서를 SHA-256 기준으로 중복 제거한 뒤 정준 경로(<트랙>/contents/<도서명>/<도서명>.pdf)로 배정한다.
# 3 category_tree.yaml 분류 그래프 통합 감사
#   설명: 세부분야 매핑 완전성, 스냅샷 전수 존재, 로컬 코퍼스·오픈소스 양방향 등록, 트랙 정배치, 1단계 평탄 경로·NFC 일치, PDF 헤더/EOF 무결성, 고아 미러 폴더 부재를 한 번에 검사한다.
# 4 결함 주입 자가진단(--self-check)
#   설명: 임시 샌드박스에 정상 트리 1건과 8대 위반 트리를 실제로 만들어 검증기가 거짓 통과 없이 모두 포착하는지 스스로 증명한다.
