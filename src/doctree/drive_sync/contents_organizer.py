# ---
# title: contents_organizer
# description: contents/ 하위 PDF를 contents/<파일명>/<파일명>.pdf 평탄 구조로 원자적 이동(organize)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-18'
# updated_date: '2026-12-04'
# ---
"""로컬 프로젝트 `contents/` 내 PDF를 `contents/<도서명>/<도서명>.pdf` 1단계 평탄 구조로 정리한다 (`doctree organize`)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from doctree.drive_sync.workspace_sync_engine import scan_workspace_contents
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import (
    WORKSPACE_DIR,
    PathLike,
    discover_local_pdfs,
    normalize_nfc,
)

__all__ = [
    "RelocationMove",
    "RelocationPlan",
    "apply_contents_relocation",
    "format_relocation_plan",
    "plan_contents_relocation",
    "resolve_project_dir",
]


@dataclass(frozen=True, slots=True)
class RelocationMove:
    """단일 PDF 파일의 이동 대상 쌍 (또는 충돌 항목)."""

    source: Path
    destination: Path


@dataclass(frozen=True, slots=True)
class RelocationPlan:
    """프로젝트별 contents/*.pdf 정리 계획 및 충돌 목록."""

    project_dir: Path
    contents_dir: Path
    moves: tuple[RelocationMove, ...]
    conflicts: tuple[RelocationMove, ...]


def resolve_project_dir(
    project: PathLike,
    *,
    workspace_dir: PathLike | None = None,
) -> Path:
    """프로젝트 경로 또는 이름을 안전하게 해석하고 상위 탈출(`..`)을 차단한다."""
    raw = normalize_nfc(str(project)).strip()
    if not raw or "\\" in raw or not raw.isprintable():
        raise ClassificationError(f"유효하지 않은 프로젝트 경로입니다: {project!r}")
    raw_path = Path(raw)
    if ".." in raw_path.parts:
        raise ClassificationError(f"상위 디렉터리 탈출('..')은 허용되지 않습니다: {project!r}")
    if raw_path.is_absolute():
        return raw_path.resolve()

    ws = Path(workspace_dir or WORKSPACE_DIR).resolve()
    direct = Path(raw).resolve()
    if (direct / "contents").is_dir():
        return direct
    candidate = (ws / raw_path).resolve()
    try:
        candidate.relative_to(ws)
    except ValueError as exc:
        raise ClassificationError(f"워크스페이스 외부 경로는 허용되지 않습니다: {project!r}") from exc
    return candidate


def _resolve_contents_dir(project: PathLike, workspace_dir: PathLike | None) -> tuple[Path, Path]:
    project_dir = resolve_project_dir(project, workspace_dir=workspace_dir)
    contents_dir = project_dir / "contents"
    if not contents_dir.is_dir():
        raise ClassificationError(f"contents/ 디렉터리를 찾을 수 없습니다: {contents_dir}")
    return project_dir, contents_dir


def _discover_candidate_pdfs(contents_dir: Path, *, flatten_nested: bool) -> list[Path]:
    if not flatten_nested:
        return sorted(
            (p for p in contents_dir.iterdir() if p.is_file() and p.suffix.lower() == ".pdf"),
            key=lambda p: normalize_nfc(p.name),
        )
    pdfs = [
        p
        for p in discover_local_pdfs([contents_dir])
        if not any(part.startswith(".") for part in p.relative_to(contents_dir).parts[:-1])
    ]
    return sorted(pdfs, key=lambda p: normalize_nfc(p.relative_to(contents_dir).as_posix()))


def _is_already_canonical_nfc(contents_dir: Path, pdf_path: Path, stem: str, nfc_name: str) -> bool:
    rel_parts = pdf_path.relative_to(contents_dir).parts
    return len(rel_parts) == 2 and rel_parts[0] == stem and rel_parts[1] == nfc_name


def _is_true_conflict(pdf_path: Path, dst_path: Path) -> bool:
    return dst_path.exists() and not os.path.samefile(pdf_path, dst_path)


def plan_contents_relocation(
    project: PathLike,
    *,
    workspace_dir: PathLike | None = None,
    flatten_nested: bool = False,
) -> RelocationPlan:
    """`contents/` 내 PDF 목록을 스캔해 파일 변경 없이 `contents/<도서명>/<도서명>.pdf` 이동 계획을 수립한다."""
    project_dir, contents_dir = _resolve_contents_dir(project, workspace_dir)
    candidates = _discover_candidate_pdfs(contents_dir, flatten_nested=flatten_nested)
    moves: list[RelocationMove] = []
    conflicts: list[RelocationMove] = []
    seen_destinations: set[Path] = set()

    for pdf_path in candidates:
        stem = normalize_nfc(pdf_path.stem).strip()
        nfc_name = f"{stem}.pdf"
        if _is_already_canonical_nfc(contents_dir, pdf_path, stem, nfc_name):
            continue
        dst_path = contents_dir / stem / nfc_name
        item = RelocationMove(source=pdf_path, destination=dst_path)
        if _is_true_conflict(pdf_path, dst_path) or dst_path in seen_destinations:
            conflicts.append(item)
        else:
            seen_destinations.add(dst_path)
            moves.append(item)

    return RelocationPlan(
        project_dir=project_dir,
        contents_dir=contents_dir,
        moves=tuple(moves),
        conflicts=tuple(conflicts),
    )


def _ensure_nfc_book_dir(contents_dir: Path, dst_dir: Path) -> None:
    if dst_dir.is_dir():
        for p in contents_dir.iterdir():
            if os.path.samefile(p, dst_dir) and p.name != dst_dir.name:
                tmp_dir = contents_dir / f".{dst_dir.name}.nfc_dir_tmp"
                p.replace(tmp_dir)
                tmp_dir.replace(dst_dir)
                break
    dst_dir.mkdir(parents=True, exist_ok=True)


def _execute_single_move(contents_dir: Path, move: RelocationMove) -> None:
    tmp_pdf = contents_dir / f".{move.destination.name}.move_tmp"
    move.source.replace(tmp_pdf)
    _ensure_nfc_book_dir(contents_dir, move.destination.parent)
    tmp_pdf.replace(move.destination)


def _clean_single_ancestor_dir(d: Path) -> None:
    for child in list(d.iterdir()):
        if child.name == ".DS_Store" or (child.is_symlink() and not child.exists()):
            child.unlink()
    if not any(d.iterdir()):
        d.rmdir()


def _prune_source_ancestors(contents_dir: Path, moves: tuple[RelocationMove, ...]) -> None:
    ancestors: set[Path] = set()
    for move in moves:
        cur = move.source.parent
        while cur != contents_dir and cur.is_relative_to(contents_dir):
            ancestors.add(cur)
            cur = cur.parent
    for d in sorted(ancestors, key=lambda p: (-len(p.parts), p.as_posix())):
        _clean_single_ancestor_dir(d)


def apply_contents_relocation(
    project: PathLike,
    *,
    workspace_dir: PathLike | None = None,
    cache_path: PathLike | None = None,
    flatten_nested: bool = False,
) -> RelocationPlan:
    """충돌 없는 PDF를 동일 파일시스템 원자적 rename으로 옮기고 빈 구형 하위 폴더와 해시 캐시를 정리한다."""
    plan = plan_contents_relocation(project, workspace_dir=workspace_dir, flatten_nested=flatten_nested)
    for move in plan.moves:
        _execute_single_move(plan.contents_dir, move)
    if flatten_nested and plan.moves:
        _prune_source_ancestors(plan.contents_dir, plan.moves)
    if plan.moves and cache_path is not None:
        ws = Path(workspace_dir or WORKSPACE_DIR).resolve()
        scan_workspace_contents(ws, cache_path=cache_path)
    return plan


def format_relocation_plan(plan: RelocationPlan, *, applied: bool) -> str:
    """터미널에 표시할 정리 계획 또는 완료 요약을 생성한다."""
    proj_name = plan.project_dir.name
    if applied:
        header = f"✅ {proj_name}: 이동 완료 {len(plan.moves)}개 · 충돌 {len(plan.conflicts)}개"
    else:
        suffix = " (실제 이동은 --apply 추가)" if plan.moves else ""
        header = f"📦 {proj_name}: 옮길 PDF {len(plan.moves)}개 · 충돌 {len(plan.conflicts)}개{suffix}"

    lines = [header]
    lines.extend(
        f"  • {m.source.relative_to(plan.project_dir)} ➔ {m.destination.relative_to(plan.project_dir)}"
        for m in plan.moves
    )
    lines.extend(
        f"  ⚠️ 충돌 건너뜀 (대상 존재): {c.source.relative_to(plan.project_dir)} ➔ {c.destination.relative_to(plan.project_dir)}"
        for c in plan.conflicts
    )
    return "\n".join(lines) + "\n"
