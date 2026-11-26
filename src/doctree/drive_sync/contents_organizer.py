# ---
# title: contents_organizer
# description: contents/ 바로 아래 놓인 PDF를 contents/<파일명>/<파일명>.pdf로 원자적 이동(organize)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-18'
# updated_date: '2026-11-18'
# ---
"""로컬 프로젝트 `contents/` 바로 아래 놓인 PDF를 `contents/<도서명>/<도서명>.pdf`로 정리한다 (`doctree organize`)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from doctree.drive_sync.workspace_sync_engine import scan_workspace_contents
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import WORKSPACE_DIR, PathLike, normalize_nfc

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


def plan_contents_relocation(
    project: PathLike,
    *,
    workspace_dir: PathLike | None = None,
) -> RelocationPlan:
    """`contents/` 바로 아래 놓인 `*.pdf` 목록을 스캔해 파일 변경 없이 이동 계획을 수립한다."""
    project_dir, contents_dir = _resolve_contents_dir(project, workspace_dir)
    root_pdfs = sorted(
        (p for p in contents_dir.iterdir() if p.is_file() and p.suffix.lower() == ".pdf"),
        key=lambda p: normalize_nfc(p.name),
    )
    moves: list[RelocationMove] = []
    conflicts: list[RelocationMove] = []
    for pdf_path in root_pdfs:
        stem = normalize_nfc(pdf_path.stem).strip()
        dst_path = contents_dir / stem / normalize_nfc(pdf_path.name)
        item = RelocationMove(source=pdf_path, destination=dst_path)
        (conflicts if dst_path.exists() else moves).append(item)

    return RelocationPlan(
        project_dir=project_dir,
        contents_dir=contents_dir,
        moves=tuple(moves),
        conflicts=tuple(conflicts),
    )


def apply_contents_relocation(
    project: PathLike,
    *,
    workspace_dir: PathLike | None = None,
    cache_path: PathLike | None = None,
) -> RelocationPlan:
    """충돌 없는 `contents/*.pdf`를 동일 파일시스템 원자적 rename으로 옮기고 로컬 해시 캐시를 갱신한다."""
    plan = plan_contents_relocation(project, workspace_dir=workspace_dir)
    for move in plan.moves:
        move.destination.parent.mkdir(parents=True, exist_ok=True)
        move.source.replace(move.destination)

    if cache_path and plan.moves:
        ws = Path(workspace_dir or plan.project_dir.parent).resolve()
        scan_workspace_contents(ws, cache_path=cache_path)
    return plan


def format_relocation_plan(plan: RelocationPlan, *, applied: bool = False) -> str:
    """정리 미리보기 또는 실행 결과를 사람이 읽기 좋은 보고서 문자열로 포맷한다."""
    header = (
        f"📦 {plan.project_dir.name}: "
        f"{'이동 완료' if applied else '옮길 PDF'} {len(plan.moves)}개 · 충돌 {len(plan.conflicts)}개"
    )
    lines = [header]
    for move in plan.moves:
        src_rel = move.source.relative_to(plan.project_dir).as_posix()
        dst_rel = move.destination.relative_to(plan.project_dir).as_posix()
        lines.append(f"- {src_rel} ➔ {dst_rel}")
    for conflict in plan.conflicts:
        src_rel = conflict.source.relative_to(plan.project_dir).as_posix()
        dst_rel = conflict.destination.relative_to(plan.project_dir).as_posix()
        lines.append(f"⚠️ 충돌 건너뜀 (대상 이미 존재): {src_rel} ✕ {dst_rel}")
    if not applied and plan.moves:
        lines.append("(미리보기입니다. 실제로 옮기려면 --apply)")
    return "\n".join(lines) + "\n"
