# ---
# title: contents_organizer
# description: contents/ 하위 PDF를 contents/<파일명>/<파일명>.pdf 평탄 구조로 원자적 이동(organize)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-18'
# updated_date: '2026-12-12'
# ---
# [왜] APFS 대소문자 비구분 충돌·기존 비-디렉터리 파일 충돌·동시 실행 고정 임시파일 경합·장문 파일명 ENAMETOOLONG·
#   심볼릭 링크 탈출 이동(CWE-59)·중간 실패 시 PDF 유실(고아 임시파일 잔류)을 방지하면서 contents/ 하위 도서를 1단계 NFC 정준 구조로 정리한다.
#   참고: 『데이터 중심 어플리케이션 설계』 Ch.3, 『굳코드 배드코드』 Ch.4, 『리팩터링 2판』 Split Phase,
#   『실용주의 프로그래머』 Ch.2(DRY), 『Code Complete 2』 오류 복구·롤백,
#   OWASP ASVS v5.0 V5.3.2, POSIX.1-2024 NAME_MAX/rename(2), MITRE CWE-59/CWE-367.
# [동작] 입력: 프로젝트 경로·workspace_dir·flatten_nested → 처리: 대소문자·파일 충돌 검사 후
#   PID+난수 고유 임시파일 경유 원자적 이동(실패 시 원본 복구 롤백) 및 빈 상위 폴더 정리 → 출력: RelocationPlan.
# [확인] pytest tests/drive_sync/test_contents_organizer.py (충돌·APFS 대소문자·실패 롤백·Stateful·Hypothesis).
# [한계] 서로 다른 파일시스템(EXDEV) 간 이동은 지원하지 않으며 동일 프로젝트 contents/ 내부 이동만 수행한다.
"""로컬 프로젝트 `contents/` 내 PDF를 `contents/<도서명>/<도서명>.pdf` 1단계 평탄 구조로 정리한다 (`doctree organize`)."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from doctree.drive_sync.workspace_sync_engine import scan_workspace_contents
from doctree.runtime_env.atomic_io import build_temp_prefix
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.pdf_primitives import discover_local_pdfs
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

    workspace_root = Path(workspace_dir or WORKSPACE_DIR).resolve()
    direct = Path(raw).resolve()
    if (direct / "contents").is_dir():
        return direct
    candidate = (workspace_root / raw_path).resolve()
    try:
        candidate.relative_to(workspace_root)
    except ValueError as exc:
        raise ClassificationError(f"워크스페이스 외부 경로는 허용되지 않습니다: {project!r}") from exc
    return candidate


def _resolve_contents_dir(project: PathLike, workspace_dir: PathLike | None) -> tuple[Path, Path]:
    project_dir = resolve_project_dir(project, workspace_dir=workspace_dir)
    contents_dir = project_dir / "contents"
    if contents_dir.is_symlink():
        raise ClassificationError(f"심볼릭 링크 contents/ 디렉터리는 허용되지 않습니다: {contents_dir}")
    if not contents_dir.is_dir():
        raise ClassificationError(f"contents/ 디렉터리를 찾을 수 없습니다: {contents_dir}")
    return project_dir, contents_dir


def _discover_candidate_pdfs(contents_dir: Path, *, flatten_nested: bool) -> list[Path]:
    if not flatten_nested:
        return sorted(
            (
                entry
                for entry in contents_dir.iterdir()
                if not entry.is_symlink() and entry.is_file() and entry.suffix.lower() == ".pdf"
            ),
            key=lambda entry: normalize_nfc(entry.name),
        )
    pdfs = [
        entry
        for entry in discover_local_pdfs([contents_dir])
        if not entry.is_symlink()
        and not any(part.startswith(".") for part in entry.relative_to(contents_dir).parts[:-1])
    ]
    return sorted(pdfs, key=lambda entry: normalize_nfc(entry.relative_to(contents_dir).as_posix()))


def _is_already_canonical_nfc(contents_dir: Path, pdf_path: Path, stem: str, nfc_name: str) -> bool:
    rel_parts = pdf_path.relative_to(contents_dir).parts
    return len(rel_parts) == 2 and rel_parts[0] == stem and rel_parts[1] == nfc_name


def _is_true_conflict(pdf_path: Path, destination_pdf_path: Path) -> bool:  # ---- 1
    destination_book_dir = destination_pdf_path.parent
    if destination_book_dir.exists() and not destination_book_dir.is_dir():
        return True
    return destination_pdf_path.exists() and not os.path.samefile(pdf_path, destination_pdf_path)


def _validate_book_stem(pdf_path: Path) -> str:
    stem = normalize_nfc(pdf_path.stem).strip()
    if not stem or stem in (".", "..") or "/" in stem or "\\" in stem:
        raise ClassificationError(f"정준 도서 폴더명으로 사용할 수 없는 파일명입니다: {pdf_path.name!r}")
    return stem


def _assert_safe_relocation_target(destination_pdf_path: Path) -> None:
    destination_book_dir = destination_pdf_path.parent
    if destination_book_dir.is_symlink() or destination_pdf_path.is_symlink():
        raise ClassificationError(f"심볼릭 링크 대상 경로로 이동할 수 없습니다: {destination_pdf_path}")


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
    seen_destination_keys: set[tuple[str, str]] = set()

    for pdf_path in candidates:
        stem = _validate_book_stem(pdf_path)
        nfc_name = f"{stem}.pdf"
        if _is_already_canonical_nfc(contents_dir, pdf_path, stem, nfc_name):
            seen_destination_keys.add((stem.casefold(), nfc_name.casefold()))
            continue
        destination_pdf_path = contents_dir / stem / nfc_name
        _assert_safe_relocation_target(destination_pdf_path)
        destination_key = (stem.casefold(), nfc_name.casefold())
        item = RelocationMove(source=pdf_path, destination=destination_pdf_path)
        if _is_true_conflict(pdf_path, destination_pdf_path) or destination_key in seen_destination_keys:
            conflicts.append(item)
        else:
            seen_destination_keys.add(destination_key)
            moves.append(item)

    return RelocationPlan(
        project_dir=project_dir,
        contents_dir=contents_dir,
        moves=tuple(moves),
        conflicts=tuple(conflicts),
    )


def _unique_temp_path(parent_dir: Path, label: str, suffix: str) -> Path:  # ---- 2
    token = secrets.token_hex(4)
    return parent_dir / f"{build_temp_prefix(label)}{token}.{suffix}"


def _rename_nfd_dir_to_nfc(contents_dir: Path, existing_entry: Path, destination_book_dir: Path) -> None:
    temp_dir = _unique_temp_path(contents_dir, destination_book_dir.name, "nfc_dir_tmp")
    existing_entry.replace(temp_dir)
    try:
        temp_dir.replace(destination_book_dir)
    except BaseException:
        if temp_dir.exists() and not existing_entry.exists():
            temp_dir.replace(existing_entry)
        raise


def _ensure_nfc_book_dir(contents_dir: Path, destination_book_dir: Path) -> None:
    if destination_book_dir.exists() and not destination_book_dir.is_dir():
        raise ClassificationError(f"대상 도서 폴더 위치에 비-디렉터리 파일이 존재합니다: {destination_book_dir}")
    if destination_book_dir.is_dir():
        for existing_entry in contents_dir.iterdir():
            if os.path.samefile(existing_entry, destination_book_dir) and existing_entry.name != destination_book_dir.name:
                _rename_nfd_dir_to_nfc(contents_dir, existing_entry, destination_book_dir)
                break
    destination_book_dir.mkdir(parents=True, exist_ok=True)


def _execute_single_move(contents_dir: Path, move: RelocationMove) -> None:  # ---- 3
    temp_pdf_path = _unique_temp_path(contents_dir, move.destination.name, "move_tmp")
    move.source.replace(temp_pdf_path)
    try:
        _ensure_nfc_book_dir(contents_dir, move.destination.parent)
        temp_pdf_path.replace(move.destination)
    except BaseException:
        if temp_pdf_path.exists() and not move.source.exists():
            temp_pdf_path.replace(move.source)
        raise


def _clean_single_ancestor_dir(ancestor_dir: Path) -> None:
    for child in list(ancestor_dir.iterdir()):
        if child.name == ".DS_Store" or (child.is_symlink() and not child.exists()):
            child.unlink()
    if not any(ancestor_dir.iterdir()):
        ancestor_dir.rmdir()


def _prune_source_ancestors(contents_dir: Path, moves: tuple[RelocationMove, ...]) -> None:
    ancestors: set[Path] = set()
    for move in moves:
        current_dir = move.source.parent
        while current_dir != contents_dir and current_dir.is_relative_to(contents_dir):
            ancestors.add(current_dir)
            current_dir = current_dir.parent
    for ancestor_dir in sorted(ancestors, key=lambda entry: (-len(entry.parts), entry.as_posix())):
        _clean_single_ancestor_dir(ancestor_dir)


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
        workspace_root = Path(workspace_dir or WORKSPACE_DIR).resolve()
        scan_workspace_contents(workspace_root, cache_path=cache_path)
    return plan


def format_relocation_plan(plan: RelocationPlan, *, applied: bool) -> str:
    """터미널에 표시할 정리 계획 또는 완료 요약을 생성한다."""
    project_name = plan.project_dir.name
    if applied:
        header = f"✅ {project_name}: 이동 완료 {len(plan.moves)}개 · 충돌 {len(plan.conflicts)}개"
    else:
        suffix = " (실제 이동은 --apply 추가)" if plan.moves else ""
        header = f"📦 {project_name}: 옮길 PDF {len(plan.moves)}개 · 충돌 {len(plan.conflicts)}개{suffix}"

    lines = [header]
    lines.extend(
        f"  • {move.source.relative_to(plan.project_dir)} ➔ {move.destination.relative_to(plan.project_dir)}"
        for move in plan.moves
    )
    lines.extend(
        f"  ⚠️ 충돌 건너뜀 (대상 존재): {conflict.source.relative_to(plan.project_dir)} ➔ {conflict.destination.relative_to(plan.project_dir)}"
        for conflict in plan.conflicts
    )
    return "\n".join(lines) + "\n"


# ======== 노트 ========
# 1 파일·대소문자 충돌 사전 차단
#   설명: 대상 도서 폴더 위치에 일반 파일이 이미 있거나 APFS 대소문자 비구분 환경에서 Book.pdf/book.pdf가 같은 목적지로 몰리면 충돌로 분류해 덮어쓰기를 막는다.
# 2 동시 실행 안전 고유 임시 경로
#   설명: 고정 접미사(.move_tmp) 대신 PID와 8자리 무작위 16진 토큰을 조합해 다중 프로세스 경합을 차단한다 (CWE-367).
# 3 실패 시 원본 복구 롤백
#   설명: 임시 이동 후 디렉터리 생성 또는 최종 replace가 실패(ENOSPC 등)하면 임시 PDF를 원래 위치로 즉시 복원해 데이터 유실을 막는다.
