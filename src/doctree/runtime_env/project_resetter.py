# ---
# title: project_resetter
# description: 로컬 프로젝트를 순수 레이아웃 뼈대와 contents/ 원본 데이터만 남도록 안전하게 초기화한다
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-30'
# updated_date: '2026-12-12'
# ---
# [왜] 로컬 트랙을 초기화할 때 파생 산출물만 정리하고 contents/ 원본과 .opensource/.book-sources 심볼릭 링크를 보존하며,
#   컨트롤러 하위·상위·상대경로 심링크 조상 우회·contents/ 심링크 탈출 및 깨진 심링크로 인한 원본 삭제·노출 사고를 원천 차단한다.
#   참고: 『굳코드 배드코드』 Ch.4, 『Code Complete 2』 Ch.8(방어적 프로그래밍), 『읽기 쉬운 코드』 Ch.2–3,
#   『데이터 중심 어플리케이션 설계』 Ch.3, OWASP ASVS v5.0 V5.3.2, Unicode UAX #15(https://unicode.org/reports/tr15/),
#   MITRE CWE-22/CWE-59/CWE-367 (https://cwe.mitre.org/data/definitions/59.html).
# [동작] plan_scaffold_reset으로 삭제·보존 계획을 산출(dry-run)하고 apply_scaffold_reset으로
#   중간 심볼릭 링크 탈출을 재검증하며 정리한 뒤 표준 뼈대를 재생성한다.
# [확인] tests/runtime_env/test_project_resetter.py 단위·E2E·상태머신·Hypothesis 테스트 통과.
# [한계] .opensource 및 .book-sources 내부 심볼릭 링크가 가리키는 외부 대상의 유효성 자체는 여기서 복구하지 않는다.
"""로컬 프로젝트를 표준 레이아웃 뼈대 및 `contents/` 원본(raw) 데이터만 남도록 초기화하는 모듈 (`doctree scaffold --reset`)."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import yaml

from doctree.runtime_env.atomic_io import atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.layout_profile_store import get_layout_value, load_layout_profiles
from doctree.runtime_env.project_scaffolder import scaffold_project
from doctree.runtime_env.track_manifest import TRACK_MANIFEST_FILENAME, load_track_manifest
from doctree.runtime_env.workspace_settings import (
    BASE_DIR,
    PROJECT_LAYOUT_PROFILES_FILE,
    WORKSPACE_DIR,
    PathLike,
    normalize_nfc,
)

__all__ = [
    "ScaffoldResetOptions",
    "ScaffoldResetPlan",
    "apply_scaffold_reset",
    "format_scaffold_reset_plan",
    "plan_scaffold_reset",
]

_RAW_BINARY_SUFFIXES: Final[frozenset[str]] = frozenset({".pdf", ".hwp", ".zip", ".epub"})
_TRANSIENT_CONTENT_NAMES: Final[frozenset[str]] = frozenset({".ocr", ".ocr-cache", ".DS_Store", "__pycache__"})
_PROTECTED_ROOT_NAMES: Final[frozenset[str]] = frozenset(
    {".git", "LICENSE", TRACK_MANIFEST_FILENAME, ".gitignore", ".book-sources"}
)
_SYMLINK_PRESERVING_DIRS: Final[frozenset[str]] = frozenset({".opensource", ".book-sources"})


@dataclass(frozen=True, slots=True)
class ScaffoldResetOptions:
    """`doctree scaffold --reset` 계획·실행 옵션."""

    layout_file: PathLike = PROJECT_LAYOUT_PROFILES_FILE
    target_lang: str | None = None
    workspace_dir: PathLike = WORKSPACE_DIR


_DEFAULT_RESET_OPTIONS: Final[ScaffoldResetOptions] = ScaffoldResetOptions()


@dataclass(frozen=True, slots=True)
class ScaffoldResetPlan:
    """프로젝트 뼈대 초기화(Dry-run / Apply) 산출 계획."""

    profile: str
    target_dir: Path
    removed_paths: tuple[str, ...]
    preserved_raw_items: tuple[str, ...]
    track_lang: str | None


def _anchor_logical_path(raw_path: Path) -> Path:
    if raw_path.is_absolute():
        return raw_path
    logical_pwd = os.environ.get("PWD", "")
    if logical_pwd and os.path.isabs(logical_pwd):
        try:
            if os.path.samefile(logical_pwd, os.getcwd()):
                return Path(os.path.normpath(os.path.join(logical_pwd, raw_path)))
        except OSError:
            pass
    return Path(os.path.abspath(raw_path))


def _has_symlink_under_workspace(raw_path: Path, workspace_resolved: Path) -> bool:
    current = _anchor_logical_path(raw_path)
    while True:
        if current.is_symlink():
            return True
        if current.parent == current or current.resolve() == workspace_resolved:
            return False
        current = current.parent


def _verify_safe_reset_target(target_dir: PathLike, workspace_dir: PathLike) -> Path:  # ---- 1
    raw_path = Path(target_dir)
    workspace_resolved = Path(workspace_dir).resolve()
    if raw_path.is_symlink() or _has_symlink_under_workspace(raw_path, workspace_resolved):
        raise ClassificationError(f"심볼릭 링크 디렉토리는 초기화할 수 없습니다: {raw_path}")
    resolved = raw_path.resolve()
    controller_resolved = BASE_DIR.resolve()
    if (
        resolved.is_relative_to(controller_resolved)
        or controller_resolved.is_relative_to(resolved)
        or workspace_resolved.is_relative_to(resolved)
    ):
        raise ClassificationError(f"보호된 컨트롤러·워크스페이스 루트는 초기화할 수 없습니다: {resolved}")
    return resolved


def _is_under_any(candidate: Path, ancestors: list[Path]) -> bool:
    return any(anc in candidate.parents for anc in ancestors)


def _is_direct_non_transient_file(entry: Path) -> bool:
    return entry.name not in _TRANSIENT_CONTENT_NAMES and (entry.is_file() or entry.is_symlink())


def _is_direct_non_transient_dir(entry: Path) -> bool:
    return entry.name not in _TRANSIENT_CONTENT_NAMES and entry.is_dir() and not entry.is_symlink()


def _is_raw_binary_file(entry: Path) -> bool:
    return entry.is_file() and not entry.is_symlink() and entry.suffix.lower() in _RAW_BINARY_SUFFIXES


def _scan_content_subdir(content_subdir: Path) -> tuple[list[Path], list[Path]]:  # ---- 2
    entries = list(content_subdir.iterdir())
    direct_files = sorted(entry for entry in entries if _is_direct_non_transient_file(entry))
    direct_dirs = [entry for entry in entries if _is_direct_non_transient_dir(entry)]
    raw_binary_files = [entry for entry in direct_files if _is_raw_binary_file(entry)]
    if raw_binary_files:
        derived_files = [entry for entry in direct_files if entry not in raw_binary_files]
        return derived_files, raw_binary_files
    if direct_files or direct_dirs:
        return [], [content_subdir]
    return [content_subdir], []


def _collect_transient_entries(contents_dir: Path) -> list[Path]:
    found = [entry for entry in contents_dir.rglob("*") if entry.name in _TRANSIENT_CONTENT_NAMES]
    found.sort(key=lambda item: len(item.parts))
    pruned: list[Path] = []
    for candidate in found:
        if not _is_under_any(candidate, pruned):
            pruned.append(candidate)
    return pruned


def _plan_contents_cleanup(contents_dir: Path) -> tuple[list[Path], list[Path]]:
    if not contents_dir.is_dir() or contents_dir.is_symlink():
        return [], []
    removed = _collect_transient_entries(contents_dir)
    preserved: list[Path] = []
    for child in sorted(contents_dir.iterdir()):
        if child.name in _TRANSIENT_CONTENT_NAMES:
            continue
        if child.is_dir() and not child.is_symlink():
            subdir_removed, subdir_preserved = _scan_content_subdir(child)
            removed.extend(subdir_removed)
            preserved.extend(subdir_preserved)
        elif child.name.startswith("_") and child.suffix.lower() == ".json":
            removed.append(child)
        else:
            preserved.append(child)
    return removed, preserved


def _collect_dir_clutter(
    project_root: Path,
    dir_path: Path,
    relative_dir: str,
    required_files: set[str],
) -> list[Path]:
    if not dir_path.is_dir() or dir_path.is_symlink():
        return []
    if relative_dir in _SYMLINK_PRESERVING_DIRS:
        return [item for item in sorted(dir_path.iterdir()) if not item.is_symlink()]
    normalized_required = {normalize_nfc(required_file) for required_file in required_files}
    return [
        item
        for item in sorted(dir_path.iterdir())
        if normalize_nfc(item.relative_to(project_root).as_posix()) not in normalized_required
    ]


def _plan_non_content_cleanup(
    project_root: Path,
    profile_dirs: set[str],
    required_files: set[str],
    content_dir: str,
) -> list[Path]:  # ---- 3
    if not project_root.is_dir():
        return []
    allowed_root = {
        normalize_nfc(name)
        for name in (
            _PROTECTED_ROOT_NAMES
            | profile_dirs
            | {required_file for required_file in required_files if "/" not in required_file}
        )
    }
    removed = [
        entry
        for entry in sorted(project_root.iterdir())
        if normalize_nfc(entry.name) not in allowed_root
    ]
    for relative_dir in sorted(profile_dirs - {content_dir}):
        removed.extend(_collect_dir_clutter(project_root, project_root / relative_dir, relative_dir, required_files))
    return removed


def _resolve_reset_track_lang(project_root: Path, normalized_profile: str, explicit_lang: str | None) -> str | None:
    if normalized_profile != "handcrafted":
        return None
    if explicit_lang is not None:
        cleaned = normalize_nfc(explicit_lang).strip()
        if not cleaned:
            raise ClassificationError("--lang 값은 비어 있을 수 없습니다.")
        return cleaned
    existing = load_track_manifest(project_root) if project_root.is_dir() else None
    return existing.target_lang if existing is not None else "python"


def _rel_posix_tuple(project_root: Path, paths: list[Path]) -> tuple[str, ...]:
    rels = sorted({normalize_nfc(entry.relative_to(project_root).as_posix()) for entry in paths})
    return tuple(rels)


def plan_scaffold_reset(
    profile: str,
    target_dir: PathLike,
    *,
    options: ScaffoldResetOptions = _DEFAULT_RESET_OPTIONS,
) -> ScaffoldResetPlan:  # ---- 4
    """파일시스템을 수정하지 않고 뼈대 초기화 삭제·보존 대상을 산출한다(Dry-run)."""
    project_root = _verify_safe_reset_target(target_dir, options.workspace_dir)
    layout_doc = load_layout_profiles(options.layout_file)
    profile_spec = get_layout_value(layout_doc, profile=profile)
    normalized_profile = normalize_nfc(profile).strip()

    profile_dirs = set(profile_spec["directories"])
    required_files = set(profile_spec["required_files"])
    content_dir = str(profile_spec.get("content_dir", "contents"))
    track_lang = _resolve_reset_track_lang(project_root, normalized_profile, options.target_lang)

    non_content_removed = _plan_non_content_cleanup(project_root, profile_dirs, required_files, content_dir)
    content_removed, raw_preserved = _plan_contents_cleanup(project_root / content_dir)
    return ScaffoldResetPlan(
        profile=normalized_profile,
        target_dir=project_root,
        removed_paths=_rel_posix_tuple(project_root, [*non_content_removed, *content_removed]),
        preserved_raw_items=_rel_posix_tuple(project_root, raw_preserved),
        track_lang=track_lang,
    )


def _assert_no_symlink_parent(project_root: Path, target: Path) -> None:
    current = target.parent
    while current != project_root and current.parent != current:
        if current.is_symlink():
            raise ClassificationError(f"삭제 경로의 상위 디렉터리가 심볼릭 링크로 변조되었습니다: {current}")
        current = current.parent


def _unlink_or_rmtree(path: Path, *, boundary_root: Path | None = None) -> None:
    if boundary_root is not None:
        _assert_no_symlink_parent(boundary_root, path)
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _write_clean_track_manifest(project_root: Path, target_lang: str) -> None:  # ---- 5
    existing = load_track_manifest(project_root) if project_root.is_dir() else None
    track_name = existing.track if existing is not None else normalize_nfc(project_root.name)
    langs = (
        list(existing.content_langs)
        if (existing is not None and existing.content_langs and existing.target_lang == target_lang)
        else [target_lang]
    )
    payload: dict[str, object] = {
        "schema_version": 1,
        "track": track_name,
        "target_lang": target_lang,
        "content_langs": langs,
        "docs_in_readme": False,
    }
    if existing is not None:
        runner_dict = {
            key: list(vals)
            for key, vals in (
                ("compile_check", existing.runner.compile_check),
                ("run", existing.runner.run),
                ("test", existing.runner.test),
            )
            if vals
        }
        if runner_dict:
            payload["runner"] = runner_dict
    rendered = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
    atomic_write_text(project_root / TRACK_MANIFEST_FILENAME, rendered)


def apply_scaffold_reset(
    profile: str,
    target_dir: PathLike,
    *,
    options: ScaffoldResetOptions = _DEFAULT_RESET_OPTIONS,
) -> ScaffoldResetPlan:
    """산출된 초기화 계획을 실제 파일시스템에 반영하고 순수 레이아웃 뼈대를 재생성한다."""
    plan = plan_scaffold_reset(profile, target_dir, options=options)
    layout_doc = load_layout_profiles(options.layout_file)
    profile_spec = get_layout_value(layout_doc, profile=plan.profile)
    project_root = plan.target_dir
    project_root.mkdir(parents=True, exist_ok=True)

    for relative_path in sorted(plan.removed_paths, key=lambda item: item.count("/"), reverse=True):
        _unlink_or_rmtree(project_root / relative_path, boundary_root=project_root)

    if plan.track_lang is not None:
        _write_clean_track_manifest(project_root, plan.track_lang)

    clean_ignores = "\n".join(normalize_nfc(entry).strip() for entry in profile_spec["gitignore_entries"])
    atomic_write_text(project_root / ".gitignore", f"{clean_ignores}\n")
    scaffold_project(plan.profile, project_root, layout_file=options.layout_file, overwrite=True)
    return plan


def format_scaffold_reset_plan(plan: ScaffoldResetPlan, *, applied: bool) -> str:
    """터미널 출력용 뼈대 초기화 계획·결과 요약 문자열을 생성한다."""
    mode_label = "적용 완료" if applied else "미리보기(Dry-run, 실제 반영은 --apply)"
    lines = [
        f"🧹 프로젝트 뼈대 초기화 [{mode_label}]: {plan.target_dir} (프로필: {plan.profile})",
        f"  • 정리 대상: {len(plan.removed_paths)}개 · 보존된 contents 원본: {len(plan.preserved_raw_items)}개",
    ]
    lines.extend(f"    - [삭제] {relative_path}" for relative_path in plan.removed_paths[:15])
    if len(plan.removed_paths) > 15:
        lines.append(f"    ... 외 {len(plan.removed_paths) - 15}개")
    return "\n".join(lines) + "\n"


# ======== 노트 ========
# 1 보호 대상 방어
#   설명: doctree 컨트롤러 자신·하위·상위, 워크스페이스 루트·상위, 심볼릭 링크 경로가 실수로 초기화되지 않도록 차단한다.
#   참고: 『Code Complete 2』 Ch.8, CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
# 2 contents/ 원본 보존 규칙
#   설명: 실제 정규 파일(is_file and not is_symlink)인 원본 바이너리가 있을 때만 파생 텍스트를 정리해 깨진 심링크 오탐을 막는다.
# 3 비-contents 영역 정리
#   설명: macOS APFS NFD 디렉터리명도 NFC로 정규화해 비교하므로 정상 폴더가 삭제 대상으로 오분류되지 않는다.
#   참고: Unicode UAX #15 (https://unicode.org/reports/tr15/)
# 4 Dry-run 계획 수립
#   설명: 기본적으로 파일을 지우지 않고 삭제·보존 목록만 결정론적으로 계산한다.
# 5 트랙 매니페스트 정규화
#   설명: 구형 cli_entrypoint나 레거시 gitignore 오버라이드를 걷어내어 표준 scripts/*.sh 6종과 .gitignore를 맞춘다.
