# ---
# title: project_resetter
# description: 로컬 프로젝트를 순수 레이아웃 뼈대와 contents/ 원본 데이터만 남도록 초기화한다
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-30'
# updated_date: '2026-12-11'
# ---
# [왜] 로컬 트랙을 초기화할 때 파생 산출물만 정리하고 contents/ 원본과 .opensource/.book-sources 심볼릭 링크를 안전하게 보존한다.
# [동작] plan_scaffold_reset으로 삭제·보존 계획을 산출(dry-run)하고 apply_scaffold_reset으로 원자적 정리 후 표준 뼈대를 재생성한다.
# [확인] tests/runtime_env/test_project_resetter.py 단위·E2E·Hypothesis 멱등성 테스트 통과.
# [한계] .opensource 및 .book-sources 내부 심볼릭 링크가 가리키는 외부 대상의 유효성 자체는 여기서 복구하지 않는다.
"""로컬 프로젝트를 표준 레이아웃 뼈대 및 `contents/` 원본(raw) 데이터만 남도록 초기화하는 모듈 (`doctree scaffold --reset`)."""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import yaml

from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.layout_profile_store import get_layout_value, load_layout_profiles
from doctree.runtime_env.project_scaffolder import scaffold_project
from doctree.runtime_env.track_manifest import TRACK_MANIFEST_FILENAME, load_track_manifest
from doctree.runtime_env.workspace_settings import (
    BASE_DIR,
    PROJECT_LAYOUT_PROFILES_FILE,
    WORKSPACE_DIR,
    PathLike,
    atomic_write_text,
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


def _verify_safe_reset_target(target_dir: PathLike, workspace_dir: PathLike) -> Path:  # ---- 1
    raw_path = Path(target_dir)
    if raw_path.is_symlink():
        raise ClassificationError(f"심볼릭 링크 디렉토리는 초기화할 수 없습니다: {raw_path}")
    resolved = raw_path.resolve()
    ws_resolved = Path(workspace_dir).resolve()
    if resolved in {BASE_DIR.resolve(), ws_resolved}:
        raise ClassificationError(f"보호된 컨트롤러·워크스페이스 루트는 초기화할 수 없습니다: {resolved}")
    return resolved


def _is_under_any(candidate: Path, ancestors: list[Path]) -> bool:
    return any(anc in candidate.parents for anc in ancestors)


def _scan_content_subdir(sub: Path) -> tuple[list[Path], list[Path]]:  # ---- 2
    direct_files = sorted(p for p in sub.iterdir() if (p.is_file() or p.is_symlink()) and p.name not in _TRANSIENT_CONTENT_NAMES)
    direct_dirs = [p for p in sub.iterdir() if p.is_dir() and not p.is_symlink() and p.name not in _TRANSIENT_CONTENT_NAMES]
    bin_files = [f for f in direct_files if f.suffix.lower() in _RAW_BINARY_SUFFIXES]
    if bin_files:
        derived = [f for f in direct_files if f.suffix.lower() not in _RAW_BINARY_SUFFIXES]
        return derived, bin_files
    if direct_files or direct_dirs:
        return [], [sub]
    return [sub], []


def _collect_transient_entries(cdir: Path) -> list[Path]:
    found = [p for p in cdir.rglob("*") if p.name in _TRANSIENT_CONTENT_NAMES]
    found.sort(key=lambda item: len(item.parts))
    pruned: list[Path] = []
    for candidate in found:
        if not _is_under_any(candidate, pruned):
            pruned.append(candidate)
    return pruned


def _plan_contents_cleanup(cdir: Path) -> tuple[list[Path], list[Path]]:
    if not cdir.is_dir():
        return [], []
    removed = _collect_transient_entries(cdir)
    preserved: list[Path] = []
    for child in sorted(cdir.iterdir()):
        if child.name in _TRANSIENT_CONTENT_NAMES:
            continue
        if child.is_dir() and not child.is_symlink():
            sub_rm, sub_keep = _scan_content_subdir(child)
            removed.extend(sub_rm)
            preserved.extend(sub_keep)
        elif child.name.startswith("_") and child.suffix.lower() == ".json":
            removed.append(child)
        else:
            preserved.append(child)
    return removed, preserved


def _collect_dir_clutter(root: Path, dir_path: Path, rel_dir: str, required_files: set[str]) -> list[Path]:
    if not dir_path.is_dir():
        return []
    if rel_dir in _SYMLINK_PRESERVING_DIRS:
        return [item for item in sorted(dir_path.iterdir()) if not item.is_symlink()]
    return [
        item
        for item in sorted(dir_path.iterdir())
        if item.relative_to(root).as_posix() not in required_files
    ]


def _plan_non_content_cleanup(
    root: Path,
    profile_dirs: set[str],
    required_files: set[str],
    content_dir: str,
) -> list[Path]:  # ---- 3
    if not root.is_dir():
        return []
    allowed_root = _PROTECTED_ROOT_NAMES | profile_dirs | {rf for rf in required_files if "/" not in rf}
    removed = [entry for entry in sorted(root.iterdir()) if entry.name not in allowed_root]
    for rel_dir in sorted(profile_dirs - {content_dir}):
        removed.extend(_collect_dir_clutter(root, root / rel_dir, rel_dir, required_files))
    return removed


def _resolve_reset_track_lang(root: Path, norm_profile: str, explicit_lang: str | None) -> str | None:
    if norm_profile != "handcrafted":
        return None
    if explicit_lang is not None:
        cleaned = normalize_nfc(explicit_lang).strip()
        if not cleaned:
            raise ClassificationError("--lang 값은 비어 있을 수 없습니다.")
        return cleaned
    existing = load_track_manifest(root) if root.is_dir() else None
    return existing.target_lang if existing is not None else "python"


def _rel_posix_tuple(root: Path, paths: list[Path]) -> tuple[str, ...]:
    rels = sorted({normalize_nfc(p.relative_to(root).as_posix()) for p in paths})
    return tuple(rels)


def plan_scaffold_reset(
    profile: str,
    target_dir: PathLike,
    *,
    options: ScaffoldResetOptions = _DEFAULT_RESET_OPTIONS,
) -> ScaffoldResetPlan:  # ---- 4
    """파일시스템을 수정하지 않고 뼈대 초기화 삭제·보존 대상을 산출한다(Dry-run)."""
    root = _verify_safe_reset_target(target_dir, options.workspace_dir)
    data = load_layout_profiles(options.layout_file)
    spec = get_layout_value(data, profile=profile)
    norm_profile = normalize_nfc(profile).strip()

    profile_dirs = set(spec["directories"])
    required_files = set(spec["required_files"])
    content_dir = str(spec.get("content_dir", "contents"))
    track_lang = _resolve_reset_track_lang(root, norm_profile, options.target_lang)

    non_content_rm = _plan_non_content_cleanup(root, profile_dirs, required_files, content_dir)
    content_rm, raw_kept = _plan_contents_cleanup(root / content_dir)
    return ScaffoldResetPlan(
        profile=norm_profile,
        target_dir=root,
        removed_paths=_rel_posix_tuple(root, [*non_content_rm, *content_rm]),
        preserved_raw_items=_rel_posix_tuple(root, raw_kept),
        track_lang=track_lang,
    )


def _unlink_or_rmtree(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _write_clean_track_manifest(root: Path, target_lang: str) -> None:  # ---- 5
    existing = load_track_manifest(root) if root.is_dir() else None
    track_name = existing.track if existing is not None else normalize_nfc(root.name)
    langs = list(existing.content_langs) if (existing is not None and existing.content_langs and existing.target_lang == target_lang) else [target_lang]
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
    atomic_write_text(root / TRACK_MANIFEST_FILENAME, rendered)


def apply_scaffold_reset(
    profile: str,
    target_dir: PathLike,
    *,
    options: ScaffoldResetOptions = _DEFAULT_RESET_OPTIONS,
) -> ScaffoldResetPlan:
    """산출된 초기화 계획을 실제 파일시스템에 반영하고 순수 레이아웃 뼈대를 재생성한다."""
    plan = plan_scaffold_reset(profile, target_dir, options=options)
    data = load_layout_profiles(options.layout_file)
    spec = get_layout_value(data, profile=plan.profile)
    root = plan.target_dir
    root.mkdir(parents=True, exist_ok=True)

    for rel in sorted(plan.removed_paths, key=lambda item: item.count("/"), reverse=True):
        _unlink_or_rmtree(root / rel)

    if plan.track_lang is not None:
        _write_clean_track_manifest(root, plan.track_lang)

    clean_ignores = "\n".join(normalize_nfc(entry).strip() for entry in spec["gitignore_entries"])
    atomic_write_text(root / ".gitignore", f"{clean_ignores}\n")
    scaffold_project(plan.profile, root, layout_file=options.layout_file, overwrite=True)
    return plan


def format_scaffold_reset_plan(plan: ScaffoldResetPlan, *, applied: bool) -> str:
    """터미널 출력용 뼈대 초기화 계획·결과 요약 문자열을 생성한다."""
    mode_label = "적용 완료" if applied else "미리보기(Dry-run, 실제 반영은 --apply)"
    lines = [
        f"🧹 프로젝트 뼈대 초기화 [{mode_label}]: {plan.target_dir} (프로필: {plan.profile})",
        f"  • 정리 대상: {len(plan.removed_paths)}개 · 보존된 contents 원본: {len(plan.preserved_raw_items)}개",
    ]
    lines.extend(f"    - [삭제] {rel}" for rel in plan.removed_paths[:15])
    if len(plan.removed_paths) > 15:
        lines.append(f"    ... 외 {len(plan.removed_paths) - 15}개")
    return "\n".join(lines) + "\n"


# ======== 노트 ========
# 1 보호 대상 방어
#   설명: doctree 컨트롤러 루트(BASE_DIR), 워크스페이스 루트(WORKSPACE_DIR), 심볼릭 링크 트랙(예: dev-toolchain)이 실수로 초기화되지 않도록 차단한다.
# 2 contents/ 원본 보존 규칙
#   설명: 하위 폴더에 원본 바이너리(.pdf/.hwp/.zip/.epub)가 있으면 파생 텍스트(.md/metadata.json)만 지우고, 바이너리가 없는 원문 수집본(법령 조문 등)은 폴더째 보존한다.
# 3 비-contents 영역 정리
#   설명: .git, LICENSE, .doctree-track.yaml, .gitignore, .book-sources 및 프로필 표준 디렉터리/필수 파일을 제외한 루트 항목과 content_data·practice·tips·scripts 내부 잔재를 정리 대상으로 수집한다(.opensource·.book-sources 내 심볼릭 링크는 보존).
# 4 Dry-run 계획 수립
#   설명: 기본적으로 파일을 지우지 않고 삭제·보존 목록만 결정론적으로 계산해 사용자가 눈으로 확인한 뒤 --apply를 붙이도록 한다.
# 5 트랙 매니페스트 정규화
#   설명: 구형 cli_entrypoint나 레거시 gitignore 오버라이드를 걷어내어 표준 scripts/*.sh 6종과 표준 .gitignore가 일관되게 생성·검증되도록 맞춘다.
