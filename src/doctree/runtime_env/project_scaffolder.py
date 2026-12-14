# ---
# title: project_scaffolder
# description: 프로젝트 디렉토리·필수 파일·정준 6종 실행 스크립트·gitignore 구조 생성 및 검증기
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 1,352줄 인라인 문자열 사전(_FILE_TEMPLATES)과 중복 셸 보일러플레이트를 패키지 데이터 템플릿과
#   공통 프래그먼트로 외재화해 단일 진실 공급원(SSOT)을 확립하고, CLI 진입점 셸 명령 인젝션(CWE-78),
#   .gitignore 심링크 외부 파일 유출·디렉터리 심링크 우회(CWE-59/CWE-22),
#   reset.sh EXIT 트랩 유실(.reset.* 누수), GREP_OPTIONS 반전·NO_COLOR ANSI 누출, SQL /* */ 블록 주석,
#   FREERIDE_TRACK_ROOT 위임·폴백 및 비축약 변수명(temp_root)을 전 트랙 정준 스크립트에 통합한다.
#   참고: 『실용주의 프로그래머』 Ch.2(DRY/SSOT)·Ch.4(방어적 프로그래밍), 『리팩터링 2판』 Ch.3·Ch.6,
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.8(재사용·Fitness), 『Efficient Linux at the Command Line』 Ch.2,
#   『읽기 쉬운 코드』 Ch.2–3, 『Code Complete 2』 Ch.8·Ch.11, CLIG.dev(https://clig.dev/),
#   NO_COLOR(https://no-color.org/), OWASP ASVS v5.0 V5.3.2, POSIX.1-2024 XBD §12.2/sed(1)/mv(1),
#   OpenJDK JEP 330(https://openjdk.org/jeps/330), MITRE CWE-22/CWE-59/CWE-78/CWE-367.
# [동작] scaffold_templates/ 패키지 데이터와 공통 셸 프래그먼트를 조합해 project_layout_profiles.yaml·
#   .doctree-track.yaml 규격대로 디렉토리·문서·정준 실행 스크립트 6종·.gitignore를 원자적으로 생성·검사한다.
# [확인] tests/runtime_env/test_project_scaffolder.py 단위·Hypothesis·CWE-59·GREP_OPTIONS·SQL·FREERIDE_TRACK_ROOT·shellcheck·bash/zsh 차분 통과.
# [한계] 생성되는 scripts/run.sh·test.sh의 C++/Java/TypeScript 실행 분기는 해당 로컬 도구체인 존재를 전제로 한다.
"""로컬 워크스페이스 프로젝트 디렉토리·필수 파일·정준 실행 스크립트·gitignore 구조 생성기 (Step 2: doctree scaffold)."""
from __future__ import annotations

import functools
import os
import re
import shlex
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from doctree.runtime_env.atomic_io import FileMode, atomic_write_text
from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.layout_profile_store import get_layout_value, load_layout_profiles
from doctree.runtime_env.track_manifest import TrackManifest, load_track_manifest
from doctree.runtime_env.workspace_settings import (
    PROJECT_LAYOUT_PROFILES_FILE,
    PathLike,
    normalize_nfc,
)

__all__ = [
    "CANONICAL_TRACK_SCRIPTS",
    "ScaffoldResult",
    "render_canonical_script",
    "scaffold_project",
    "verify_project_scaffold",
]


@dataclass(frozen=True, slots=True)
class ScaffoldResult:
    """단일 로컬 프로젝트에 대한 레이아웃 스캐폴딩 실행 결과."""

    profile: str
    target_dir: Path
    created_dirs: tuple[str, ...]
    existing_dirs: tuple[str, ...]
    created_files: tuple[str, ...]
    preserved_files: tuple[str, ...]


CANONICAL_TRACK_SCRIPTS: Final[tuple[str, ...]] = (
    "scripts/run.sh",
    "scripts/test.sh",
    "scripts/reset.sh",
    "scripts/locate.sh",
    "scripts/snippets.sh",
    "scripts/help.sh",
)

_TEMPLATES_DIR: Final[Path] = Path(__file__).resolve().parent / "scaffold_templates"
_TEMPLATE_FILES: Final[Mapping[str, str]] = MappingProxyType(  # ---- 1
    {
        "README.md": "README.md.tmpl",
        "PROJECT_STRUCTURE.md": "PROJECT_STRUCTURE.md.tmpl",
        "PRACTICE_GUIDE.md": "PRACTICE_GUIDE.md.tmpl",
        "scripts/run.sh": "run.sh.tmpl",
        "scripts/test.sh": "test.sh.tmpl",
        "scripts/reset.sh": "reset.sh.tmpl",
        "scripts/locate.sh": "locate.sh.tmpl",
        "scripts/snippets.sh": "snippets.sh.tmpl",
        "scripts/help.sh": "help.sh.tmpl",
        "install.sh": "install.sh.tmpl",
        "uninstall.sh": "uninstall.sh.tmpl",
    }
)
_FRAGMENT_FILES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "{{COMMON_KATA_RUNNER}}": "common_kata_runner.sh.frag",
        "{{COMMON_SEARCH_RUNNER}}": "common_search_runner.sh.frag",
        "{{COMMON_TOOLCHAIN_CLI}}": "common_toolchain_cli.sh.frag",
    }
)
_TEMPLATE_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\{(?:profile|project_name)\}")


@functools.lru_cache(maxsize=32)
def _load_template(relative_file_path: str) -> str:
    filename = _TEMPLATE_FILES[relative_file_path]
    content = (_TEMPLATES_DIR / filename).read_text(encoding="utf-8")
    for placeholder, frag_filename in _FRAGMENT_FILES.items():
        if placeholder in content:
            fragment = (_TEMPLATES_DIR / frag_filename).read_text(encoding="utf-8").rstrip("\n")
            content = content.replace(placeholder, fragment)
    return content


def render_canonical_script(relative_script_path: str) -> str:
    """정준 트랙 스크립트(scripts/*.sh 6종)의 표준 템플릿 원문을 반환한다."""
    if relative_script_path not in CANONICAL_TRACK_SCRIPTS:
        raise ClassificationError(f"알 수 없는 정준 트랙 스크립트입니다: {relative_script_path!r}")
    return _load_template(relative_script_path)


def _build_gitignore_path_variants(entry: str) -> set[str]:
    """단일 .gitignore 규칙과 의미상 동치인 슬래시 변형 집합(NFC 정규화 기준)을 반환한다."""
    normalized_entry = normalize_nfc(entry).strip()
    bare_pattern = normalized_entry.strip("/")
    return {
        normalized_entry,
        bare_pattern,
        f"/{bare_pattern}",
        f"{bare_pattern}/",
        f"/{bare_pattern}/",
    }


_gitignore_entry_equivalents = _build_gitignore_path_variants


def _read_gitignore_lines(gitignore_path: Path) -> tuple[bool, str, set[str]]:
    """대상 .gitignore 파일의 존재 여부, 원문 텍스트, 비공백 줄 집합(NFC 정규화)을 반환한다."""
    gitignore_existed = not gitignore_path.is_symlink() and gitignore_path.is_file()
    raw_gitignore_text = gitignore_path.read_text(encoding="utf-8") if gitignore_existed else ""
    normalized_entries = {normalize_nfc(line.strip()) for line in raw_gitignore_text.splitlines() if line.strip()}
    return gitignore_existed, raw_gitignore_text, normalized_entries


def _ensure_gitignore_entries(  # ---- 2
    gitignore_path: Path,
    required_entries: Iterable[str],
) -> tuple[bool, tuple[str, ...]]:
    """대상 .gitignore 파일에 필수 무시 항목이 누락되어 있으면 보강한다."""
    if gitignore_path.is_symlink():
        raise ClassificationError(f"필수 파일 경로가 심볼릭 링크입니다: {gitignore_path}")
    gitignore_existed, existing_text, existing_entries = _read_gitignore_lines(gitignore_path)

    added_entries: list[str] = []
    for entry in required_entries:
        normalized_entry = normalize_nfc(entry).strip()
        if not (existing_entries & _build_gitignore_path_variants(normalized_entry)):
            added_entries.append(normalized_entry)
            existing_entries.add(normalized_entry)

    if not gitignore_existed or added_entries:
        existing_body = existing_text.rstrip("\n")
        appended_block = "\n".join(added_entries)
        if existing_body and appended_block:
            updated_gitignore_text = f"{existing_body}\n{appended_block}\n"
        elif appended_block:
            updated_gitignore_text = f"{appended_block}\n"
        else:
            updated_gitignore_text = ""
        atomic_write_text(gitignore_path, updated_gitignore_text)

    return (not gitignore_existed), tuple(added_entries)


def _render_scaffold_file(
    relative_file_path: str,
    project_name: str,
    normalized_profile_name: str,
    *,
    is_cli_entrypoint: bool = False,
) -> str:
    """단일 패스 치환으로 이중 플레이스홀더 오염 없이 스캐폴드 파일 본문을 렌더링한다."""
    if relative_file_path in _TEMPLATE_FILES:
        template = _load_template(relative_file_path)
    elif is_cli_entrypoint:
        safe_comment_name = project_name.replace("\r", " ").replace("\n", " ")
        quoted_ready = shlex.quote(f"{project_name} CLI ready.")
        return (
            "#!/usr/bin/env bash\n"
            f"# {safe_comment_name} CLI 진입점 ({normalized_profile_name})\n"
            "set -euo pipefail\n"
            f"printf '%s\\n' {quoted_ready}\n"
        )
    else:
        template = f"# {{project_name}} — {relative_file_path}\n"
    replacements = {"profile": normalized_profile_name, "project_name": project_name}
    return _TEMPLATE_TOKEN_RE.sub(lambda match: replacements[match.group(0)[1:-1]], template)


def _ensure_profile_directories(
    project_root: Path,
    directories: Iterable[str],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """프로필에 정의된 하위 디렉터리를 생성하고 (신규 생성 목록, 기존 존재 목록)을 반환한다."""
    created_dirs: list[str] = []
    existing_dirs: list[str] = []
    for relative_dir_path in directories:
        dir_path = project_root / relative_dir_path
        if dir_path.is_symlink() or not dir_path.resolve().is_relative_to(project_root):
            raise ClassificationError(
                f"프로필 디렉터리 경로가 심볼릭 링크이거나 프로젝트 루트를 벗어납니다: {relative_dir_path}"
            )
        if dir_path.is_dir():
            existing_dirs.append(relative_dir_path)
        else:
            dir_path.mkdir(parents=True, exist_ok=True)
            created_dirs.append(relative_dir_path)
    return tuple(created_dirs), tuple(existing_dirs)


_DOC_GUIDE_FILES: Final[frozenset[str]] = frozenset({"PROJECT_STRUCTURE.md", "PRACTICE_GUIDE.md"})


def _resolve_track_required_file(relative_file_path: str, track_manifest: TrackManifest) -> str:
    if track_manifest.docs_in_readme and (
        relative_file_path in _DOC_GUIDE_FILES or relative_file_path.startswith("docs/")
    ):
        return "README.md"
    if track_manifest.cli_entrypoint and relative_file_path.startswith("scripts/") and relative_file_path.endswith(".sh"):
        return track_manifest.cli_entrypoint
    return relative_file_path


def _resolve_effective_requirements(
    profile_spec: Mapping[str, Any],
    project_root: Path,
) -> tuple[tuple[str, ...], tuple[str, ...], str]:
    """레이아웃 프로필 기본 규격에 `.doctree-track.yaml` 오버라이드를 합쳐 `(필수 파일, gitignore, cli_entrypoint)`을 반환한다."""
    track_manifest = load_track_manifest(project_root)
    profile_required_files = tuple(profile_spec["required_files"])
    profile_gitignore_entries = tuple(profile_spec["gitignore_entries"])
    if track_manifest is None:
        return profile_required_files, profile_gitignore_entries, ""
    required_files = tuple(
        dict.fromkeys(
            _resolve_track_required_file(required_file_path, track_manifest)
            for required_file_path in profile_required_files
        )
    )
    gitignore_entries = tuple(dict.fromkeys((*profile_gitignore_entries, *track_manifest.gitignore_entries)))
    return required_files, gitignore_entries, track_manifest.cli_entrypoint


def _validate_scaffold_target_file(project_root: Path, file_path: Path, relative_file_path: str) -> None:
    if file_path.is_symlink():
        raise ClassificationError(f"필수 파일 경로가 심볼릭 링크입니다: {relative_file_path}")
    if file_path.is_dir():
        raise ClassificationError(f"필수 파일 위치에 동일 이름의 디렉터리가 존재합니다: {relative_file_path}")
    if not file_path.resolve().is_relative_to(project_root):
        raise ClassificationError(f"필수 파일 경로가 프로젝트 루트를 벗어납니다: {relative_file_path}")


def _write_or_preserve_required_file(
    project_root: Path,
    relative_file_path: str,
    *,
    project_name: str,
    normalized_profile_name: str,
    overwrite: bool,
    cli_entrypoint: str,
) -> bool:
    file_path = project_root / relative_file_path
    _validate_scaffold_target_file(project_root, file_path, relative_file_path)
    is_cli_entry = bool(cli_entrypoint and relative_file_path == cli_entrypoint)
    is_executable = relative_file_path.endswith(".sh") or is_cli_entry
    if file_path.is_file() and not overwrite:
        if is_executable:
            current_mode = file_path.stat().st_mode
            exec_mask = (current_mode & 0o444) >> 2
            file_path.chmod(current_mode | exec_mask)
        return False
    rendered_content = _render_scaffold_file(
        relative_file_path,
        project_name,
        normalized_profile_name,
        is_cli_entrypoint=is_cli_entry,
    )
    atomic_write_text(
        file_path,
        rendered_content,
        mode=FileMode.EXECUTABLE if is_executable else FileMode.STANDARD,
    )
    return True


def scaffold_project(  # ---- 3
    profile: str,
    target_dir: PathLike,
    *,
    layout_file: PathLike = PROJECT_LAYOUT_PROFILES_FILE,
    overwrite: bool = False,
) -> ScaffoldResult:
    """지정한 레이아웃 프로필 규격에 맞춰 대상 로컬 프로젝트의 디렉토리·필수 파일·gitignore를 생성 및 보정한다."""
    layout_profiles_doc = load_layout_profiles(layout_file)
    profile_spec = get_layout_value(layout_profiles_doc, profile=profile)
    normalized_profile_name = normalize_nfc(profile).strip()

    project_root = Path(target_dir).resolve()
    project_root.mkdir(parents=True, exist_ok=True)
    project_name = normalize_nfc(project_root.name)
    required_files, gitignore_entries, cli_entrypoint = _resolve_effective_requirements(profile_spec, project_root)

    created_dirs, existing_dirs = _ensure_profile_directories(project_root, profile_spec["directories"])
    created_files: list[str] = []
    preserved_files: list[str] = []

    gitignore_path = project_root / ".gitignore"
    _validate_scaffold_target_file(project_root, gitignore_path, ".gitignore")
    gitignore_created, _ = _ensure_gitignore_entries(gitignore_path, gitignore_entries)

    for relative_file_path in required_files:
        if relative_file_path == ".gitignore":
            (created_files if gitignore_created else preserved_files).append(".gitignore")
            continue
        was_created = _write_or_preserve_required_file(
            project_root,
            relative_file_path,
            project_name=project_name,
            normalized_profile_name=normalized_profile_name,
            overwrite=overwrite,
            cli_entrypoint=cli_entrypoint,
        )
        (created_files if was_created else preserved_files).append(relative_file_path)

    return ScaffoldResult(
        profile=normalized_profile_name,
        target_dir=project_root,
        created_dirs=created_dirs,
        existing_dirs=existing_dirs,
        created_files=tuple(created_files),
        preserved_files=tuple(preserved_files),
    )


def _verify_single_required_file(
    project_root: Path,
    relative_file_path: str,
    *,
    cli_entrypoint: str,
    check_scripts: bool,
) -> list[str]:
    target_file = project_root / relative_file_path
    if target_file.is_symlink() or not target_file.resolve().is_relative_to(project_root):
        return [f"symlink:{relative_file_path}"]
    if not target_file.is_file():
        return [f"file:{relative_file_path}"]
    issues: list[str] = []
    is_executable = relative_file_path.endswith(".sh") or (
        bool(cli_entrypoint) and relative_file_path == cli_entrypoint
    )
    if is_executable and not os.access(target_file, os.X_OK):
        issues.append(f"mode:{relative_file_path}")
    if (
        check_scripts
        and relative_file_path in CANONICAL_TRACK_SCRIPTS
        and target_file.read_text(encoding="utf-8", errors="replace") != _load_template(relative_file_path)
    ):
        issues.append(f"drift:{relative_file_path}")
    return issues


def verify_project_scaffold(  # ---- 4
    profile: str,
    target_dir: PathLike,
    *,
    layout_file: PathLike = PROJECT_LAYOUT_PROFILES_FILE,
    check_scripts: bool = True,
) -> tuple[bool, tuple[str, ...]]:
    """대상 로컬 프로젝트가 레이아웃 프로필의 디렉토리·필수 파일·실행 권한·gitignore·정준 스크립트를 충족하는지 검사한다."""
    layout_profiles_doc = load_layout_profiles(layout_file)
    profile_spec = get_layout_value(layout_profiles_doc, profile=profile)
    project_root = Path(target_dir).resolve()
    required_files, gitignore_entries, cli_entrypoint = _resolve_effective_requirements(profile_spec, project_root)

    missing_requirements = [
        f"dir:{relative_dir_path}"
        for relative_dir_path in profile_spec["directories"]
        if (dir_path := project_root / relative_dir_path).is_symlink()
        or not dir_path.is_dir()
        or not dir_path.resolve().is_relative_to(project_root)
    ]
    for relative_file_path in required_files:
        missing_requirements.extend(
            _verify_single_required_file(
                project_root,
                relative_file_path,
                cli_entrypoint=cli_entrypoint,
                check_scripts=check_scripts,
            )
        )

    _, _, existing_entries = _read_gitignore_lines(project_root / ".gitignore")
    missing_requirements.extend(
        f"gitignore:{entry}"
        for entry in gitignore_entries
        if not (existing_entries & _build_gitignore_path_variants(entry))
    )

    return len(missing_requirements) == 0, tuple(missing_requirements)


# ======== 노트 ========
# 1 외재화 템플릿 및 공통 프래그먼트(SSOT)
#   설명: scaffold_templates/ 패키지 데이터 파일과 공통 셸 프래그먼트를 조합해 전 트랙 6종 스크립트와 toolchain 템플릿의 중복을 제거한다.
#   참고: 『소프트웨어 아키텍처 The Hard Parts』 Ch.8, POSIX.1-2024, OpenJDK JEP 330, CWE-59/CWE-367
# 2 gitignore 보강
#   설명: 슬래시 변형(/x, x/, /x/)을 같은 규칙으로 보고 누락된 항목만 덧붙인다.
# 3 scaffold 진입점
#   설명: 프로필 규격대로 디렉토리·필수 파일·gitignore를 원자적으로 생성하며 심링크·디렉터리 충돌을 거부한다.
# 4 scaffold 검증(--check)
#   설명: 파일을 수정하지 않고 dir:/file:/gitignore:/drift: 접두사 기반 누락·드리프트 목록을 반환한다.
