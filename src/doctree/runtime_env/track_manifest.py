# ---
# title: track_manifest
# description: 형제 레포별 .doctree-track.yaml 트랙·언어·실행기·경로 안전 매니페스트 로더
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-18'
# updated_date: '2026-12-12'
# ---
# [왜] 트랙별 언어·실행기·CLI 진입점 메타데이터를 엄격 스키마로 읽고 cli_entrypoint의 경로 이탈('..'/'.git')을
#   사전 차단해 스캐폴더가 프로젝트 루트 외부에 실행 파일을 생성하지 못하도록 방어한다.
#   참고: 『Code Complete 2』 Ch.8(방어적 프로그래밍), 『읽기 쉬운 코드』 Ch.3,
#   CWE-22 Path Traversal(https://cwe.mitre.org/data/definitions/22.html).
# [동작] .doctree-track.yaml이 존재하면 read_strict_yaml과 validate_safe_relative_path로 검증해 TrackManifest를 반환한다.
# [확인] tests/runtime_env/test_track_manifest.py 단위 및 경로 이탈 차단 테스트 통과.
# [한계] runner 내부 개별 셸 명령 인자의 런타임 바이너리 존재 여부는 로더 단계에서 검사하지 않는다.
"""형제 프로젝트 루트의 `.doctree-track.yaml` 트랙 메타데이터 및 언어/실행기 규격 로더."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.workspace_settings import PathLike, normalize_nfc
from doctree.runtime_env.yaml_schema import (
    read_strict_yaml,
    validate_list,
    validate_mapping_keys,
    validate_nonempty_str,
    validate_safe_relative_path,
    validate_schema_version_one,
)

__all__ = [
    "TRACK_MANIFEST_FILENAME",
    "TrackManifest",
    "TrackRunnerConfig",
    "load_track_manifest",
]

TRACK_MANIFEST_FILENAME: Final[str] = ".doctree-track.yaml"
_ALLOWED_MANIFEST_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "track",
        "target_lang",
        "content_langs",
        "cli_entrypoint",
        "docs_in_readme",
        "gitignore_entries",
        "runner",
    }
)
_REQUIRED_MANIFEST_KEYS: Final[frozenset[str]] = frozenset(
    {"schema_version", "track", "target_lang"}
)
_ALLOWED_RUNNER_KEYS: Final[frozenset[str]] = frozenset({"compile_check", "run", "test"})


@dataclass(frozen=True, slots=True)
class TrackRunnerConfig:
    """트랙별 구문·컴파일·실행·테스트 커맨드 템플릿."""

    compile_check: tuple[str, ...] = ()
    run: tuple[str, ...] = ()
    test: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TrackManifest:
    """프로젝트 루트의 `.doctree-track.yaml` 검증 완료 매니페스트."""

    track: str
    target_lang: str
    content_langs: tuple[str, ...] = ()
    cli_entrypoint: str = ""
    docs_in_readme: bool = False
    gitignore_entries: tuple[str, ...] = ()
    runner: TrackRunnerConfig = TrackRunnerConfig()


def _parse_str_tuple(raw: Any, location: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    items = validate_list(raw, location, nonempty=False, list_label="문자열 목록")
    return tuple(validate_nonempty_str(item, f"{location}[{idx}]") for idx, item in enumerate(items))


def _parse_runner(raw: Any, location: str) -> TrackRunnerConfig:
    if raw is None:
        return TrackRunnerConfig()
    mapping = validate_mapping_keys(
        raw,
        set(),
        location,
        allowed_keys=_ALLOWED_RUNNER_KEYS,
        object_label="runner 정의는 매핑 객체",
    )
    return TrackRunnerConfig(
        compile_check=_parse_str_tuple(mapping.get("compile_check"), f"{location}.compile_check"),
        run=_parse_str_tuple(mapping.get("run"), f"{location}.run"),
        test=_parse_str_tuple(mapping.get("test"), f"{location}.test"),
    )


def _parse_optional_bool(raw: Mapping[str, Any], key: str, location: str) -> bool:
    if key not in raw:
        return False
    raw_value = raw[key]
    if type(raw_value) is not bool:
        raise ClassificationError(f"{location}.{key}: 불리언(true/false)이어야 합니다.")
    return raw_value


def _parse_cli_entrypoint(raw_cli: Any, location: str) -> str:  # ---- 1
    if raw_cli is None:
        return ""
    stripped = normalize_nfc(validate_nonempty_str(raw_cli, location)).strip("/")
    return validate_safe_relative_path(stripped, location)


def load_track_manifest(project_dir: PathLike) -> TrackManifest | None:
    """대상 프로젝트에 `.doctree-track.yaml`이 있으면 검증 후 반환하고, 없으면 None을 반환한다."""
    manifest_path = Path(project_dir).resolve() / TRACK_MANIFEST_FILENAME
    if not manifest_path.is_file():
        return None
    manifest_location = str(manifest_path)
    raw = read_strict_yaml(manifest_path)
    mapping = validate_mapping_keys(
        raw,
        _REQUIRED_MANIFEST_KEYS,
        manifest_location,
        allowed_keys=_ALLOWED_MANIFEST_KEYS,
        object_label="트랙 매니페스트 최상위 루트는 매핑 객체",
    )
    validate_schema_version_one(mapping, manifest_location)

    track = validate_nonempty_str(mapping["track"], f"{manifest_location}.track")
    target_lang = validate_nonempty_str(mapping["target_lang"], f"{manifest_location}.target_lang").lower()
    content_langs = _parse_str_tuple(mapping.get("content_langs"), f"{manifest_location}.content_langs")
    cli_entrypoint = _parse_cli_entrypoint(mapping.get("cli_entrypoint"), f"{manifest_location}.cli_entrypoint")
    docs_in_readme = _parse_optional_bool(mapping, "docs_in_readme", manifest_location)
    gitignore_entries = _parse_str_tuple(mapping.get("gitignore_entries"), f"{manifest_location}.gitignore_entries")
    runner = _parse_runner(mapping.get("runner"), f"{manifest_location}.runner")

    return TrackManifest(
        track=track,
        target_lang=target_lang,
        content_langs=content_langs or (target_lang,),
        cli_entrypoint=cli_entrypoint,
        docs_in_readme=docs_in_readme,
        gitignore_entries=gitignore_entries,
        runner=runner,
    )


# ======== 노트 ========
# 1 CLI 진입점 경로 이탈 차단
#   설명: 선행·후행 슬래시를 정리한 뒤 validate_safe_relative_path로 '..'·'.git'·역슬래시 탈출을 차단한다.
#   참고: CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
