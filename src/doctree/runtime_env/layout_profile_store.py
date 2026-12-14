# ---
# title: layout_profile_store
# description: 프로젝트 레이아웃 프로필 YAML의 스키마 검증과 배타 락 원자적 입출력 저장소
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 프로젝트 유형별(handcrafted·toolchain) 표준 디렉토리·필수 파일·gitignore 규격을 단일 YAML SSOT로 검증하고,
#   공통 엄격 YAML 로더·검증기는 yaml_schema.py로 분리해 타 도메인에 레이아웃 문구가 누수되지 않도록 한다.
#   참고: 『Code Complete 2』 Ch.8(방어적 프로그래밍), 『데이터 중심 어플리케이션 설계』 Ch.7(Lost Update 방지),
#   『만들면서 배우는 클린아키텍처』 Ch.4(Dependency Rule), YAML 1.2.2 §7.1, CWE-22/CWE-776.
# [동작] yaml_schema의 엄격 로더·검증기로 project_layout_profiles.yaml을 검증하고,
#   fcntl.flock 배타 락 아래에서 원자적 수정(set/add/remove)과 포맷 직렬화(yaml/json/lines)를 수행한다.
# [확인] tests/runtime_env/test_layout_profile_store.py 단위·상태머신·Hypothesis 테스트 통과.
# [한계] save_layout_profiles는 safe_dump를 사용하므로 YAML 내부 사용자 주석은 저장 시 재정규화된다.
"""프로젝트 레이아웃 프로필(config/project_layout_profiles.yaml) 스키마 검증 및 원자적 입출력 저장소."""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import yaml

from doctree.runtime_env.atomic_io import atomic_write_text, file_lock
from doctree.runtime_env.boundary_errors import ClassificationError, SnapshotStorageError
from doctree.runtime_env.workspace_settings import PathLike
from doctree.runtime_env.yaml_schema import (
    IDENTIFIER_RE,
    read_strict_yaml,
    validate_identifier,
    validate_list,
    validate_mapping_keys,
    validate_nonempty_str,
    validate_safe_relative_path,
    validate_schema_version_one,
    validate_unique_item,
)

__all__ = [
    "ALL_PROFILE_FIELDS",
    "IDENTIFIER_RE",
    "LIST_FIELDS",
    "MANDATORY_PROFILE_DIRECTORIES",
    "OUTPUT_FORMATS",
    "REQUIRED_PROFILE_FIELDS",
    "SCALAR_FIELDS",
    "add_layout_items",
    "format_layout_value",
    "get_layout_value",
    "load_layout_profiles",
    "read_strict_yaml",
    "remove_layout_items",
    "save_layout_profiles",
    "set_layout_field",
    "validate_identifier",
    "validate_layout_profiles",
    "validate_list",
    "validate_mapping_keys",
    "validate_nonempty_str",
    "validate_safe_relative_path",
    "validate_schema_version_one",
    "validate_unique_item",
]

SCALAR_FIELDS: Final[tuple[str, ...]] = ("content_dir", "content_data_dir", "practice_dir")
LIST_FIELDS: Final[tuple[str, ...]] = ("directories", "required_files", "gitignore_entries")
ALL_PROFILE_FIELDS: Final[frozenset[str]] = frozenset(SCALAR_FIELDS + LIST_FIELDS)
REQUIRED_PROFILE_FIELDS: Final[frozenset[str]] = frozenset(LIST_FIELDS)
OUTPUT_FORMATS: Final[tuple[str, ...]] = ("yaml", "json", "lines")

MANDATORY_PROFILE_DIRECTORIES: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType({  # ---- 1
    "handcrafted": ("content_data", "contents", "practice", "scripts", "tips", ".opensource", ".book-sources"),
})

_validate_safe_relative_path = validate_safe_relative_path


def _validate_unique_str_list(
    raw_list: Any,
    location: str,
    *,
    require_safe_relative_path: bool = False,
) -> list[str]:
    items = validate_list(raw_list, location, nonempty=True, list_label="문자열 목록")
    seen: set[str] = set()
    clean_list: list[str] = []
    for index, item in enumerate(items):
        item_loc = f"{location}[{index}]"
        norm_item = (
            validate_safe_relative_path(item, item_loc)
            if require_safe_relative_path
            else validate_nonempty_str(item, item_loc)
        )
        validate_unique_item(norm_item, seen, item_loc, duplicate_label="중복 항목")
        clean_list.append(norm_item)
    return clean_list


def _validate_single_profile(raw_profile: Any, profile_location: str) -> dict[str, Any]:
    validate_mapping_keys(
        raw_profile,
        REQUIRED_PROFILE_FIELDS,
        profile_location,
        allowed_keys=ALL_PROFILE_FIELDS,
        object_label="프로필 정의는 매핑 객체",
    )
    clean_profile: dict[str, Any] = {}
    for scalar_field in SCALAR_FIELDS:
        if scalar_field in raw_profile:
            clean_profile[scalar_field] = validate_safe_relative_path(
                raw_profile[scalar_field], f"{profile_location}.{scalar_field}"
            )
    for list_field in LIST_FIELDS:
        clean_profile[list_field] = _validate_unique_str_list(
            raw_profile[list_field],
            f"{profile_location}.{list_field}",
            require_safe_relative_path=(list_field != "gitignore_entries"),
        )
    return clean_profile


def _validate_mandatory_directories(profile_name: str, profile: Mapping[str, Any], location: str) -> None:
    """MANDATORY_PROFILE_DIRECTORIES에 고정된 최상위 디렉토리가 프로필 directories에서 빠지지 않았는지 검증한다."""
    mandatory = MANDATORY_PROFILE_DIRECTORIES.get(profile_name, ())
    missing = [required_dir for required_dir in mandatory if required_dir not in profile["directories"]]
    if missing:
        raise ClassificationError(
            f"{location}.directories: {profile_name} 프로필의 필수 디렉토리는 제거할 수 없습니다: {', '.join(missing)}"
        )


def validate_layout_profiles(data: Any, location: str = "project_layout_profiles.yaml") -> dict[str, Any]:  # ---- 2
    """레이아웃 프로필 YAML 문서를 검증하고 NFC 정규화된 사전을 반환한다."""
    root = validate_mapping_keys(
        data,
        {"schema_version", "profiles"},
        location,
        object_label="최상위 루트는 매핑 객체",
    )
    validate_schema_version_one(root, location)

    raw_profiles = root["profiles"]
    if not isinstance(raw_profiles, dict) or not raw_profiles:
        raise ClassificationError(f"{location}.profiles: 비어 있지 않은 프로필 매핑이어야 합니다.")

    normalized_profiles: dict[str, dict[str, Any]] = {}
    seen_profiles: set[str] = set()
    for raw_name, raw_profile in raw_profiles.items():
        profile_name = validate_nonempty_str(raw_name, f"{location}.profiles")
        profile_location = f"{location}.profiles.{profile_name}"
        validate_identifier(
            profile_name,
            profile_location,
            error_message="프로필 이름은 영문 소문자로 시작하고 소문자, 숫자, '.', '_', '-'만 사용해야 합니다.",
            normalize=True,
        )
        validate_unique_item(profile_name, seen_profiles, profile_location, duplicate_label="중복 프로필")
        normalized_profiles[profile_name] = _validate_single_profile(raw_profile, profile_location)
        _validate_mandatory_directories(profile_name, normalized_profiles[profile_name], profile_location)

    return {
        "schema_version": 1,
        "profiles": normalized_profiles,
    }


def load_layout_profiles(path: PathLike) -> dict[str, Any]:
    """project_layout_profiles.yaml 파일을 읽어 중복 키 및 스키마를 검증한 뒤 반환한다."""
    target = Path(path)
    raw = read_strict_yaml(target)
    return validate_layout_profiles(raw, str(target))


def save_layout_profiles(data: dict[str, Any], path: PathLike) -> Path:  # ---- 3
    """레이아웃 프로필 데이터를 검증한 뒤 고유 임시 파일 + replace로 원자적으로 저장한다."""
    target = Path(path)
    validated = validate_layout_profiles(data, str(target))
    rendered = (
        "# 프로젝트 유형별 디렉토리 및 파일 구조 규격 정의서\n"
        + yaml.safe_dump(validated, allow_unicode=True, sort_keys=False)
    )
    try:
        return atomic_write_text(target, rendered)
    except OSError as exc:
        raise SnapshotStorageError(f"{target}: 레이아웃 설정 저장 실패: {exc}") from exc


def get_layout_value(
    data: dict[str, Any],
    profile: str | None = None,
    field: str | None = None,
) -> Any:
    """전체 레이아웃 문서, 특정 프로필, 또는 특정 프로필의 필드 값을 조회한다."""
    validated = validate_layout_profiles(data)
    if profile is None:
        return validated
    norm_profile = validate_nonempty_str(profile, "profile")
    profiles = validated["profiles"]
    if norm_profile not in profiles:
        raise ClassificationError(f"등록되지 않은 레이아웃 프로필입니다: {norm_profile!r}")
    profile_obj = profiles[norm_profile]
    if field is None:
        return profile_obj
    norm_field = validate_nonempty_str(field, "field")
    if norm_field not in profile_obj:
        raise ClassificationError(
            f"프로필 {norm_profile!r}에 존재하지 않는 필드입니다: {norm_field!r}"
        )
    return profile_obj[norm_field]


def _format_as_lines(value: Any) -> str:
    """조회된 레이아웃 값을 줄바꿈 구분 텍스트(lines) 포맷으로 변환한다."""
    if isinstance(value, str):
        return f"{value}\n"
    if isinstance(value, list):
        return "".join(f"{item}\n" for item in value)
    keys = value["profiles"] if ("profiles" in value and "schema_version" in value) else value
    return "".join(f"{key}\n" for key in keys)


def format_layout_value(value: Any, output_format: str = "yaml", *, fmt: str | None = None) -> str:
    """조회된 레이아웃 값을 yaml, json, lines 포맷 문자열로 직렬화한다."""
    resolved_format = output_format if fmt is None else fmt
    if resolved_format not in OUTPUT_FORMATS:
        raise ClassificationError(
            f"지원하지 않는 출력 포맷입니다: {resolved_format!r} (지원: {', '.join(OUTPUT_FORMATS)})"
        )
    if resolved_format == "json":
        return json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    if resolved_format == "lines":
        return _format_as_lines(value)
    if isinstance(value, str):
        return f"{value}\n"
    return yaml.safe_dump(value, allow_unicode=True, sort_keys=False)


def _load_and_prepare_mutation(  # ---- 4
    path: PathLike,
    profile: str,
    field: str,
    items: Iterable[str],
    *,
    list_only_action: str | None = None,
    empty_message: str,
) -> tuple[dict[str, Any], str, str, list[str]]:
    """레이아웃 수정(set/add/remove) 공통 전처리: 문서 로드, 프로필·필드 검증, 입력값 NFC 정규화."""
    data = load_layout_profiles(path)
    norm_profile = validate_nonempty_str(profile, "profile")
    if norm_profile not in data["profiles"]:
        raise ClassificationError(f"등록되지 않은 레이아웃 프로필입니다: {norm_profile!r}")
    norm_field = validate_nonempty_str(field, "field")
    if list_only_action is not None and norm_field not in LIST_FIELDS:
        raise ClassificationError(
            f"{norm_profile}.{norm_field}: {list_only_action}는 목록 필드({', '.join(LIST_FIELDS)})에만 사용할 수 있습니다."
        )
    normalized_items = [validate_nonempty_str(item_val, f"{norm_profile}.{norm_field}") for item_val in items]
    if not normalized_items:
        raise ClassificationError(f"{norm_profile}.{norm_field}: {empty_message}")
    return data, norm_profile, norm_field, normalized_items


def _layout_lock_path(path: PathLike) -> Path:
    target = Path(path)
    return target.parent / f".{target.name}.lock"


def set_layout_field(
    path: PathLike,
    profile: str,
    field: str,
    values: Iterable[str],
) -> dict[str, Any]:
    """특정 프로필의 스칼라 또는 목록 필드를 배타 락 아래에서 새 값으로 교체하고 원자적으로 저장한다."""
    with file_lock(_layout_lock_path(path)):
        data, norm_profile, norm_field, value_list = _load_and_prepare_mutation(
            path,
            profile,
            field,
            values,
            empty_message="설정할 값을 1개 이상 지정해야 합니다.",
        )
        if norm_field in SCALAR_FIELDS:
            if len(value_list) != 1:
                raise ClassificationError(
                    f"{norm_profile}.{norm_field}: 단일 문자열 필드는 값을 1개만 지정해야 합니다."
                )
            data["profiles"][norm_profile][norm_field] = value_list[0]
        elif norm_field in LIST_FIELDS:
            data["profiles"][norm_profile][norm_field] = value_list
        else:
            raise ClassificationError(f"허용하지 않는 레이아웃 필드입니다: {norm_field!r}")
        save_layout_profiles(data, path)
        return data["profiles"][norm_profile]


def add_layout_items(
    path: PathLike,
    profile: str,
    field: str,
    items: Iterable[str],
) -> list[str]:
    """특정 프로필의 목록 필드에 배타 락 아래에서 항목을 추가하고 원자적으로 저장한다."""
    with file_lock(_layout_lock_path(path)):
        data, norm_profile, norm_field, normalized_items = _load_and_prepare_mutation(
            path,
            profile,
            field,
            items,
            list_only_action="항목 추가(add)",
            empty_message="추가할 항목을 1개 이상 지정해야 합니다.",
        )
        current: list[str] = list(data["profiles"][norm_profile][norm_field])
        for item in normalized_items:
            if item not in current:
                current.append(item)
        data["profiles"][norm_profile][norm_field] = current
        save_layout_profiles(data, path)
        return current


def remove_layout_items(
    path: PathLike,
    profile: str,
    field: str,
    items: Iterable[str],
) -> list[str]:
    """특정 프로필의 목록 필드에서 배타 락 아래에서 항목을 제거하고 원자적으로 저장한다."""
    with file_lock(_layout_lock_path(path)):
        data, norm_profile, norm_field, normalized_items = _load_and_prepare_mutation(
            path,
            profile,
            field,
            items,
            list_only_action="항목 제거(remove)",
            empty_message="제거할 항목을 1개 이상 지정해야 합니다.",
        )
        current: list[str] = list(data["profiles"][norm_profile][norm_field])
        for item in normalized_items:
            if item not in current:
                raise ClassificationError(
                    f"프로필 {norm_profile!r}.{norm_field}에 존재하지 않는 항목입니다: {item!r}"
                )
        remove_set = set(normalized_items)
        updated = [entry for entry in current if entry not in remove_set]
        data["profiles"][norm_profile][norm_field] = updated
        save_layout_profiles(data, path)
        return updated


# ======== 노트 ========
# 1 필수 최상위 디렉토리
#   설명: 프로필별로 반드시 유지해야 하는 최상위 디렉터리 집합이다.
# 2 프로필 문서 검증
#   설명: schema_version==1, 식별자 정규식, 중복 프로필, 필수 디렉터리를 검증하고 NFC 정규화된 사전을 반환한다.
# 3 원자적 저장
#   설명: 검증을 통과한 데이터만 atomic_write_text로 기록한다.
# 4 set/add/remove 공통 전처리
#   설명: 배타 락(file_lock) 내부에서 호출되어 동시 수정 Lost Update를 방지한다.
#   참고: 『데이터 중심 어플리케이션 설계』 Ch.7
