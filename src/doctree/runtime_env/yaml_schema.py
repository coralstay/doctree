# ---
# title: yaml_schema
# description: 중복 키·별칭 폭탄(Billion Laughs) 차단 엄격 YAML 로더 및 공통 스키마·경로 검증 헬퍼
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-14'
# ---
# [왜] 4개 도메인(content_taxonomy·drive_sync·reference_hub·track_manifest)이 레이아웃 저장소 모듈에 결합되어
#   비-레이아웃 YAML 오류에도 '레이아웃 YAML 설정을 읽을 수 없습니다'가 노출되던 누수 추상화를 제거한다.
#   참고: 『만들면서 배우는 클린아키텍처』 Ch.4(Dependency Rule), 『클린 소프트웨어』 SRP/CRP,
#   YAML 1.2.2 §7.1(https://yaml.org/spec/1.2.2/), CWE-22/CWE-776.
# [동작] 입력: YAML 파일 경로 또는 파싱된 Python 객체 → 처리: 중복 키 거부·노드 확장 상한(100,000) 검증 로더와
#   매핑/식별자/목록/유일성/안전 상대 경로 검증 → 출력: 검증된 Python 데이터 또는 중립 메시지의 ClassificationError.
# [확인] tests/runtime_env/test_yaml_schema.py 단위·YAML 별칭 폭탄·경로 탈출 Hypothesis 테스트 통과.
# [한계] read_strict_yaml은 단일 YAML 문서만 허용하며 다중 스트림(--- 구분 복수 문서)은 지원하지 않는다.
"""공통 엄격 YAML 로더(중복 키·별칭 폭탄 차단) 및 재사용 가능한 스키마·경로 검증기."""
from __future__ import annotations

import functools
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from doctree.runtime_env.atomic_io import PathLike, normalize_nfc
from doctree.runtime_env.boundary_errors import ClassificationError

__all__ = [
    "IDENTIFIER_RE",
    "read_strict_yaml",
    "validate_identifier",
    "validate_list",
    "validate_mapping_keys",
    "validate_nonempty_str",
    "validate_safe_relative_path",
    "validate_schema_version_one",
    "validate_unique_item",
]

_MAX_YAML_EXPANDED_NODES: Final[int] = 100_000
IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")


@functools.lru_cache(maxsize=1)
def _load_yaml_runtime() -> tuple[Any, type[Any]]:  # ---- 1
    """PyYAML 모듈과 중복 키 차단 SafeLoader 하위 클래스를 최초 YAML 읽기 시점에 지연 구성한다."""
    import yaml

    class _UniqueKeySafeLoader(yaml.SafeLoader):
        """YAML 기본 안전 타입을 유지하면서 중복 키 덮어쓰기를 ClassificationError로 차단한다."""

        __slots__ = ()

        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            result = {}
            for key_node, value_node in node.value:
                key = self.construct_object(key_node, deep=deep)
                try:
                    if key in result:
                        raise ClassificationError(
                            f"YAML 중복 키 {key!r} (줄 {key_node.start_mark.line + 1})"
                        )
                    result[key] = self.construct_object(value_node, deep=deep)
                except TypeError as exc:
                    raise ClassificationError("YAML 매핑 키는 단일 값이어야 합니다.") from exc
            return result

    return yaml, _UniqueKeySafeLoader


def _ensure_bounded_yaml_expansion(
    yaml_mod: Any,
    root_node: Any,
    *,
    max_nodes: int = _MAX_YAML_EXPANDED_NODES,
) -> None:
    """YAML 앵커·별칭의 지수적 확장(Billion Laughs DoS)을 construct 전에 차단한다."""
    if root_node is None:
        return
    stack: list[Any] = [root_node]
    visited_count = 0
    while stack:
        current = stack.pop()
        visited_count += 1
        if visited_count > max_nodes:
            raise ClassificationError(f"YAML 노드 확장 상한({max_nodes})을 초과했습니다.")
        if isinstance(current, yaml_mod.SequenceNode):
            stack.extend(current.value)
        elif isinstance(current, yaml_mod.MappingNode):
            for key_node, value_node in current.value:
                stack.append(key_node)
                stack.append(value_node)


def read_strict_yaml(path: PathLike) -> Any:  # ---- 2
    """중복 키와 별칭 확장을 차단하는 안전 YAML 로더(_UniqueKeySafeLoader)로 설정 파일을 읽는다."""
    yaml_mod, loader_cls = _load_yaml_runtime()
    target = Path(path)
    try:
        with target.open(encoding="utf-8") as stream:
            loader = loader_cls(stream)
            try:
                root_node = loader.get_single_node()
                _ensure_bounded_yaml_expansion(yaml_mod, root_node)
                return None if root_node is None else loader.construct_document(root_node)
            finally:
                loader.dispose()
    except ClassificationError as exc:
        raise ClassificationError(f"{target}: {exc}") from exc
    except (OSError, UnicodeError, yaml_mod.YAMLError) as exc:
        raise ClassificationError(f"{target}: YAML 설정을 읽을 수 없습니다: {exc}") from exc


def validate_mapping_keys(
    value: Any,
    required_keys: set[str] | frozenset[str],
    location: str,
    *,
    allowed_keys: set[str] | frozenset[str] | None = None,
    object_label: str = "매핑 객체",
) -> dict[str, Any]:
    """입력 값이 dict이며 필수 키와 허용 키 집합을 정확히 충족하는지 검증한다."""
    if not isinstance(value, dict):
        raise ClassificationError(f"{location}: {object_label}여야 합니다.")
    permitted = required_keys if allowed_keys is None else allowed_keys
    actual = set(value.keys())
    missing = required_keys - actual
    extra = actual - permitted
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append(f"필수 필드 누락: {', '.join(sorted(missing))}")
        if extra:
            details.append(f"허용하지 않는 필드: {', '.join(sorted(map(str, extra)))}")
        raise ClassificationError(f"{location}: {'; '.join(details)}")
    return value


def validate_schema_version_one(mapping: Mapping[str, Any], location: str) -> None:
    """YAML 문서의 schema_version 필드가 정확히 정수 1(bool 제외)인지 검증한다."""
    if type(mapping.get("schema_version")) is not int or mapping["schema_version"] != 1:
        raise ClassificationError(f"{location}.schema_version: 지원하는 버전은 정수 1입니다.")


def validate_nonempty_str(
    value: Any,
    location: str,
    *,
    normalize: bool = True,
) -> str:
    """비어 있지 않은 문자열인지 검증하고 옵션에 따라 NFC 정규화·앞뒤 공백 제거를 수행한다."""
    if not isinstance(value, str) or not value.strip():
        raise ClassificationError(f"{location}: 비어 있지 않은 문자열이어야 합니다.")
    return normalize_nfc(value.strip()) if normalize else value


def validate_identifier(
    value: Any,
    location: str,
    *,
    error_message: str,
    normalize: bool = False,
) -> str:
    """영문 소문자 시작 식별자 정규식(IDENTIFIER_RE)을 충족하는지 검증한다."""
    text = validate_nonempty_str(value, location, normalize=normalize)
    if not IDENTIFIER_RE.fullmatch(text):
        raise ClassificationError(f"{location}: {error_message}")
    return text


def validate_list(
    value: Any,
    location: str,
    *,
    nonempty: bool = False,
    list_label: str = "목록",
) -> list[Any]:
    """입력 값이 리스트(및 nonempty 지정 시 비어 있지 않음)인지 검증한다."""
    if not isinstance(value, list) or (nonempty and not value):
        qualifier = "비어 있지 않은 " if nonempty else ""
        raise ClassificationError(f"{location}: {qualifier}{list_label}이어야 합니다.")
    return value


def validate_unique_item(
    value: str,
    seen: set[str],
    location: str,
    *,
    duplicate_label: str = "중복 값",
) -> None:
    """NFC 정규화 기준으로 집합 내 중복 여부를 검사하고 seen에 등록한다."""
    normalized = normalize_nfc(value)
    if normalized in seen:
        raise ClassificationError(f"{location}: {duplicate_label} {value!r}")
    seen.add(normalized)


def validate_safe_relative_path(value: Any, location: str) -> str:  # ---- 3
    """프로젝트 루트 내부의 안전한 상대 경로인지 검증한다 (절대 경로·'..'·단독 '.'·'.git'·빈 세그먼트·역슬래시·제어문자 차단)."""
    text = validate_nonempty_str(value, location)
    parts = text.split("/")
    if (
        "\\" in text
        or not text.isprintable()
        or any(part != part.strip() or not part.strip(".") or part.casefold() == ".git" for part in parts)
    ):
        raise ClassificationError(
            f"{location}: 프로젝트 루트 내부의 안전한 상대 경로여야 합니다: {value!r}"
        )
    return text


# ======== 노트 ========
# 1 YAML 중복 키 차단
#   설명: PyYAML 기본 동작은 중복 키를 조용히 덮어쓰므로 construct_mapping에서 ClassificationError로 막는다.
# 2 도메인 중립 엄격 YAML 로더
#   설명: 중복 키와 YAML 별칭 폭탄(CWE-776)을 차단하며 모든 도메인이 공유하므로 특정 도메인('레이아웃') 문구를 넣지 않는다.
#   참고: YAML 1.2.2 §7.1 (https://yaml.org/spec/1.2.2/), CWE-776
# 3 경로 탈출 및 .git 보호
#   설명: 절대 경로, '..', 단독 '.', '.git' 세그먼트, 빈 세그먼트, 역슬래시, 제어문자를 거부한다.
#   참고: CWE-22 (https://cwe.mitre.org/data/definitions/22.html)
