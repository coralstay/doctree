# ---
# title: test_yaml_schema
# description: 도메인 중립 엄격 YAML 로더(yaml_schema.py) 및 공통 스키마·경로 검증기 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] layout_profile_store에서 분리된 read_strict_yaml이 비-레이아웃 도메인 오류에 '레이아웃 YAML' 문구를
#   누수하지 않고, 중복 키·Billion Laughs 별칭 폭탄 경계·경로 탈출(.git/..)·스키마 개별 경계를 차단함을 검증한다.
#   참고: 『만들면서 배우는 클린아키텍처』 Ch.4, 『유닛 테스팅 단위 테스트』 Ch.4-5,
#   ISO/IEC/IEEE 29119-4 Clause 5.2.1/5.2.3, Papadakis et al. (2019), YAML 1.2.2 §7.1, CWE-22/CWE-776.
# [동작] 중복 키, 비어 있는 문서, 파손 YAML 중립 오류, 별칭 폭탄, 공통 validate_* 헬퍼를 단언한다.
# [확인] pytest tests/runtime_env/test_yaml_schema.py 통과.
# [한계] 다중 YAML 스트림 문서는 지원 범위 밖이다.
"""공통 엄격 YAML 로더 및 스키마 검증기(doctree.runtime_env.yaml_schema) 단위 테스트."""
from __future__ import annotations

from pathlib import Path

import pytest

from doctree.runtime_env.boundary_errors import ClassificationError
from doctree.runtime_env.yaml_schema import (
    read_strict_yaml,
    validate_identifier,
    validate_list,
    validate_mapping_keys,
    validate_nonempty_str,
    validate_safe_relative_path,
    validate_schema_version_one,
    validate_unique_item,
)


def test_read_strict_yaml_neutral_errors_dup_keys_and_bomb(tmp_path: Path) -> None:
    """파손·부재 YAML에서 레이아웃 문구 없는 중립 오류를 내고 중복 키·별칭 폭탄을 차단한다."""
    missing = tmp_path / "category_tree.yaml"
    with pytest.raises(ClassificationError) as exc_info:
        read_strict_yaml(missing)
    assert "YAML 설정을 읽을 수 없습니다" in str(exc_info.value)
    assert "레이아웃" not in str(exc_info.value)

    empty_file = tmp_path / "empty.yaml"
    empty_file.write_text("", encoding="utf-8")
    assert read_strict_yaml(empty_file) is None

    valid_file = tmp_path / "valid.yaml"
    valid_file.write_text("a: 1\nb: 2\n", encoding="utf-8")
    assert read_strict_yaml(valid_file) == {"a": 1, "b": 2}

    dup_file = tmp_path / "dup.yaml"
    dup_file.write_text("a: 1\na: 2\n", encoding="utf-8")
    with pytest.raises(ClassificationError, match=r"YAML 중복 키 'a' \(줄 2\)"):
        read_strict_yaml(dup_file)

    unhashable_key = tmp_path / "unhashable.yaml"
    unhashable_key.write_text("[1, 2]: value\n", encoding="utf-8")
    with pytest.raises(ClassificationError, match="단일 값"):
        read_strict_yaml(unhashable_key)

    bomb = tmp_path / "bomb.yaml"
    bomb.write_text(
        "a: &a [1,1,1,1,1,1,1,1,1,1]\n"
        "b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
        "c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
        "d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\n"
        "e: [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\n",
        encoding="utf-8",
    )
    with pytest.raises(ClassificationError, match="확장 상한"):
        read_strict_yaml(bomb)


def test_yaml_schema_validators() -> None:
    """공통 매핑·버전·문자열·식별자·목록·유일성·안전 상대 경로 검증 헬퍼를 확인한다."""
    assert validate_mapping_keys({"a": 1}, {"a"}, "root") == {"a": 1}
    validate_schema_version_one({"schema_version": 1}, "root")
    assert validate_nonempty_str("  hello  ", "field") == "hello"
    assert validate_identifier("cs.algorithms", "id", error_message="bad id") == "cs.algorithms"
    assert validate_list([1], "items", nonempty=True) == [1]
    seen: set[str] = set()
    validate_unique_item("alpha", seen, "items[0]")
    with pytest.raises(ClassificationError, match="중복"):
        validate_unique_item("alpha", seen, "items[1]")
    assert validate_safe_relative_path("scripts/run.sh", "path") == "scripts/run.sh"
    for bad in ("../x", ".git/config", ".GIT/HEAD", "/abs", "a\\b", "a\x00b", ".", "a/ b"):
        with pytest.raises(ClassificationError, match="안전한 상대 경로"):
            validate_safe_relative_path(bad, "path")


def test_yaml_expansion_exact_boundary_and_isolated_negative_validators() -> None:
    """[ISO 29119-4 BVA·단독 음성 파티션 회귀] 노드 확장 정확 경계 및 validate_* 단독 실패 분기를 검증한다."""
    import yaml

    from doctree.runtime_env import yaml_schema as ys

    assert ys._MAX_YAML_EXPANDED_NODES == 100_000  # noqa: SLF001
    # 매핑(1) + 키 'k'(1) + 시퀀스(1) + 스칼라 '1','2'(2) = 정확히 5노드
    root_node = yaml.compose("k: [1, 2]\n")
    ys._ensure_bounded_yaml_expansion(yaml, None, max_nodes=0)  # noqa: SLF001
    ys._ensure_bounded_yaml_expansion(yaml, root_node, max_nodes=5)  # noqa: SLF001
    with pytest.raises(ClassificationError, match=r"확장 상한\(4\)"):
        ys._ensure_bounded_yaml_expansion(yaml, root_node, max_nodes=4)  # noqa: SLF001

    # validate_mapping_keys: 비-dict, 누락 단독, 초과 단독, 허용 선택 키
    with pytest.raises(ClassificationError, match="매핑 객체"):
        validate_mapping_keys(["not-dict"], {"a"}, "root")
    with pytest.raises(ClassificationError, match="필수 필드 누락: b") as exc_missing:
        validate_mapping_keys({"a": 1}, {"a", "b"}, "root")
    assert "허용하지 않는 필드" not in str(exc_missing.value)
    with pytest.raises(ClassificationError, match="허용하지 않는 필드: c") as exc_extra:
        validate_mapping_keys({"a": 1, "c": 3}, {"a"}, "root", allowed_keys={"a", "b"})
    assert "필수 필드 누락" not in str(exc_extra.value)
    assert validate_mapping_keys({"a": 1, "b": 2}, {"a"}, "root", allowed_keys={"a", "b"}) == {"a": 1, "b": 2}

    # validate_schema_version_one: bool True, 정수 2/0, 누락 각각 거부
    for bad_ver in ({"schema_version": True}, {"schema_version": 2}, {"schema_version": 0}, {}):
        with pytest.raises(ClassificationError, match="정수 1"):
            validate_schema_version_one(bad_ver, "root")

    # validate_nonempty_str & validate_identifier: 비문자열/공백/정규화 생략/식별자 위반
    for bad_str in (123, "   "):
        with pytest.raises(ClassificationError, match="비어 있지 않은 문자열"):
            validate_nonempty_str(bad_str, "field")
    assert validate_nonempty_str("  keep  ", "field", normalize=False) == "  keep  "
    with pytest.raises(ClassificationError, match="bad id"):
        validate_identifier("Bad_ID", "id", error_message="bad id")
    assert validate_identifier("  ok.id  ", "id", error_message="bad id", normalize=True) == "ok.id"

    # validate_list: nonempty=False 비리스트 거부/빈 리스트 허용, nonempty=True 빈 리스트 거부
    assert validate_list([], "items", nonempty=False) == []
    with pytest.raises(ClassificationError, match="목록이어야"):
        validate_list("not-a-list", "items", nonempty=False)
    with pytest.raises(ClassificationError, match="비어 있지 않은 목록"):
        validate_list([], "items", nonempty=True)
