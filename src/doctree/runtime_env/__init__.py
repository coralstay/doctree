# ---
# title: runtime_env/__init__
# description: runtime_env 도메인의 공개 API를 무순환 PEP 562 지연 import로 노출하는 패키지 초기화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 패키지 초기화 시 어떤 하위 모듈도 즉시 import하지 않아 boundary_errors -> runtime_env ->
#   workspace_settings -> boundary_errors 재진입 순환 import와 dotenv/subprocess 조기 적재를 원천 차단한다.
#   참고: 『클린 소프트웨어』 ADP/ISP, 『Fluent Python』 PEP 562(https://peps.python.org/pep-0562/),
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.2(Evolutionary Fitness Functions).
# [동작] _EXPORTS 매핑을 통해 최초 속성 접근 시 importlib.import_module로 소유 하위 모듈만 로드하고 캐싱한다.
# [확인] tests/runtime_env/test_workspace_settings.py 및 test_lazy_loader.py Facade·비순환 검증 통과.
# [한계] 정적 분석기가 _EXPORTS 동적 내보내기를 추적하려면 __all__ 목록과 하위 모듈 __all__의 정합성을 유지해야 한다.
"""runtime_env 도메인: 설정, 원자 I/O, PDF/DOT 유틸리티, 엄격 YAML, HTTP 클라이언트, 스캐폴더 및 경계 예외."""
from __future__ import annotations

import importlib
from types import MappingProxyType
from typing import Any

_EXPORTS = MappingProxyType({  # ---- 1
    "FileMode": "atomic_io",
    "PathLike": "atomic_io",
    "atomic_replace_symlink": "atomic_io",
    "atomic_write_bytes": "atomic_io",
    "atomic_write_text": "atomic_io",
    "build_temp_prefix": "atomic_io",
    "compute_sha256": "atomic_io",
    "enforce_secret_file_permissions": "atomic_io",
    "file_lock": "atomic_io",
    "AUTH_MISSING_MESSAGE": "boundary_errors",
    "BOUNDARY_TO_EXTERNAL": "boundary_errors",
    "SNAPSHOT_PRESERVED_NOTICE": "boundary_errors",
    "BoundaryKind": "boundary_errors",
    "ClassificationError": "boundary_errors",
    "DoctreeBoundaryError": "boundary_errors",
    "DriveAuthError": "boundary_errors",
    "DriveListError": "boundary_errors",
    "ExternalBoundary": "boundary_errors",
    "SecurityAuditError": "boundary_errors",
    "SnapshotStorageError": "boundary_errors",
    "coerce_boundary_error": "boundary_errors",
    "render_dot_to_svg": "dot_renderer",
    "sanitize_dot_label": "dot_renderer",
    "JsonHttpResponse": "http_client",
    "build_no_redirect_https_opener": "http_client",
    "execute_json_http_get": "http_client",
    "ALL_PROFILE_FIELDS": "layout_profile_store",
    "LIST_FIELDS": "layout_profile_store",
    "MANDATORY_PROFILE_DIRECTORIES": "layout_profile_store",
    "OUTPUT_FORMATS": "layout_profile_store",
    "REQUIRED_PROFILE_FIELDS": "layout_profile_store",
    "SCALAR_FIELDS": "layout_profile_store",
    "add_layout_items": "layout_profile_store",
    "format_layout_value": "layout_profile_store",
    "get_layout_value": "layout_profile_store",
    "load_layout_profiles": "layout_profile_store",
    "remove_layout_items": "layout_profile_store",
    "save_layout_profiles": "layout_profile_store",
    "set_layout_field": "layout_profile_store",
    "validate_layout_profiles": "layout_profile_store",
    "resolve_lazy_attribute": "lazy_loader",
    "DEFAULT_TOC_CHAPTER": "pdf_primitives",
    "build_default_toc_entry": "pdf_primitives",
    "check_pdf_framing": "pdf_primitives",
    "discover_local_pdfs": "pdf_primitives",
    "ScaffoldResetOptions": "project_resetter",
    "ScaffoldResetPlan": "project_resetter",
    "apply_scaffold_reset": "project_resetter",
    "format_scaffold_reset_plan": "project_resetter",
    "plan_scaffold_reset": "project_resetter",
    "CANONICAL_TRACK_SCRIPTS": "project_scaffolder",
    "ScaffoldResult": "project_scaffolder",
    "render_canonical_script": "project_scaffolder",
    "scaffold_project": "project_scaffolder",
    "verify_project_scaffold": "project_scaffolder",
    "TRACK_MANIFEST_FILENAME": "track_manifest",
    "TrackManifest": "track_manifest",
    "TrackRunnerConfig": "track_manifest",
    "load_track_manifest": "track_manifest",
    "BASE_DIR": "workspace_settings",
    "CATEGORY_TREE_FILE": "workspace_settings",
    "CONTENT_CATEGORY_MAP_FILE": "workspace_settings",
    "GOOGLE_DRIVE_FOLDER_ID": "workspace_settings",
    "GOOGLE_SERVICE_ACCOUNT_FILE": "workspace_settings",
    "KST": "workspace_settings",
    "LOCAL_CONTENTS_CACHE_FILE": "workspace_settings",
    "LOCAL_CORPUS_MAP_FILE": "workspace_settings",
    "PROJECT_LAYOUT_PROFILES_FILE": "workspace_settings",
    "SNAPSHOTS_DIR": "workspace_settings",
    "VIRUSTOTAL_API_KEY": "workspace_settings",
    "VT_CACHE_FILE": "workspace_settings",
    "WORKSPACE_DIR": "workspace_settings",
    "WorkspaceSettings": "workspace_settings",
    "format_record_path": "workspace_settings",
    "load_repo_dotenv": "workspace_settings",
    "normalize_nfc": "workspace_settings",
    "IDENTIFIER_RE": "yaml_schema",
    "read_strict_yaml": "yaml_schema",
    "validate_identifier": "yaml_schema",
    "validate_list": "yaml_schema",
    "validate_mapping_keys": "yaml_schema",
    "validate_nonempty_str": "yaml_schema",
    "validate_safe_relative_path": "yaml_schema",
    "validate_schema_version_one": "yaml_schema",
    "validate_unique_item": "yaml_schema",
})

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:  # ---- 2
    submodule_name = _EXPORTS.get(name)
    if submodule_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(f"{__name__}.{submodule_name}")
    value = getattr(module, name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


# ======== 노트 ========
# 1 지연 로딩 수출표
#   설명: runtime_env의 모든 공개 심볼을 소유 하위 모듈에 1:1 매핑하며, 패키지 초기화 시 어떤 하위 모듈도 로드하지 않는다.
#   참고: PEP 562 (https://peps.python.org/pep-0562/)
# 2 무의존 __getattr__ 구현
#   설명: runtime_env 자체가 최하위 패키지이므로 형제 모듈(lazy_loader)조차 정적 import하지 않아 암묵적 부모-자식 간선 포함 0-사이클을 보장한다.
