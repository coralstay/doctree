# ---
# title: reference_hub
# description: doctree 라이브 SSOT 포인터 기반 공식문서·국제/국가 표준·업스트림 최신 릴리즈 허브 패키지 진입점
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] freeride의 doctree 라이브 SSOT 포인터(category_tree·content_category_map·local_corpus_map·snapshots)와
#   연동된 공식문서·표준·업스트림 소스 저장소를 타 패키지와 동일하게 PEP 562 지연 로딩으로 제공한다.
#   참고: 『Fluent Python』 PEP 562(https://peps.python.org/pep-0562/), 『Fundamentals of Software Architecture』 Ch.3(모듈 경계).
# [동작] _EXPORTS 사전을 lazy_loader.resolve_lazy_attribute에 위임해 5개 하위 모듈의 모든 공개 심볼을 지연 노출한다.
# [확인] tests/reference_hub 1:1 테스트 및 tests/runtime_env/test_workspace_settings.py 파사드 완전성 검증 통과.
# [한계] 대용량 업스트림 소스 실체는 freeride/.opensource/(.gitignore)에 보관하고 Git에는 매니페스트와 인덱스만 추적한다.
"""doctree reference_hub 도메인: SSOT 포인터 모델, HTTPS 전송, 아카이브 설치기, 릴리즈 동기화 및 공개 인덱스 렌더러."""
from __future__ import annotations

from types import MappingProxyType
from typing import Any

from doctree.runtime_env.lazy_loader import resolve_lazy_attribute

_EXPORTS = MappingProxyType({  # ---- 1
    "VALID_INGESTION_TRACKS": "registry_models",
    "CatalogItem": "registry_models",
    "CategoryNode": "registry_models",
    "DoctreePointers": "registry_models",
    "ItemBinding": "registry_models",
    "OfficialDoc": "registry_models",
    "ReferenceRegistry": "registry_models",
    "SourceEntry": "registry_models",
    "StandardEntry": "registry_models",
    "default_registry_path": "registry_models",
    "find_track_path_mismatches": "registry_models",
    "inspect_installed_version": "registry_models",
    "load_doctree_catalog": "registry_models",
    "load_registry": "registry_models",
    "resolve_confined_package_dir": "registry_models",
    "resolve_item_bindings": "registry_models",
    "safe_version_dirname": "registry_models",
    "HTTP_FETCH_ERRORS": "https_transport",
    "SafeHttpsRedirectHandler": "https_transport",
    "download_https_file": "https_transport",
    "fetch_json_url": "https_transport",
    "validate_https_url": "https_transport",
    "TarInstallResult": "archive_installer",
    "install_tarball_release": "archive_installer",
    "safe_extract_tar": "archive_installer",
    "ReleaseCheckResult": "release_manager",
    "SyncResult": "release_manager",
    "check_source_release": "release_manager",
    "sync_source_release": "release_manager",
    "update_registry_versions": "release_manager",
    "HubIndexSnapshot": "index_renderer",
    "IndexCounts": "index_renderer",
    "IndexWriteSummary": "index_renderer",
    "build_hub_index_snapshot": "index_renderer",
    "build_json_index": "index_renderer",
    "render_markdown_index": "index_renderer",
    "search_reference_hub": "index_renderer",
    "write_reference_indexes": "index_renderer",
})

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    return resolve_lazy_attribute(__name__, globals(), _EXPORTS, name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


# ======== 노트 ========
# 1 지연 로딩 수출표
#   설명: 5개 하위 모듈의 모든 공개 심볼을 PEP 562 지연 로딩으로 노출해 오프라인 find/render 시 네트워크·tar 의존성을 로드하지 않는다.
#   관련: PEP 562 (https://peps.python.org/pep-0562/)
