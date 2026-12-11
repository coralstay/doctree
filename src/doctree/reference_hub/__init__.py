# ---
# title: reference_hub
# description: doctree 라이브 SSOT 포인터 기반 공식문서·국제/국가 표준·업스트림 최신 릴리즈 허브 패키지 진입점
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] freeride의 doctree 라이브 SSOT 포인터(category_tree·content_category_map·local_corpus_map·snapshots)와
#   연동된 공식문서·표준·업스트림 소스 저장소를 사람과 AI 에이전트가 즉시 검색·최신화할 수 있게 묶는다.
# [동작] registry_models(SSOT 포인터 로드·81개 정준 ID 결합), release_manager(최신 릴리즈 조회·원자적 동기화),
#   index_renderer(공개 마크다운·JSON 인덱스 생성 및 통합 검색)를 내보낸다.
# [확인] tests/reference_hub 1:1 테스트 및 pytest --cov-branch 100% 통과로 검증한다.
# [한계] 대용량 업스트림 소스 실체는 freeride/.opensource/(.gitignore)에 보관하고 Git에는 매니페스트와 인덱스만 추적한다.
from __future__ import annotations

from doctree.reference_hub.index_renderer import (
    build_json_index,
    render_markdown_index,
    search_reference_hub,
    write_reference_indexes,
)
from doctree.reference_hub.registry_models import (
    VALID_INGESTION_TRACKS,
    CatalogItem,
    CategoryNode,
    DoctreePointers,
    ItemBinding,
    OfficialDoc,
    ReferenceRegistry,
    SourceEntry,
    StandardEntry,
    default_registry_path,
    find_track_path_mismatches,
    inspect_installed_version,
    load_doctree_catalog,
    load_registry,
    resolve_item_bindings,
)
from doctree.reference_hub.release_manager import (
    ReleaseCheckResult,
    SyncResult,
    check_source_release,
    fetch_json_url,
    sync_source_release,
    update_registry_versions,
)

__all__ = [
    "VALID_INGESTION_TRACKS",
    "CatalogItem",
    "CategoryNode",
    "DoctreePointers",
    "ItemBinding",
    "OfficialDoc",
    "ReferenceRegistry",
    "ReleaseCheckResult",
    "SourceEntry",
    "StandardEntry",
    "SyncResult",
    "build_json_index",
    "check_source_release",
    "default_registry_path",
    "fetch_json_url",
    "find_track_path_mismatches",
    "inspect_installed_version",
    "load_doctree_catalog",
    "load_registry",
    "render_markdown_index",
    "resolve_item_bindings",
    "search_reference_hub",
    "sync_source_release",
    "update_registry_versions",
    "write_reference_indexes",
]
