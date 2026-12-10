# ---
# title: reference_hub
# description: 234권 도서 연계 공식문서·국제/국가 표준·업스트림 오픈소스 최신 릴리즈 허브 패키지 진입점
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-10'
# ---
# [왜] freeride 234권 보유 도서와 연동된 공식문서·국제/국가 표준·업스트림 오픈소스 저장소를
#   한 곳(freeride/references/)에서 사람과 AI 에이전트가 즉시 검색·최신 릴리즈 확인·동기화할 수 있게 묶는다.
# [동작] registry_models(SSOT 로드·234권 파싱), release_manager(최신 릴리즈 조회·원자적 동기화),
#   index_renderer(공개 마크다운·JSON 인덱스 생성 및 통합 검색)를 내보낸다.
# [확인] tests/reference_hub/test_reference_hub.py 7개 테스트, 100% 분기 커버리지 통과.
# [한계] 대용량 업스트림 소스 실체는 freeride/.opensource/(.gitignore)에 보관하고 Git에는 매니페스트와 인덱스만 추적한다.
from __future__ import annotations

from doctree.reference_hub.index_renderer import (
    build_json_index,
    render_markdown_index,
    search_reference_hub,
    write_reference_indexes,
)
from doctree.reference_hub.registry_models import (
    BookBinding,
    BookRecord,
    OfficialDoc,
    ReferenceRegistry,
    SourceEntry,
    StandardEntry,
    default_catalog_path,
    default_registry_path,
    inspect_installed_version,
    load_registry,
    parse_verified_catalog,
    resolve_book_bindings,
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
    "BookBinding",
    "BookRecord",
    "OfficialDoc",
    "ReferenceRegistry",
    "ReleaseCheckResult",
    "SourceEntry",
    "StandardEntry",
    "SyncResult",
    "build_json_index",
    "check_source_release",
    "default_catalog_path",
    "default_registry_path",
    "fetch_json_url",
    "inspect_installed_version",
    "load_registry",
    "parse_verified_catalog",
    "render_markdown_index",
    "resolve_book_bindings",
    "search_reference_hub",
    "sync_source_release",
    "update_registry_versions",
    "write_reference_indexes",
]
