# ---
# title: content_taxonomy/__init__
# description: content_taxonomy 도메인의 공개 API를 지연 import로 노출하는 패키지 초기화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] content_taxonomy 패키지의 모든 공개 하위 모듈 심볼을 PEP 562 지연 로딩 파사드로 일관되게 노출한다.
#   참고: 『오브젝트』 Ch.6(퍼블릭 인터페이스 일관성), PEP 562(https://peps.python.org/pep-0562/).
# [동작] 입력: 패키지 속성명 → 처리: _EXPORTS 매핑을 통해 대상 하위 모듈만 지연 import → 출력: 공개 심볼 객체.
# [확인] tests/runtime_env/test_workspace_settings.py 파사드 완전성·지연 로딩 테스트 통과.
# [한계] 하위 모듈의 비공개(`_`) 심볼은 파사드에서 노출하지 않는다.
"""content_taxonomy 도메인: 고정 분류 트리 검증, 중복·파일명 린터 및 실습 Kata 빌더."""
from __future__ import annotations

from types import MappingProxyType

from doctree.runtime_env.lazy_loader import resolve_lazy_attribute

_EXPORTS = MappingProxyType({  # ---- 1
    "Category": "category_classifier",
    "ClassificationCatalog": "category_classifier",
    "ClassificationError": "category_classifier",
    "ClassificationResult": "category_classifier",
    "ClassifiedContent": "category_classifier",
    "ContentAssignment": "category_classifier",
    "Subcategory": "category_classifier",
    "classify_records": "category_classifier",
    "load_catalog": "category_classifier",
    "CheckWarning": "duplicate_and_naming_linter",
    "WarningKind": "duplicate_and_naming_linter",
    "find_exact_duplicates": "duplicate_and_naming_linter",
    "find_filename_issues": "duplicate_and_naming_linter",
    "find_same_title_different_content": "duplicate_and_naming_linter",
    "run_checks": "duplicate_and_naming_linter",
    "title_key": "duplicate_and_naming_linter",
    "PracticeBuildResult": "practice_kata_builder",
    "SUPPORTED_LANG_MAP": "practice_kata_builder",
    "backfill_practice_pitfalls": "practice_kata_builder",
    "build_practice_katas": "practice_kata_builder",
    "build_practice_katas_from_items": "practice_kata_builder",
    "resolve_language_extension": "practice_kata_builder",
    "verify_practice_katas": "practice_kata_builder",
    "SNIPPET_EXT_LANG_MAP": "snippet_registry",
    "SnippetRecord": "snippet_registry",
    "SnippetStatus": "snippet_registry",
    "export_snippets_blog_posts": "snippet_registry",
    "export_snippets_markdown": "snippet_registry",
    "format_snippets_report": "snippet_registry",
    "load_snippet_registry": "snippet_registry",
    "save_snippet_registry": "snippet_registry",
    "scan_project_snippets": "snippet_registry",
    "sync_snippet_registry": "snippet_registry",
    "verify_snippet": "snippet_registry",
})

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    return resolve_lazy_attribute(__name__, globals(), _EXPORTS, name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})




# ======== 노트 ========
# 1 지연 로딩 수출표
#   설명: 공개 이름 -> 하위 모듈 표. 이름에 처음 접근할 때 해당 모듈만 로드한다.
#   관련: src/doctree/runtime_env/lazy_loader.py (resolve_lazy_attribute)
#   개념: PEP 562
