# ---
# title: drive_sync/__init__
# description: drive_sync 도메인의 공개 API를 지연 import로 노출하는 패키지 초기화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-11-06'
# ---
"""drive_sync 도메인: 구글 드라이브 PDF 메타데이터 수집, 스냅샷 비교 및 로컬 동기화 엔진."""
from __future__ import annotations

from types import MappingProxyType

from doctree.runtime_env.workspace_settings import resolve_lazy_attribute

_EXPORTS = MappingProxyType({
    "DriveListError": "drive_pdf_fetcher",
    "DrivePdfRecord": "drive_pdf_fetcher",
    "GoogleDriveManager": "drive_pdf_fetcher",
    "Change": "snapshot_diff_tracker",
    "Changes": "snapshot_diff_tracker",
    "KST": "snapshot_diff_tracker",
    "RunResult": "snapshot_diff_tracker",
    "SnapshotStorageError": "snapshot_diff_tracker",
    "change_summary": "snapshot_diff_tracker",
    "diff_snapshots": "snapshot_diff_tracker",
    "load_latest_snapshot": "snapshot_diff_tracker",
    "load_snapshot_records": "snapshot_diff_tracker",
    "record_run": "snapshot_diff_tracker",
    "save_snapshot": "snapshot_diff_tracker",
    "snapshot_date": "snapshot_diff_tracker",
    "LocalPdfEntry": "workspace_sync_engine",
    "MatchedPdfGroup": "workspace_sync_engine",
    "SyncComparisonResult": "workspace_sync_engine",
    "compare_drive_and_local": "workspace_sync_engine",
    "discover_workspace_content_dirs": "workspace_sync_engine",
    "format_sync_report": "workspace_sync_engine",
    "pull_drive_pdf_to_project": "workspace_sync_engine",
    "sanitize_pdf_filename": "workspace_sync_engine",
    "scan_workspace_contents": "workspace_sync_engine",
    "RelocationMove": "contents_organizer",
    "RelocationPlan": "contents_organizer",
    "apply_contents_relocation": "contents_organizer",
    "format_relocation_plan": "contents_organizer",
    "plan_contents_relocation": "contents_organizer",
    "resolve_project_dir": "contents_organizer",
    "LocalCorpusAuditContext": "local_corpus_auditor",
    "LocalCorpusEntry": "local_corpus_auditor",
    "LocalCorpusFinding": "local_corpus_auditor",
    "PACK_PREFIX_TO_LAW_CATEGORY": "local_corpus_auditor",
    "TRACK_TO_OSS_CATEGORY": "local_corpus_auditor",
    "VALID_CORPUS_KINDS": "local_corpus_auditor",
    "audit_local_corpora": "local_corpus_auditor",
    "discover_and_sync_local_corpus_map": "local_corpus_auditor",
    "load_local_corpus_map": "local_corpus_auditor",
    "save_local_corpus_map": "local_corpus_auditor",
    "ALL_HANDCRAFTED_TRACKS": "workspace_tree_auditor",
    "MissingPullItem": "workspace_tree_auditor",
    "MissingPullOptions": "workspace_tree_auditor",
    "MissingPullPlan": "workspace_tree_auditor",
    "SECONDARY_ALLOWED_TRACKS": "workspace_tree_auditor",
    "SUBCATEGORY_TO_TRACK": "workspace_tree_auditor",
    "SelfCheckCaseResult": "workspace_tree_auditor",
    "TreeAuditInputs": "workspace_tree_auditor",
    "TreeAuditReport": "workspace_tree_auditor",
    "TreeViolation": "workspace_tree_auditor",
    "TreeViolationKind": "workspace_tree_auditor",
    "audit_workspace_book_tree": "workspace_tree_auditor",
    "execute_missing_pulls": "workspace_tree_auditor",
    "format_missing_pull_plan": "workspace_tree_auditor",
    "format_self_check_report": "workspace_tree_auditor",
    "format_toolcall_stamp": "workspace_tree_auditor",
    "format_tree_audit_report": "workspace_tree_auditor",
    "plan_missing_pulls": "workspace_tree_auditor",
    "resolve_target_track": "workspace_tree_auditor",
    "run_tree_auditor_self_check": "workspace_tree_auditor",
})

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    return resolve_lazy_attribute(__name__, globals(), _EXPORTS, name)


def __dir__() -> list[str]:
    return sorted({*globals(), *__all__})


