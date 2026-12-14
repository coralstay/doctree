# ---
# title: workspace_settings
# description: 환경 변수와 워크스페이스 경로 설정(WorkspaceSettings) 및 유니코드 NFC·경로 정규화
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-14'
# ---
# [왜] 7개 비관련 책임이 혼재하던 495줄 거대 유틸리티를 atomic_io·pdf_primitives·dot_renderer·lazy_loader로
#   분리해 FF-06 import 상한(<=15)과 SRP/CRP를 충족하고, .env 적재를 명시적 함수로 격리한다.
#   참고: 『클린 소프트웨어』 SRP/ISP/CRP, 『리팩터링 2판』 Extract Module,
#   『소프트웨어 아키텍처 The Hard Parts』 Ch.2(Component Cohesion),
#   Unicode UAX #15(https://unicode.org/reports/tr15/), PEP 562(https://peps.python.org/pep-0562/).
# [동작] 입력: 환경변수 매핑·저장소 루트 → 처리: BASE_DIR/.env 선택 적재 후 불변 WorkspaceSettings 구성,
#   NFC 정규화·레코드 경로 포매팅 제공 → 출력: WorkspaceSettings 또는 정규화 문자열.
# [확인] tests/runtime_env/test_workspace_settings.py 단위·Hypothesis·피트니스·비순환 import 테스트 통과.
# [한계] 하위 호환을 위한 이동 심볼(__getattr__)은 레거시 접근만 지원하며 신규 코드는 전담 모듈을 직접 참조한다.
"""런타임 환경 변수, 불변 워크스페이스 경로 설정 및 유니코드 NFC/경로 정규화 유틸리티."""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from doctree.runtime_env.atomic_io import enforce_secret_file_permissions, normalize_nfc
from doctree.runtime_env.lazy_loader import resolve_lazy_attribute

__all__ = [
    "BASE_DIR",
    "CATEGORY_TREE_FILE",
    "CONTENT_CATEGORY_MAP_FILE",
    "GOOGLE_DRIVE_FOLDER_ID",
    "GOOGLE_SERVICE_ACCOUNT_FILE",
    "KST",
    "LOCAL_CONTENTS_CACHE_FILE",
    "LOCAL_CORPUS_MAP_FILE",
    "PROJECT_LAYOUT_PROFILES_FILE",
    "SNAPSHOTS_DIR",
    "VIRUSTOTAL_API_KEY",
    "VT_CACHE_FILE",
    "WORKSPACE_DIR",
    "PathLike",
    "WorkspaceSettings",
    "format_record_path",
    "load_repo_dotenv",
    "normalize_nfc",
]

PathLike = str | Path
KST: Final[timezone] = timezone(timedelta(hours=9))
BASE_DIR: Final[Path] = Path(__file__).resolve().parents[3]  # ---- 1

_COMPAT_EXPORTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "DEFAULT_TOC_CHAPTER": "pdf_primitives",
        "FileMode": "atomic_io",
        "atomic_replace_symlink": "atomic_io",
        "atomic_write_bytes": "atomic_io",
        "atomic_write_text": "atomic_io",
        "build_default_toc_entry": "pdf_primitives",
        "build_temp_prefix": "atomic_io",
        "check_pdf_framing": "pdf_primitives",
        "compute_sha256": "atomic_io",
        "discover_local_pdfs": "pdf_primitives",
        "file_lock": "atomic_io",
        "render_dot_to_svg": "dot_renderer",
        "resolve_lazy_attribute": "lazy_loader",
        "sanitize_dot_label": "dot_renderer",
    }
)


def load_repo_dotenv(base_dir: Path = BASE_DIR) -> bool:  # ---- 2
    """저장소 루트의 .env 파일을 권한 점검(0600) 후 override=False로 적재한다 (python-dotenv 미설치 시 False 반환)."""
    dotenv_file = base_dir / ".env"
    enforce_secret_file_permissions(dotenv_file)
    try:
        from dotenv import load_dotenv
    except ImportError:
        return False
    return bool(load_dotenv(dotenv_path=dotenv_file, override=False))


def format_record_path(record: Mapping[str, Any]) -> str:  # ---- 3
    """레코드의 folder_path와 name을 결합하여 정규화된 '폴더/파일명' 또는 '파일명'을 반환한다."""
    raw_folder = normalize_nfc(record.get("folder_path")).strip()
    folder = raw_folder.strip("/") if raw_folder.replace("/", "").strip() else ""
    name = normalize_nfc(record.get("name")).lstrip("/")
    return f"{folder}/{name}" if folder else name


@dataclass(frozen=True, slots=True)
class WorkspaceSettings:  # ---- 4
    """읽기 전용(Read-Only) 워크스페이스 설정 객체."""

    base_dir: Path
    google_service_account_file: str
    google_drive_folder_id: str
    snapshots_dir: str
    category_tree_file: str
    content_category_map_file: str
    local_corpus_map_file: str
    project_layout_profiles_file: str
    workspace_dir: Path
    virustotal_api_key: str = field(repr=False)
    vt_cache_file: str
    local_contents_cache_file: str

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        base_dir: Path | None = None,
    ) -> WorkspaceSettings:
        root = base_dir or BASE_DIR
        if env is None:
            load_repo_dotenv(root)
            source: Mapping[str, str] = os.environ
        else:
            source = env
        snapshots_dir = source.get("DOCTREE_SNAPSHOTS_DIR", str(root / "snapshots"))
        return cls(
            base_dir=root,
            google_service_account_file=source.get(
                "GOOGLE_SERVICE_ACCOUNT_FILE", str(root / "credentials.json")
            ),
            google_drive_folder_id=source.get("GOOGLE_DRIVE_FOLDER_ID", ""),
            snapshots_dir=snapshots_dir,
            category_tree_file=source.get(
                "DOCTREE_CATEGORY_TREE_FILE", str(root / "config" / "category_tree.yaml")
            ),
            content_category_map_file=source.get(
                "DOCTREE_CONTENT_CATEGORY_MAP_FILE", str(root / "config" / "content_category_map.yaml")
            ),
            local_corpus_map_file=source.get(
                "DOCTREE_LOCAL_CORPUS_MAP_FILE", str(root / "config" / "local_corpus_map.yaml")
            ),
            project_layout_profiles_file=source.get(
                "DOCTREE_PROJECT_LAYOUT_PROFILES_FILE", str(root / "config" / "project_layout_profiles.yaml")
            ),
            workspace_dir=Path(source.get("FREERIDE_WORKSPACE_DIR", str(root.parent))),
            virustotal_api_key=source.get("VIRUSTOTAL_API_KEY", ""),
            vt_cache_file=source.get(
                "DOCTREE_VT_CACHE_FILE", str(Path(snapshots_dir) / ".vt_cache.json")
            ),
            local_contents_cache_file=source.get(
                "DOCTREE_LOCAL_CONTENTS_CACHE_FILE",
                str(Path(snapshots_dir) / ".local_contents_cache.json"),
            ),
        )


_DEFAULT = WorkspaceSettings.from_env()

GOOGLE_SERVICE_ACCOUNT_FILE: str = _DEFAULT.google_service_account_file
GOOGLE_DRIVE_FOLDER_ID: str = _DEFAULT.google_drive_folder_id
SNAPSHOTS_DIR: str = _DEFAULT.snapshots_dir
CATEGORY_TREE_FILE: str = _DEFAULT.category_tree_file
CONTENT_CATEGORY_MAP_FILE: str = _DEFAULT.content_category_map_file
LOCAL_CORPUS_MAP_FILE: str = _DEFAULT.local_corpus_map_file
PROJECT_LAYOUT_PROFILES_FILE: str = _DEFAULT.project_layout_profiles_file
WORKSPACE_DIR: Path = _DEFAULT.workspace_dir
VIRUSTOTAL_API_KEY: str = _DEFAULT.virustotal_api_key
VT_CACHE_FILE: str = _DEFAULT.vt_cache_file
LOCAL_CONTENTS_CACHE_FILE: str = _DEFAULT.local_contents_cache_file


def __getattr__(name: str) -> Any:
    return resolve_lazy_attribute("doctree.runtime_env", globals(), _COMPAT_EXPORTS, name)


# ======== 노트 ========
# 1 저장소 루트 계산
#   설명: src/doctree/runtime_env에서 parents[3]으로 저장소 루트를 구한다.
# 2 저장소 고정 .env 명시 적재
#   설명: CWD의 임의 .env가 비밀키를 오염시키지 않도록 BASE_DIR/.env만 override=False로 적재하며, 테스트에서 env 주입 시 생략된다.
#   참고: 『만들면서 배우는 클린아키텍처』 Ch.3
# 3 NFC 정규화
#   설명: macOS APFS NFD 파일명을 비교·저장 전에 Unicode NFC로 통일한다.
#   참고: Unicode UAX #15 (https://unicode.org/reports/tr15/)
# 4 읽기 전용 설정 객체
#   설명: frozen+slots 데이터클래스로 테스트에서 WorkspaceSettings.from_env(env=...)로 격리 주입한다.
