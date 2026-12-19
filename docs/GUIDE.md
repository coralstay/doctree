---
title: doctree-guide
description: doctree 전체 아키텍처 아틀라스, 5대 입출력 스키마, 보안·외부 경계 규격 및 19개 명령줄 인터페이스 레퍼런스 가이드
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# doctree 상세 아키텍처 · 스키마 · 명령줄 레퍼런스 가이드

<!-- [왜] 루트 README.md를 5단 요약과 통일 5절 규격으로 간결하게 유지하면서, 기존 장편 아키텍처 아틀라스·51개 모듈 1:1 대칭 지도·5대 입출력 스키마·19개 명령줄 레퍼런스·보안 및 4대 외부 경계 테스트 명세를 단 1줄도 손실 없이 단일 정본 문서로 보존한다. -->
<!-- [동작] 프로젝트 개요, 7대 핵심 특징, 5대 불변 규칙, 실행 흐름·Mermaid 구조도, 디렉터리·파일 아틀라스, 입출력 YAML/JSON 스키마, 실제 SVG 터미널 스크린샷, 소프트웨어 공학 표준·보안 경계, 설치·환경 변수·19개 서브커맨드 레퍼런스 및 4대 외부 경계 테스트 명세를 제공한다. -->
<!-- [확인] docsync check --strict ., source-header lint --strict docs/GUIDE.md 및 tests/runtime_env/test_workspace_settings.py 실행으로 전 모듈·테스트·19개 서브커맨드·표·상대 링크 정합성을 검증한다. -->
<!-- [한계] 동적 테스트 결과와 검증 스냅샷 판정은 본 문서에 고정하지 않고 docs/docsync/VERIFICATION.md 및 pytest 실행 결과를 정본으로 따른다. -->

구글 드라이브와 로컬 학습 트랙(`freeride/*`)에 분산된 기술 원서 PDF의 메타데이터 스냅샷·분류·3-Way 동기화·표준 스캐폴딩·전사 검증·보안 감사를 수행하는 **`doctree` 툴체인 계열 정본 명령줄 도구(Command-Line Interface)**의 전체 상세 가이드입니다. 수련 과제 트랙 본체는 [`freeride`](https://github.com/coralstay/freeride) 계열이 담당하며, 거시 목표는 [`coralstay` 프로필 대문(실험 1 · 지식의 코드화)](https://github.com/coralstay/coralstay)을 따릅니다.

> 원본 PDF를 단 한 바이트도 내려받지 않고 구글 드라이브의 도서 메타데이터(`file_id`, `SHA-256`, 폴더 경로, 용량)만 수집해 일별 스냅샷(`snapshots/YYYY-MM-DD.json`)으로 기록하고, 18개 대분야·81개 세부분야 고정 분류 체계 검증(`category_tree.yaml` / `content_category_map.yaml`), 다일차 변경 추적(Diff), 중복·파일명 린팅, 프로젝트 레이아웃 프로필 CLI 입출력(`project_layout_profiles.yaml`), 그리고 다운로드 전·후 이중 PDF 위협 감사(VirusTotal / MetaDefender / OTX & 로컬 바이트 정적 분석)를 수행하는 파이썬 CLI 도구입니다.

---

## 목차

1. [프로젝트 개요 및 7대 핵심 특징](#1-프로젝트-개요-및-7대-핵심-특징)
2. [설계 원칙과 5대 핵심 규칙 (Invariants)](#2-설계-원칙과-5대-핵심-규칙-invariants)
3. [프로그램 실행 흐름과 데이터 파이프라인 (Architecture & Flow)](#3-프로그램-실행-흐름과-데이터-파이프라인-architecture--flow)
4. [디렉토리·파일별 역할 및 분류 운영 규칙 (Directory & File Atlas)](#4-디렉토리파일별-역할-및-분류-운영-규칙-directory--file-atlas)
5. [입출력 데이터 스키마 명세 및 실제 터미널 출력 예시 (Data Schemas & Output)](#5-입출력-데이터-스키마-명세-및-실제-터미널-출력-예시-data-schemas--output)
6. [적용된 소프트웨어 공학 표준: 《Code Complete 2판》 · Python PEPs · 4대 외부 경계 예외 및 보안 경계](#6-적용된-소프트웨어-공학-표준-code-complete-2판--python-peps--4대-외부-경계-예외-및-보안-경계)
7. [시작하기 및 CLI 명령어 레퍼런스 (Quick Start & CLI Guide)](#7-시작하기-및-cli-명령어-레퍼런스-quick-start--cli-guide)
8. [4대 외부 경계 선언형 테스트 명세 및 100% 커버리지 검증](#8-4대-외부-경계-선언형-테스트-명세-및-100-커버리지-검증)

---

## 1. 프로젝트 개요 및 7대 핵심 특징

수백 권(수십 GB)의 기술 서적 PDF를 구글 드라이브에 보관하면서 로컬 학습 워크스페이스(`freeride`)의 여러 프로젝트 폴더(`*/contents/*.pdf`)에 배치해 활용하다 보면 다음과 같은 문제가 반복해서 발생합니다:

- 이름·폴더 변경 시 스냅샷 추적 단절: 드라이브에서 파일명을 다듬거나 폴더를 옮기면 기존 목록과 연결이 끊어져 새 파일로 오인됩니다.
- 폴더·파일명 기반 분류의 일관성 붕괴: 폴더 구조나 파일명 규칙에만 의존해 분류하면 폴더 정리 시 기존 분류 체계가 흔들리고 미분류 도서가 섞여 들어옵니다.
- 중복 파일 및 비표준 파일명 누적: 내용은 완전히 같은(`SHA-256` 동일) 사본이 여러 폴더에 흩어지거나, `Copy of ...`, `.pdf` 확장자 누락, macOS 한글 자모 분리(`NFD`) 파일이 섞여 들어옵니다.
- 악성 스크립트가 심어진 PDF 위험: 외부에서 구한 PDF 내부에 자동 실행 스크립트(`/JavaScript`, `/OpenAction`, `/Launch` 등)가 포함되어 있어도 열기 전에는 알기 어렵습니다.

`doctree`는 이 문제들을 7가지 핵심 메커니즘으로 해결합니다:

| 핵심 특징 | 동작 방식 및 보장 수준 |
| :--- | :--- |
| ① 무다운로드 경량 스냅샷 & 5종 변경 추적 | Google Drive API v3(`drive.readonly`)로 메타데이터와 `sha256Checksum`만 수집하여 `snapshots/YYYY-MM-DD.json`(한국 표준시 KST 기준)에 원자적으로 기록하고, 직전 스냅샷 대비 [추가 · 삭제 · 이름 변경 · 폴더 이동 · 내용(SHA-256) 변경] 5가지를 파일 ID 기준으로 정확히 분리 감지합니다. |
| ② 파일 ID 기반 결정론적 18대 분야 분류 | 파일명이나 드라이브 폴더가 바뀌어도 고유한 Google Drive `file_id`만을 키로 사용하여 [`config/category_tree.yaml`](../config/category_tree.yaml)(18개 대분야·81개 세부분야)과 `config/content_category_map.yaml`([예시](../config/content_category_map.example.yaml))에 따라 100% 결정론적으로 분류합니다. |
| ③ 무결성 우선 스냅샷 보호 가드 (Fail-Safe) | 인증 실패, API 조회 오류, 조회 결과 0건, YAML 스키마 오류, 엄격 모드(`--strict`) 미분류·보안 위협 감지 시 기존 스냅샷 파일을 단 1바이트도 건드리지 않고 그대로 보존한 채 종료 코드 `1`로 안전하게 중단합니다. |
| ④ 중복·동명 이종 파일·파일명 린터 | 스냅샷 레코드 전체를 순수 함수로 전수 검사하여 완전 중복(`exact_duplicate`, SHA-256 동일), 동명 이종 파일(`same_title_different_content`), 확장자 누락(`missing_pdf_extension`), `Copy of ` 접두어(`copy_of_prefix`), 앞뒤 공백(`surrounding_whitespace`) 경고를 검출합니다. |
| ⑤ 다운로드 전·후 이중 PDF 보안 감사 (`audit`) | 다운로드 전(원격)에는 드라이브 스냅샷의 `SHA-256` 해시를 VirusTotal API v3(및 로컬 캐시 `.vt_cache.json`)로 대조하고, 다운로드 후(로컬)에는 워크스페이스 `*/contents/*.pdf`의 원시 바이트를 스캔해 `%PDF-` 헤더·`%%EOF` 무결성과 6대 위험 실행 태그(`/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/XFA`) 및 다중 위협 인텔리전스(VT·MetaDefender·OTX) 평판을 교차 검증합니다. |
| ⑥ 프로젝트 레이아웃 프로필 입출력 · 구조 강제 · 뼈대 초기화 (`layout` · `scaffold`) | [`config/project_layout_profiles.yaml`](../config/project_layout_profiles.yaml)의 프로필(`handcrafted`, `toolchain`)별 폴더·필수 파일 규격을 `yaml` / `json` / `lines` 포맷으로 조회·수정(`doctree layout`)하고, 로컬 프로젝트를 표준 구조로 즉시 생성·검증(`doctree scaffold [--check]`)하거나 비표준 항목·파생 산출물을 비우고 `contents/` 원본만 남기는 순수 뼈대 초기화(`doctree scaffold --reset [--apply]`)를 수행합니다. |
| ⑦ 3-Way 동기화 · 전사(OCR/VLM) · 섹션 IR · 실습(Kata) · 스니펫 파이프라인 (`sync` · `pull` · `organize` · `ocr` · `vlm` · `migrate` · `validate` · `parse` · `practice` · `snippet`) | 로컬 `contents/` 해시 캐시(`.local_contents_cache.json`) 기반 3-Way 비교(`sync`)·다운로드(`pull`)·폴더 정준화(`organize`), Apple Vision OCR(`ocr`) 및 2단 VLM 정제(`vlm`), 통합 섹션 `.txt` IR 변환·검증(`migrate`/`validate`/`parse --verify`), 장·절별 실습 프레임워크 생성(`practice`), 그리고 `@snippet` 인간 검증·블로그 내보내기(`snippet`)까지 전 과정을 수행합니다. |

---

## 2. 설계 원칙과 5대 핵심 규칙 (Invariants)

코드베이스 전반의 일관성을 유지하고 회귀 버그를 막기 위해 다음 5대 핵심 규칙을 코드와 테스트로 강제합니다:

> **5대 아키텍처 규칙 (Architectural Invariants)**
> 1. 분류 체계의 단일 진실 공급원 (`config/category_tree.yaml`): 18개 대분야와 81개 세부분야의 ID·이름·출력 순서는 오직 `config/category_tree.yaml`로만 정의됩니다. 콘텐츠가 0권인 빈 세부분야도 터미널 트리에서 생략하지 않고 그대로 표시합니다.
> 2. 추측 기반 자동 분류 금지 (`config/content_category_map.yaml`): 도서의 카테고리 배정은 오직 `content_category_map.yaml`의 `file_id -> category_id` 명시적 매핑으로만 이루어집니다. 폴더 경로(`folder_path`)나 책 제목(`name`/`title`)으로 카테고리를 유추하지 않으며, 미등록 파일 ID는 항상 트리 바깥의 `[미분류·검토 대기]` 영역에 격리합니다.
> 3. macOS `NFD` ↔ 표준 `NFC` 유니코드 경계 정규화: Google Drive API 응답이나 macOS(APFS) 파일시스템에서 유입되는 한글 자모 분리(`NFD`, 예: `ㅎ+ㅏ+ㄴ`) 문자열은 수집·비교·린팅·감사 경계에서 즉시 표준 완성형(`NFC`, 예: `한`)으로 정규화하여 오탐을 원천 차단합니다.
> 4. 원자적 파일 갱신(`Atomic Replace`) 및 순수 JSON 스냅샷 유지: 스냅샷(`YYYY-MM-DD.json`), 해시 캐시(`.vt_cache.json`), 레이아웃 프로필 설정(`project_layout_profiles.yaml`)은 항상 임시 파일(`.tmp`)에 먼저 기록한 뒤 `os.replace`로 원자적 교체를 수행합니다. 별도의 수동 마크다운 대장(`도서목록.md`, `변경이력.md`, `분류검토.md`)이나 `ledger/` 디렉터리는 생성하지 않습니다.
> 5. 《Code Complete 2판》 기반 스스로 설명하는(Self-Documenting) 1:1 대칭 구조: `config/`에는 순수 YAML만 두고, 배포 코드는 `src/doctree/<7대 도메인>/`에, 테스트 코드는 이와 1:1로 대응하는 `tests/<7대 도메인>/test_<모듈명>.py`에 배치합니다.

---

## 3. 프로그램 실행 흐름과 데이터 파이프라인 (Architecture & Flow)

### 3.1 4대 외부 통신·런타임 경계(`ExternalBoundary`)와 내부 도메인 결합도

컴퓨터 구조 및 OS 런타임 관점에서 `doctree` 프로세스는 4개의 외부 경계면(① OS 프로세스·터미널 / ② 외부 네트워크 소켓 API / ③ 로컬 파일시스템 VFS / ④ OS 시스템 시계)을 통해 외부 세계와 데이터를 주고받으며, 프로세스 메모리 내부에서는 7개 도메인 패키지가 파이프라인으로 결합됩니다.

```mermaid
flowchart TB
    subgraph Ext1["경계 ① OS 프로세스 · 터미널 경계 (PROCESS_TERMINAL)"]
        CLI_IN["부모 셸(zsh) 입력: sys.argv · os.environ · CWD"]
        CLI_OUT["표준 스트림 출력: Rich 터미널 트리 · 대시보드 · 종료 코드(0 / 1 / 130)"]
    end

    subgraph Process["doctree 프로세스 내부 도메인 파이프라인 (In-Memory)"]
        DISP["doctree_cli / command_dispatcher.py<br>(명령 라우팅 & 통합 경계 예외 방어)"]
        ENV["runtime_env / workspace_settings.py · layout_profile_store.py · boundary_errors.py<br>(고정 설정 WorkspaceSettings · 레이아웃 입출력 · DoctreeBoundaryError)"]
        FETCH["drive_sync / drive_pdf_fetcher.py<br>(PDF 메타데이터·SHA-256 수집 & NFD→NFC 정규화)"]
        TAX["content_taxonomy / category_classifier.py<br>(18개 대분야·81개 세부분야 고정 분류 검증)"]
        LINT["content_taxonomy / duplicate_and_naming_linter.py<br>(SHA-256 완전 중복·동명 이종·파일명 규칙 점검)"]
        AUDIT["pdf_threat_audit / threat_intel_client.py & pdf_byte_inspector.py<br>(해시 평판 대조 & 로컬 PDF 헤더/EOF/위험 태그 바이트 스캔)"]
        DIFF["drive_sync / snapshot_diff_tracker.py<br>(직전 스냅샷 로드 · 5종 Diff 계산 · 원자적 저장)"]
        RENDER["doctree_cli / terminal_tree_renderer.py<br>(고정 분류 트리 · 스토리지 대시보드 렌더링)"]
    end

    subgraph Ext2["경계 ② 외부 네트워크 소켓 경계 (NETWORK_API)"]
        GDRIVE["Google OAuth 2.0 & Drive API v3<br>(about.get / files.list)"]
        THREAT["위협 인텔리전스 REST API 3종<br>(VirusTotal v3 · MetaDefender v4 · AlienVault OTX v1)"]
    end

    subgraph Ext3["경계 ③ 로컬 파일시스템 경계 (FILESYSTEM)"]
        CFG["config/{category_tree,content_category_map,project_layout_profiles}.yaml<br>& credentials/token.json"]
        SNAP["snapshots/YYYY-MM-DD.json & .vt_cache.json"]
        LPDF["워크스페이스 로컬 */contents/*.pdf"]
    end

    subgraph Ext4["경계 ④ OS 시스템 시계 경계 (SYSTEM_CLOCK)"]
        CLOCK["OS 커널 시계 datetime.now(KST)<br>(UTC ↔ KST 자정 날짜 롤오버)"]
    end

    CLI_IN --> DISP
    DISP --> ENV
    DISP --> FETCH
    FETCH <--> GDRIVE
    FETCH <--> CFG
    DISP --> TAX
    TAX <--> CFG
    DISP --> LINT
    DISP --> AUDIT
    AUDIT <--> THREAT
    AUDIT <--> SNAP
    AUDIT <--> LPDF
    DISP --> DIFF
    CLOCK --> DIFF
    DIFF <--> SNAP
    DISP --> RENDER
    RENDER --> CLI_OUT
```

### 3.2 5대 CLI 서브커맨드별 실행 흐름 요약

1. `doctree auth` / `doctree status` (인증 및 계정·스토리지 대시보드):
   - [`GoogleDriveManager`](../src/doctree/drive_sync/drive_pdf_fetcher.py#L60-L148)가 로컬 `token.json` 또는 `credentials.json`을 확인하여 OAuth 2.0 인증(만료 시 자동 `refresh`, 최초 실행 시 로컬 브라우저 인가)을 수행한 뒤, `about.get` API로 전체 스토리지 한도·구글 드라이브 사용량(GB 및 비율 바 차트)을 출력합니다.
2. `doctree update [--strict]` (원격 조회 → 검증 → 감사 → 스냅샷 갱신 파이프라인):
   - Step 1 (목록 수집): `files.list` 페이지네이션으로 휴지통을 제외한 모든 도서 PDF(`mimeType == application/pdf` 또는 `.pdf` 확장자)의 `id`, `name`(NFC 정규화), `folder_path`(상위 폴더 트리 역추적), `size_bytes`, `sha256`, `modified_time`, `web_view_link`를 수집합니다.
   - Step 2 (분류 검증): [`load_catalog`](../src/doctree/content_taxonomy/category_classifier.py#L148-L194)와 [`classify_records`](../src/doctree/content_taxonomy/category_classifier.py#L197-L219)로 18개 대분야·81개 세부분야 배정을 검증합니다. `--strict`에서 미분류 도서가 1건이라도 있으면 즉시 중단하고 기존 스냅샷을 보존합니다.
   - Step 3 (중복·파일명 린팅 및 해시 위협 감사): [`run_checks`](../src/doctree/content_taxonomy/duplicate_and_naming_linter.py#L141-L148)로 중복·파일명 경고를 집계하고, [`audit_drive_records`](../src/doctree/pdf_threat_audit/threat_intel_client.py#L290-L309)로 VirusTotal 해시 평판을 점검합니다(`--strict`에서 악성/의심 감지 시 저장 차단).
   - Step 4 (Diff 계산 및 원자적 저장): [`record_run`](../src/doctree/drive_sync/snapshot_diff_tracker.py#L180-L195)이 직전 스냅샷을 먼저 읽어 5종 변경 사항(`추가·삭제·이름 변경·폴더 이동·내용 변경`)을 계산한 뒤, KST 기준 오늘자 `snapshots/YYYY-MM-DD.json`에 `.json.tmp` → `os.replace`로 원자적 저장을 수행합니다.
3. `doctree classify [--strict] [--snapshot PATH]` (완전 오프라인 분류 트리 검토):
   - 네트워크나 구글 드라이브 인증을 전혀 호출하지 않고, 지정한 스냅샷(생략 시 `snapshots/` 내 최신 날짜 스냅샷)과 `config/*.yaml`만 읽어 터미널에 18개 대분야·81개 세부분야 트리와 `[미분류·검토 대기]` 목록을 출력합니다.
4. `doctree audit [--strict] [--track] [PATHS...]` (원격 스냅샷 해시 + 로컬 PDF 바이트 + 트랙 IR 통합 감사):
   - 원격 스냅샷 레코드의 `SHA-256` 해시 평판과 로컬 워크스페이스(`*/contents/*.pdf`) 파일들의 실제 `SHA-256`, `%PDF-` 헤더, `%%EOF` 종료 마커, 6종 위험 실행 태그(`/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/XFA`), 그리고 `--track` 지정 시 `.doctree-track.yaml`·스캐폴드·`content_data/` 섹션 IR 구문 무결성을 전수 점검합니다.
5. `doctree layout <get|set|add|remove>` & `doctree scaffold <profile> <path> [--check | --overwrite | --reset [--apply]]`:
   - [`layout_profile_store.py`](../src/doctree/runtime_env/layout_profile_store.py)를 통해 [`config/project_layout_profiles.yaml`](../config/project_layout_profiles.yaml)의 프로필(`handcrafted`, `toolchain`) 및 필드 값을 `yaml`/`json`/`lines` 포맷으로 조회·갱신하며, [`project_scaffolder.py`](../src/doctree/runtime_env/project_scaffolder.py)와 [`project_resetter.py`](../src/doctree/runtime_env/project_resetter.py)로 표준 디렉터리 생성·검증 및 `contents/` 원본 데이터만 남기는 순수 뼈대 초기화를 수행합니다.

---

## 4. 디렉토리·파일별 역할 및 분류 운영 규칙 (Directory & File Atlas)

### 4.1 전체 디렉토리 트리 (`src/doctree/` ⟷ `tests/` 1:1 대칭 구조)

```text
doctree/
├── pyproject.toml                                       # PEP 517/518/621 단일 패키지·엔트리포인트·pytest·커버리지(100%) 설정
├── requirements.txt                                     # 런타임 및 개발·테스트 의존성 목록
├── .env.example                                         # 환경변수 설정 템플릿 (복사하여 .env로 사용)
├── AGENTS.md                                            # 분류 및 스냅샷 아키텍처 규칙 정의서
│
├── config/                                              # 순수 YAML 설정 데이터 (파이썬 코드 없음)
│   ├── category_tree.yaml                               # 18개 대분야·81개 세부분야 고정 분류 트리 정의 (category_tree_file)
│   ├── content_category_map.example.yaml                # Google Drive 파일 ID(file_id) ↔ 세부분야 ID(category_id) 배정표 예시 (복사해서 content_category_map.yaml로 사용, 실제 파일은 .gitignore 대상)
│   ├── local_corpus_map.yaml                            # 로컬 비-드라이브 코퍼스(법령·국가기준·용어집) 및 버전 고정 오픈소스(.opensource) ➔ category_id 배정표
│   └── project_layout_profiles.yaml                     # 로컬 워크스페이스 프로젝트 프로필(handcrafted/toolchain) 규격 (project_layout_profiles_file)
│
├── snapshots/                                           # 일별 드라이브 스냅샷 Record (.gitignore 대상 — 개인 메타데이터 보호)
│   ├── YYYY-MM-DD.json                                  # 실행 시점의 전체 PDF 메타데이터 스냅샷 (같은 날 재실행 시 덮어씀)
│   ├── .vt_cache.json                                   # SHA-256 해시별 위협 인텔리전스 조회 결과 로컬 캐시
│   └── .local_contents_cache.json                       # 로컬 워크스페이스 */contents/*.pdf 고속 스캔용 SHA-256 해시 캐시 (Step 1)
│
├── docs/                                                # 상세 가이드, 서지 대장, docsync 검증 리포트 및 터미널 SVG 스크린샷
│   ├── GUIDE.md                                         # 본 상세 아키텍처·스키마·CLI 레퍼런스·보안 가이드
│   ├── VERIFIED_LIBRARY_CATALOG.md                      # 234건 도서·학술 논문 ISBN-13/DOI/arXiv 서지 식별자 재검증 대장
│   ├── docsync/VERIFICATION.md                          # docsync 표준 기계 실측 검증 리포트
│   └── screenshots/                                     # Rich Console(record=True)로 캡처한 실제 실행 화면 벡터 스크린샷 (.svg)
│       ├── doctree_update.svg                           # doctree update --strict 실행 화면
│       ├── doctree_classify.svg                         # doctree classify 실행 화면
│       ├── doctree_audit.svg                            # doctree audit --strict 실행 화면
│       ├── doctree_layout.svg                           # doctree layout get 실행 화면
│       ├── doctree_sync.svg                             # doctree sync 3-Way 동기화 비교 화면 (Step 1)
│       ├── doctree_scaffold.svg                         # doctree scaffold 프로젝트 구조 강제 생성 화면 (Step 2)
│       ├── doctree_parse.svg                            # doctree parse --verify 페이지별 파싱 및 동일성 검증 화면 (Step 3)
│       ├── doctree_practice.svg                         # doctree practice 실습(Kata) 프레임워크 생성 화면 (Step 4)
│       └── doctree_error_guard.svg                      # 경계 검증 실패 및 스냅샷 보존 가드 실행 화면
│
├── src/doctree/                                         # PyPA 표준 src-layout + 스스로 설명하는(Self-Documenting) 7대 도메인 패키지
│   ├── __init__.py                                      # 패키지 버전(__version__ = "0.1.0")
│   ├── runtime_env/                                     # [도메인 1] 런타임 환경 설정, 원자적 I/O·YAML·HTTP·PDF·DOT 프리미티브, 스캐폴딩·초기화 및 경계 예외
│   │   ├── atomic_io.py                                 # FileMode 열거형, 임시파일 원자적 쓰기, 심볼릭 링크 교체, flock 및 SHA-256 해시
│   │   ├── boundary_errors.py                           # ExternalBoundary(4종)·BoundaryKind(6종)·DoctreeBoundaryError 무결합 예외 계층
│   │   ├── dot_renderer.py                              # Graphviz DOT 라벨 정화 및 SVG 렌더링(폴백 시 False 반환)
│   │   ├── http_client.py                               # 중립 상태 메시지·JsonHttpResponse 불변 모델 기반 JSON HTTP GET 어댑터
│   │   ├── layout_profile_store.py                      # project_layout_profiles.yaml 스키마 검증 및 원자적 조회·갱신 저장소
│   │   ├── lazy_loader.py                               # 무의존 PEP 562 패키지 파사드 지연 로딩 리프 헬퍼
│   │   ├── pdf_primitives.py                            # O(1) PDF 헤더/EOF 프레이밍 검사 및 재귀 로컬 PDF 탐색
│   │   ├── project_resetter.py                          # 비표준 항목·파생물을 비우고 순수 뼈대 + contents/ 원본만 남기는 초기화기 (Step 2)
│   │   ├── project_scaffolder.py                        # 외재화 정준 스크립트 템플릿(scaffold_templates/) 기반 프로젝트 스캐폴더 (Step 2)
│   │   ├── track_manifest.py                            # 트랙별 .doctree-track.yaml 언어·실행기 매니페스트 로더
│   │   ├── workspace_settings.py                        # 고정(frozen/slots) WorkspaceSettings, KST 상수 및 경로·환경변수 로더
│   │   └── yaml_schema.py                               # 중복 키·별칭 폭탄 차단 엄격 YAML 로더 및 공통 스키마 검증기
│   ├── drive_sync/                                      # [도메인 2] 구글 드라이브 API 수집, 일별 스냅샷 변경 추적, 폴더 정준화 및 도서·로컬 코퍼스 트리 감사·동기화
│   │   ├── contents_organizer.py                        # contents/ 내 PDF를 contents/<도서명>/<도서명>.pdf 평탄·NFC 규격으로 정준 배치(--flatten 포함)
│   │   ├── drive_pdf_fetcher.py                         # Google Drive API v3(about.get, files.list) 연동 및 DrivePdfRecord 생성
│   │   ├── local_corpus_auditor.py                      # ViolationCode(StrEnum) 기반 로컬 코퍼스·오픈소스 매핑 동기화·양방향 검증기
│   │   ├── snapshot_diff_tracker.py                     # KST 자정 기준 스냅샷 원자적 저장 및 5종 변경(Changes) 비교기
│   │   ├── workspace_sync_engine.py                     # PullOptions·고속 해시 스캔·3-Way 정합성 대조(sync) 및 청크 스트리밍 가져오기(pull) (Step 1)
│   │   └── workspace_tree_auditor.py                    # category_tree.yaml 분류 그래프 기반 미배치 일괄 배치(pull --missing), 정합성 검증(audit --tree) 및 자가진단(--self-check)
│   ├── content_taxonomy/                                # [도메인 3] 고정 카테고리 분류 체계 검증, 중복·파일명 린터, 실습 빌더 및 스니펫 레지스트리
│   │   ├── category_classifier.py                       # yaml_schema 기반 고정 분류표 로더 및 파일 ID 분류기
│   │   ├── duplicate_and_naming_linter.py               # SHA-256 완전 중복·동명 이종 파일·확장자/접두어/공백 점검 순수 함수
│   │   ├── practice_kata_builder.py                     # content_data/ 장·절 그룹핑 및 practice/ 실습 코드·테스트 생성기 (Step 4)
│   │   └── snippet_registry.py                          # file_lock 보호 [[snippet]] / @snippet 추출, SHA-256 인간 검증 및 블로그 포스트 내보내기
│   ├── pdf_threat_audit/                                # [도메인 4] 로컬 PDF 정적 바이트 분석 및 외부 위협 인텔리전스 연동
│   │   ├── pdf_audit_models.py                          # PDF 보안 감사 공용 불변 모델(VerdictStatus·VtVerdict·PdfByteInspection·LocalPdfAudit·ThreatIntelProvider)
│   │   ├── pdf_byte_inspector.py                        # PDF 헤더(%PDF-)·종료(%%EOF)·#XX 이스케이프·/ObjStm zlib 해제·6종 위험 태그 스캐너
│   │   └── threat_intel_client.py                       # ThreatIntelProvider 주입 지원(VirusTotal v3 · MetaDefender v4 · OTX v1) 및 락 기반 캐시
│   ├── pipeline/                                        # [도메인 5] PDF 파싱 · Apple Vision OCR · 2단 VLM 정제 · 통합 섹션 IR 구조화 및 9-Rule 검증 파이프라인
│   │   ├── book_structurer.py                           # 정제된 페이지 마크다운을 장·절 단위 섹션 IR로 병합·구조화하는 빌더
│   │   ├── code_syntax_validator.py                     # 다언어(Python/SQL/C++/Java/JSON) 구문·AST·호모글리프 OCR 오타 검증기
│   │   ├── formula_validator.py                         # LaTeX 수식 블록·인라인 짝·이항 연산자·미닫힌 문법 검증기
│   │   ├── lexical_diff.py                              # Stage 1-B 평문 정제, 어휘 보존율 검증 및 마크다운 역변환기
│   │   ├── ocr_pdf.swift                                # macOS PDFKit + Apple Vision 네이티브 한국어·영문 고속 OCR 스위프트 스크립트
│   │   ├── pdf_page_ingestor.py                         # 페이지별 마크다운·크롭 PNG·DOT SVG 추출 및 원본 PDF 5대 동일성 검증기 (Step 3)
│   │   ├── reading_order_metrics.py                     # 앵커 읽기 순서(Kendall tau/LCS)·수치 정렬·텍스트 정규화 지표 모듈
│   │   ├── section_ir.py                                # 통합 섹션형 .txt IR 파서·디렉터리 탐색·검증기 및 레거시 .py 마이그레이터
│   │   ├── two_stage_vlm.py                             # 2단 VLM 대조 정제(.ocr.txt -> .vlm.txt -> .md) 및 1회 국소 자기교정 오케스트레이터
│   │   ├── verify_rules.py                              # RuleId(StrEnum)·AutoPageVerdict·전사 품질 게이트(R1~R9) 및 프로젝트 IR 검증기
│   │   ├── vision_ocr.py                                # 페이지별 Apple Vision OCR 구동·진행 상태 집계·키워드 검색·전체 마크다운 병합기
│   │   ├── vlm_client.py                                # VlmClient 프로토콜·VlmCallResult 및 Gemini VLM API 어댑터
│   │   └── vlm_prompts.py                               # Stage 1-B 시각 교정 및 Stage 2 구조화 마크다운 전사용 프롬프트 빌더·공유 정규식
│   ├── reference_hub/                                   # [도메인 6] 234권 연계 공식문서·국제/국가 표준·업스트림 최신 릴리즈 허브
│   │   ├── archive_installer.py                         # 안전 tar 전개(경로 이탈·특수 파일 차단) 및 원자적 current 심볼릭 링크 설치기
│   │   ├── https_transport.py                           # SafeHttpsRedirectHandler(HTTPS 강제·토큰 제거)·주입 가능 Opener HTTP 클라이언트
│   │   ├── index_renderer.py                            # 단일 스냅샷(HubIndexSnapshot) 기반 공개 마크다운·JSON 인덱스 생성기 및 통합 검색기
│   │   ├── registry_models.py                           # MappingProxyType 불변 registry.yaml SSOT 모델·safe_version_dirname·슬러그 경계 격리
│   │   └── release_manager.py                           # GitHub Releases/Tags·kernel.org 최신 안정 릴리즈 조회·동기화 및 레지스트리 갱신기
│   └── doctree_cli/                                     # [도메인 7] CLI 파사드·책임별 서브핸들러(19개 서브커맨드) 및 Rich 터미널 렌더러
│       ├── audit_cli_handlers.py                        # 오프라인 분류(classify) 및 보안·트랙·분류 그래프 다단계 감사(audit) 핸들러
│       ├── cli_runtime.py                               # 단방향 CliRuntimeContext·경계 예외 데코레이터·stderr 출력·SIGPIPE 안전 종료·도움말 포매터
│       ├── command_dispatcher.py                        # 비캐싱 PEP 562 CLI 파사드 진입점 및 19개 서브커맨드 파서 조립·단방향 컨텍스트 주입
│       ├── drive_cli_handlers.py                        # Google Drive OAuth 인증·계정 상태·스냅샷 갱신(auth/status/update) 핸들러
│       ├── drive_sync_cli_handlers.py                   # 로컬 워크스페이스 3-Way 동기화·도서 배치·평탄화(sync/pull/organize) 핸들러
│       ├── oss_cli_handlers.py                          # doctree oss (find/render/check/sync) 명명 cmd_oss_* 핸들러 및 지연 --registry 해석
│       ├── pipeline_cli_handlers.py                     # 파이프라인 서브커맨드(ocr/vlm/validate/migrate/parse) CLI 어댑터
│       ├── terminal_tree_renderer.py                    # 고정 분류 트리 포매터, NO_COLOR/PTY 대응 콘솔 및 드라이브 스토리지 대시보드 렌더러
│       └── workspace_cli_handlers.py                    # 워크스페이스 서브커맨드(layout/scaffold/practice/snippet) 핸들러 및 파서 등록
│
└── tests/                                               # src/doctree/ 와 1:1 대칭되는 테스트 모듈 + 선언형 명세(.feature/.yaml)
    ├── runtime_env/
    │   ├── test_atomic_io.py                            # FileMode·원자적 쓰기·심볼릭 링크 교체·flock·SHA-256 검증
    │   ├── test_boundary_errors.py                      # 4대 외부 경계 예외 계층, KST 자정, NFD↔NFC, 저장소 실제 데이터 계약 검증
    │   ├── test_dot_renderer.py                         # DOT 라벨 정화 및 Graphviz 실패 폴백 False 반환 검증
    │   ├── test_http_client.py                          # JsonHttpResponse 중립 404/오류 메시지 및 주입 Opener 검증
    │   ├── test_layout_profile_store.py                 # project_layout_profiles.yaml 스키마 및 doctree layout CLI 입출력 검증
    │   ├── test_lazy_loader.py                          # PEP 562 지연 로딩 리프 헬퍼 및 무순환 임포트 검증
    │   ├── test_pdf_primitives.py                       # O(1) PDF 프레이밍 검사 및 재귀 PDF 탐색 검증
    │   ├── test_project_resetter.py                     # 순수 뼈대 초기화(--reset [--apply])·원본 데이터 보존·보호 경로 가드 검증
    │   ├── test_project_scaffolder.py                   # 정준 스크립트 CWE-59·GREP_OPTIONS·SQL 주석·FREERIDE_TRACK_ROOT·스캐폴딩 검증
    │   ├── test_track_manifest.py                       # .doctree-track.yaml 스키마·언어·실행기 로더 검증
    │   ├── test_workspace_settings.py                   # 환경 설정, 1:1 대칭 구조, 파사드 완전성, 암묵적 패키지 순환 0건·피트니스 검증
    │   └── test_yaml_schema.py                          # 엄격 YAML 파싱(중복 키·중립 오류 문구) 및 스키마 검증 헬퍼 테스트
    ├── drive_sync/
    │   ├── drive_api_cassettes.yaml                     # [선언형 명세] Google Drive API v3 about.get & files.list 페이지네이션 카세트
    │   ├── test_contents_organizer.py                   # contents/<도서명>/<도서명>.pdf 평탄·NFC 디렉토리 정준화(--flatten 포함) 검증
    │   ├── test_drive_pdf_fetcher.py                    # OAuth/서비스 계정 인증, 폴더 트리 해석, 슬래시 파일명, 카세트 통합 검증
    │   ├── test_local_corpus_auditor.py                 # 로컬 코퍼스·버전 고정 오픈소스(.opensource) 매핑 로드·동기화·양방향 검증 테스트
    │   ├── test_snapshot_diff_tracker.py                # 스냅샷 원자적 저장, 동일 일자 덮어쓰기, 5종 Diff 및 변경 여부 검증
    │   ├── test_workspace_sync_engine.py                # PullOptions·고속 로컬 해시 캐시, 3-Way 비교(sync) 및 청크 스트리밍 다운로드(pull) 검증
    │   └── test_workspace_tree_auditor.py               # category_tree.yaml 분류 그래프 매핑·pull --missing·정합성 감사·자가진단 검증
    ├── content_taxonomy/
    │   ├── test_category_classifier.py                  # 스키마 경계값, 중복 키/ID 차단, 엄격/비엄격 분류 검증
    │   ├── test_duplicate_and_naming_linter.py          # 5종 WarningKind 정렬, 대소문자/공백 Copy of 정규화 일치, 입력 무변이 검증
    │   ├── test_practice_kata_builder.py                # 장·절별 practice/ 실습 패키지(README.md, PITFALLS.md, main.*, test.*) 생성 검증
    │   └── test_snippet_registry.py                     # file_lock 동시성·동적 KST 날짜·스니펫 마커 추출·SHA-256 검증 및 블로그 내보내기 검증
    ├── pdf_threat_audit/
    │   ├── http_cassettes.yaml                          # [선언형 명세] VirusTotal v3 · MetaDefender v4 · OTX v1 HTTP 응답 카세트
    │   ├── test_pdf_audit_models.py                     # PDF 감사 불변 모델(VerdictStatus·VtVerdict.is_flagged·PdfByteInspection·LocalPdfAudit) 검증
    │   ├── test_pdf_byte_inspector.py                   # 청크 경계(1MB)·#XX 이스케이프·/ObjStm zlib 위험 태그 탐지, 메타모픽·차분 검증
    │   └── test_threat_intel_client.py                  # ThreatIntelProvider DIP 주입·로컬 루프백 HTTP 연동·SSRF 차단·캐시 원자성 검증
    ├── pipeline/
    │   ├── test_book_structurer.py                      # 페이지 마크다운 장·절 병합 및 포함율 검증
    │   ├── test_code_syntax_validator.py                # 다언어 코드 구문 및 호모글리프 오타 진단 단위 검증
    │   ├── test_formula_validator.py                    # LaTeX 수식 블록·인라인 짝·이항 연산자 경계 검증
    │   ├── test_lexical_diff.py                         # Stage 1-B 평문 정제 및 어휘 보존율 경계 검증
    │   ├── test_pdf_page_ingestor.py                    # O(1) 프레이밍 기반 PDF 파싱, parallel_layout_ok 직렬화 및 5대 동일성 검증 (Step 3)
    │   ├── test_reading_order_metrics.py                # 앵커 읽기 순서 지표 및 수치 근접도 검증
    │   ├── test_section_ir.py                           # 통합 섹션 .txt IR 파싱·합성 패키지 sys.modules 무누출·마이그레이션 검증
    │   ├── test_two_stage_vlm.py                        # 2단 VLM 정제·Lexical Diff·국소 자기교정 루프 검증
    │   ├── test_verify_rules.py                         # RuleId·AutoPageVerdict.with_test·전사 품질 규칙 및 프로젝트 IR 검증
    │   ├── test_vision_ocr.py                           # Apple Vision OCR 래퍼·현황 집계·검색·내보내기 검증
    │   ├── test_vlm_client.py                           # VlmClient 프로토콜·VlmCallResult 및 Gemini 어댑터 단위 검증
    │   └── test_vlm_prompts.py                          # 2단 VLM 프롬프트 템플릿 및 공유 정규식 검증
    ├── reference_hub/
    │   ├── test_archive_installer.py                    # tar 경로 이탈·심볼릭 링크 차단 및 원자적 current 교체 검증
    │   ├── test_https_transport.py                      # SafeHttpsRedirectHandler·토큰 제거·주입 Opener 다운로드 한도 검증
    │   ├── test_index_renderer.py                       # 단일 스캔 스냅샷·다중 세그먼트 store_root·무네트워크 임포트·키워드 검색 검증
    │   ├── test_registry_models.py                      # MappingProxyType 불변성·NFC 슬러그 격리·safe_version_dirname·234권 매핑 검증
    │   └── test_release_manager.py                      # 최신 릴리즈 조회·프리릴리즈 필터·주입 Opener·원자적 동기화 검증
    └── doctree_cli/
        ├── doctree_workflows.feature                    # [선언형 명세] pytest-bdd 한글 Gherkin 실행 가능한 워크플로 시나리오 5종
        ├── cli_golden_transcripts.yaml                  # [선언형 명세] 실제 .venv/bin/doctree 바이너리 E2E 골든 트랜스크립트 14종
        ├── test_audit_cli_handlers.py                   # audit Pairwise·--tree --fast --track·classify 지연 오버라이드 검증
        ├── test_cli_runtime.py                          # NO_COLOR=1 PTY ANSI 0건·stderr 분리·SIGPIPE·CliRuntimeContext·0 백도어 검증
        ├── test_command_dispatcher.py                   # 전 CLI 서브커맨드 단위·통합·BDD·서브프로세스 E2E 검증
        ├── test_drive_cli_handlers.py                   # auth/status/update 경계·Rich 마크업 안전성·파사드 비섀도잉 검증
        ├── test_drive_sync_cli_handlers.py              # sync/pull/organize 3-Way 비교·인자 검증·단일 배치 검증
        ├── test_oss_cli_handlers.py                     # doctree oss (find/render/check/sync) Pairwise·WORKSPACE_DIR 지연 해석·명명 cmd_oss_* 검증
        ├── test_pipeline_cli_handlers.py                # ocr/vlm/validate/migrate/parse CLI 서브핸들러 단위·통합 검증
        ├── test_terminal_tree_renderer.py               # 터미널 분류 트리, NO_COLOR 콘솔 및 마크업 이스케이프 대시보드 검증
        └── test_workspace_cli_handlers.py               # scaffold Pairwise 조합·layout/practice/snippet CLI 서브핸들러 검증
```

### 4.2 산출물(`snapshots/`) 및 고정 분류 설정(`config/`) 운영 규칙

#### 산출물 (`snapshots/`)
- `snapshots/YYYY-MM-DD.json`: 실행 시점의 전체 PDF 메타데이터 스냅샷입니다(같은 날 재실행 시 덮어씀).
- 별도의 마크다운 파일(`도서목록.md`, `변경이력.md`, `분류검토.md`)이나 `ledger/` 폴더는 생성하지 않고 JSON 스냅샷만 보관합니다.
- `snapshots/`는 개인 드라이브 메타데이터가 담기므로 git에 커밋하지 않습니다(`.gitignore` 대상).

#### 고정 분류 트리 및 새 콘텐츠(새 책) 추가 방법 (`config/`)
- 현재 콘텐츠 목록의 18개 분야와 81개 세부분야는 [`config/category_tree.yaml`](../config/category_tree.yaml)에 고정되어 있습니다. 이름과 출력 순서는 이 파일의 목록 순서를 따르며, 콘텐츠가 없는 빈 분야와 세부분야도 그대로 유지합니다.
- `config/content_category_map.yaml`(개인 Drive 파일 ID가 담기므로 `.gitignore` 대상, [`config/content_category_map.example.yaml`](../config/content_category_map.example.yaml)을 복사해 시작)은 Google Drive 파일 ID(`file_id`)를 세부분야 ID(`category_id`)에 연결합니다. 파일 이름이나 폴더를 바꿔도 파일 ID가 같으면 분류가 유지되며, `title`은 관리용 설명일 뿐 자동 매칭에 사용하지 않습니다.
- 새 콘텐츠(새 책) 추가 워크플로:
  1. 구글 드라이브에 새 PDF를 올린 뒤 `doctree update` 또는 `doctree classify`를 실행하면 `[미분류·검토 대기]` 섹션에 파일 ID(`id=...`)와 함께 표시됩니다.
  2. `config/content_category_map.yaml`의 `contents` 목록에 아래와 같이 배정을 추가하고 다시 실행합니다:
     ```yaml
     - file_id: "구글 드라이브 링크의 파일 ID"
       title: "새 콘텐츠 제목"
       category_id: "cs.algorithms"
     ```
- 중복·검증 오류: 중복 파일 ID 배정, 중복 노드 ID·YAML 키, 존재하지 않는 세부분야 또는 대분야(`cs` 등) 직접 배정은 항상 검증 오류(`ClassificationError`)로 처리됩니다.

#### 프로젝트 레이아웃 프로필 규격 및 외부 컴포넌트 CLI 연동 ([`config/project_layout_profiles.yaml`](../config/project_layout_profiles.yaml))
- 워크스페이스 하위 컴포넌트들의 유형별(`handcrafted`, `toolchain`) 표준 디렉터리(`directories`), 필수 파일(`required_files`), `.gitignore` 항목(`gitignore_entries`) 규격을 정의합니다(`research` 트랙을 포함한 모든 학습 트랙은 `handcrafted` 프로필로 통합).
- 다른 컴포넌트나 셸 스크립트에서 `doctree layout get [profile] [field] --format yaml|json|lines`로 규격 값을 읽어오거나, `doctree layout set|add|remove`로 스키마 검증 및 원자적 교체(`os.replace`)를 수행할 수 있습니다.
- 또한 `doctree scaffold handcrafted <경로> --reset [--apply] [--lang <언어>]`로 기존 프로젝트의 파생 산출물·비표준 폴더를 비우고 `contents/` 원본 데이터와 순수 뼈대만 남도록 안전하게 초기화할 수 있습니다.

---

## 5. 입출력 데이터 스키마 명세 및 실제 터미널 출력 예시 (Data Schemas & Output)

### 5.1 5대 입출력 파일 데이터 스키마 명세

#### ① 고정 분류 트리 스키마 ([`config/category_tree.yaml`](../config/category_tree.yaml))
- `schema_version`은 반드시 정수 `1`(`bool` 제외)이어야 하며, 모든 대분야·세부분야 `id`는 전역 유일한 영문 소문자 식별자(`[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*`)여야 합니다.

```yaml
schema_version: 1
categories:
  - id: cs
    name: "1. 컴퓨터 과학 기초"
    subcategories:
      - id: cs.algorithms
        name: "알고리즘·자료구조"
      - id: cs.systems
        name: "컴퓨터 구조·운영체제"
```

#### ② 파일 ID별 분류 배정 매핑 스키마 ([`config/content_category_map.example.yaml`](../config/content_category_map.example.yaml))
- `file_id`는 중복될 수 없으며, `category_id`는 반드시 `category_tree.yaml`의 말단 세부분야(`subcategories[].id`) 중 하나여야 합니다(대분야 ID 직접 배정 불가).

```yaml
schema_version: 1
contents:
  - file_id: "1AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    title: "A Tour of C++"
    category_id: "languages.c-cpp"
  - file_id: "1ZyXwVuTsRqPoNmLkJiHgFeDcBa543210"
    title: "친절한 SQL 튜닝"
    category_id: "databases.oracle-tuning"
```

#### ③ 프로젝트 레이아웃 프로필 스키마 ([`config/project_layout_profiles.yaml`](../config/project_layout_profiles.yaml) · [`layout_profile_store.py`](../src/doctree/runtime_env/layout_profile_store.py))
- 각 프로필은 선택적 디렉터리 별칭(`content_dir`, `content_data_dir`, `practice_dir`)과 3대 필수 문자열 목록(`directories`, `required_files`, `gitignore_entries`, 목록 내 중복 불허)으로 구성됩니다.

```yaml
schema_version: 1
profiles:
  handcrafted:
    content_dir: "contents"
    content_data_dir: "content_data"
    practice_dir: "practice"
    directories:
      - "content_data"
      - "contents"
      - "practice"
      - "scripts"
      - "tips"
      - ".opensource"
      - ".book-sources"
    required_files:
      - ".gitignore"
      - "README.md"
      - "PROJECT_STRUCTURE.md"
      - "PRACTICE_GUIDE.md"
      - "scripts/run.sh"
      - "scripts/test.sh"
      - "scripts/reset.sh"
      - "scripts/locate.sh"
      - "scripts/snippets.sh"
      - "scripts/help.sh"
    gitignore_entries:
      - "/contents/"
      - "/content_data/"
      - "/.opensource/"
      - "/.book-sources/"
      - "practice/**/README.md"
      - "practice/**/assets/"
      - "practice/**/.skeleton/"
```

#### ④ 일별 드라이브 스냅샷 JSON 스키마 (`snapshots/YYYY-MM-DD.json` · [`DrivePdfRecord`](../src/doctree/drive_sync/drive_pdf_fetcher.py#L34-L43))
- 레코드는 `id` 사전순, JSON 키는 알파벳순(`sort_keys=True`)으로 정렬되어 동일 입력에 대해 항상 100% 동일한 바이트 출력을 보장합니다.

```json
{
  "count": 234,
  "records": [
    {
      "folder_path": "knowledge-base/raw-data/C & C++",
      "id": "1AbCdEfGhIjKlMnOpQrStUvWxYz012345",
      "modified_time": "2026-10-12T15:35:28.315Z",
      "name": "A-Tour-of-C++",
      "sha256": "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
      "size_bytes": 12345678,
      "web_view_link": "https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz012345/view?usp=drivesdk"
    }
  ],
  "taken_at": "2026-10-27T20:34:12+09:00"
}
```

#### ⑤ 위협 인텔리전스 해시 평판 캐시 스키마 (`snapshots/.vt_cache.json` · [`VtVerdict`](../src/doctree/pdf_threat_audit/threat_intel_client.py#L36-L46))
- 64자리 SHA-256 해시를 키로 하며, `status`는 [`VerdictStatus`](../src/doctree/pdf_threat_audit/threat_intel_client.py#L26-L33)(`clean`, `malicious`, `suspicious`, `not_found`, `error`) 값을 가집니다(`error` 상태는 캐시하지 않고 다음 실행 시 재시도).

```json
{
  "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0": {
    "detail": "",
    "harmless": 72,
    "malicious": 0,
    "status": "clean",
    "suspicious": 0,
    "undetected": 4
  }
}
```

---

### 5.2 서브커맨드별 실제 터미널 실행 화면 스크린샷 (SVG) 및 텍스트 예시

아래 스크린샷은 실제 `doctree` 실행 출력을 `rich.console.Console(record=True).save_svg()`로 캡처한 벡터(`.svg`) 터미널 화면입니다.

#### ① `doctree update --strict` (원격 스냅샷 갱신 · 해시 감사 · 변경 요약)

![doctree update 실행 화면](screenshots/doctree_update.svg)

```text
📚 콘텐츠 스냅샷 갱신
✅ 총 234권 · 분류 234권 · 미분류 0권 · 경고 0건
🛡️ VirusTotal(SHA-256) 확인: 234건 · 위협 0건
🔄 최근 변경: 추가 2
🗂️ 스냅샷: snapshots/2026-10-27.json
```

#### ② `doctree classify` (오프라인 고정 분류 트리 및 미분류 검토)

![doctree classify 실행 화면](screenshots/doctree_classify.svg)

```text
파일 5개 · 분류 4권 · 미분류 1권
├── 1. 컴퓨터 과학 기초
│   ├── 알고리즘·자료구조 (1)
│   │   └── 알고리즘-문제해결전략-1권.pdf
│   └── 컴퓨터 구조·운영체제 (1)
│       └── 컴퓨터-시스템-CSAPP.pdf
├── 2. 프로그래밍 언어
│   ├── C·C++ (1)
│   │   └── A-Tour-of-C++.pdf
│   └── Python (0)
└── 5. 데이터베이스
    └── SQL 튜닝·Oracle (1)
        └── 친절한-SQL-튜닝.pdf

[미분류·검토 대기]
- 신규-입고-도서.pdf (id=unreg-999, path=inbox/신규-입고-도서.pdf)
```

#### ③ `doctree audit --strict` (원격 스냅샷 해시 + 로컬 PDF 바이트 정적 보안 감사)

![doctree audit 실행 화면](screenshots/doctree_audit.svg)

```text
🛡️ 보안 점검 요약: 드라이브 스냅샷 234권(VT 조회 234건, 위협 0건) · 로컬 PDF 2개(주의/위협 1개)
[로컬 PDF 주의] security/contents/suspicious_autoopen.pdf (sha256=3bc1cf6e7900d864... · 위험 태그: /JavaScript)
```

#### ④ `doctree layout get` (외부 컴포넌트 연동용 레이아웃 프로필 조회)

![doctree layout 실행 화면](screenshots/doctree_layout.svg)

```text
$ doctree layout get handcrafted directories --format lines
content_data
contents
practice
scripts
tips
.opensource
```

#### ⑤ 경계 오류 발생 시 일관된 에러 출력 및 스냅샷 보존 가드 (`doctree update --strict`)

![doctree update 에러 가드 실행 화면](screenshots/doctree_error_guard.svg)

```text
📚 콘텐츠 스냅샷 갱신
❌ 분류 검증 실패: 미분류 콘텐츠 1권: 'unregistered-999'
기존 스냅샷은 그대로 두었습니다.
```

#### ⑥ Step 1~4 파이프라인 실행 화면 (`sync` · `scaffold` · `parse --verify` · `practice`)

![doctree sync 실행 화면](screenshots/doctree_sync.svg)

![doctree scaffold 실행 화면](screenshots/doctree_scaffold.svg)

![doctree parse 실행 화면](screenshots/doctree_parse.svg)

![doctree practice 실행 화면](screenshots/doctree_practice.svg)

---

## 6. 적용된 소프트웨어 공학 표준: 《Code Complete 2판》 · Python PEPs · 4대 외부 경계 예외 및 보안 경계

### 6.1 패키지 분할 및 작명 원칙 (《Code Complete 2판》 기준)

《Code Complete 2판》(Steve McConnell)이 정의한 모듈화 및 문제 지향적 작명 원칙을 따릅니다:

| 《Code Complete 2판》 장·절 | 핵심 원칙 | `doctree` 적용 내역 |
| :--- | :--- | :--- |
| 제5장 구현 설계 (5.2 설계의 계층 / 5.3 응집도와 결합도) & 제6장 클래스 다듬기 (6.6 클래스를 넘어서: 패키지) | 시스템을 높은 응집도와 낮은 결합도를 가진 서브시스템·패키지 단위로 분할하여 인지 복잡도를 낮춘다. | `src/doctree/` 하위를 역할별 7개 패키지(`runtime_env`, `drive_sync`, `content_taxonomy`, `pdf_threat_audit`, `pipeline`, `reference_hub`, `doctree_cli`)로 분할하고 `tests/`와 1:1 대칭 구성 |
| 제7장 고급 루틴 (7.3 좋은 루틴 이름) & 제11장 변수 이름의 힘 (11.1 좋은 이름을 위한 고려 사항 / 11.5 피해야 할 이름) | 모호한 범용 단어(`process`, `handle`, `data`, `config`, `layout`)나 서로 비슷해 헷갈리는 이름을 피하고, 무엇(What)을 다루는지 완전하고 정확하게 서술하는 문제 지향적 이름(Problem-Oriented Name)을 짓는다. | • 설정 파일 3종을 역할이 즉시 드러나도록 [`category_tree.yaml`](../config/category_tree.yaml)(`category_tree_file`), [`content_category_map.yaml`](../config/content_category_map.example.yaml)(`content_category_map_file`), [`project_layout_profiles.yaml`](../config/project_layout_profiles.yaml)(`project_layout_profiles_file`)로 명명<br>• 파이썬 모듈도 [`workspace_settings.py`](../src/doctree/runtime_env/workspace_settings.py), [`layout_profile_store.py`](../src/doctree/runtime_env/layout_profile_store.py), [`drive_pdf_fetcher.py`](../src/doctree/drive_sync/drive_pdf_fetcher.py), [`threat_intel_client.py`](../src/doctree/pdf_threat_audit/threat_intel_client.py)로 명명 |
| 제32장 스스로를 설명하는 코드 (32.2 문서화를 위한 프로그래밍 스타일) | 부가 설명 없이 패키지·파일·심볼 이름과 구조 자체가 문서 역할(Self-Documenting Code)을 수행해야 한다. | 디렉토리 트리와 모듈명만 읽어도 환경 설정·드라이브 스냅샷·분류 검증·PDF 보안 감사·CLI 렌더링 흐름이 드러나도록 구성 |

### 6.2 적용된 파이썬 공식 명세 (PEP) 및 참고 링크

| 적용 기능 | 공식 명세 및 참고 링크 | 도입 버전 | 적용 목적 및 코드 위치 |
| :--- | :--- | :--- | :--- |
| `pyproject.toml` 단일 패키징 & `src/` 레이아웃 | • [PEP 517 – Build-system independent format](https://peps.python.org/pep-0517/)<br>• [PEP 518 – Specifying Build System Requirements](https://peps.python.org/pep-0518/)<br>• [PEP 621 – Storing project metadata in pyproject.toml](https://peps.python.org/pep-0621/)<br>• [PyPA – src layout vs flat layout](https://packaging.python.org/en/latest/discussions/src-layout-vs-flat-layout/) | Python 3.8~3.11 | `setup.py` 없이 [`pyproject.toml`](../pyproject.toml) 단일 파일로 프로젝트 메타데이터·빌드·`pytest`·`coverage` 설정을 선언하고, 배포 패키지를 `src/doctree/`로 격리하여 작업 디렉토리 오염 방지 |
| `@dataclass(frozen=True, slots=True)` | • [PEP 557 – Data Classes](https://peps.python.org/pep-0557/)<br>• [CPython bpo-42269 / gh-86435 (`slots=True`)](https://github.com/python/cpython/issues/86435) | PEP 557 (3.7)<br>`slots=True` (3.10) | 도메인 값 객체(`WorkspaceSettings`, `Category`, `VtVerdict`, `LocalPdfAudit`, `Change`, `RunResult`)의 수정 방지(`FrozenInstanceError`) 보장 및 인스턴스별 `__dict__` 제거를 통한 메모리 절약 |
| `typing.TypedDict` | • [PEP 589 – TypedDict: Type Hints for Dictionaries with a Fixed Set of Keys](https://peps.python.org/pep-0589/)<br>• [PEP 655 – Marking individual TypedDict items as required or potentially-missing](https://peps.python.org/pep-0655/) | Python 3.8 / 3.11 | 런타임에는 일반 `dict`로 동작해 JSON 직렬화(`json.dumps`) 오버헤드가 0이면서, 스냅샷 레코드([`DrivePdfRecord`](../src/doctree/drive_sync/drive_pdf_fetcher.py#L34-L43))의 7개 필수 키와 값 타입을 정적으로 강제 |
| `enum.StrEnum` | • [PEP 435 – Adding an Enum type to the Python standard library](https://peps.python.org/pep-0435/)<br>• [PEP 663 – Standardizing Enum str(), repr(), and format() behaviors](https://peps.python.org/pep-0663/)<br>• [Python Docs – `enum.StrEnum`](https://docs.python.org/3/library/enum.html#enum.StrEnum) | Python 3.11 | 매직 스트링 오타를 방지하면서도 `str`을 다중 상속하여 일반 문자열 비교(`VerdictStatus.MALICIOUS == "malicious"`) 및 JSON 직렬화와 100% 호환 (`ExternalBoundary`, `BoundaryKind`, `VerdictStatus`, `WarningKind`) |
| `typing.Protocol` & `@runtime_checkable` | • [PEP 544 – Protocols: Structural subtyping (static duck typing)](https://peps.python.org/pep-0544/) | Python 3.8 | 명시적 부모 클래스(`ABC`) 상속 없이도 `query_hash(sha256: str) -> VtVerdict` 시그니처만 구현하면 동일한 위협 인텔리전스 인터페이스로 다형성 교체 가능 ([`ThreatIntelProvider`](../src/doctree/pdf_threat_audit/threat_intel_client.py#L49-L92)) |
| 모듈 `__getattr__` 지연 로딩 (Lazy Import) | • [PEP 562 – Module `__getattr__` and `__dir__`](https://peps.python.org/pep-0562/) | Python 3.7 | 패키지 Facade([`doctree_cli/__init__.py`](../src/doctree/doctree_cli/__init__.py))에서 심볼 접근 시점에 하위 모듈을 지연 로드하여 초기 구동 속도를 높이고 `python -m` 실행 시 `runpy` 중복 로드 경고를 원천 차단 |
| 지연 평가 타입 어노테이션 & 유니온 연산자 (`\|`) | • [PEP 563 – Postponed Evaluation of Annotations](https://peps.python.org/pep-0563/)<br>• [PEP 604 – Allow writing union types as `X \| Y`](https://peps.python.org/pep-0604/) | Python 3.7 (`__future__`)<br>Python 3.10 (`X \| Y`) | `from __future__ import annotations`로 클래스 자기 참조(`-> WorkspaceSettings`) 및 순환 임포트를 방지하고, `Union[A, B]` 대신 `A \| B` 표준 연산자 사용 |

### 6.3 4대 외부 경계 통합 예외 계층 및 보안 경계 ([`boundary_errors.py`](../src/doctree/runtime_env/boundary_errors.py))

외부 세계와 통신하는 접점에서 발생하는 모든 예외는 [`DoctreeBoundaryError`](../src/doctree/runtime_env/boundary_errors.py#L57-L93) 단일 계층으로 승격되어, 스택트레이스 노출 없이 일관된 한국어 에러 메시지와 종료 코드(`1`, 시그널 중단 시 `130`)로 처리됩니다:

| 예외 클래스 | 다중 상속 기반 | 상위 외부 경계 (`ExternalBoundary`) | 일관된 터미널 출력 형식 (`format_error()`) |
| :--- | :--- | :--- | :--- |
| [`DriveAuthError`](../src/doctree/runtime_env/boundary_errors.py#L96-L108) | `DoctreeBoundaryError`, `RuntimeError` | `NETWORK_API` | `❌ 구글 드라이브 인증에 실패했거나 credentials.json / token.json이 없습니다. doctree auth를 먼저 실행하세요.` |
| [`DriveListError`](../src/doctree/runtime_env/boundary_errors.py#L111-L114) | `DoctreeBoundaryError`, `RuntimeError` | `NETWORK_API` | `❌ 드라이브 목록 조회 실패: <상세 사유>` |
| [`ClassificationError`](../src/doctree/runtime_env/boundary_errors.py#L117-L120) | `DoctreeBoundaryError`, `ValueError` | `FILESYSTEM` | `❌ 분류 검증 실패: <YAML/스냅샷 스키마 또는 미분류 사유>` |
| [`SnapshotStorageError`](../src/doctree/runtime_env/boundary_errors.py#L123-L126) | `DoctreeBoundaryError`, `OSError` | `FILESYSTEM` | `❌ 파일 입출력 실패: <파일 경로 및 I/O 사유>` |
| [`SecurityAuditError`](../src/doctree/runtime_env/boundary_errors.py#L129-L132) | `DoctreeBoundaryError`, `RuntimeError` | `FILESYSTEM` / `NETWORK_API` | `❌ VirusTotal 위협 감지 N건: <파일명 목록>` |

주요 보안·권한 경계 통제:

- **최소 권한 원격 인증**: Google Drive API 접근은 읽기 전용(`drive.readonly`) 스코프만 요청하며 드라이브 원본 파일을 수정·삭제하지 않습니다.
- **이중 PDF 위협 차단**: 원격 단계에서는 `SHA-256` 해시만 위협 인텔리전스 API(VirusTotal v3 · MetaDefender v4 · AlienVault OTX v1)로 대조하고, 로컬 단계에서는 `%PDF-`·`%%EOF` 프레이밍과 `#XX` 이스케이프·`/ObjStm` zlib 해제 스트림 내부의 6대 위험 실행 태그(`/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFiles`, `/RichMedia`, `/XFA`)를 정적 검사합니다.
- **전송·아카이브·파일시스템 방어**: [`https_transport.py`](../src/doctree/reference_hub/https_transport.py)는 HTTPS 강제와 리다이렉트 시 인증 토큰 제거를 수행하며, [`archive_installer.py`](../src/doctree/reference_hub/archive_installer.py)는 tar 경로 이탈·심볼릭 링크·특수 파일을 차단합니다. [`atomic_io.py`](../src/doctree/runtime_env/atomic_io.py)는 임시 파일 쓰기 + `os.replace`와 파일 락(`flock`)으로 부분 쓰기 손상을 방지합니다.
- **비밀·개인 메타데이터 격리**: `credentials.json`, `token.json`, `.env`, `config/content_category_map.yaml`, `snapshots/`는 `.gitignore` 대상이며 `WorkspaceSettings.__repr__`은 `VIRUSTOTAL_API_KEY`를 노출하지 않습니다.

---

## 7. 시작하기 및 CLI 명령어 레퍼런스 (Quick Start & CLI Guide)

### 7.1 가상환경 및 패키지 설치

```bash
# 1) 전역 CLI 설치 (.venv 패키지 설치 + ~/.local/bin/doctree 등록)
./install.sh

# 2) 또는 가상환경(.venv) 수동 활성화 및 개발·테스트 의존성 설치
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 7.2 Google OAuth 클라이언트 키 (`credentials.json`) 및 환경 변수

1. Google Cloud Console에서 프로젝트를 만들고 Google Drive API를 사용 설정합니다.
2. *API 및 서비스 → 사용자 인증 정보 → OAuth 클라이언트 ID 만들기*에서 애플리케이션 유형을 데스크톱 앱으로 선택합니다.
3. 내려받은 JSON을 저장소 루트에 `credentials.json`으로 둡니다.
4. 최초 로그인 시 브라우저가 열리고 승인 후 `token.json`이 생성됩니다:

```bash
doctree auth
```

요청 권한은 `drive.readonly`뿐이며 드라이브의 원본 파일을 수정하거나 삭제하지 않습니다.

> **주의 · OAuth "테스트" 모드의 토큰 만료 (7일 주기)**
> Google Cloud OAuth 동의 화면이 테스트 상태(게시 전)이면 refresh token이 7일 뒤 만료됩니다. 인증 오류가 발생하면 `token.json`을 삭제하고 다시 로그인하세요:
> ```bash
> rm token.json && doctree auth
> ```

[`.env.example`](../.env.example)을 `.env`로 복사해 설정 가능한 환경 변수:

| 변수 | 기본값 | 설명 |
| :--- | :--- | :--- |
| `GOOGLE_SERVICE_ACCOUNT_FILE` | `credentials.json` | 인증 키 파일 경로 (`token.json`은 같은 폴더에 생성) |
| `GOOGLE_DRIVE_FOLDER_ID` | (없음 = 드라이브 전체) | 지정 시 해당 폴더 하위 트리만 상대 경로로 스캔 |
| `DOCTREE_SNAPSHOTS_DIR` | `snapshots/` | 일별 스냅샷 출력 디렉터리 |
| `DOCTREE_CATEGORY_TREE_FILE` | `config/category_tree.yaml` | 18개 대분야·81개 세부분야 고정 분류 트리 정의 파일 (`category_tree_file`) |
| `DOCTREE_CONTENT_CATEGORY_MAP_FILE` | `config/content_category_map.yaml` | Drive 파일 ID별 세부분야 배정 매핑 파일 (`content_category_map_file`) |
| `DOCTREE_PROJECT_LAYOUT_PROFILES_FILE` | `config/project_layout_profiles.yaml` | 프로젝트 유형별 디렉터리·필수 파일 레이아웃 규격 파일 (`project_layout_profiles_file`) |
| `VIRUSTOTAL_API_KEY` | (선택) | 설정 시 드라이브 및 로컬 PDF의 SHA-256 해시를 VirusTotal API v3로 조회 (`snapshots/.vt_cache.json` 캐싱) |
| `DOCTREE_VT_CACHE_FILE` | `snapshots/.vt_cache.json` | 해시 평판 조회 캐시 파일 경로 |
| `FREERIDE_WORKSPACE_DIR` | `..` (상위 폴더) | `doctree audit` 실행 시 로컬 `*/contents/*.pdf`를 탐색할 워크스페이스 루트 |

### 7.3 CLI 명령어 레퍼런스

```bash
doctree --help                                             # 전체 워크플로·서브커맨드·설정 파일 상세 한글 도움말 출력
doctree help [COMMAND]                                     # 전체 도움말 또는 특정 서브커맨드(예: doctree help update) 상세 안내
doctree --version                                          # 설치된 doctree 버전(0.1.0) 출력
doctree auth                                               # OAuth 2.0 로그인(token.json 생성·갱신) 후 연동 상태 출력
doctree status                                             # 스토리지 용량 대시보드 출력
doctree update                                             # 조회 → 분류 → 점검 → snapshots/YYYY-MM-DD.json 저장 및 요약 출력
doctree update --strict                                    # 미분류 도서 또는 VT 위협이 있으면 스냅샷을 저장하지 않고 실패(종료 코드 1)
doctree update --snapshots-dir DIR                         # 지정한 디렉터리에 스냅샷 저장
doctree classify                                           # 최신 로컬 스냅샷으로 오프라인 분류 트리·미분류 검토 출력 (Drive 미호출)
doctree classify --snapshot snapshots/2026-10-27.json --strict
doctree audit                                              # 드라이브 스냅샷(SHA-256) + 로컬 전체 contents/*.pdf 보안·무결성 점검
doctree audit --strict [--track] [--tree [--fast]] [PATHS...] # 해시·위험 태그·손상·트랙 매니페스트/IR 및 category_tree.yaml 분류 그래프 위반 발견 시 실패
doctree audit --self-check                                 # 격리 샌드박스에 고의 결함을 주입해 분류 그래프 검증기 자가진단 실행
doctree layout get [PROFILE] [FIELD] [--format yaml|json|lines] # 프로젝트 레이아웃 프로필 전체 또는 특정 프로필·필드 조회
doctree layout set <PROFILE> <FIELD> <VALUES...>           # 레이아웃 프로필의 스칼라/목록 필드를 새 값으로 원자적 갱신
doctree layout add <PROFILE> <FIELD> <ITEMS...>            # 레이아웃 프로필 목록 필드(directories, required_files 등)에 항목 추가
doctree layout remove <PROFILE> <FIELD> <ITEMS...>         # 레이아웃 프로필 목록 필드에서 항목 제거
doctree sync [--snapshot PATH] [--workspace-dir DIR]       # [Step 1] 드라이브 스냅샷(SHA-256) ⟷ 로컬 contents/(SHA-256) 3-Way 동기화 비교
doctree pull <QUERY> <PROJECT> [--output-name NAME]        # [Step 1] 드라이브 단일 PDF를 특정 로컬 프로젝트의 contents/로 내려받기 및 해시 검증
doctree pull --missing [--track TRACK] [--apply]           # [Step 1] 미배치 드라이브 도서 전체를 81개 세부분야-15개 트랙 매핑으로 일괄 배정·다운로드
doctree organize <PROJECT> [--flatten] [--apply]           # [Step 1] contents/ 내 PDF를 contents/<도서명>/<도서명>.pdf 1단계 NFC 평탄 구조로 정준 배치
doctree scaffold <PROFILE> <PATH> [--overwrite] [--check]  # [Step 2] 로컬 프로젝트 폴더·필수 파일·스크립트·gitignore 표준 구조 강제 생성 및 검증
doctree scaffold <PROFILE> <PATH> --reset [--apply] [--lang LANG] # [Step 2] 비표준 항목·파생물을 비우고 순수 뼈대 + contents/ 원본만 남도록 초기화
doctree ocr <PROJECT> [BOOK] [--status|--search KW|--export-md]   # [Step 3] Apple Vision 고속 OCR 실행·현황 집계·키워드 검색·마크다운 병합
doctree vlm <PROJECT> <BOOK> [--force] [--strict]          # [Step 3] Stage 1-B(.vlm.txt) ➔ Stage 2(.md) 2단 VLM 대조 정제 파이프라인
doctree migrate <SOURCE_DIR> [--output-dir DIR]            # [Step 3] 레거시 .py 데이터 모듈을 통합 섹션형 .txt IR 포맷으로 마이그레이션
doctree validate <PROJECT> [BOOK] [--lang LANG]            # [Step 3] content_data/ 섹션 IR 스키마 및 대상 언어 코드 구문 일괄 검증
doctree parse <TARGET> [--book BOOK] [--verify] [--strict] # [Step 3] 페이지별 PDF 파싱·섹션 IR 구조화 및 원본 PDF 5대 동일성 기계 검증
doctree practice <TARGET> [--lang py|cpp|java|sql]         # [Step 4] content_data/ 중간 결과물을 장·절별로 묶어 practice/ 실습 프레임워크 생성
doctree snippet [QUERY] [--path DIR] [--list|--status|--verify SYMBOL|--export|--export-blog] # [Step 4] 스니펫 추출·검증·내보내기
doctree oss <find|render|check|sync> [OPTIONS]               # 234권 연계 공식문서·국제/국가 표준·업스트림 최신 릴리즈 소스 조회·동기화
```

---

## 8. 4대 외부 경계 선언형 테스트 명세 및 100% 커버리지 검증

단위 테스트 코드만으로는 파악하기 어려운 외부 통신 경계와 종단간(E2E) 시나리오를 4종의 선언형 명세 파일(`.feature`, `.yaml`)로 분리하고, 전 모듈 라인(6,352 Stmts) 및 분기(1,896 Branches) 커버리지 100.00%(`fail_under = 100`)를 강제합니다:

| 4대 외부 통신·입출력 경계 (`ExternalBoundary`) | 프로세스 외부 통신 상대 및 주고받는 데이터 | 선언형 명세 및 검증 테스트 |
| :--- | :--- | :--- |
| ① OS 프로세스 · 터미널 입출력 경계<br>(`ExternalBoundary.PROCESS_TERMINAL`) | 부모 셸(zsh) · OS 터미널/파이프<br>• 입력: `sys.argv`, `os.environ`, 작업 디렉터리(`CWD`), 엔트리포인트 구동(`.venv/bin/doctree`, `python -m`)<br>• 출력: `stdout`/`stderr` 스트림(터미널 폭 줄바꿈 제어), 시그널(`Ctrl+C` → `130`), 종료 코드(`0`/`1`) | • [cli_golden_transcripts.yaml](../tests/doctree_cli/cli_golden_transcripts.yaml) (전 서브커맨드 14개 시나리오 `subprocess.run` 블랙박스 E2E)<br>• [test_boundary_errors.py](../tests/runtime_env/test_boundary_errors.py) (`python -W error -m` 무경고 구동, 환경변수 우선순위, `width=30` 파이프 강제 개행 방지, `KeyboardInterrupt`/`BrokenPipeError` 검증) |
| ② 외부 네트워크 소켓(HTTPS API) 경계<br>(`ExternalBoundary.NETWORK_API`) | 원격 HTTPS 서버 & 로컬 OAuth 콜백 소켓<br>• Google OAuth 2.0 (`127.0.0.1:0` 인가 콜백 및 토큰 갱신)<br>• Google Drive API v3 (`about.get`, `files.list` 페이지네이션·UTC 시각·NFD 파일명 수신)<br>• 위협 인텔리전스 REST API 3종 (VirusTotal v3 · MetaDefender v4 · AlienVault OTX v1) | • [drive_api_cassettes.yaml](../tests/drive_sync/drive_api_cassettes.yaml) (Drive `about.get`·`files.list` 다중 페이지·NFD→NFC 정규화·서브트리 필터링)<br>• [http_cassettes.yaml](../tests/pdf_threat_audit/http_cassettes.yaml) (`127.0.0.1:0` 로컬 TCP 서버로 인증 헤더·상태 코드 `200/401/403/404/429`·JSON 응답 검증) |
| ③ 로컬 파일시스템(Disk VFS) 입출력 경계<br>(`ExternalBoundary.FILESYSTEM`) | OS 파일시스템(macOS APFS 등)의 디스크 파일 4종<br>1. 인증 자격증명 (`credentials.json`, `token.json`)<br>2. 분류·레이아웃 설정 (`config/{category_tree,content_category_map,project_layout_profiles}.yaml`, `.env`)<br>3. 일별 스냅샷 및 캐시 (`snapshots/YYYY-MM-DD.json`, `.vt_cache.json` 원자적 `os.replace`)<br>4. 로컬 PDF 바이너리 (`*/contents/*.pdf` 바이트 헤더·EOF·위험 태그 스캔) | • [test_layout_profile_store.py](../tests/runtime_env/test_layout_profile_store.py), [test_project_resetter.py](../tests/runtime_env/test_project_resetter.py), [test_snapshot_diff_tracker.py](../tests/drive_sync/test_snapshot_diff_tracker.py) & [test_pdf_byte_inspector.py](../tests/pdf_threat_audit/test_pdf_byte_inspector.py)<br>• [test_boundary_errors.py](../tests/runtime_env/test_boundary_errors.py) (APFS `NFD ↔ NFC` 경로 정규화, 손상 스냅샷 예외 방어, 실제 저장소 `config/*.yaml` ⟷ `snapshots/*.json` 234권 전수 정합성 검증) |
| ④ OS 시스템 시계(System Clock) 경계<br>(`ExternalBoundary.SYSTEM_CLOCK`) | OS 커널 시계 (`datetime.now()`)<br>• 현재 시각 타임스탬프 및 타임존 오프셋 조회 → KST(`UTC+9`) 기준 오늘자 스냅샷 파일명(`YYYY-MM-DD.json`) 및 `taken_at` 결정 | • [test_boundary_errors.py](../tests/runtime_env/test_boundary_errors.py) (`UTC 14:59:59Z` ↔ `15:00:00Z` KST 자정 1초 롤오버 및 타 타임존 변환 일관성 검증) |
| *(참고)* 프로세스 내부 도메인 로직 결합<br>*(In-Memory Component Integration)* | 외부 경계를 통해 메모리로 읽어들인 `dict`/`dataclass` 객체를 프로세스 내부에서 `Diff → Linter → Classifier → Tree Renderer` 순으로 결합 | • [doctree_workflows.feature](../tests/doctree_cli/doctree_workflows.feature) (`pytest-bdd` 한글 Gherkin 시나리오 5건 실행 및 전 모듈 라인·분기 커버리지 100.00% 강제) |

```bash
# 1) 전체 테스트 피라미드(349개: Unit + Integration + BDD + E2E) 및 라인·분기(Branch) 커버리지 100% 검증
.venv/bin/python -m pytest --cov=doctree --cov-branch --cov-report=term-missing

# 2) 외부 경계 통합(Integration) 및 실제 CLI 바이너리 E2E 테스트만 단독 실행
.venv/bin/python -m pytest -m "integration or e2e" -v -o addopts=""

# 3) 시각적 단일 HTML 수행 리포트 생성 (pytest-html)
.venv/bin/python -m pytest --html=/tmp/doctree_test_report.html --self-contained-html
```

---

## 라이선스

[GNU AGPL-3.0-only](../LICENSE)
