---
title: doctree
description: 구글 드라이브 및 로컬 기술 도서 PDF 스냅샷·분류·동기화·스캐폴딩·전사 검증·보안 감사 명령줄 엔진
authors: [coralstay, ai-antigravity]
license: AGPL-3.0-only
status: draft
created_date: '2026-12-19'
updated_date: '2026-12-19'
---

# doctree

<!-- [왜] 구글 드라이브와 로컬 학습 워크스페이스에 분산된 기술 원서 PDF의 메타데이터 스냅샷·고정 분류·동기화·스캐폴딩·전사 검증·보안 감사 진입점을 통일된 5단 요약과 5절 구조로 제공한다. -->
<!-- [동작] 7대 도메인 아키텍처 개요, 최상위 저장소 구조, 대표 설치·실행 명령, 상세 가이드·검증·서지 문서 지도, 적용 경계와 라이선스를 요약한다. -->
<!-- [확인] docsync check --strict ., source-header lint --strict README.md 및 tests/runtime_env/test_workspace_settings.py로 포맷·링크·모듈 정합성을 검증한다. -->
<!-- [한계] 51개 모듈 아틀라스·5대 입출력 스키마·19개 서브커맨드 전체 옵션은 docs/GUIDE.md에 분리 보존하며, 실측 검증 결과는 docs/docsync/VERIFICATION.md를 따른다. -->

- **소개**: 구글 드라이브와 로컬 학습 워크스페이스(`freeride/*`)에 분산된 기술 원서 PDF의 무다운로드 메타데이터 스냅샷·고정 분류·3-Way 동기화·표준 스캐폴딩·전사(광학 문자 인식·시각 언어 모델) 검증·보안 감사를 수행하는 Python 3.11 이상 명령줄 인터페이스(Command-Line Interface) 엔진입니다. 수련 과제 트랙 본체는 [`freeride`](https://github.com/coralstay/freeride), 거시 목표는 [`coralstay` 프로필 대문](https://github.com/coralstay/coralstay)을 따릅니다.
- **실측 · 특징**: `src/doctree/` 7대 도메인 51개 모듈과 `tests/` 51개 테스트 파일 1:1 대칭 구조, 19개 서브커맨드, 18개 대분야·81개 세부분야 고정 분류([`category_tree.yaml`](config/category_tree.yaml)), `pyproject.toml` 라인·분기 커버리지 `fail_under = 100` 정책, 원격·로컬 이중 PDF 보안 감사 및 원자적 파일 교체(`os.replace`) 가드를 적용합니다.
- **설치 · CLI**: [`./install.sh`](install.sh) (`~/.local/bin/doctree` 전역 링크 등록) · `pip install -e ".[dev]"` · 19개 명령(`auth`, `status`, `update`, `classify`, `audit`, `layout`, `sync`, `pull`, `organize`, `scaffold`, `ocr`, `vlm`, `migrate`, `validate`, `parse`, `practice`, `snippet`, `oss`, `help`) — [전체 CLI 레퍼런스 (`docs/GUIDE.md`)](docs/GUIDE.md)
- **설계 · 운영 문서**: [상세 아키텍처·스키마·CLI·보안 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md) · [분류·스냅샷 운영 규칙 (`AGENTS.md`)](AGENTS.md) · [고정 분류 트리 (`config/category_tree.yaml`)](config/category_tree.yaml) · [레이아웃 프로필 (`config/project_layout_profiles.yaml`)](config/project_layout_profiles.yaml) · [전체 문서 (`docs/`)](docs/)
- **실측 · 근거**: [표준 기계 실측 검증 리포트 (`docs/docsync/VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [234건 서지 식별자 재검증 대장 (`docs/VERIFIED_LIBRARY_CATALOG.md`)](docs/VERIFIED_LIBRARY_CATALOG.md) · [패키지·테스트 설정 (`pyproject.toml`)](pyproject.toml)

---

## 1. 핵심 구조

```mermaid
flowchart LR
    CLI["터미널 경계<br/>PROCESS_TERMINAL"] --> DISP["doctree_cli<br/>19개 서브커맨드 라우팅 · Rich 출력"]
    DISP --> ENV["runtime_env<br/>설정 · 원자적 I/O · 스캐폴더 · 경계 예외"]
    DISP --> SYNC["drive_sync<br/>Drive 메타데이터 수집 · 스냅샷 Diff · 3-Way 동기화"]
    DISP --> TAX["content_taxonomy<br/>18대 분야 분류 · 린터 · 실습 빌더 · 스니펫"]
    DISP --> AUDIT["pdf_threat_audit<br/>해시 평판(VT/MetaDefender/OTX) · 로컬 바이트 스캔"]
    DISP --> PIPE["pipeline<br/>Apple Vision OCR · 2단 VLM · 섹션 IR · 9-Rule 검증"]
    DISP --> REF["reference_hub<br/>공식문서·표준·업스트림 릴리즈 허브"]
    SYNC <--> NET["네트워크 경계<br/>NETWORK_API"]
    AUDIT <--> NET
    ENV <--> FS["파일시스템 · 시계 경계<br/>FILESYSTEM / SYSTEM_CLOCK"]
```

| 도메인 패키지 | 모듈 수 | 핵심 책임 |
| :--- | ---: | :--- |
| `runtime_env` | 12 | 고정 환경 설정(`WorkspaceSettings`), 원자적 입출력·엄격 YAML·PDF 프레이밍, 레이아웃 프로필 저장소, 스캐폴딩·초기화, 4대 외부 경계 예외 계층 |
| `drive_sync` | 6 | Google Drive API v3(`drive.readonly`) 메타데이터 수집, 한국 표준시(KST) 일별 스냅샷·5종 변경 추적, 3-Way 동기화·내려받기·폴더 정준화·트리 감사 |
| `content_taxonomy` | 4 | `file_id` 기반 18개 대분야·81개 세부분야 고정 분류 검증, 중복·파일명 린팅, 장·절별 실습(Kata) 생성, `@snippet` 레지스트리 |
| `pdf_threat_audit` | 3 | 원격 `SHA-256` 다중 위협 평판 조회(VirusTotal·MetaDefender·OTX) 및 로컬 PDF 프레이밍·6종 위험 실행 태그 정적 바이트 분석 |
| `pipeline` | 12 | Apple Vision 광학 문자 인식(OCR), 2단 시각 언어 모델(VLM) 대조 정제, 통합 섹션 `.txt` 중간 표현(IR) 구조화, 다언어 구문·수식·9-Rule 검증 |
| `reference_hub` | 5 | HTTPS 강제 전송, 경로 이탈 차단 안전 tar 전개, 불변 `registry.yaml` 모델, 업스트림 릴리즈 동기화 및 통합 색인 렌더링 |
| `doctree_cli` | 9 | PEP 562 지연 파사드 진입점, 19개 서브커맨드 핸들러, 단방향 컨텍스트·경계 예외 방어 및 `NO_COLOR`/PTY 대응 Rich 터미널 렌더러 |

세부 모듈 아틀라스, 4대 외부 경계 상세 흐름도, 5대 YAML/JSON 스키마, 실제 터미널 SVG 스크린샷 및 소프트웨어 공학 표준 적용 내역은 [상세 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md)에 수록되어 있습니다.

---

## 2. 저장소 구조

```text
doctree/
├── pyproject.toml                   # PEP 517/518/621 패키지·엔트리포인트·pytest·coverage(100%)·ruff·vulture 설정
├── install.sh / uninstall.sh        # .venv 편집 가능 설치 및 ~/.local/bin/doctree 원자적 링크 등록·해제
├── AGENTS.md                        # 고정 분류 트리·스냅샷·미분류 격리 운영 규칙
├── config/                          # 순수 YAML 설정 정본 (category_tree, content_category_map.example, local_corpus_map, project_layout_profiles)
├── snapshots/                       # 일별 JSON 스냅샷 및 해시 캐시 (.gitignore 대상 — 개인 메타데이터 격리)
├── src/doctree/                     # PyPA src-layout 7대 도메인 패키지 (51개 모듈 + ocr_pdf.swift + scaffold_templates/)
├── tests/                           # src/doctree/ 1:1 대칭 테스트 (51개 모듈) + 선언형 명세(.feature, 카세트·골든 .yaml)
└── docs/                            # GUIDE.md, VERIFIED_LIBRARY_CATALOG.md, docsync/VERIFICATION.md, screenshots/*.svg
```

---

## 3. 빠른 시작

```bash
./install.sh                                                   # .venv 구성 및 ~/.local/bin/doctree 전역 링크 등록
doctree auth                                                   # Google OAuth 2.0(drive.readonly) 로그인 및 token.json 생성
doctree update --strict                                        # 드라이브 메타데이터 수집·분류·해시 감사 후 일별 스냅샷 원자적 저장
doctree classify                                               # 오프라인 고정 분류 트리 및 미분류 검토 출력 (네트워크 미호출)
doctree audit --strict --tree                                  # 원격 해시 평판 + 로컬 PDF 바이트 + 분류 그래프 통합 보안·정합성 감사
doctree layout get handcrafted                                 # 프로젝트 레이아웃 프로필 규격 조회 (yaml/json/lines 지원)
doctree scaffold handcrafted ../target-track --check           # 로컬 학습 트랙 표준 디렉터리·필수 파일·gitignore 구조 검증
.venv/bin/python -m pytest --cov=doctree --cov-branch          # 단위·통합·BDD·E2E 테스트 및 라인·분기 100% 커버리지 검증
```

환경 변수(`.env.example`), OAuth 테스트 모드 7일 토큰 갱신 절차, 19개 서브커맨드 전체 옵션은 [상세 가이드 (`docs/GUIDE.md`)](docs/GUIDE.md#7-시작하기-및-cli-명령어-레퍼런스-quick-start--cli-guide)를 참고하세요.

---

## 4. 문서 지도

| 문서 | 경로 | 내용 |
| :--- | :--- | :--- |
| **상세 아키텍처·스키마·CLI·보안 가이드** | [`docs/GUIDE.md`](docs/GUIDE.md) | 7대 특징, 5대 불변 규칙, 51개 모듈 1:1 아틀라스, 5대 입출력 스키마, SVG 실행 화면, 보안 경계, 19개 CLI 레퍼런스, 4대 경계 테스트 명세 |
| **표준 기계 실측 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `docsync` 단일 사실 원장(`facts.v1.json`) 기반 검증 상태 및 무결성 재현 명령 |
| **234건 서지 식별자 재검증 대장** | [`docs/VERIFIED_LIBRARY_CATALOG.md`](docs/VERIFIED_LIBRARY_CATALOG.md) | 보유 도서·학술 논문 234건 `ISBN-13`·`DOI`·`arXiv` 체크섬·판권지 실물 재검증 및 소장 시점 추정 원장 |
| **분류·스냅샷 운영 규칙** | [`AGENTS.md`](AGENTS.md) | `category_tree.yaml` 단일 정본, 추측 분류 금지, 엄격 모드 스냅샷 보존 불변 규칙 |
| **고정 분류 트리 정본** | [`config/category_tree.yaml`](config/category_tree.yaml) | 18개 대분야·81개 세부분야 고정 ID 및 출력 순서 정의 |
| **레이아웃 프로필 규격** | [`config/project_layout_profiles.yaml`](config/project_layout_profiles.yaml) | `handcrafted`·`toolchain` 표준 디렉터리·필수 파일·`.gitignore` 계약 |
| **전체 문서 디렉터리** | [`docs/`](docs/) | 상세 가이드, 서지 대장, `docsync` 산출물, 터미널 SVG 스크린샷 전체 |

---

## 5. 적용 경계 및 라이선스

- **적용 경계**: Google Drive 접근은 읽기 전용(`drive.readonly`) 메타데이터 수집과 명시적 내려받기에 한정하며, 폴더명·제목 기반 자동 추측 분류와 별도 수동 마크다운 대장(`ledger/`) 생성을 금지합니다. 원격 지속적 통합 워크플로는 별도로 운영하지 않으며 로컬 환경에서 `pytest`·`ruff`·`vulture`·아키텍처 피트니스 검증을 수행합니다.
- **보안 · 개인정보 경계**: 인증 자격증명(`credentials.json`, `token.json`), 환경 파일(`.env`), 개인 파일 ID 매핑(`config/content_category_map.yaml`), 일별 스냅샷(`snapshots/`)은 `.gitignore`로 커밋 대상에서 격리합니다.
- **라이선스**: [`GNU AGPL-3.0-only`](LICENSE).
