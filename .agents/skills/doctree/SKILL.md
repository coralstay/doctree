---
name: doctree
description: >-
  Use this skill whenever working inside ~/githubs/freeride or any of its 15
  handcrafted tracks to scaffold or reset project skeletons, sync/pull/organize
  contents PDFs, run Apple Vision OCR or 2-stage VLM transcription, migrate or
  validate content_data IR, generate practice Katas, manage verified @snippet
  entries, or audit PDF and track integrity via the doctree CLI.
---

# doctree 워크플로 및 CLI 실행 가이드

`~/githubs/freeride` 워크스페이스의 모든 하위 트랙(15개 `handcrafted` 트랙)은 도메인 전용 컨트롤러 CLI인 `doctree`(`~/githubs/freeride/doctree/.venv/bin/doctree`, `freeride` 도메인 전용이므로 전역 `~/githubs/bin/`에는 두지 않음)를 단일 진실 공급원(SSOT)으로 관리한다. 일회성 파이썬/셸 스크립트를 새로 짜기 전에 항상 아래 명령어를 우선 사용한다.

> 실행 경로: `~/githubs/freeride/doctree/.venv/bin/doctree ...` (아래 예시의 `doctree`는 이 경로를 가리킨다).

---

## 1. 작업 유형별 즉시 실행 명령어

### A. 프로젝트 레이아웃 조회 · 뼈대 생성 · 순수 뼈대 초기화 (`layout` / `scaffold`)
```bash
# 프로필(handcrafted | toolchain) 디렉토리·필수 파일 규격 조회
doctree layout get handcrafted

# 파일 변경 없이 표준 레이아웃 충족 여부만 검증
doctree scaffold handcrafted <트랙_경로> --check

# 표준 6대 폴더 + 필수 문서 3종 + scripts/*.sh 6종 + .gitignore 생성 (덮어쓰기는 --overwrite)
doctree scaffold handcrafted <트랙_경로>

# 비표준 항목·파생 산출물 삭제 대상 미리보기 (반드시 Dry-run 먼저 실행!)
doctree scaffold handcrafted <트랙_경로> --reset

# 사용자 확인 후 순수 뼈대 + contents/ 원본(raw) 데이터만 남기고 실제 초기화
doctree scaffold handcrafted <트랙_경로> --reset --apply [--lang python]
```

### B. 트랙 무결성 · `category_tree.yaml` 분류 그래프 정합성 검증 · 자가진단 (`audit`)
```bash
# 해시 캐시 기반 고속(0.2초) category_tree.yaml 분류 그래프 일치 검증 및 툴콜링 배너 출력
doctree audit --tree --fast --strict

# 특정 트랙(들)의 .doctree-track.yaml · 스캐폴드 · IR 구문 · 로컬 PDF 위험 태그(/JavaScript 등) 통합 검증
doctree audit <트랙_경로...> --track --strict

# 워크스페이스 전체 스냅샷 ⟷ 15개 트랙의 category_tree.yaml 분류 그래프·1단계 평탄(NFC)·원시 바이트 전수 검증
doctree audit --tree --track --strict

# 분류 그래프 검증기 자체가 고의 결함을 모두 포착하는지 샌드박스 결함 주입 자가진단(9/9 시나리오)
doctree audit --self-check
```

### C. 도서 대장 · 3-Way 동기화 · 일괄 다운로드 · 폴더 정준화 (`classify` / `sync` / `pull` / `organize`)
```bash
# 오프라인 최신 스냅샷 기준 18대 대분야·81개 세부분야 분류 트리 확인 (Drive API 호출 없음)
doctree classify [--strict]

# 드라이브 스냅샷(SHA-256) ⟷ 로컬 전체 트랙 contents/(SHA-256) 3-Way 비교 및 로컬 코퍼스·오픈소스 매핑 동기화
doctree sync [--sync-corpus]

# 미배치 드라이브 도서 전체를 81개 세부분야-15개 트랙 매핑으로 배정 (미리보기 -> --apply)
doctree pull --missing
doctree pull --missing --apply [--track <트랙명>]

# 개별 드라이브 도서를 특정 트랙 contents/<도서명>/ 아래로 다운로드 및 해시 검증
doctree pull "<도서명_키워드_또는_파일ID>" <트랙명>

# contents/ 내 PDF(중첩 폴더·NFD 포함 시 --flatten)를 contents/<도서명>/<도서명>.pdf(NFC)로 정리 (미리보기 -> --apply)
doctree organize <트랙_경로> [--flatten]
doctree organize <트랙_경로> [--flatten] --apply
```

### D. 전사(OCR / VLM) · 섹션 IR 검증 · 파싱 (`ocr` / `vlm` / `migrate` / `validate` / `parse`)
```bash
# macOS Apple Vision 네이티브 OCR 실행 및 진행률·키워드 검색·단일 마크다운 내보내기
doctree ocr <트랙_경로> --status
doctree ocr <트랙_경로> "<도서_검색어>"
doctree ocr <트랙_경로> "<도서_검색어>" --search "<키워드>"

# 2단 VLM 대조 정제 (.ocr.txt -> .vlm.txt -> .md)
doctree vlm <트랙_경로> "<도서_검색어>" [--strict]

# 레거시 .py 데이터 모듈 -> 통합 섹션형 .txt IR 변환 및 구문 검증
doctree migrate <소스_폴더> [--output-dir <출력_폴더>]
doctree validate <트랙_경로> [도서명] [--lang <언어>]

# 페이지별 PDF 파싱 및 원본 PDF 5대 동일성 기계 검증
doctree parse <트랙_또는_PDF_경로> --verify --strict
```

### E. 실습(Kata) 생성 및 검증 스니펫 관리 (`practice` / `snippet`)
```bash
# content_data/ 중간 결과물을 장·절별 practice/<도서>/<장>/<절>/ 실습 패키지로 생성
doctree practice <트랙_경로> [--lang py|cpp|java|sql]

# practice/ 내 [[snippet]] / @snippet 추출·상태 확인·승인·블로그 내보내기
doctree snippet --path <트랙_경로> --status
doctree snippet --path <트랙_경로> --list
```

### F. Google Drive 원격 스냅샷 갱신 (`auth` / `status` / `update`)
```bash
doctree auth                # OAuth 2.0 인증 갱신 (token.json 만료 시 rm token.json 후 실행)
doctree status              # 드라이브 계정 및 스토리지 사용량 확인
doctree update --strict     # 원격 조회 -> 분류·린팅·VT 해시 점검 -> snapshots/YYYY-MM-DD.json 저장
```

### G. doctree SSOT 포인터 연계 공식문서 · 표준 · 업스트림 최신 릴리즈 소스 허브 (`oss`)
```bash
# 키워드로 공식문서 URL · 표준 URL · 로컬 .opensource/<slug>/current · Drive/로컬 코퍼스 1초 검색 (에이전트는 --json)
doctree oss find postgres
doctree oss find KCS --json

# doctree 라이브 포인터(category_tree·content_category_map·local_corpus_map·snapshots) 기준 공개 인덱스 재생성 및 검증
doctree oss render --strict

# 업스트림 최신 안정 릴리즈 확인 (--write 시 registry.yaml과 공개 인덱스 자동 갱신)
GH_TOKEN="$(gh auth token)" doctree oss check --slug postgres --write

# 최신 안정 릴리즈 로컬 동기화 (기본 dry-run, 실제 다운로드·SHA-256 검증·current 교체는 --apply)
doctree oss sync --slug postgres
doctree oss sync --slug postgres --apply
```

---

## 2. 필수 안전 수칙 및 자기 탐색(Self-Discovery)

1. **세부 옵션 확인**: 기억나지 않는 플래그를 추측하지 말고 항상 `doctree help <명령>`(예: `doctree help scaffold`, `doctree help parse`)을 먼저 실행해 정확한 인자를 확인한다.
2. **파괴적 명령 2단계 실행**: `doctree scaffold ... --reset`과 `doctree organize`는 반드시 `--apply` 없이 먼저 실행해 대상 목록을 확인한 뒤 `--apply`를 실행한다.
3. **보호 대상 준수**: 컨트롤러 저장소(`~/githubs/freeride/doctree`), 워크스페이스 루트(`~/githubs/freeride`), 심볼릭 링크 트랙(`dev-toolchain`)에는 초기화 명령을 실행하지 않는다.
4. **작업 완료 검증**: 트랙 구조나 콘텐츠를 변경한 뒤에는 `doctree scaffold handcrafted <트랙> --check`와 `doctree audit <트랙> --track --strict` 종료 코드 `0`으로 마무리 검증한다.
