#!/usr/bin/env bash
# ---
# title: help
# description: 실습(Kata) 실행·테스트·초기화·역추적·스니펫 도구 치트시트 출력 스크립트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] 전 트랙의 공통 실습 스크립트 사용법을 단일 명령으로 일관되게 안내하고 CLI 계약(--help/-h, --version/-V, NO_COLOR)을 지키려고 만들었다.
#   참고: 『읽기 쉬운 코드』 Ch.2-3, 『Code Complete 2』 Ch.7·11, 『Efficient Linux at the Command Line』, 『리팩터링 2판』 Ch.6(단계 쪼개기),
#   POSIX.1-2024 (https://pubs.opengroup.org/onlinepubs/9799919799/), Google Shell Style Guide (https://google.github.io/styleguide/shellguide.html),
#   clig.dev (https://clig.dev/), no-color.org (https://no-color.org/).
# [동작] 입력: 선택 옵션(-h/--help, -V/--version) → 처리: 인자 검증 후 평문(NO_COLOR 안전) 치트시트 또는 버전 출력 → 출력: stdout 안내문/버전(종료 코드 0) 또는 stderr 사용법 오류(종료 코드 2).
# [확인] doctree test_project_scaffolder(13개) 및 freeride/tests(41개, bash/zsh 차분·shellcheck·cli-audit --strict·NO_COLOR) 통과 (2026-12-12).
# [한계] 정적 치트시트만 출력하며 트랙별 사용자 정의 스크립트는 동적으로 탐색하지 않는다.
set -euo pipefail

readonly SCRIPT_NAME="$0"
readonly SCRIPT_VERSION="help.sh 2.0.0"

print_help() {
  cat << 'EOF'  # ---- 1
======================================================================
 실습(Kata) 빠른 명령어 치트시트
======================================================================
1. 빠른 실행       : ./scripts/run.sh practice/<도서명>/<장>/<절> [인자...]
2. 단위 테스트     : ./scripts/test.sh practice/<도서명>/<장>/<절>
3. 초기 상태 복원  : ./scripts/reset.sh practice/<도서명>/<장>/<절>
4. 원문 위치 추적  : ./scripts/locate.sh [<키워드>|--tree|-- <리터럴>]
5. 스니펫 검색     : ./scripts/snippets.sh [키워드|--list|--status|--verify <심볼>|--export|--export-blog]
공통 옵션          : -h, --help (도움말) | -V, --version (버전)
======================================================================
EOF
}

print_usage_error() {
  local invalid_argument="$1"
  printf '오류: 지원하지 않는 인자입니다: %s\n' "$invalid_argument" >&2
  printf '사용법: %s [-h|--help] [-V|--version]\n' "$SCRIPT_NAME" >&2
}

main() {
  if [ "$#" -eq 0 ]; then
    print_help
    return 0
  fi

  if [ "$#" -eq 1 ]; then
    case "$1" in
      -h|--help)
        print_help
        return 0
        ;;
      -V|--version)
        printf '%s\n' "$SCRIPT_VERSION"
        return 0
        ;;
      *)
        print_usage_error "$1"  # ---- 2
        return 2
        ;;
    esac
  fi

  print_usage_error "$*"
  return 2
}

main "$@"

# ======== 노트 ========
# 1 NO_COLOR 안전 평문 출력
#   설명: ANSI 이스케이프를 전혀 방출하지 않아 NO_COLOR=1, TERM=dumb, 파이프 환경에서 제어 문자 누출이 0건이다.
#   관련: https://no-color.org/, Google Shell Style Guide (https://google.github.io/styleguide/shellguide.html)
#   개념: NO_COLOR 계약, 결정론적 출력
# 2 미지원 인자 Fail-Fast 거부
#   설명: 알 수 없는 옵션·초과 인자를 침묵 무시하지 않고 stderr 진단 후 POSIX/GNU 관례 종료 코드 2를 반환한다.
#   관련: POSIX.1-2024 Ch.12 (https://pubs.opengroup.org/onlinepubs/9799919799/), clig.dev (https://clig.dev/), 『굳코드 배드코드』 Ch.3
#   개념: 계약에 의한 설계, Fail-Fast
