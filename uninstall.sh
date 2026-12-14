#!/usr/bin/env bash
# ---
# title: uninstall
# description: 본 저장소의 doctree CLI 전역 심볼릭 링크를 POSIX 옵션 검증·소유권 확인 후 안전하게 제거하는 스크립트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] ~/.local/bin/doctree가 다른 도구의 링크나 일반 디렉터리를 가리킬 때 오삭제하거나
#   --help/알 수 없는 옵션 호출로 링크를 파괴하는 사고를 막고 본 저장소 링크만 안전하게 제거한다.
#   참고: 『Efficient Linux at the Command Line』 Ch.2, 『Code Complete 2』 Ch.8(방어적 프로그래밍),
#   POSIX.1-2024 XBD §12.2(https://pubs.opengroup.org/onlinepubs/9799919799/), CLIG.dev(https://clig.dev/), RFC 2119/8174.
# [동작] -h/--help·-V/--version·미지원 옵션을 부작용 없이 처리한 뒤 BIN_DIR/doctree 심볼릭 링크 대상이
#   본 저장소 .venv/bin/doctree와 일치할 때만 제거하고 저장소와 .venv는 보존한다.
# [확인] shellcheck uninstall.sh, source-header lint --strict uninstall.sh, cli-audit --strict uninstall.sh 0 오류 통과.
# [한계] DOCTREE_BIN_DIR을 비표준 경로로 지정해 설치했다면 제거 시에도 동일한 환경 변수를 전달해야 한다.
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_VERSION="0.1.0"

print_usage() {
  cat <<EOF
사용법: ${SCRIPT_NAME} [-h|--help] [-V|--version]

본 저장소의 doctree CLI 전역 심볼릭 링크(\${DOCTREE_BIN_DIR:-~/.local/bin}/doctree)를 소유권 검증 후 제거합니다.

옵션:
  -h, --help     이 도움말 메시지를 출력하고 종료
  -V, --version  스크립트 버전을 출력하고 종료
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      print_usage
      exit 0
      ;;
    -V|--version)
      echo "${SCRIPT_NAME} ${SCRIPT_VERSION}"
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "❌ 알 수 없는 옵션입니다: $1" >&2
      print_usage >&2
      exit 2
      ;;
    *)
      echo "❌ 예상하지 못한 위치 인자입니다: $1" >&2
      print_usage >&2
      exit 2
      ;;
  esac
done

if [ "$#" -gt 0 ]; then
  echo "❌ 예상하지 못한 위치 인자입니다: $1" >&2
  print_usage >&2
  exit 2
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPECTED_TARGET="${REPO_DIR}/.venv/bin/doctree"
BIN_DIR="${DOCTREE_BIN_DIR:-${HOME}/.local/bin}"
TARGET_LINK="${BIN_DIR}/doctree"  # ---- 1

if [ -L "${TARGET_LINK}" ]; then  # ---- 2
  actual_target="$(readlink "${TARGET_LINK}")"
  if [ "${actual_target}" != "${EXPECTED_TARGET}" ]; then
    echo "⚠️ 다른 대상을 가리키는 링크이므로 제거하지 않습니다: ${TARGET_LINK} -> ${actual_target}" >&2
    exit 1
  fi
  rm -f -- "${TARGET_LINK}"
  echo "🗑️ doctree 전역 CLI 링크 제거 완료: ${TARGET_LINK}"
else
  echo "ℹ️ 제거할 doctree 전역 CLI 링크가 없습니다: ${TARGET_LINK}"
fi


# ======== 노트 ========
# 1 제거 대상은 링크 하나
#   설명: install.sh가 만든 BIN_DIR/doctree만 지우며 저장소와 .venv는 그대로 보존한다.
# 2 소유권 검증 후 삭제
#   설명: readlink 결과가 본 저장소 .venv/bin/doctree와 일치할 때만 rm -f를 수행해 타 도구 링크 오삭제를 막는다.
