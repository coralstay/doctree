#!/usr/bin/env bash
# ---
# title: install
# description: 'doctree CLI 전역 설치 스크립트: POSIX 옵션 파싱·Python 3.11+ 검증 후 .venv 설치 및 ~/.local/bin/doctree 링크 등록'
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] Python 3.11+ 버전을 사전 검증하고 기존 디렉터리 덮어쓰기 사고와 --help/알 수 없는 옵션의
#   부작용 실행 없이 안전·멱등하게 doctree CLI를 전역 연결한다.
#   참고: 『Efficient Linux at the Command Line』 Ch.2, 『Code Complete 2』 Ch.8(방어적 프로그래밍),
#   『굳코드 배드코드』 Ch.2(Fail Fast), POSIX.1-2024 XBD §12.2(https://pubs.opengroup.org/onlinepubs/9799919799/),
#   CLIG.dev(https://clig.dev/), RFC 2119/8174.
# [동작] -h/--help·-V/--version·미지원 옵션을 부작용 없이 처리한 뒤 Python >= 3.11을 확인해 .venv를 구성하고
#   editable 설치 후 BIN_DIR 내부 임시 디렉터리에서 POSIX ln -s + mv -f(rename(2))로 심볼릭 링크를 원자적 교체한다.
# [확인] shellcheck install.sh, source-header lint --strict install.sh, cli-audit --strict install.sh 0 오류 통과.
# [한계] 오프라인 환경에서 의존성이 .venv에 미설치된 경우 pip 폴백 설치 시 네트워크 연결이 필요하다.
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_VERSION="0.1.0"

print_usage() {
  cat <<EOF
사용법: ${SCRIPT_NAME} [-h|--help] [-V|--version]

doctree CLI 전역 설치를 수행합니다 (.venv 구성 및 \${DOCTREE_BIN_DIR:-~/.local/bin}/doctree 심볼릭 링크 등록).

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
VENV_DIR="${REPO_DIR}/.venv"  # ---- 1
BIN_DIR="${DOCTREE_BIN_DIR:-${HOME}/.local/bin}"
TARGET_LINK="${BIN_DIR}/doctree"

if [ ! -x "${VENV_DIR}/bin/python" ]; then
  if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
    echo "❌ doctree 설치에는 Python 3.11 이상이 필요합니다." >&2
    exit 1
  fi
  echo "📦 가상환경(.venv)을 생성합니다: ${VENV_DIR}"
  python3 -m venv "${VENV_DIR}"
fi

echo "🔧 doctree 패키지를 편집 가능 모드(-e)로 설치합니다..."
"${VENV_DIR}/bin/pip" install --quiet --no-build-isolation --no-deps -e "${REPO_DIR}" 2>/dev/null \
  || "${VENV_DIR}/bin/pip" install --quiet -e "${REPO_DIR}"  # ---- 2

if [ ! -x "${VENV_DIR}/bin/doctree" ]; then
  echo "❌ doctree 실행 파일 생성에 실패했습니다: ${VENV_DIR}/bin/doctree" >&2
  exit 1
fi

mkdir -p "${BIN_DIR}"
if [ -d "${TARGET_LINK}" ] && [ ! -L "${TARGET_LINK}" ]; then
  echo "❌ 링크 대상 경로에 디렉터리가 존재합니다: ${TARGET_LINK}" >&2
  exit 1
fi
if [ -L "${TARGET_LINK}" ] && [ -d "${TARGET_LINK}" ]; then
  rm -f "${TARGET_LINK}"
fi
TMP_LINK_DIR="$(mktemp -d "${BIN_DIR}/.doctree.link.XXXXXX")"
trap 'rm -rf "${TMP_LINK_DIR}"' EXIT
ln -s "${VENV_DIR}/bin/doctree" "${TMP_LINK_DIR}/doctree"  # ---- 3
mv -f "${TMP_LINK_DIR}/doctree" "${TARGET_LINK}"
rmdir "${TMP_LINK_DIR}"
trap - EXIT

echo "✅ doctree CLI 전역 설치 완료: ${TARGET_LINK} ➔ ${VENV_DIR}/bin/doctree"
echo "💡 이제 가상환경 활성화 없이 어디서든 'doctree --help' 또는 'doctree help'를 실행할 수 있습니다."


# ======== 노트 ========
# 1 가상환경 위치
#   설명: 설치는 저장소 안 .venv에 한정되며 Python 3.11+ 사전 검증을 통과해야 생성된다.
# 2 편집 가능 설치와 폴백
#   설명: 오프라인 빌드 격리 생략 설치를 우선 시도하고 실패 시 일반 editable 설치로 폴백한다.
# 3 안전한 전역 링크 원자적 갱신
#   설명: 대상 경로가 일반 디렉터리면 거부하고, BIN_DIR 안 임시 디렉터리에 POSIX ln -s로 새 링크를 만든 뒤 mv -f(rename(2))로 원자적 교체한다.
#   관련: POSIX.1-2024 ln(1) (https://pubs.opengroup.org/onlinepubs/9799919799/utilities/ln.html), POSIX.1-2024 mv(1) (https://pubs.opengroup.org/onlinepubs/9799919799/utilities/mv.html)
#   개념: 원자적 심볼릭 링크 교체(rename(2))
