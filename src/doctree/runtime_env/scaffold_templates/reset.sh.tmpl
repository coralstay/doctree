#!/usr/bin/env bash
# ---
# title: reset
# description: 실습 과제(main.* / test.*)를 초기 스켈레톤(.skeleton/) 상태로 원자적 복원하는 리셋 도구
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-10'
# updated_date: '2026-12-12'
# ---
# [왜] 다중 프로세스 동시 실행 경쟁 및 디렉터리 심링크 TOCTOU 탈출(CWE-367/CWE-59), 경로 구성요소·/.·하드링크·../ 경로 혼동 탈출(CWE-59/CWE-62/CWE-22),
#   CDPATH 환경 주입 탈출(CWE-426), POSIX set -e 억제에 의한 무음 0바이트 파괴·임시파일 누수·거짓 성공(CWE-755/CWE-636),
#   권한 과도 확장(0600->0644 및 umask 077 위반, CWE-732), find 연산자 주입(-/!/(/)/,, CWE-88), 대소문자 무관 격리 백업(*.bak) 복원 누출, zsh ERR_EXIT 트랩 유실을 근본 차단한다.
#   참고: 『읽기 쉬운 코드』 Ch.2-3, 『Code Complete 2』 Ch.7·8·11, 『Efficient Linux at the Command Line』,
#   『리팩터링 2판』 Ch.6·9, 『데이터 중심 어플리케이션 설계』 Ch.7(원자성), 『굳코드 배드코드』 Ch.3-4,
#   『실용주의 프로그래머』 Ch.4(일찍 작동을 멈춰라), 『유닛 테스팅 단위 테스트』 Ch.4,
#   POSIX.1-2024 Ch.12.2 / cd(1) CDPATH / set -e / find(1) / umask(1) / trap / test(1) -L (https://pubs.opengroup.org/onlinepubs/9799919799/),
#   OWASP ASVS v5.0 V1.2.5/V5.3.2, NIST SP 800-218 SSDF PW.8, ISTQB CTFL v4.0.1 §4.3,
#   Google Shell Style Guide (https://google.github.io/styleguide/shellguide.html), clig.dev (https://clig.dev/),
#   MITRE CWE-22/CWE-59/CWE-62/CWE-88/CWE-367/CWE-426/CWE-636/CWE-732/CWE-755.
# [동작] 입력: 실습 폴더 경로(단일 또는 상위 디렉터리), -h/--help, -V/--version, -- <경로> →
#   처리: 시작 시 CDPATH 해제 → POSIX 옵션 검증(종료 2) → ../ practice/ 치환 차단 및 find 연산자(-/!/(/)/,) 접두 정규화 →
#   전 경로 구성요소 심링크·.skeleton 하드링크(nlink>1)·CDPATH="" cd -P 트랙 루트 격리·대소문자 무관 *.bak 격리 경로 차단 →
#   대소문자 무관 *.bak 제외 동기식 find + 명시적 mktemp(빈 출력 포함)/sort/cat/chmod/mv 오류 전파(set -e 억제 면역) →
#   원본 제한 권한·umask 보존(((mode & 0755) | 0600) & ~umask) 및 비추적 원자 교체(mv -Tf / perl rename / python os.replace / mv -hf) →
#   출력: 초기화 완료 로그(종료 코드 0), 실행/보안 오류(종료 코드 1), 사용법 오류(종료 코드 2).
# [확인] doctree tests/runtime_env/test_project_scaffolder.py(동시 8프로세스·CWE-22/59/62/88/367/426/732/755·대소문자 무관 *.bak·bash/zsh 재귀 chmod 000 TMPDIR 무누수·shellcheck) 통과.
# [한계] .skeleton/ 최상위 일반 파일만 복원하며 하위 중첩 디렉터리나 사용자가 추가로 생성한 비-스켈레톤 파일은 삭제하지 않는다.
set -euo pipefail
unset CDPATH

readonly SCRIPT_NAME="$0"
readonly SCRIPT_VERSION="reset.sh 2.0.0"

temp_file=""
find_raw_file=""
skeleton_list_file=""
recursive_list_file=""
temp_root=""
canonical_dir=""
track_root_canonical=""
track_root_logical=""
track_root_alias=""
atomic_replace_mode=""
stat_dialect=""

print_usage() {
  cat << EOF
사용법: $SCRIPT_NAME <실습_폴더_경로>
옵션:
  -- <경로>       옵션 파싱 종료 후 경로 지정 (예: -- -h)
  -h, --help      이 도움말을 출력하고 종료
  -V, --version   스크립트 버전을 출력하고 종료
EOF
}

# shellcheck disable=SC2329
cleanup_temp_files() {
  local tracked_path=""
  for tracked_path in "$temp_file" "$find_raw_file" "$skeleton_list_file" "$recursive_list_file"; do
    if [ -n "$tracked_path" ] && { [ -e "$tracked_path" ] || [ -L "$tracked_path" ]; }; then
      rm -f -- "$tracked_path"
    fi
  done
  temp_file=""
  find_raw_file=""
  skeleton_list_file=""
  recursive_list_file=""
}

# shellcheck disable=SC2329
handle_signal() {
  local signal_name="$1"
  cleanup_temp_files
  trap - EXIT INT TERM HUP
  if [ -n "${ZSH_VERSION:-}" ]; then
    trap - ZERR
  fi
  kill -s "$signal_name" "$$"
}

trap 'cleanup_temp_files' EXIT
trap 'handle_signal INT' INT
trap 'handle_signal TERM' TERM
trap 'handle_signal HUP' HUP  # ---- 1
if [ -n "${ZSH_VERSION:-}" ]; then
  setopt POSIX_TRAPS 2>/dev/null || true
  trap 'cleanup_temp_files' ZERR
fi

resolve_temp_root() {
  local candidate_root="${TMPDIR:-/tmp}"
  while [ "$candidate_root" != "/" ] && [ "${candidate_root%/}" != "$candidate_root" ]; do
    candidate_root="${candidate_root%/}"
  done
  case "$candidate_root" in
    /*) ;;
    *) candidate_root="$PWD/${candidate_root#./}" ;;
  esac
  if [ ! -d "$candidate_root" ]; then
    printf '임시 디렉터리 오류: TMPDIR 경로가 존재하지 않습니다: %s\n' "$candidate_root" >&2
    return 1
  fi
  temp_root="$candidate_root"
}

resolve_canonical_dir() {
  local input_path="$1"
  [ -n "$input_path" ] || return 1
  local newline_char=$'\n'
  local raw_physical=""
  if ! raw_physical="$(CDPATH="" cd -P -- "$input_path" >/dev/null 2>&1 && pwd -P && printf 'x')"; then
    return 1
  fi
  raw_physical="${raw_physical%x}"
  canonical_dir="${raw_physical%"$newline_char"}"
}

is_within_track_root() {
  local candidate_canonical="$1"
  local root_canonical="$2"
  if [ "$root_canonical" = "/" ]; then
    return 0
  fi
  case "$candidate_canonical" in
    "$root_canonical"|"$root_canonical"/*) return 0 ;;
    *) return 1 ;;
  esac
}

is_quarantined_bak_path() {
  case "/$1/" in
    */*.[bB][aA][kK]/*) return 0 ;;
    *) return 1 ;;
  esac
}

prefix_leading_operator_path() {
  local candidate_path="$1"
  case "$candidate_path" in
    -*|!*|\(*|\)*|,*) candidate_path="./$candidate_path" ;;
  esac
  safe_path="$candidate_path"
}

is_safe_practice_shorthand() {
  case "$1" in
    ""|/*|..|../*|*/..|*/../*) return 1 ;;
    *) return 0 ;;
  esac
}

resolve_track_root_alias() {
  track_root_alias=""
  case "$track_root_canonical" in
    /private/*)
      local alias_candidate="${track_root_canonical#/private}"
      if [ ! -L "$alias_candidate" ] && resolve_canonical_dir "$alias_candidate" && [ "$canonical_dir" = "$track_root_canonical" ]; then
        track_root_alias="$alias_candidate"
      fi
      ;;
  esac
}

reject_symlink_components() {
  local candidate_path="$1"
  local current_probe="."
  local remaining_path="$candidate_path"
  case "$remaining_path" in
    /*)
      if [ "$track_root_canonical" = "/" ]; then
        current_probe="/"
        remaining_path="${remaining_path#/}"
      elif [ "$remaining_path" = "$track_root_canonical" ] || [ "${remaining_path#"$track_root_canonical"/}" != "$remaining_path" ]; then
        current_probe="$track_root_canonical"
        remaining_path="${remaining_path#"$track_root_canonical"}"
        remaining_path="${remaining_path#/}"
      elif [ "$remaining_path" = "$track_root_logical" ] || [ "${remaining_path#"$track_root_logical"/}" != "$remaining_path" ]; then
        current_probe="$track_root_logical"
        remaining_path="${remaining_path#"$track_root_logical"}"
        remaining_path="${remaining_path#/}"
      elif [ -n "$track_root_alias" ] && { [ "$remaining_path" = "$track_root_alias" ] || [ "${remaining_path#"$track_root_alias"/}" != "$remaining_path" ]; }; then
        current_probe="$track_root_alias"
        remaining_path="${remaining_path#"$track_root_alias"}"
        remaining_path="${remaining_path#/}"
      else
        printf '보안 오류: 작업 트랙 루트 외부 경로는 복원할 수 없습니다: %s\n' "$candidate_path" >&2
        return 1
      fi
      ;;
  esac
  local segment=""
  while [ -n "$remaining_path" ]; do
    case "$remaining_path" in
      */*)
        segment="${remaining_path%%/*}"
        remaining_path="${remaining_path#*/}"
        ;;
      *)
        segment="$remaining_path"
        remaining_path=""
        ;;
    esac
    if [ -z "$segment" ] || [ "$segment" = "." ]; then
      continue
    fi
    if [ "$current_probe" = "/" ]; then
      current_probe="/$segment"
    else
      current_probe="$current_probe/$segment"
    fi
    if [ -L "$current_probe" ]; then  # ---- 2
      printf '보안 오류: 심볼릭 링크 경로 구성요소는 복원할 수 없습니다: %s\n' "$current_probe" >&2
      return 1
    fi
  done
  return 0
}

normalize_target_path() {
  local raw_path="$1"
  local safe_path=""
  while [ "$raw_path" != "/" ] && [ "${raw_path%/}" != "$raw_path" ]; do
    raw_path="${raw_path%/}"
  done
  while :; do
    case "$raw_path" in
      ./-*|./!*|./\(*|./\)*|./,*) break ;;
      ./?*) raw_path="${raw_path#./}" ;;
      *) break ;;
    esac
  done
  if is_safe_practice_shorthand "$raw_path" && [ ! -e "$raw_path" ] && [ ! -L "$raw_path" ] && { [ -e "practice/$raw_path" ] || [ -L "practice/$raw_path" ]; }; then
    raw_path="practice/$raw_path"
  fi
  prefix_leading_operator_path "$raw_path"
  target_path="$safe_path"
}

validate_kata_and_skeleton_confinement() {
  local kata_dir="$1"
  local skeleton_dir="$2"
  reject_symlink_components "$kata_dir" || return 1
  if ! resolve_canonical_dir "$kata_dir" || ! is_within_track_root "$canonical_dir" "$track_root_canonical"; then
    printf '보안 오류: 작업 트랙 루트 외부 디렉터리는 복원할 수 없습니다: %s\n' "$kata_dir" >&2
    return 1
  fi
  local kata_relative="${canonical_dir#"$track_root_canonical"}"
  if is_quarantined_bak_path "$kata_relative"; then
    printf '보안 오류: 격리된 백업(*.bak) 디렉터리는 복원할 수 없습니다: %s\n' "$kata_dir" >&2
    return 1
  fi
  if [ -L "$skeleton_dir" ]; then
    printf '보안 오류: 심볼릭 링크 .skeleton 디렉터리는 복원할 수 없습니다: %s\n' "$skeleton_dir" >&2
    return 1
  fi
  if [ ! -d "$skeleton_dir" ]; then
    return 0
  fi
  if [ ! -r "$skeleton_dir" ] || [ ! -x "$skeleton_dir" ]; then
    printf '권한 오류: 읽기 권한이 없는 .skeleton 디렉터리입니다: %s\n' "$skeleton_dir" >&2
    return 1
  fi
  if ! resolve_canonical_dir "$skeleton_dir" || ! is_within_track_root "$canonical_dir" "$track_root_canonical"; then
    printf '보안 오류: 작업 트랙 루트 외부 .skeleton 디렉터리는 복원할 수 없습니다: %s\n' "$skeleton_dir" >&2
    return 1
  fi
  if [ ! -w "$kata_dir" ]; then
    printf '권한 오류: 쓰기 권한이 없는 실습 디렉터리입니다: %s\n' "$kata_dir" >&2
    return 1
  fi
}

collect_sorted_skeleton_entries() {
  local skeleton_dir="$1"
  if ! find_raw_file="$(mktemp -- "${temp_root%/}/kata-reset-raw.XXXXXX")" || [ -z "$find_raw_file" ]; then
    find_raw_file=""
    printf '임시 파일 오류: .skeleton 탐색 임시 파일 생성에 실패했습니다.\n' >&2
    return 1
  fi
  if ! skeleton_list_file="$(mktemp -- "${temp_root%/}/kata-reset-skel.XXXXXX")" || [ -z "$skeleton_list_file" ]; then
    rm -f -- "$find_raw_file"
    find_raw_file=""
    skeleton_list_file=""
    printf '임시 파일 오류: .skeleton 정렬 임시 파일 생성에 실패했습니다.\n' >&2
    return 1
  fi
  local find_exit_code=0
  find "$skeleton_dir" -mindepth 1 -maxdepth 1 ! -iname '*.bak' -print0 > "$find_raw_file" || find_exit_code=$?  # ---- 3
  if [ "$find_exit_code" -ne 0 ]; then
    rm -f -- "$find_raw_file" "$skeleton_list_file"
    find_raw_file=""
    skeleton_list_file=""
    printf '탐색 오류: .skeleton 디렉터리 순회에 실패했습니다: %s\n' "$skeleton_dir" >&2
    return 1
  fi
  if ! LC_ALL=C sort -z < "$find_raw_file" > "$skeleton_list_file"; then
    rm -f -- "$find_raw_file" "$skeleton_list_file"
    find_raw_file=""
    skeleton_list_file=""
    printf '정렬 오류: .skeleton 항목 정렬에 실패했습니다: %s\n' "$skeleton_dir" >&2
    return 1
  fi
  rm -f -- "$find_raw_file"
  find_raw_file=""
}

get_file_link_count() {
  local target_file="$1"
  local link_count=""
  if link_count="$(stat -f '%l' -- "$target_file" 2>/dev/null)"; then
    case "$link_count" in
      ""|*[!0-9]*) ;;
      *)
        printf '%s\n' "$link_count"
        return 0
        ;;
    esac
  fi
  if link_count="$(stat -c '%h' -- "$target_file" 2>/dev/null)"; then
    case "$link_count" in
      ""|*[!0-9]*) ;;
      *)
        printf '%s\n' "$link_count"
        return 0
        ;;
    esac
  fi
  local ls_mode=""
  local ls_rest=""
  if IFS=' ' read -r ls_mode link_count ls_rest <<< "$(ls -ld -- "$target_file" 2>/dev/null || true)"; then
    if [ -n "$ls_mode" ] && [ -n "$ls_rest" ]; then
      case "$link_count" in
        ""|*[!0-9]*) ;;
        *)
          printf '%s\n' "$link_count"
          return 0
          ;;
      esac
    fi
  fi
  return 1
}

is_real_directory() {
  local probe_path="$1"
  local file_type=""
  if [ "$stat_dialect" = "bsd" ]; then
    file_type="$(stat -f '%HT' -- "$probe_path" 2>/dev/null || true)"
    [ "$file_type" = "Directory" ]
    return
  fi
  if [ "$stat_dialect" = "gnu" ]; then
    file_type="$(stat -c '%F' -- "$probe_path" 2>/dev/null || true)"
    [ "$file_type" = "directory" ]
    return
  fi
  [ ! -L "$probe_path" ] && [ -d "$probe_path" ]
}

prevalidate_skeleton_entries() {
  local kata_dir="$1"
  local list_file="$2"
  local source_file=""
  local base_name=""
  local destination_file=""
  local link_count=""
  while IFS= read -r -d '' source_file; do
    base_name="${source_file##*/}"
    case "$base_name" in
      *.[bB][aA][kK]) continue ;;
    esac
    if [ -L "$source_file" ]; then
      printf '보안 오류: .skeleton 내부 심볼릭 링크는 복원할 수 없습니다: %s\n' "$source_file" >&2
      return 1
    fi
    [ -f "$source_file" ] || continue
    [ "$base_name" = ".DS_Store" ] && continue
    if [ ! -r "$source_file" ]; then
      printf '권한 오류: .skeleton 파일을 읽을 수 없습니다: %s\n' "$source_file" >&2
      return 1
    fi
    if ! link_count="$(get_file_link_count "$source_file")" || [ "$link_count" -gt 1 ]; then
      printf '보안 오류: .skeleton 내부 하드링크 파일은 복원할 수 없습니다: %s\n' "$source_file" >&2
      return 1
    fi
    destination_file="$kata_dir/$base_name"
    if is_real_directory "$destination_file"; then
      printf '복원 오류: 대상 경로가 디렉터리입니다: %s\n' "$destination_file" >&2
      return 1
    fi
  done < "$list_file"
}

parse_rwx_triad_octal() {
  local triad="$1"
  local triad_bits=0
  case "$triad" in
    r??) triad_bits=$((triad_bits + 4)) ;;
  esac
  case "$triad" in
    ?w?) triad_bits=$((triad_bits + 2)) ;;
  esac
  case "$triad" in
    ??[xst]) triad_bits=$((triad_bits + 1)) ;;
  esac
  printf '%d' "$triad_bits"
}

get_file_octal_mode() {
  local target_file="$1"
  local raw_mode=""
  if raw_mode="$(stat -f '%Lp' -- "$target_file" 2>/dev/null)"; then
    case "$raw_mode" in
      ""|*[!0-7]*) ;;
      *)
        printf '%s\n' "$raw_mode"
        return 0
        ;;
    esac
  fi
  if raw_mode="$(stat -c '%a' -- "$target_file" 2>/dev/null)"; then
    case "$raw_mode" in
      ""|*[!0-7]*) ;;
      *)
        printf '%s\n' "$raw_mode"
        return 0
        ;;
    esac
  fi
  local ls_mode=""
  local ls_rest=""
  if IFS=' ' read -r ls_mode ls_rest <<< "$(ls -ld -- "$target_file" 2>/dev/null || true)"; then
    if [ -n "$ls_rest" ] && [ "${#ls_mode}" -ge 10 ]; then
      local perm_chars="${ls_mode#?}"
      local tail_after_owner="${perm_chars#???}"
      local owner_triad="${perm_chars%"$tail_after_owner"}"
      local other_and_acl="${tail_after_owner#???}"
      local group_triad="${tail_after_owner%"$other_and_acl"}"
      local acl_suffix="${other_and_acl#???}"
      local other_triad="${other_and_acl%"$acl_suffix"}"
      printf '%s%s%s\n' \
        "$(parse_rwx_triad_octal "$owner_triad")" \
        "$(parse_rwx_triad_octal "$group_triad")" \
        "$(parse_rwx_triad_octal "$other_triad")"
      return 0
    fi
  fi
  return 1
}

apply_preserved_file_mode() {
  local source_file="$1"
  local target_temp_file="$2"
  local source_octal_mode=""
  if ! source_octal_mode="$(get_file_octal_mode "$source_file")"; then
    return 1
  fi
  local raw_umask=""
  raw_umask="$(umask)"
  case "$raw_umask" in
    ""|*[!0-7]*) raw_umask="077" ;;
  esac
  local source_bits=$(( 8#$source_octal_mode & 8#777 ))
  local umask_bits=$(( 8#$raw_umask & 8#777 ))
  local effective_bits=$(( ((source_bits & 8#755) | 8#600) & (~umask_bits & 8#777) ))
  local preserved_mode=""
  preserved_mode="$(printf '%04o' "$effective_bits")"
  chmod -- "$preserved_mode" "$target_temp_file" || return 1
}

detect_platform_tools() {
  local mv_command_path=""
  mv_command_path="$(command -v mv 2>/dev/null || true)"
  if mv --version >/dev/null 2>&1; then
    atomic_replace_mode="gnu-mv"
  elif [ "$mv_command_path" = "/bin/mv" ] && command -v perl >/dev/null 2>&1; then
    atomic_replace_mode="perl-rename"
  elif [ "$mv_command_path" = "/bin/mv" ] && command -v python3 >/dev/null 2>&1; then
    atomic_replace_mode="python-replace"
  else
    atomic_replace_mode="bsd-mv"
  fi
  if stat -f '%HT' . >/dev/null 2>&1; then
    stat_dialect="bsd"
  elif stat -c '%F' . >/dev/null 2>&1; then
    stat_dialect="gnu"
  else
    stat_dialect="posix"
  fi
}

atomic_replace_file() {
  local source_temp_file="$1"
  local destination_file="$2"
  case "$atomic_replace_mode" in
    gnu-mv)
      mv -Tf -- "$source_temp_file" "$destination_file" || return 1
      ;;
    perl-rename)
      perl -e 'rename(shift(@ARGV), shift(@ARGV)) or die "rename failed\n"' -- "$source_temp_file" "$destination_file" || return 1
      ;;
    python-replace)
      python3 -B -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$source_temp_file" "$destination_file" || return 1
      ;;
    *)
      mv -hf -- "$source_temp_file" "$destination_file" || return 1
      ;;
  esac
}

abort_temp_file_restore() {
  local error_message="$1"
  if [ -n "$temp_file" ] && { [ -e "$temp_file" ] || [ -L "$temp_file" ]; }; then
    rm -f -- "$temp_file" || true
  fi
  temp_file=""
  printf '%s\n' "$error_message" >&2
  return 1
}

restore_single_skeleton_file() {
  local kata_dir="$1"
  local source_file="$2"
  local base_name="${source_file##*/}"
  local destination_file="$kata_dir/$base_name"
  if ! temp_file="$(mktemp -- "$kata_dir/.reset.XXXXXX")" || [ -z "$temp_file" ]; then  # ---- 4
    temp_file=""
    printf '복원 오류: 임시 파일 생성에 실패했습니다: %s\n' "$kata_dir" >&2
    return 1
  fi
  if ! cat -- "$source_file" > "$temp_file"; then
    abort_temp_file_restore "복원 오류: .skeleton 파일 복사에 실패했습니다: $source_file"
    return 1
  fi
  if ! apply_preserved_file_mode "$source_file" "$temp_file"; then
    abort_temp_file_restore "권한 오류: 임시 파일 권한 설정에 실패했습니다: $destination_file"
    return 1
  fi
  if ! atomic_replace_file "$temp_file" "$destination_file"; then
    abort_temp_file_restore "복원 오류: 대상 파일 원자 교체에 실패했습니다: $destination_file"
    return 1
  fi
  temp_file=""
}

restore_kata_from_skeleton() {
  local safe_path=""
  prefix_leading_operator_path "$1"
  local kata_dir="$safe_path"
  local skeleton_dir="$kata_dir/.skeleton"
  validate_kata_and_skeleton_confinement "$kata_dir" "$skeleton_dir" || return 1
  [ -d "$skeleton_dir" ] || return 0
  collect_sorted_skeleton_entries "$skeleton_dir" || return 1

  if ! prevalidate_skeleton_entries "$kata_dir" "$skeleton_list_file"; then
    rm -f -- "$skeleton_list_file"
    skeleton_list_file=""
    return 1
  fi

  local source_file=""
  local base_name=""
  local restore_status=0
  while IFS= read -r -d '' source_file; do
    [ -f "$source_file" ] || continue
    base_name="${source_file##*/}"
    case "$base_name" in
      *.[bB][aA][kK]) continue ;;
    esac
    [ "$base_name" = ".DS_Store" ] && continue
    if ! restore_single_skeleton_file "$kata_dir" "$source_file"; then
      restore_status=1
      break
    fi
  done < "$skeleton_list_file"

  rm -f -- "$skeleton_list_file"
  skeleton_list_file=""
  if [ "$restore_status" -ne 0 ]; then
    return 1
  fi
  printf '초기화 완료: %s\n' "$kata_dir"
}

parse_reset_target_argument() {
  if [ "$#" -eq 0 ]; then
    print_usage >&2
    exit 2
  fi

  case "$1" in
    -h|--help)
      if [ "$#" -ne 1 ]; then
        printf '오류: %s 옵션은 추가 인자를 받지 않습니다.\n' "$1" >&2
        print_usage >&2
        exit 2
      fi
      print_usage
      exit 0
      ;;
    -V|--version)
      if [ "$#" -ne 1 ]; then
        printf '오류: %s 옵션은 추가 인자를 받지 않습니다.\n' "$1" >&2
        print_usage >&2
        exit 2
      fi
      printf '%s\n' "$SCRIPT_VERSION"
      exit 0
      ;;
    --)
      shift
      if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then  # ---- 5
        print_usage >&2
        exit 2
      fi
      raw_target_arg="$1"
      ;;
    -*)
      printf '오류: 알 수 없는 옵션입니다: %s\n' "$1" >&2
      print_usage >&2
      exit 2
      ;;
    *)
      if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then
        print_usage >&2
        exit 2
      fi
      raw_target_arg="$1"
      ;;
  esac
}

restore_katas_recursively() {
  local safe_path=""
  prefix_leading_operator_path "$1"
  local root_target_path="$safe_path"
  if ! find_raw_file="$(mktemp -- "${temp_root%/}/kata-reset-rec-raw.XXXXXX")" || [ -z "$find_raw_file" ]; then
    find_raw_file=""
    printf '임시 파일 오류: 재귀 탐색 임시 파일 생성에 실패했습니다.\n' >&2
    return 1
  fi
  if ! recursive_list_file="$(mktemp -- "${temp_root%/}/kata-reset-rec.XXXXXX")" || [ -z "$recursive_list_file" ]; then
    rm -f -- "$find_raw_file"
    find_raw_file=""
    recursive_list_file=""
    printf '임시 파일 오류: 재귀 정렬 임시 파일 생성에 실패했습니다.\n' >&2
    return 1
  fi
  local recursive_find_exit_code=0
  find "$root_target_path" \( -iname '*.bak' -prune \) -o -name ".skeleton" \( -type d -o -type l \) -print0 > "$find_raw_file" || recursive_find_exit_code=$?
  if [ "$recursive_find_exit_code" -ne 0 ]; then
    rm -f -- "$find_raw_file" "$recursive_list_file"
    find_raw_file=""
    recursive_list_file=""
    printf '탐색 오류: 하위 실습 디렉터리 탐색에 실패했습니다: %s\n' "$root_target_path" >&2
    return 1
  fi
  if ! LC_ALL=C sort -z < "$find_raw_file" > "$recursive_list_file"; then
    rm -f -- "$find_raw_file" "$recursive_list_file"
    find_raw_file=""
    recursive_list_file=""
    printf '정렬 오류: 하위 실습 목록 정렬에 실패했습니다: %s\n' "$root_target_path" >&2
    return 1
  fi
  rm -f -- "$find_raw_file"
  find_raw_file=""

  local skeleton_dir_path=""
  local kata_dir=""
  local recursive_status=0
  while IFS= read -r -d '' skeleton_dir_path; do
    case "$skeleton_dir_path" in
      */.skeleton) kata_dir="${skeleton_dir_path%/.skeleton}" ;;
      .skeleton) kata_dir="." ;;
      *) continue ;;
    esac
    kata_dir="${kata_dir:-/}"
    if ! restore_kata_from_skeleton "$kata_dir"; then
      recursive_status=1
      break
    fi
  done < "$recursive_list_file"

  rm -f -- "$recursive_list_file"
  recursive_list_file=""
  return "$recursive_status"
}

main() {
  local raw_target_arg=""
  local target_path=""
  parse_reset_target_argument "$@"
  normalize_target_path "$raw_target_arg"

  track_root_logical="$PWD"
  while [ "$track_root_logical" != "/" ] && [ "${track_root_logical%/}" != "$track_root_logical" ]; do
    track_root_logical="${track_root_logical%/}"
  done
  if ! resolve_canonical_dir "$PWD"; then
    printf '오류: 작업 트랙 루트 경로를 확인할 수 없습니다: %s\n' "$PWD" >&2
    return 1
  fi
  track_root_canonical="$canonical_dir"
  resolve_track_root_alias

  reject_symlink_components "$target_path" || return 1
  if [ ! -d "$target_path" ]; then
    printf '실습 디렉토리를 찾을 수 없습니다: %s\n' "$target_path" >&2
    return 1
  fi
  if ! resolve_canonical_dir "$target_path"; then
    printf '권한 오류: 실습 디렉터리에 접근할 수 없습니다: %s\n' "$target_path" >&2
    return 1
  fi
  if ! is_within_track_root "$canonical_dir" "$track_root_canonical"; then
    printf '보안 오류: 작업 트랙 루트 외부 경로는 복원할 수 없습니다: %s\n' "$target_path" >&2
    return 1
  fi
  local target_relative="${canonical_dir#"$track_root_canonical"}"
  if is_quarantined_bak_path "$target_relative"; then
    printf '보안 오류: 격리된 백업(*.bak) 경로는 복원할 수 없습니다: %s\n' "$target_path" >&2
    return 1
  fi

  resolve_temp_root || return 1
  detect_platform_tools

  if [ -L "$target_path/.skeleton" ] || [ -d "$target_path/.skeleton" ]; then
    restore_kata_from_skeleton "$target_path"
  else
    restore_katas_recursively "$target_path"
  fi
}

main "$@"

# ======== 노트 ========
# 1 시그널 안전 임시파일 회수 트랩
#   설명: bash 3.2/5.3 및 zsh에서 EXIT/INT/TERM/HUP 및 zsh ZERR(set -e 조기 종료) 수신 시 중단된 임시파일(.reset.* 및 find 목록 파일)을 정리하고 원래 종료 상태를 복원한다.
#   관련: POSIX.1-2024 trap (https://pubs.opengroup.org/onlinepubs/9799919799/)
#   개념: WCE(Wait and Cooperative Exit), 자원 회수
# 2 전 경로 구성요소 심링크·하드링크·CDPATH·대소문자 무관 *.bak·트랙 루트 경계 차단 (CWE-22/CWE-59/CWE-62/CWE-426)
#   설명: unset CDPATH와 CDPATH="" cd -P 정준 경로로 작업 루트 외부 이탈을 막고, 대상(symlink/. 및 조상 심링크)·카타·.skeleton 심링크, .skeleton 내부 하드링크(nlink>1), 대소문자 무관 *.bak 격리 경로, ../ practice/ 혼동 치환을 모두 Fail-Closed로 거부한다.
#   관련: MITRE CWE-22/CWE-59/CWE-62/CWE-426, OWASP ASVS v5.0 V5.3.2, POSIX.1-2024 cd(1) CDPATH / test(1) -L
#   개념: 구성요소 심링크 방어, 하드링크 차단, 환경 위생, 격리 백업 차단, Fail-Closed
# 3 동기식 NUL 목록 기반 find/sort 오류 전파·find 연산자/대소문자 무관 *.bak 차단 및 EXIT 트랩 보존 (CWE-88)
#   설명: -/!/(/)/, 접두 경로 정규화로 find 연산자 주입을 막고, 부모 셸 trap 관리 임시 파일에서 대소문자 무관 *.bak 제외·find -print0·sort -z 실패를 명시적으로 검사해 set -e 억제 하에서도 오류 전파와 임시 파일 무누수를 보장한다.
#   관련: MITRE CWE-88, 『Efficient Linux at the Command Line』, 『Code Complete 2』 Ch.8, POSIX.1-2024 find(1) / set -e, OWASP ASVS v5.0 V5.3.2
#   개념: 인자 주입 방어, 오류 전파, NUL 구분 처리, Fail-Closed 오류 처리
# 4 동일 디렉터리 고유 임시파일 기반 권한·umask 보존 및 비추적 원자 교체 (CWE-367/CWE-732/CWE-755)
#   설명: mktemp(빈 출력 포함)/cat/chmod/rename 모든 단계를 명시 검사해 실패 시 즉시 정리·복귀하고, 원본 제한 권한과 현재 umask(((mode & 0755) | 0600) & ~umask)를 보존한 뒤 GNU mv -Tf 또는 단일 커널 rename(2)로 디렉터리 심링크 TOCTOU 탈출을 근절한다.
#   관련: MITRE CWE-367/CWE-732/CWE-755, POSIX.1-2024 umask(1), 『데이터 중심 어플리케이션 설계』 Ch.7, 『굳코드 배드코드』 Ch.3-4
#   개념: 원자적 비추적 rename(2), 최소 권한·umask 보존, TOCTOU 방지
# 5 POSIX Ch.12.2 옵션 파싱 및 종료 코드 2 규약
#   설명: -- 이전의 알 수 없는 -* 플래그, 빈 인자, 단독 --, -h/-V 초과 인자를 모두 stderr 진단과 종료 코드 2로 거부한다.
#   관련: POSIX.1-2024 Ch.12.2 Guideline 10, clig.dev (https://clig.dev/)
#   개념: 옵션 종료자(--), 표준 사용법 종료 코드
