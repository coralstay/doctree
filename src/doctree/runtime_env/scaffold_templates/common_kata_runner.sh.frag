if [ -n "${ZSH_VERSION:-}" ]; then
  unsetopt BG_NICE 2>/dev/null || true
fi

temp_dir=""
child_pid=""
canonical_dir=""
track_root_canonical=""
track_root_logical=""
track_root_alias=""

# shellcheck disable=SC2329
cleanup_temp_dir() {
  if [ -n "$child_pid" ]; then
    kill -TERM "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
    child_pid=""
  fi
  if [ -n "$temp_dir" ] && [ -d "$temp_dir" ]; then
    rm -rf -- "$temp_dir"
    temp_dir=""
  fi
}

# shellcheck disable=SC2329
handle_signal() {
  local signal_name="$1"
  cleanup_temp_dir
  trap - EXIT INT TERM HUP
  if [ -n "${ZSH_VERSION:-}" ]; then
    trap - ZERR
  fi
  kill -s "$signal_name" "$$"
}

trap 'cleanup_temp_dir' EXIT
trap 'handle_signal INT' INT
trap 'handle_signal TERM' TERM
trap 'handle_signal HUP' HUP  # ---- 1
if [ -n "${ZSH_VERSION:-}" ]; then
  trap 'cleanup_temp_dir' ZERR
fi

is_safe_practice_shorthand() {
  case "$1" in
    ""|/*|..|../*|*/..|*/../*) return 1 ;;
    *) return 0 ;;
  esac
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

is_quarantined_bak_path() {
  case "/$1/" in
    */*.[bB][aA][kK]/*) return 0 ;;
    *) return 1 ;;
  esac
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

initialize_track_root_bounds() {
  local root_candidate="${FREERIDE_TRACK_ROOT:-$PWD}"
  while [ "$root_candidate" != "/" ] && [ "${root_candidate%/}" != "$root_candidate" ]; do
    root_candidate="${root_candidate%/}"
  done
  track_root_logical="$root_candidate"
  if ! resolve_canonical_dir "$root_candidate"; then
    printf '오류: 작업 트랙 루트 경로를 확인할 수 없습니다: %s\n' "$root_candidate" >&2
    return 1
  fi
  track_root_canonical="$canonical_dir"
  resolve_track_root_alias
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
        printf '보안 오류: 작업 트랙 루트 외부 경로는 허용되지 않습니다: %s\n' "$candidate_path" >&2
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
    if [ -L "$current_probe" ]; then
      printf '보안 오류: 심볼릭 링크 경로 구성요소는 허용되지 않습니다: %s\n' "$current_probe" >&2
      return 1
    fi
  done
  return 0
}

validate_target_confinement() {
  local candidate_path="$1"
  initialize_track_root_bounds || return 1
  reject_symlink_components "$candidate_path" || return 1
  if [ ! -e "$candidate_path" ]; then
    return 0
  fi
  local check_dir="$candidate_path"
  if [ ! -d "$candidate_path" ]; then
    case "$candidate_path" in
      */*) check_dir="${candidate_path%/*}" ;;
      *) check_dir="." ;;
    esac
    check_dir="${check_dir:-/}"
  fi
  if ! resolve_canonical_dir "$check_dir"; then
    printf '권한 오류: 대상 경로에 접근할 수 없습니다: %s\n' "$candidate_path" >&2
    return 1
  fi
  if ! is_within_track_root "$canonical_dir" "$track_root_canonical"; then
    printf '보안 오류: 작업 트랙 루트 외부 경로는 실행할 수 없습니다: %s\n' "$candidate_path" >&2
    return 1
  fi
  local relative_probe="${canonical_dir#"$track_root_canonical"}"
  if [ ! -d "$candidate_path" ]; then
    relative_probe="$relative_probe/${candidate_path##*/}"
  fi
  if is_quarantined_bak_path "$relative_probe"; then
    printf '보안 오류: 격리된 백업(*.bak) 경로는 실행할 수 없습니다: %s\n' "$candidate_path" >&2
    return 1
  fi
  return 0
}

normalize_target_path() {
  local raw_path="$1"
  while [ "$raw_path" != "/" ] && [ "${raw_path%/}" != "$raw_path" ]; do
    raw_path="${raw_path%/}"
  done
  while :; do
    case "$raw_path" in
      ./-*|./@*) break ;;
      ./?*) raw_path="${raw_path#./}" ;;
      *) break ;;
    esac
  done
  if is_safe_practice_shorthand "$raw_path" && [ ! -e "$raw_path" ] && [ ! -L "$raw_path" ] && { [ -e "practice/$raw_path" ] || [ -L "practice/$raw_path" ]; }; then
    raw_path="practice/$raw_path"
  fi
  case "$raw_path" in
    -*|@*) raw_path="./$raw_path" ;;  # ---- 2
  esac
  target_path="$raw_path"
}

resolve_native_temp_root() {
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
    exit 1
  fi
  temp_root="$candidate_root"
}

run_typescript_source() {
  local source_file="$1"
  shift
  if command -v tsx >/dev/null 2>&1; then
    exec tsx "$source_file" "$@"
  elif command -v ts-node >/dev/null 2>&1; then
    exec ts-node --transpile-only "$source_file" "$@"
  elif command -v bun >/dev/null 2>&1; then
    exec bun run "$source_file" "$@"
  elif command -v deno >/dev/null 2>&1; then
    exec deno run "$source_file" "$@"
  elif command -v node >/dev/null 2>&1; then
    exec node --experimental-strip-types "$source_file" "$@"
  fi
  printf '의존성 오류: TypeScript 실행기(tsx/ts-node/bun/deno/node)를 찾을 수 없습니다.\n' >&2
  exit 1
}

run_javascript_source() {
  local source_file="$1"
  shift
  if command -v node >/dev/null 2>&1; then
    exec node -- "$source_file" "$@"
  elif command -v bun >/dev/null 2>&1; then
    exec bun run "$source_file" "$@"
  elif command -v deno >/dev/null 2>&1; then
    exec deno run "$source_file" "$@"
  fi
  printf '의존성 오류: JavaScript 실행기(node/bun/deno)를 찾을 수 없습니다.\n' >&2
  exit 1
}