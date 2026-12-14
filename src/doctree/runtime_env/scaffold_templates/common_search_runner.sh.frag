normalize_track_root_path() {
  local raw_root="$1"
  while [ "$raw_root" != "/" ] && [ "${raw_root%/}" != "$raw_root" ]; do
    raw_root="${raw_root%/}"
  done
  case "$raw_root" in
    -*|!*|\(*|\)*|,*) raw_root="./$raw_root" ;;
  esac
  normalized_track_root="$raw_root"
}

collect_search_roots() {
  local secondary_dir="$1"
  local root_dir="${FREERIDE_TRACK_ROOT:-}"
  search_roots=()
  if [ -n "$root_dir" ]; then
    local normalized_track_root=""
    normalize_track_root_path "$root_dir"
    root_dir="$normalized_track_root"
    if [ -d "$root_dir/practice" ]; then
      search_roots+=("$root_dir/practice")
    fi
    if [ -d "$root_dir/$secondary_dir" ]; then
      search_roots+=("$root_dir/$secondary_dir")
    fi
  else
    if [ -d practice ]; then
      search_roots+=("practice")
    fi
    if [ -d "$secondary_dir" ]; then
      search_roots+=("$secondary_dir")
    fi
  fi
}

validate_no_newline_query() {
  local candidate_query="$1"
  local newline_char=$'\n'
  case "$candidate_query" in
    *"$newline_char"*)
      printf '오류: 검색어에 개행 문자를 포함할 수 없습니다.\n' >&2
      exit 2
      ;;
  esac
}

run_safe_fixed_grep() {
  local search_query="$1"
  unset GREP_OPTIONS
  local grep_exit_code=0
  local matched_lines=""
  matched_lines="$(LC_ALL=C grep -rnFI -D skip --color=never --exclude='*.[bB][aA][kK]' --exclude-dir='*.[bB][aA][kK]' -- "$search_query" "${search_roots[@]}")" || grep_exit_code=$?
  if [ -n "$matched_lines" ]; then
    printf '%s\n' "$matched_lines" | LC_ALL=C sort
  fi
  if [ "$grep_exit_code" -gt 1 ]; then
    exit "$grep_exit_code"
  fi
  exit 0
}
