SCRIPT_NAME="$(basename "$0")"
SCRIPT_VERSION="1.0.0"

print_usage() {
  echo "사용법: ${SCRIPT_NAME} [-h|--help] [-V|--version]"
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
      echo "알 수 없는 옵션입니다: $1" >&2
      print_usage >&2
      exit 2
      ;;
    *)
      echo "예상하지 못한 위치 인자입니다: $1" >&2
      print_usage >&2
      exit 2
      ;;
  esac
done

if [ "$#" -gt 0 ]; then
  echo "예상하지 못한 위치 인자입니다: $1" >&2
  print_usage >&2
  exit 2
fi