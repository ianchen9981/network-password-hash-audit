#!/usr/bin/env bash
set -euo pipefail

AUTH_MODE="${AUTH_MODE:-key}"
AUDIT_USER="${AUDIT_USER:-}"
AUDIT_PASSWORD="${AUDIT_PASSWORD:-}"
SSH_LEGACY_COMPAT="${SSH_LEGACY_COMPAT:-0}"
RAW_DIR="${RAW_DIR:-raw}"
GOLDEN_DIR="${GOLDEN_DIR:-examples/golden}"
REPORT="${REPORT:-report.csv}"
DEVICE_CSV="devices.csv"
ASKPASS_SCRIPT=''

SSH_COMMON_OPTS=(
  -o ConnectTimeout=10
  -o ConnectionAttempts=1
  -o ServerAliveInterval=5
  -o ServerAliveCountMax=1
  -o StrictHostKeyChecking=accept-new
  -o LogLevel=ERROR
)

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage:
  audit_hash.sh [--auth-mode key|password] [--prompt-password] [devices.csv]

Options:
  --auth-mode MODE     SSH authentication mode: key or password
  --prompt-password    Shortcut for --auth-mode password
  -h, --help           Show this help message

Environment variables:
  AUTH_MODE       Default auth mode when no CLI flag is set
  AUDIT_USER      SSH username; prompted when empty
  AUDIT_PASSWORD  Optional password for password mode; prompt is preferred
  SSH_LEGACY_COMPAT Enable old SSH algorithms for legacy devices when set to 1
  RAW_DIR         Raw output directory (default: raw)
  GOLDEN_DIR      Golden hash directory (default: examples/golden)
  REPORT          Report CSV path (default: report.csv)
EOF
}

cleanup() {
  if [[ -n "$ASKPASS_SCRIPT" && -f "$ASKPASS_SCRIPT" ]]; then
    rm -f "$ASKPASS_SCRIPT"
  fi
}

trim_whitespace() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s\n' "$value"
}

sanitize_name() {
  printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_'
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --auth-mode)
        [[ $# -ge 2 ]] || die '--auth-mode requires a value'
        AUTH_MODE="$2"
        shift 2
        ;;
      --prompt-password)
        AUTH_MODE='password'
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      --)
        shift
        break
        ;;
      -*)
        die "unknown option: $1"
        ;;
      *)
        [[ "$DEVICE_CSV" == 'devices.csv' ]] || die "unexpected extra argument: $1"
        DEVICE_CSV="$1"
        shift
        ;;
    esac
  done

  if [[ $# -gt 0 ]]; then
    [[ "$DEVICE_CSV" == 'devices.csv' ]] || die "unexpected extra argument: $1"
    DEVICE_CSV="$1"
    shift
  fi

  [[ $# -eq 0 ]] || die "unexpected extra arguments: $*"
}

write_report_header() {
  printf 'device,ip,os,check,observed,status\n' >"$REPORT"
}

write_report_row() {
  local device="$1"
  local ip="$2"
  local os="$3"
  local check_name="$4"
  local observed="$5"
  local status="$6"

  printf '%s,%s,%s,%s,%s,%s\n' \
    "$device" "$ip" "$os" "$check_name" "$observed" "$status" >>"$REPORT"
}

validate_auth_mode() {
  case "$AUTH_MODE" in
    key|password)
      ;;
    *)
      die "unsupported AUTH_MODE: $AUTH_MODE"
      ;;
  esac
}

append_legacy_ssh_opts() {
  if [[ "$SSH_LEGACY_COMPAT" != '1' ]]; then
    return 0
  fi

  SSH_COMMON_OPTS+=(
    -o KexAlgorithms=+diffie-hellman-group14-sha1
    -o HostKeyAlgorithms=+ssh-rsa
    -o PubkeyAcceptedAlgorithms=+ssh-rsa
  )
}

prompt_for_user() {
  if [[ -n "$AUDIT_USER" ]]; then
    return 0
  fi

  [[ -t 0 ]] || die 'AUDIT_USER is empty and no interactive terminal is available'
  read -r -p 'Audit username: ' AUDIT_USER
  [[ -n "$AUDIT_USER" ]] || die 'AUDIT_USER is empty'
}

prompt_for_password() {
  if [[ "$AUTH_MODE" != 'password' || -n "$AUDIT_PASSWORD" ]]; then
    return 0
  fi

  [[ -t 0 ]] || die 'password mode requires an interactive terminal or AUDIT_PASSWORD'
  read -r -s -p 'Audit password: ' AUDIT_PASSWORD
  printf '\n' >&2
  [[ -n "$AUDIT_PASSWORD" ]] || die 'AUDIT_PASSWORD is empty'
}

init_password_auth() {
  umask 077
  ASKPASS_SCRIPT="$(mktemp "${TMPDIR:-/tmp}/audit-hash-askpass.XXXXXX")"
  cat >"$ASKPASS_SCRIPT" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${AUDIT_PASSWORD:?AUDIT_PASSWORD is empty}"
EOF
  chmod 700 "$ASKPASS_SCRIPT"
}

normalize_hash_value() {
  local value
  local lowered

  value="$(trim_whitespace "$1")"
  if [[ -z "$value" ]]; then
    printf 'MISSING\n'
    return 0
  fi

  if [[ "$value" =~ [[:space:]] ]]; then
    printf 'MISSING\n'
    return 0
  fi

  lowered="$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')"
  if [[ "$lowered" == "redacted" || "$value" =~ ^\*+$ ]]; then
    printf 'REDACTED\n'
    return 0
  fi

  printf '%s\n' "$value"
}

extract_with_prefix() {
  local raw_file="$1"
  local prefix="$2"
  local line
  local value

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" == "$prefix"* ]]; then
      value="${line#"$prefix"}"
      normalize_hash_value "$value"
      return 0
    fi
  done <"$raw_file"

  printf 'MISSING\n'
}

extract_with_prefix_and_suffix() {
  local raw_file="$1"
  local prefix="$2"
  local suffix="$3"
  local line
  local value

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" == "$prefix"*"$suffix" ]]; then
      value="${line#"$prefix"}"
      value="${value%"$suffix"}"
      normalize_hash_value "$value"
      return 0
    fi
  done <"$raw_file"

  printf 'MISSING\n'
}

extract_iosxr_hash() {
  local raw_file="$1"
  local check_name="$2"

  case "$check_name" in
    admin|root)
      extract_with_prefix "$raw_file" 'secret 10 '
      ;;
    *)
      printf 'MISSING\n'
      ;;
  esac
}

extract_iosxe_hash() {
  local raw_file="$1"
  local check_name="$2"

  case "$check_name" in
    admin)
      extract_with_prefix "$raw_file" 'username admin privilege 15 secret 9 '
      ;;
    enable)
      extract_with_prefix "$raw_file" 'enable secret 9 '
      ;;
    *)
      printf 'MISSING\n'
      ;;
  esac
}

extract_nxos_hash() {
  local raw_file="$1"
  local check_name="$2"

  case "$check_name" in
    admin)
      extract_with_prefix_and_suffix \
        "$raw_file" \
        'username admin password 5 ' \
        ' role network-admin'
      ;;
    *)
      printf 'MISSING\n'
      ;;
  esac
}

extract_eos_hash() {
  local raw_file="$1"
  local check_name="$2"

  case "$check_name" in
    admin)
      extract_with_prefix \
        "$raw_file" \
        'username admin privilege 15 role network-admin secret sha512 '
      ;;
    enable)
      extract_with_prefix "$raw_file" 'enable password sha512 '
      ;;
    *)
      printf 'MISSING\n'
      ;;
  esac
}

extract_observed_hash() {
  local os="$1"
  local raw_file="$2"
  local check_name="$3"

  case "$os" in
    iosxr)
      extract_iosxr_hash "$raw_file" "$check_name"
      ;;
    iosxe)
      extract_iosxe_hash "$raw_file" "$check_name"
      ;;
    nxos)
      extract_nxos_hash "$raw_file" "$check_name"
      ;;
    eos)
      extract_eos_hash "$raw_file" "$check_name"
      ;;
    *)
      printf 'SKIP\n'
      ;;
  esac
}

remote_command_for() {
  local os="$1"
  local check_name="$2"

  case "$os:$check_name" in
    iosxr:admin)
      printf '%s\n' 'show run username admin | include secret'
      ;;
    iosxr:root)
      printf '%s\n' 'show run username root | include secret'
      ;;
    iosxe:admin)
      printf '%s\n' 'show run | section admin'
      ;;
    iosxe:enable)
      printf '%s\n' 'show run | section enable secret'
      ;;
    nxos:admin)
      printf '%s\n' 'show run | section admin'
      ;;
    eos:admin)
      printf '%s\n' 'show running-config | include ^username admin\b'
      ;;
    eos:enable)
      printf '%s\n' 'show run section enable password'
      ;;
    *)
      return 1
      ;;
  esac
}

golden_file_for() {
  local os="$1"
  local check_name="$2"

  case "$os:$check_name" in
    iosxr:admin)
      printf '%s\n' "${GOLDEN_DIR}/iosxr_admin.txt"
      ;;
    iosxr:root)
      printf '%s\n' "${GOLDEN_DIR}/iosxr_root.txt"
      ;;
    iosxe:admin)
      printf '%s\n' "${GOLDEN_DIR}/iosxe_admin.txt"
      ;;
    iosxe:enable)
      printf '%s\n' "${GOLDEN_DIR}/iosxe_enable.txt"
      ;;
    nxos:admin)
      printf '%s\n' "${GOLDEN_DIR}/nxos_admin.txt"
      ;;
    eos:admin)
      printf '%s\n' "${GOLDEN_DIR}/eos_admin.txt"
      ;;
    eos:enable)
      printf '%s\n' "${GOLDEN_DIR}/eos_enable.txt"
      ;;
    *)
      return 1
      ;;
  esac
}

golden_status_for() {
  local observed="$1"
  local golden_file="$2"
  local line
  local has_entries=0

  case "$observed" in
    PASS|FAIL|SKIP)
      printf '%s\n' "$observed"
      return 0
      ;;
    MISSING|REDACTED|SSH_ERROR)
      printf '%s\n' "$observed"
      return 0
      ;;
  esac

  if [[ ! -f "$golden_file" ]]; then
    printf 'NO_GOLDEN\n'
    return 0
  fi

  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ -z "$line" ]]; then
      continue
    fi

    has_entries=1
    if [[ "$line" == "$observed" ]]; then
      printf 'PASS\n'
      return 0
    fi
  done <"$golden_file"

  if [[ "$has_entries" -eq 0 ]]; then
    printf 'NO_GOLDEN\n'
  else
    printf 'FAIL\n'
  fi
}

run_remote_command() {
  local ip="$1"
  local command="$2"
  local raw_file="$3"

  case "$AUTH_MODE" in
    key)
      ssh \
        "${SSH_COMMON_OPTS[@]}" \
        -o BatchMode=yes \
        -o PreferredAuthentications=publickey \
        "${AUDIT_USER}@${ip}" \
        "$command" >"$raw_file" 2>&1
      ;;
    password)
      DISPLAY="${DISPLAY:-audit-hash}" \
      SSH_ASKPASS="$ASKPASS_SCRIPT" \
      SSH_ASKPASS_REQUIRE=force \
      AUDIT_PASSWORD="$AUDIT_PASSWORD" \
      ssh \
        "${SSH_COMMON_OPTS[@]}" \
        -o BatchMode=no \
        -o PubkeyAuthentication=no \
        -o PreferredAuthentications=password,keyboard-interactive \
        -o NumberOfPasswordPrompts=1 \
        "${AUDIT_USER}@${ip}" \
        "$command" </dev/null >"$raw_file" 2>&1
      ;;
  esac
}

run_check() {
  local device="$1"
  local ip="$2"
  local os="$3"
  local check_name="$4"
  local command="$5"
  local golden_file="$6"
  local raw_file
  local observed
  local status

  raw_file="${RAW_DIR}/$(sanitize_name "$device").${check_name}.txt"

  if run_remote_command "$ip" "$command" "$raw_file"; then
    observed="$(extract_observed_hash "$os" "$raw_file" "$check_name")"
  else
    observed='SSH_ERROR'
  fi

  status="$(golden_status_for "$observed" "$golden_file")"
  write_report_row "$device" "$ip" "$os" "$check_name" "$observed" "$status"
}

audit_device() {
  local device="$1"
  local ip="$2"
  local os="$3"
  local command
  local golden_file

  case "$os" in
    iosxr)
      command="$(remote_command_for "$os" 'admin')"
      golden_file="$(golden_file_for "$os" 'admin')"
      run_check "$device" "$ip" "$os" 'admin' "$command" "$golden_file"

      command="$(remote_command_for "$os" 'root')"
      golden_file="$(golden_file_for "$os" 'root')"
      run_check "$device" "$ip" "$os" 'root' "$command" "$golden_file"
      ;;
    iosxe)
      command="$(remote_command_for "$os" 'admin')"
      golden_file="$(golden_file_for "$os" 'admin')"
      run_check "$device" "$ip" "$os" 'admin' "$command" "$golden_file"

      command="$(remote_command_for "$os" 'enable')"
      golden_file="$(golden_file_for "$os" 'enable')"
      run_check "$device" "$ip" "$os" 'enable' "$command" "$golden_file"
      ;;
    nxos)
      command="$(remote_command_for "$os" 'admin')"
      golden_file="$(golden_file_for "$os" 'admin')"
      run_check "$device" "$ip" "$os" 'admin' "$command" "$golden_file"
      ;;
    eos)
      command="$(remote_command_for "$os" 'admin')"
      golden_file="$(golden_file_for "$os" 'admin')"
      run_check "$device" "$ip" "$os" 'admin' "$command" "$golden_file"

      command="$(remote_command_for "$os" 'enable')"
      golden_file="$(golden_file_for "$os" 'enable')"
      run_check "$device" "$ip" "$os" 'enable' "$command" "$golden_file"
      ;;
    *)
      write_report_row "$device" "$ip" "$os" 'all' 'SKIP' 'SKIP'
      ;;
  esac
}

audit_csv() {
  local csv_file="$1"
  local device
  local ip
  local os
  local extra

  while IFS=, read -r device ip os extra || [[ -n "${device}${ip}${os}${extra}" ]]; do
    device="${device%$'\r'}"
    ip="${ip%$'\r'}"
    os="${os%$'\r'}"
    extra="${extra%$'\r'}"

    device="$(trim_whitespace "$device")"
    ip="$(trim_whitespace "$ip")"
    os="$(trim_whitespace "$os")"
    extra="$(trim_whitespace "$extra")"

    if [[ -z "${device}${ip}${os}${extra}" ]]; then
      continue
    fi

    if [[ "$device" == 'device' && "$ip" == 'ip' && "$os" == 'os' ]]; then
      continue
    fi

    if [[ -n "$extra" ]]; then
      printf 'WARN: skipping malformed CSV row for device "%s"\n' "$device" >&2
      write_report_row "$device" "$ip" "$os" 'all' 'SKIP' 'SKIP'
      continue
    fi

    audit_device "$device" "$ip" "$os"
  done <"$csv_file"
}

main() {
  trap cleanup EXIT
  parse_args "$@"
  validate_auth_mode
  append_legacy_ssh_opts
  [[ -f "$DEVICE_CSV" ]] || die "device inventory not found: $DEVICE_CSV"
  command -v ssh >/dev/null 2>&1 || die 'ssh command not found'
  prompt_for_user
  prompt_for_password

  if [[ "$AUTH_MODE" == 'password' ]]; then
    init_password_auth
  fi

  mkdir -p "$RAW_DIR"
  write_report_header
  audit_csv "$DEVICE_CSV"
}

main "$@"
