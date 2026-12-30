#!/bin/bash
# ipshield v1.2.10
set -euo pipefail
umask 077
export LC_ALL=C

# Same rationale as update-ipshield.sh.
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin${PATH:+:$PATH}"

usage() {
  cat <<'USAGE'
Usage: agent-ipshield.sh COMMAND

Attach this server to an ipshield manager, which completes the local
configuration with its own lists, blocks and exemptions.

Commands:
  join [--interval MIN] [--ca FILE] URL
                 Attach this server to the manager at URL (https:// only).
                 The enrolment code is read from standard input.
                   --interval MIN  Minutes between exchanges (1-1440, default 5)
                   --ca FILE       PEM certificate of a private authority
  sync           Exchange once with the manager (run by ipshield-agent.timer)
  leave          Detach this server and remove everything the manager sent

Options:
  -h, --help     Show this help
USAGE
}

# --- Paths and limits ---
AGENT_DIR="/etc/ipshield-agent"
UNIT_DIR="/etc/systemd/system"
LOCAL_CONF="/etc/ipshield.conf"
RUN_DIR="/run"
MAX_RESPONSE_BYTES=1048576

# --- State ---
AGENT_URL=""
AGENT_CA=""
AGENT_TOKEN=""
TMP_DIR=""
JOINING=0

log() { echo "$*"; }
err() { echo "$*" >&2; }
die() { err "Error: $*"; exit 1; }

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "$JOINING" -eq 1 ]; then
    err "Error: enrolment failed, removing what was installed. The code was used: generate a new code in the console, and revoke this server there."
    remove_units || true
    remove_agent_dir || true
  fi
  [ -z "$TMP_DIR" ] || rm -rf -- "$TMP_DIR"
  exit "$rc"
}

# Empty input = no, end of input = no.
confirm() {
  local ans
  while true; do
    read -rp "$1 [yes/No]: " ans || [ -n "$ans" ] || return 1
    case "${ans,,}" in
      yes|y)   return 0 ;;
      no|n|"") return 1 ;;
      *) echo "  Invalid answer. Type yes/no (or Enter for [no])." ;;
    esac
  done
}

# No credentials, query, whitespace, nor the {} [] that curl would expand.
valid_url() {
  [[ "$1" =~ ^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]
}

# --- HTTP ---
# http_post PATH BODY_FILE OUT_FILE: POST to the manager and print the HTTP
# status, or 000 when no complete response was received. Always returns 0.
# The token goes through a file, never through curl's arguments. Redirects are
# not followed. head bounds the response: older curl versions only honour
# --max-filesize when the server announces a Content-Length.
http_post() {
  local headers="$TMP_DIR/http.headers"
  local status="$TMP_DIR/http.status"
  local code
  local -a ca_args=()

  {
    printf 'Content-Type: text/plain; charset=utf-8\nExpect:\n'
    [ -z "$AGENT_TOKEN" ] || printf 'Authorization: Bearer %s\n' "$AGENT_TOKEN"
  } > "$headers"
  [ -z "$AGENT_CA" ] || ca_args=(--cacert "$AGENT_CA")

  code=000
  # Descriptor 3 is the pipe to head; standard output only gets the status.
  if { curl -q --silent --show-error --proto =https --tlsv1.2 \
         --connect-timeout 10 --max-time 60 --max-filesize "$MAX_RESPONSE_BYTES" \
         "${ca_args[@]}" -H "@$headers" --data-binary "@$2" \
         -o /dev/fd/3 -w '%{http_code}' "$AGENT_URL$1" 3>&1 > "$status"; } \
       | head -c "$((MAX_RESPONSE_BYTES + 1))" > "$3" \
     && [ "$(stat -c %s "$3")" -le "$MAX_RESPONSE_BYTES" ]; then
    code="$(cat "$status")"
  fi
  [[ "$code" =~ ^[0-9]{3}$ ]] || code=000
  printf '%s\n' "$code"
}

# --- Files ---
# Write stdin to $1 with mode $2. The temporary file sits in the same directory:
# the rename is atomic and the file gets that directory's SELinux label.
write_file() {
  local tmp
  tmp="$(mktemp "${1%/*}/.${1##*/}.XXXXXX")"
  if ! { cat > "$tmp" && chmod "$2" "$tmp" && mv -fT "$tmp" "$1"; }; then
    rm -f -- "$tmp"
    return 1
  fi
}

remove_agent_dir() {
  [ -d "$AGENT_DIR" ] || return 0
  rm -f -- "$AGENT_DIR/token" "$AGENT_DIR/agent.conf" "$AGENT_DIR/ca.pem" || return 1
  rmdir "$AGENT_DIR"
}

# --- systemd units ---
install_units() {
  local interval="$1"
  local script="$2"

  write_file "$UNIT_DIR/ipshield-agent.service" 644 <<UNIT
[Unit]
Description=ipshield manager agent
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$script sync
UNIT
  write_file "$UNIT_DIR/ipshield-agent.timer" 644 <<UNIT
[Unit]
Description=ipshield manager agent schedule

[Timer]
OnBootSec=1min
OnUnitActiveSec=${interval}min
AccuracySec=10s
Unit=ipshield-agent.service

[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now ipshield-agent.timer
}

remove_units() {
  local rc=0
  if [ -e "$UNIT_DIR/ipshield-agent.timer" ]; then
    systemctl disable --now ipshield-agent.timer || rc=1
  fi
  if [ -e "$UNIT_DIR/ipshield-agent.service" ]; then
    systemctl stop ipshield-agent.service || rc=1
  fi
  rm -f -- "$UNIT_DIR/ipshield-agent.timer" "$UNIT_DIR/ipshield-agent.service" || rc=1
  systemctl daemon-reload || rc=1
  return "$rc"
}

# --- Files received from the manager ---
# MANAGER_DIR as update-ipshield.sh sees it: the local conf may override it.
manager_dir() {
  local dir=""
  local owner perms
  if [ -f "$LOCAL_CONF" ]; then
    owner="$(stat -c '%u' "$LOCAL_CONF")"
    perms="$(stat -c '%a' "$LOCAL_CONF")"
    if [ "$owner" = 0 ] && (( (8#$perms & 022) == 0 )); then
      # shellcheck source=/dev/null
      dir="$(. "$LOCAL_CONF" >/dev/null 2>&1; printf '%s' "${MANAGER_DIR:-}")" || dir=""
    else
      err "Warning: $LOCAL_CONF ignored (not owned by root, or group/world-writable)."
    fi
  fi
  if [[ "$dir" != /* ]] || [[ "$dir" =~ [[:space:]] ]]; then
    dir="/var/lib/ipshield/manager"
  fi
  printf '%s\n' "$dir"
}

# Only what the agent creates is deleted (rules, current, rev.* and the
# directory behind current), so that a mistyped MANAGER_DIR costs nothing.
remove_manager_files() {
  local dir="$1"
  local base target
  [ -d "$dir" ] || return 0
  base="$(readlink -f "$dir")" || return 1
  target="$(readlink -f "$dir/current" || true)"
  rm -f -- "$base/current" "$base/rules" || return 1
  if [ -n "$target" ] && [ "${target%/*}" = "$base" ]; then
    rm -rf -- "$target" || return 1
  fi
  rm -rf -- "$base"/rev.* || return 1
  rmdir "$dir" 2>/dev/null || err "Warning: $dir kept: it contains other files."
}

# --- join ---
# parse_join_response FILE: print the token of a complete, valid response.
parse_join_response() {
  local -a lines=()
  local line token=""
  mapfile -t lines < "$1"
  [ "${#lines[@]}" -ge 2 ] || return 1
  [ "${lines[0]}" = "ipshield-joined 1" ] && [ "${lines[-1]}" = "end" ] || return 1
  for line in "${lines[@]}"; do
    [ "${line%% *}" = token ] || continue
    [ -z "$token" ] || return 1
    token="${line#token }"
    [[ "$token" =~ ^[A-Za-z0-9_-]{43,512}$ ]] || return 1
  done
  [ -n "$token" ] || return 1
  printf '%s\n' "$token"
}

cmd_join() {
  local interval=5
  local ca=""
  local url=""
  local script code hostname status token

  while [ $# -gt 0 ]; do
    case "$1" in
      --interval) [ $# -ge 2 ] || die "--interval requires an argument."; interval="$2"; shift 2 ;;
      --ca)       [ $# -ge 2 ] || die "--ca requires an argument."; ca="$2"; shift 2 ;;
      -h|--help)  usage; exit 0 ;;
      -*)         die "unknown option: $1" ;;
      # The extra argument may be the code: do not echo it.
      *)          [ -z "$url" ] || die "one URL expected. The code is asked for, not given as an argument."
                  url="$1"; shift ;;
    esac
  done
  [ -n "$url" ] || die "manager URL missing (see --help)."
  valid_url "$url" || die "invalid manager URL: https:// expected, without credentials or query."
  while [ "${url%/}" != "$url" ]; do url="${url%/}"; done
  if ! [[ "$interval" =~ ^[1-9][0-9]{0,3}$ ]] || [ "$interval" -gt 1440 ]; then
    die "invalid interval: whole number of minutes between 1 and 1440 expected."
  fi
  if [ -n "$ca" ]; then
    { [ -f "$ca" ] && grep -q -e '-----BEGIN CERTIFICATE-----' -- "$ca"; } || die "$ca is not a PEM certificate file."
  fi

  if [ -e "$AGENT_DIR/token" ]; then
    die "this server is already attached to a manager. Run '$0 leave' first."
  fi
  if [ ! -f "$LOCAL_CONF" ] || ! systemctl cat ipshield.service >/dev/null 2>&1; then
    die "ipshield is not installed ($LOCAL_CONF or ipshield.service missing). Run ./setup-ipshield.sh first."
  fi
  script="$(readlink -f "${BASH_SOURCE[0]}")"
  # systemd would split or expand other characters in ExecStart.
  [[ "$script" =~ ^/[A-Za-z0-9._/+@-]+$ ]] || die "unsupported characters in the script path: $script"

  code=""
  read -rp "Enrolment code: " code || true
  code="${code%$'\r'}"
  [[ "$code" =~ ^[A-Za-z0-9-]{8,64}$ ]] || die "missing or malformed enrolment code."
  hostname="$(uname -n)"
  hostname="${hostname//[^A-Za-z0-9._-]/_}"

  AGENT_URL="$url"
  AGENT_CA="$ca"
  AGENT_TOKEN=""
  printf 'ipshield-join 1\ncode %s\nhostname %s\nend\n' "$code" "${hostname:0:253}" > "$TMP_DIR/join.request"
  status="$(http_post /api/agent/v1/join "$TMP_DIR/join.request" "$TMP_DIR/join.response")"
  case "$status" in
    200) ;;
    403) die "code refused: unknown, expired or already used." ;;
    429) die "too many failed attempts: wait before trying again." ;;
    000) die "no valid response from $url." ;;
    *)   die "unexpected response from $url (HTTP $status)." ;;
  esac
  token="$(parse_join_response "$TMP_DIR/join.response")" \
    || die "invalid response from $url: is it an ipshield manager?"

  # From here on, any failure or interruption rolls back (see cleanup).
  JOINING=1
  mkdir -p "$AGENT_DIR"
  chmod 700 "$AGENT_DIR"
  if [ -n "$ca" ]; then
    write_file "$AGENT_DIR/ca.pem" 600 < "$ca"
  fi
  {
    printf 'url %s\n' "$url"
    [ -z "$ca" ] || printf 'ca %s\n' "$AGENT_DIR/ca.pem"
  } | write_file "$AGENT_DIR/agent.conf" 600
  printf '%s\n' "$token" | write_file "$AGENT_DIR/token" 600
  install_units "$interval" "$script"
  JOINING=0
  log "Attached to $url. Exchange every $interval minute(s) (ipshield-agent.timer)."
}

# --- sync ---
cmd_sync() {
  die "sync is not available yet."
}

# --- leave ---
cmd_leave() {
  local mdir path
  local found=0
  local rc=0

  [ $# -eq 0 ] || die "leave takes no argument."
  mdir="$(manager_dir)"
  for path in "$AGENT_DIR" "$UNIT_DIR/ipshield-agent.timer" "$UNIT_DIR/ipshield-agent.service" "$mdir"; do
    [ ! -e "$path" ] || found=1
  done
  if [ "$found" -eq 0 ]; then
    log "This server is not attached to a manager."
    return 0
  fi

  log "This removes the agent token and units, and the lists, blocks and exemptions"
  log "received from the manager. The local configuration is kept."
  confirm "Detach this server from the manager?" || { log "Cancelled."; return 1; }

  # Units first: a running exchange could write the files again.
  remove_units || { err "Warning: some agent units could not be stopped or removed."; rc=1; }
  remove_agent_dir || { err "Warning: $AGENT_DIR could not be removed completely."; rc=1; }
  remove_manager_files "$mdir" || { err "Warning: $mdir could not be removed completely."; rc=1; }

  log "Refreshing the blocklist without the manager entries (this can take a few minutes)..."
  # A refresh already running may have read the manager files: starting it only
  # waits for its end, so a second one is needed.
  if [ "$(systemctl is-active ipshield.service || true)" = activating ]; then
    systemctl start ipshield.service || true
  fi
  if ! systemctl start ipshield.service; then
    err "Warning: the refresh failed: manager entries stay active until the next successful one."
    err "See /var/log/update-ipshield.log, then run: systemctl start ipshield.service"
    rc=1
  fi
  log "Detached. Revoke this server in the console too."
  return "$rc"
}

main() {
  case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    join|sync|leave) ;;
    "") usage >&2; exit 1 ;;
    *)  err "Unknown command: $1"; usage >&2; exit 1 ;;
  esac
  [ "$(id -u)" -eq 0 ] || die "this script must be run as root."

  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  TMP_DIR="$(mktemp -d -p "$RUN_DIR" ipshield-agent.XXXXXX)"

  local command="$1"
  shift
  "cmd_$command" "$@"
}

# Tests source this file to replace functions.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
