#!/bin/bash
# ipshield v1.3.2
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
# Readings of the last successful exchange, to report only what is new.
STATE_FILE="/var/lib/ipshield/agent.state"
BOOT_ID_FILE="/proc/sys/kernel/random/boot_id"
# Chains that can hold the ipshield DROP rules (INPUT_direct: firewalld with its
# iptables backend).
DROP_CHAINS=(INPUT INPUT_direct DOCKER-USER ufw-before-input)
TOP_MAX=50
MAX_RESPONSE_BYTES=1048576
# The manager refuses reports over 256 KiB: the repeated lines stop before.
MAX_REPORT_LIST_BYTES=200000
# Seconds before trying again to apply a revision whose refresh did not succeed:
# each attempt downloads every list.
RETRY_DELAY=1800

# --- State ---
AGENT_URL=""
AGENT_CA=""
AGENT_TOKEN=""
TMP_DIR=""
JOINING=0
TIMER_DUE=0   # join: the timer is enabled but not started yet
REFRESHED=0   # sync: a refresh was run or attempted
SYNC_RC=0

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
  # Interrupted during the first exchange: the server is attached all the same.
  [ "$TIMER_DUE" -eq 0 ] || systemctl start ipshield-agent.timer || true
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

# True if only root can modify $1.
root_only() {
  local owner perms
  owner="$(stat -c '%u' -- "$1")" && perms="$(stat -c '%a' -- "$1")" || return 1
  [ "$owner" = 0 ] && (( (8#$perms & 022) == 0 ))
}

local_hostname() {
  local name
  name="$(uname -n)"
  name="${name//[^A-Za-z0-9._-]/_}"
  printf '%s\n' "${name:0:253}"
}

# One exchange at a time, and none while leaving. $1: seconds to wait.
take_lock() {
  exec 9> "$RUN_DIR/ipshield-agent.lock"
  flock -w "$1" 9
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
  # Not started here: join makes the first exchange itself, where it can be seen.
  systemctl enable ipshield-agent.timer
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

# --- Local configuration ---
# Read what the agent needs from the local conf into $TMP_DIR/local, one
# "key value" per line: manager_dir, status_file, set_name, local_url,
# local_whitelist.
# The conf is only sourced in a subshell, under the checks of update-ipshield.sh.
read_local_conf() {
  : > "$TMP_DIR/local"
  [ -f "$LOCAL_CONF" ] || return 0
  if ! root_only "$LOCAL_CONF"; then
    err "Warning: $LOCAL_CONF ignored (not owned by root, or group/world-writable)."
    return 0
  fi
  (
    URLS=()
    WHITELIST=()
    MANAGER_DIR=""
    STATUS_FILE=""
    SET_NAME=""
    # shellcheck source=/dev/null
    . "$LOCAL_CONF" >/dev/null 2>&1
    printf 'manager_dir %s\n' "${MANAGER_DIR//$'\n'/ }"
    printf 'status_file %s\n' "${STATUS_FILE//$'\n'/ }"
    printf 'set_name %s\n' "${SET_NAME//$'\n'/ }"
    # A value with a newline would forge other records.
    for value in "${URLS[@]}"; do
      [[ -z "$value" || "$value" =~ [[:space:][:cntrl:]] ]] || printf 'local_url %s\n' "$value"
    done
    for value in "${WHITELIST[@]}"; do
      [[ -z "$value" || "$value" =~ [[:space:][:cntrl:]] ]] || printf 'local_whitelist %s\n' "$value"
    done
  ) > "$TMP_DIR/local" || err "Warning: $LOCAL_CONF could not be read completely."
}

# local_path KEY DEFAULT: a path as update-ipshield.sh sees it.
local_path() {
  local value
  value="$(sed -n "s/^$1 //p" "$TMP_DIR/local")"
  if [[ "$value" != /* ]] || [[ "$value" =~ [[:space:]] ]]; then
    value="$2"
  fi
  printf '%s\n' "$value"
}
manager_dir() { local_path manager_dir /var/lib/ipshield/manager; }
status_file() { local_path status_file /var/lib/ipshield/status; }
set_name() {
  local value
  value="$(sed -n 's/^set_name //p' "$TMP_DIR/local")"
  [[ "$value" =~ ^[a-zA-Z0-9_-]{1,31}$ ]] || value=blacklist
  printf '%s\n' "$value"
}

# --- Files received from the manager ---
# Everything here is DATA received over the network: never sourced, evaluated
# or passed to a command.

# parse_rules FILE NOW OUT_DIR: write urls, block and exempt (one value per
# line, without the entries expired at NOW), revision (the number) and rejected
# (count of invalid lines). Fails if FILE is not one complete rules message.
parse_rules() {
  local name
  [ -f "$1" ] || return 1
  # A NUL would make the shell tools disagree on where a line ends.
  [ "$(tr -d '\000' < "$1" | wc -c)" -eq "$(stat -c %s -- "$1")" ] || return 1
  mkdir -p "$3" || return 1
  for name in urls block exempt; do
    : > "$3/$name" || return 1
  done
  awk -v now="$2" -v dir="$3" '
    function is_cidr(s,   part, octet, i) {
      if (s !~ /^[0-9.]+\/[0-9]+$/) return 0
      split(s, part, "/")
      if (length(part[2]) > 2 || part[2] + 0 > 32) return 0
      if (split(part[1], octet, ".") != 4) return 0
      for (i = 1; i <= 4; i++)
        if (octet[i] !~ /^[0-9]+$/ || length(octet[i]) > 3 || octet[i] + 0 > 255) return 0
      return 1
    }
    NR == 1 { if ($0 != "ipshield-rules 1") { bad = 1; exit } next }
    ended { bad = 1; exit }
    $0 == "end" { ended = 1; next }
    $1 == "revision" {
      if (revision != "" || $0 !~ /^revision [1-9][0-9]*$/ || length($2) > 18) { bad = 1; exit }
      revision = $2
      next
    }
    # Same characters as update-ipshield.sh: nothing that curl would expand.
    $1 == "url" {
      if (NF == 2 && $2 ~ /^https:\/\/[A-Za-z0-9._~:\/?#@!$&\047()*+,;=%-]+$/) print $2 > (dir "/urls")
      else rejected++
      next
    }
    $1 == "block" || $1 == "exempt" {
      if (NF != 3 || !is_cidr($2) || $3 !~ /^[0-9]+$/ || length($3) > 12) rejected++
      else if ($3 + 0 == 0 || $3 + 0 > now + 0) print $2 > (dir "/" $1)
      next
    }
    END {
      if (bad || !ended || revision == "") exit 1
      print revision > (dir "/revision")
      print rejected + 0 > (dir "/rejected")
    }
  ' "$1"
}

# Print the resolved MANAGER_DIR, created if needed. update-ipshield.sh ignores
# it if others can write there, so nothing is written in that case.
prepare_manager_dir() {
  local dir base
  dir="$(manager_dir)"
  mkdir -p "$dir" && base="$(readlink -f "$dir")" || return 1
  if ! root_only "$base"; then
    err "Error: $dir is not owned by root, or is group/world-writable: rules not written."
    return 1
  fi
  printf '%s\n' "$base"
}

# Keep FILE as the last rules received. The temporary name is one that leave
# removes (rev.*).
store_rules() {
  local base
  base="$(prepare_manager_dir)" || return 1
  cat < "$1" > "$base/rev.rules" && mv -fT "$base/rev.rules" "$base/rules"
}

# materialize_rules NOW: publish the stored rules, without the entries expired
# at NOW, by switching the "current" link. Nothing changes if the content is the
# same. The published revision carries a digest of the content, so that an
# expiry also makes it differ from the applied one.
materialize_rules() {
  local base new old path name digest rejected
  local parsed="$TMP_DIR/rules.parsed"
  local changed=0

  [ -e "$(manager_dir)/rules" ] || return 0
  base="$(prepare_manager_dir)" || return 1
  if ! parse_rules "$base/rules" "$1" "$parsed"; then
    err "Error: $base/rules is damaged: keeping the current entries until the next exchange."
    return 1
  fi
  digest="$(cd "$parsed" && sha256sum urls block exempt | sha256sum)" || return 1
  printf '%s.%s\n' "$(cat "$parsed/revision")" "${digest:0:8}" > "$parsed/revision.new" \
    && mv -fT "$parsed/revision.new" "$parsed/revision" || return 1

  for name in urls block exempt revision; do
    cmp -s "$parsed/$name" "$base/current/$name" || changed=1
  done
  [ "$changed" -eq 1 ] || return 0

  rejected="$(cat "$parsed/rejected")"
  [ "$rejected" -eq 0 ] || err "Warning: $rejected invalid line(s) ignored in the rules received."
  old="$(readlink -f "$base/current" || true)"
  new="$(mktemp -d "$base/rev.XXXXXX")" || return 1
  for name in urls block exempt revision; do
    cat "$parsed/$name" > "$new/$name" || return 1
  done
  ln -sfn "${new##*/}" "$base/rev.link" && mv -fT "$base/rev.link" "$base/current" || return 1
  log "Manager rules: revision $(cat "$new/revision")."
  # The previous directory stays: a refresh may be reading it.
  for path in "$base"/rev.*; do
    [ "$path" = "$new" ] || [ "$path" = "$old" ] || rm -rf -- "$path"
  done
}

# After a revocation: the exemptions go, the lists and blocks stay.
drop_exemptions() {
  local rules
  rules="$(manager_dir)/rules"
  [ -f "$rules" ] || return 0
  # Split into fields like parse_rules: an indented line is an exemption too.
  awk '$1 != "exempt"' "$rules" > "$TMP_DIR/rules.revoked" || return 1
  cmp -s "$TMP_DIR/rules.revoked" "$rules" || store_rules "$TMP_DIR/rules.revoked"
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
  hostname="$(local_hostname)"

  AGENT_URL="$url"
  AGENT_CA="$ca"
  AGENT_TOKEN=""
  printf 'ipshield-join 1\ncode %s\nhostname %s\nend\n' "$code" "$hostname" > "$TMP_DIR/join.request"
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
  TIMER_DUE=1
  first_exchange "$url" "$interval"
}

# The first exchange, made while the administrator is watching, and its outcome.
first_exchange() {
  local url="$1"
  local interval="$2"
  local problem entries

  log "Enrolled. First exchange with the manager..."
  load_identity
  take_lock 60 || die "another exchange is running."
  read_local_conf
  sync_once
  problem="$(apply_problem)"
  entries="$(status_value entries '^[0-9]{1,18}$' 0)"
  exec 9>&-
  TIMER_DUE=0
  systemctl start ipshield-agent.timer || {
    err "Error: ipshield-agent.timer did not start: run 'systemctl start ipshield-agent.timer'."
    SYNC_RC=1
  }

  if [ "$SYNC_RC" -ne 0 ]; then
    err "Attached to $url, but the first exchange did not complete (see above)."
    err "It is retried every $interval minute(s): no need to join again."
    return 1
  fi
  if [ -n "$problem" ]; then
    log "Attached to $url, with a warning: $problem"
  elif [ "$entries" -gt 0 ]; then
    log "Success: attached to $url, rules up to date, $entries addresses blocked."
  else
    log "Success: attached to $url, rules up to date."
  fi
  log "Exchange every $interval minute(s) (ipshield-agent.timer)."
}

# --- sync ---
load_identity() {
  local key value
  if [ ! -f "$AGENT_DIR/agent.conf" ] || [ ! -f "$AGENT_DIR/token" ]; then
    die "this server is not attached to a manager (see --help)."
  fi
  if ! root_only "$AGENT_DIR/agent.conf" || ! root_only "$AGENT_DIR/token"; then
    die "$AGENT_DIR: files not owned by root, or group/world-writable."
  fi
  while IFS=' ' read -r key value; do
    case "$key" in
      url) AGENT_URL="$value" ;;
      ca)  AGENT_CA="$value" ;;
    esac
  done < "$AGENT_DIR/agent.conf"
  valid_url "$AGENT_URL" || die "invalid manager URL in $AGENT_DIR/agent.conf."
  AGENT_TOKEN="$(cat "$AGENT_DIR/token")"
  [[ "$AGENT_TOKEN" =~ ^[A-Za-z0-9_-]{43,512}$ ]] || die "invalid token in $AGENT_DIR/token."
}

# status_value KEY REGEX DEFAULT: a field of the last refresh status.
status_value() {
  local file value=""
  file="$(status_file)"
  if [ -f "$file" ]; then
    value="$(awk -v key="$1" '$1 == key { print $2; exit }' "$file")" || value=""
  fi
  [[ "$value" =~ $2 ]] || value="$3"
  printf '%s\n' "$value"
}
applied_revision() { status_value applied_revision '^[1-9][0-9]{0,17}(\.[0-9a-f]{8})?$' 0; }

# Revision published for update-ipshield.sh; empty if none.
current_revision() {
  local file
  file="$(manager_dir)/current/revision"
  [ ! -f "$file" ] || head -n 1 "$file"
}

# When the refresh started for the current revision ended. 0: it did not run.
# Fails if none was started.
last_attempt() {
  local file value
  file="$(manager_dir)/current/attempted"
  [ -e "$file" ] || return 1
  value="$(head -n 1 "$file")"
  [[ "$value" =~ ^[1-9][0-9]{0,11}$ ]] || value=0
  printf '%s\n' "$value"
}

# Changes each time update-ipshield.sh replaces the status file.
status_identity() { stat -c '%i %.Y' "$(status_file)" 2>/dev/null || true; }

# discarded KEY TEXT: "; N TEXT" if the last applied revision has N > 0 lines
# counted under KEY by update-ipshield.sh.
discarded() {
  local count
  count="$(status_value "$1" '^[1-9][0-9]{0,17}$' 0)"
  [ "$count" -eq 0 ] || printf '; %s %s' "$count" "$2"
}

# Why the received rules are not fully applied, on one line; empty if they are.
apply_problem() {
  local dir revision rejected attempt
  local text=""
  dir="$(manager_dir)"
  revision="$(current_revision)"
  if attempt="$(last_attempt)" && [ "$revision" != "$(applied_revision)" ]; then
    if [ "$attempt" -eq 0 ]; then
      text="revision $revision not applied yet, its refresh did not run (another one in progress, or invalid configuration)"
    else
      text="revision $revision not applied, last refresh: $(status_value result '^(ok|fail)$' unknown)"
    fi
  elif [ -n "$revision" ] && [ "$revision" = "$(applied_revision)" ]; then
    text="$(
      discarded rejected_block "block(s) refused by this server (reserved range, or wider than BLOCKLIST_MIN_PREFIX)"
      discarded rejected_exempt "exemption(s) refused by this server (wider than MANAGER_EXEMPT_MIN_PREFIX)"
      discarded ignored_exempt "exemption(s) ignored by this server (MANAGER_EXEMPT=0)"
      discarded rejected_url "list URL(s) refused by this server"
      discarded ignored_url "list URL(s) ignored by this server (over its limit)"
    )"
    text="${text#; }"
  fi
  if [ "$(status_value no_firewall '^1$' 0)" = 1 ]; then
    text="no firewall detected on this server: nothing is blocked${text:+; $text}"
  fi
  if parse_rules "$dir/rules" 0 "$TMP_DIR/rules.check"; then
    rejected="$(cat "$TMP_DIR/rules.check/rejected")"
    [ "$rejected" -eq 0 ] || text+="${text:+; }$rejected invalid line(s) ignored in the rules received"
  fi
  printf '%s\n' "$text"
}

# --- Blocked traffic ---
# state_value KEY: a field of the readings of the last successful exchange.
state_value() {
  [ ! -f "$STATE_FILE" ] || sed -n "s/^$1 //p" "$STATE_FILE" | head -n 1
}

# Print the packets dropped by ipshield since the last successful exchange, and
# leave the new counters in $TMP_DIR/state.chains. The very first reading is only
# a baseline. A counter lower than before, or a reboot, means it restarted at 0.
count_drops() {
  local set boot chain listing previous current
  local first=0 rebooted=0 total=0
  set="$(set_name)"
  boot="$(cat "$BOOT_ID_FILE" 2>/dev/null || true)"
  [ -f "$STATE_FILE" ] || first=1
  [ "$first" -eq 1 ] || [ "$boot" = "$(state_value boot)" ] || rebooted=1
  printf 'boot %s\n' "$boot" > "$TMP_DIR/state.chains"
  for chain in "${DROP_CHAINS[@]}"; do
    previous=""
    [ "$rebooted" -eq 1 ] || previous="$(state_value "chain $chain")"
    [[ "$previous" =~ ^[0-9]{1,18}$ ]] || previous=""
    if ! listing="$(iptables -w 5 -nvxL "$chain" 2>/dev/null)"; then
      # Absent, or unreadable this time: keep the baseline.
      [ -z "$previous" ] || printf 'chain %s %s\n' "$chain" "$previous" >> "$TMP_DIR/state.chains"
      continue
    fi
    current="$(printf '%s\n' "$listing" | awk -v set="$set" '
      $3 == "DROP" && index($0 " ", " match-set " set " src ") { sum += $1 }
      END { printf "%.0f\n", sum }')"
    printf 'chain %s %s\n' "$chain" "$current" >> "$TMP_DIR/state.chains"
    [ "$first" -eq 0 ] || continue
    previous="${previous:-0}"
    if [ "$current" -ge "$previous" ]; then
      total=$((total + current - previous))
    else
      total=$((total + current))
    fi
  done
  printf '%s\n' "$total"
}

# count_blocked JOURNAL_OPTION: count the kernel "BLOCKED:" lines by source,
# destination port (0 if none) and protocol into $TMP_DIR/top.counts, and write
# the journal position to $TMP_DIR/journal.cursor. Fails if journalctl does.
count_blocked() {
  : > "$TMP_DIR/journal.cursor"
  journalctl -k -q --no-pager -o cat --show-cursor "$1" 2>/dev/null \
    | awk -v cursor_file="$TMP_DIR/journal.cursor" '
      /^-- cursor: / { print $3 > cursor_file; next }
      index($0, "BLOCKED: ") != 1 { next }
      {
        # An ICMP error quotes the packet it answers between brackets.
        sub(/\[.*/, "")
        src = ""; port = "0"; proto = ""
        for (i = 2; i <= NF; i++) {
          if ($i ~ /^SRC=/) src = substr($i, 5)
          else if ($i ~ /^PROTO=/) proto = substr($i, 7)
          else if ($i ~ /^DPT=/) port = substr($i, 5)
        }
        if (src !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) next
        if (proto !~ /^[A-Za-z0-9]+$/ || length(proto) > 10) next
        if (port !~ /^[0-9]+$/ || port + 0 > 65535) port = "0"
        count[src " " port " " proto]++
      }
      END { for (key in count) print count[key], key }' > "$TMP_DIR/top.counts"
}

# Print the "top" lines of the report for what was logged since the last
# successful exchange, and leave the journal position in $TMP_DIR/state.journal.
# The log is rate limited (LOG_LIMIT): this is a sample.
top_blocked() {
  local cursor since now
  local cursor_re='^[A-Za-z0-9=;_-]+$'
  now="$(date +%s)"
  cursor="$(state_value cursor)"
  [[ "$cursor" =~ $cursor_re ]] || cursor=""
  since="$(state_value since)"
  if [[ "$since" =~ ^[0-9]{1,18}$ ]]; then since="@$since"; else since=-5min; fi

  if [ -z "$cursor" ] || ! count_blocked "--after-cursor=$cursor"; then
    if ! count_blocked "--since=$since"; then
      err "Warning: the kernel journal cannot be read: no detail on blocked traffic."
      [ ! -f "$STATE_FILE" ] || sed -n '/^cursor /p; /^since /p' "$STATE_FILE" > "$TMP_DIR/state.journal"
      return 0
    fi
    cursor=""
  fi
  # No new line: journalctl may print no cursor.
  [ ! -s "$TMP_DIR/journal.cursor" ] || cursor="$(head -n 1 "$TMP_DIR/journal.cursor")"
  {
    [ -z "$cursor" ] || printf 'cursor %s\n' "$cursor"
    printf 'since %s\n' "$now"
  } > "$TMP_DIR/state.journal"
  sort -k1,1nr -k2,2 -k3,3n -k4,4 "$TMP_DIR/top.counts" \
    | awk -v max="$TOP_MAX" 'NR <= max { print "top", $2, $3, $4, $1 }'
}

# Once the manager has the report: the next one starts from here.
save_traffic_state() {
  mkdir -p "${STATE_FILE%/*}" || return 1
  cat "$TMP_DIR/state.chains" "$TMP_DIR/state.journal" | write_file "$STATE_FILE" 600
}

# build_report OUT: the report message of the protocol.
build_report() {
  local file problem drops
  file="$(status_file)"
  problem="$(apply_problem)"
  drops="$(count_drops)"
  : > "$TMP_DIR/state.journal"
  top_blocked > "$TMP_DIR/top"
  {
    echo "ipshield-report 1"
    echo "version $(sed -n 's/^# ipshield v//p' "${BASH_SOURCE[0]}" | head -n 1)"
    echo "hostname $(local_hostname)"
    echo "refresh_time $(status_value time '^[0-9]{1,18}$' 0)"
    echo "refresh_result $(status_value result '^(ok|fail)$' unknown)"
    echo "entries $(status_value entries '^[0-9]{1,18}$' 0)"
    echo "applied_revision $(applied_revision)"
    [ -z "$problem" ] || echo "apply_error $problem"
    {
      grep -a '^local_' "$TMP_DIR/local" || true
      [ ! -f "$file" ] || grep -aE '^source_(failed|degraded) ' "$file" || true
    } | awk -v max="$MAX_REPORT_LIST_BYTES" '{ size += length($0) + 1 } size <= max'
    echo "drops $drops"
    cat "$TMP_DIR/top"
    echo "end"
  } > "$1"
}

# Start a refresh if the published revision is not the applied one.
refresh_if_needed() {
  local now="$1"
  local revision marker last before
  revision="$(current_revision)"
  [ -n "$revision" ] && [ "$revision" != "$(applied_revision)" ] || return 0

  marker="$(manager_dir)/current/attempted"
  last="$(last_attempt)" || last=0
  if [ "$last" -le "$now" ] && [ "$((now - last))" -lt "$RETRY_DELAY" ]; then
    err "Warning: revision $revision still not applied; next attempt $((RETRY_DELAY / 60)) minutes after the last one."
    return 1
  fi

  # Starting a refresh already running only waits for its end, and it may have
  # read the previous files.
  if [ "$(systemctl is-active ipshield.service || true)" = activating ]; then
    systemctl start ipshield.service || true
    [ "$revision" != "$(applied_revision)" ] || return 0
  fi
  echo 0 > "$marker"
  REFRESHED=1
  before="$(status_identity)"
  log "Applying revision $revision (this can take a few minutes)..."
  if ! systemctl start ipshield.service; then
    # Refused at once if a manual run or ipshield-apply.service holds the
    # ipshield lock: nothing was downloaded, so no delay. Such a run leaves the
    # status alone; "ok" or "no_firewall" would come from the run holding the
    # lock, which ran to its end: a failed refresh writes neither.
    if [ "$before" = "$(status_identity)" ] || [ "$(status_value result '^(ok|fail)$' unknown)" = ok ] \
       || [ "$(status_value no_firewall '^1$' 0)" = 1 ]; then
      err "Error: the refresh did not run; revision $revision will be tried again at the next exchange. See /var/log/update-ipshield.log."
      return 1
    fi
  fi
  date +%s > "$marker"
  if [ "$revision" != "$(applied_revision)" ]; then
    err "Error: revision $revision was not applied. See /var/log/update-ipshield.log."
    return 1
  fi
  rm -f "$marker"
  log "Revision $revision applied."
}

# One exchange: send the report, keep the rules received. Sets SYNC_RC to 1 on
# failure; not a return status, which would turn errexit off in here.
exchange() {
  local now="$1"
  local status
  local response="$TMP_DIR/sync.response"
  local rc=0

  build_report "$TMP_DIR/sync.request"
  status="$(http_post /api/agent/v1/sync "$TMP_DIR/sync.request" "$response")"
  case "$status" in
    200)
      if ! parse_rules "$response" "$now" "$TMP_DIR/rules.check"; then
        err "Error: invalid or truncated response from $AGENT_URL: keeping the previous rules."
        rc=1
      else
        store_rules "$response" || rc=1
        save_traffic_state || { err "Warning: $STATE_FILE not written: the next report will count this traffic again."; rc=1; }
      fi ;;
    410)
      err "Error: this server was revoked: exemptions are removed, lists and blocks are kept. Run '$0 leave' to detach it."
      drop_exemptions || err "Error: the exemptions could not be removed."
      rc=1 ;;
    401) err "Error: token refused by $AGENT_URL: keeping the previous rules."; rc=1 ;;
    000) err "Error: no valid response from $AGENT_URL: keeping the previous rules."; rc=1 ;;
    *)   err "Error: unexpected response from $AGENT_URL (HTTP $status): keeping the previous rules."; rc=1 ;;
  esac

  # Also without a valid response: entries expire on time.
  materialize_rules "$now" || rc=1
  [ "$rc" -eq 0 ] || SYNC_RC=1
}

# An exchange and the refresh it calls for. If one ran, a second exchange tells
# the manager its outcome now rather than at the next one.
sync_once() {
  local now rc
  now="$(date +%s)"
  SYNC_RC=0
  REFRESHED=0
  exchange "$now"
  refresh_if_needed "$now" || SYNC_RC=1
  if [ "$REFRESHED" -eq 1 ]; then
    rc=$SYNC_RC
    exchange "$(date +%s)"
    [ "$SYNC_RC" -eq "$rc" ] || err "Warning: the outcome was not reported; it goes with the next exchange."
    # The outcome of the command is that of the first exchange and the refresh.
    SYNC_RC=$rc
  fi
}

cmd_sync() {
  [ $# -eq 0 ] || die "sync takes no argument."
  load_identity
  take_lock 0 || die "another exchange is running."
  read_local_conf
  sync_once
  return "$SYNC_RC"
}

# --- leave ---
cmd_leave() {
  local mdir path
  local found=0
  local rc=0

  [ $# -eq 0 ] || die "leave takes no argument."
  read_local_conf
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
  take_lock 600 || { err "Warning: an exchange started by hand is still running."; rc=1; }
  remove_agent_dir || { err "Warning: $AGENT_DIR could not be removed completely."; rc=1; }
  remove_manager_files "$mdir" || { err "Warning: $mdir could not be removed completely."; rc=1; }
  rm -f -- "$STATE_FILE" || rc=1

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
