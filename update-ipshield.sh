#!/bin/bash
# ipshield v1.3.2
set -euo pipefail
umask 077
export LC_ALL=C

# Cron on Debian/Ubuntu typically runs with PATH=/usr/bin:/bin, which omits
# /sbin and /usr/sbin where ipset, iptables, ip6tables, nft and ip live.
# Prepend the standard system paths so the script behaves the same under
# cron, systemd and interactive shells. Non-existent directories are
# harmlessly ignored by PATH lookup.
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin${PATH:+:$PATH}"

# --- Usage / help ---
usage() {
  cat <<'EOF'
Usage: update-ipshield.sh [OPTIONS]

Update a blocking ipset from public lists, then detect the active
firewall and apply the blocking rules.

Options:
  -n, --dry-run       Simulation mode (no ipset/firewall change)
  -v, --verbose       Verbose output (per-source stats, diff details)
      --apply-only    Skip download/parse/swap; attach firewall rules to
                      the existing ipset. Falls back to a full update if
                      the ipset is missing or empty. Intended for the
                      boot-time ipshield-apply.service unit so the
                      protection becomes active in <2s after Docker is up.
  -c, --config FILE   Configuration file path
  -h, --help          Show this help

Resolution order: defaults -> config -> CLI.
EOF
  exit 0
}

# --- Root check ---
if [ "$(id -u)" -ne 0 ]; then
  echo "Error: this script must be run as root." >&2
  exit 1
fi

# --- CLI parsing ---
CLI_DRY_RUN=""
CLI_VERBOSE=""
CLI_APPLY_ONLY=""
CONF_FILE="/etc/ipshield.conf"

while [ $# -gt 0 ]; do
  case "$1" in
    -n|--dry-run)   CLI_DRY_RUN=1; shift ;;
    -v|--verbose)   CLI_VERBOSE=1; shift ;;
    --apply-only)   CLI_APPLY_ONLY=1; shift ;;
    -c|--config)
      [ $# -ge 2 ] || { echo "Error: --config requires an argument." >&2; exit 1; }
      CONF_FILE="$2"; shift 2 ;;
    -h|--help)      usage ;;
    *)              echo "Unknown option: $1" >&2; usage ;;
  esac
done

# --- Variable initialisation (values come from the conf file) ---
URLS=()
WHITELIST=()
DRY_RUN=0
VERBOSE=0
WAN_INTERFACE=""

# --- Source config file (REQUIRED) ---
# The conf file is the single source of truth. setup-ipshield.sh copies it
# from ipshield.conf.example when missing.
if [ ! -f "$CONF_FILE" ]; then
  echo "Error: configuration file $CONF_FILE not found." >&2
  echo "Run ./setup-ipshield.sh to install it, or manually copy" >&2
  echo "ipshield.conf.example to $CONF_FILE." >&2
  exit 1
fi
conf_owner="$(stat -c '%u' "$CONF_FILE")"
conf_perms="$(stat -c '%a' "$CONF_FILE")"
if [ "$conf_owner" != "0" ]; then
  echo "Error: $CONF_FILE is not owned by root (uid=$conf_owner). Security risk." >&2
  exit 1
fi
if (( (8#$conf_perms & 022) != 0 )); then
  echo "Error: $CONF_FILE is group/world-writable (perms=$conf_perms). Security risk." >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$CONF_FILE"

# --- Apply CLI overrides (precedence over config) ---
[ -n "$CLI_DRY_RUN" ] && DRY_RUN=1
[ -n "$CLI_VERBOSE" ] && VERBOSE=1
APPLY_ONLY=0
[ -n "$CLI_APPLY_ONLY" ] && APPLY_ONLY=1

# --- Validate required variables (defined in the conf file) ---
if [ "${#URLS[@]}" -eq 0 ]; then
  echo "Error: URLS is empty or undefined in $CONF_FILE." >&2
  echo "The file must define a URLS=(...) array with at least one source." >&2
  exit 1
fi
for var in SET_NAME MIN_ENTRIES BASE_HASHSIZE BASE_MAXELEM WHITELIST_MIN_PREFIX; do
  if [ -z "${!var:-}" ]; then
    echo "Error: required variable '$var' missing or empty in $CONF_FILE." >&2
    exit 1
  fi
done
for var in MIN_ENTRIES BASE_HASHSIZE BASE_MAXELEM; do
  if ! [[ "${!var}" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: $var invalid ('${!var}'). Positive integer expected." >&2
    exit 1
  fi
done

# --- SET_NAME validation ---
if [[ ! "$SET_NAME" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  echo "Error: SET_NAME invalid ('$SET_NAME'). Only [a-zA-Z0-9_-] allowed." >&2
  exit 1
fi
if [ "${#SET_NAME}" -gt 31 ]; then
  echo "Error: SET_NAME too long (${#SET_NAME} > 31)." >&2
  exit 1
fi

# --- Whitelist set name (derived from SET_NAME if undefined) ---
: "${WHITELIST_SET_NAME:=${SET_NAME}-allow}"
if [[ ! "$WHITELIST_SET_NAME" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  echo "Error: WHITELIST_SET_NAME invalid ('$WHITELIST_SET_NAME'). Only [a-zA-Z0-9_-] allowed." >&2
  exit 1
fi
if [ "${#WHITELIST_SET_NAME}" -gt 31 ]; then
  echo "Error: WHITELIST_SET_NAME too long (${#WHITELIST_SET_NAME} > 31)." >&2
  exit 1
fi
if [ "$WHITELIST_SET_NAME" = "$SET_NAME" ]; then
  echo "Error: WHITELIST_SET_NAME must differ from SET_NAME." >&2
  exit 1
fi

# --- WHITELIST_MIN_PREFIX validation ---
if ! [[ "$WHITELIST_MIN_PREFIX" =~ ^[0-9]+$ ]] || [ "$WHITELIST_MIN_PREFIX" -lt 0 ] || [ "$WHITELIST_MIN_PREFIX" -gt 32 ]; then
  echo "Error: WHITELIST_MIN_PREFIX invalid ('$WHITELIST_MIN_PREFIX'). Integer 0-32 expected." >&2
  exit 1
fi

# --- BLOCKLIST_MIN_PREFIX validation (safeguard against overly broad source entries) ---
# Rejects external blocklist entries with a prefix shorter than the threshold.
# Default 8 prevents a corrupted/malicious source from injecting 0.0.0.0/0
# (which ipset would normalise to "match any IP" -> total server lockout).
: "${BLOCKLIST_MIN_PREFIX:=8}"
if ! [[ "$BLOCKLIST_MIN_PREFIX" =~ ^[0-9]+$ ]] || [ "$BLOCKLIST_MIN_PREFIX" -lt 0 ] || [ "$BLOCKLIST_MIN_PREFIX" -gt 32 ]; then
  echo "Error: BLOCKLIST_MIN_PREFIX invalid ('$BLOCKLIST_MIN_PREFIX'). Integer 0-32 expected." >&2
  exit 1
fi

# --- LOOKUP_CACHE_TTL validation ---
# The variable is consumed by lookup-ip.sh, but this script sources the same
# config file. Validate it here too so typos in /etc/ipshield.conf are
# caught during the regular scheduled run.
: "${LOOKUP_CACHE_TTL:=21600}"
if ! [[ "$LOOKUP_CACHE_TTL" =~ ^[0-9]+$ ]]; then
  echo "Error: LOOKUP_CACHE_TTL invalid ('$LOOKUP_CACHE_TTL'). Integer seconds expected." >&2
  exit 1
fi

# --- LOG_LIMIT / LOG_BURST validation ---
# Empty LOG_LIMIT = log everything (no rate-limit)
: "${LOG_LIMIT=60/min}"
: "${LOG_BURST=100}"
if [ -n "$LOG_LIMIT" ]; then
  if ! [[ "$LOG_LIMIT" =~ ^[0-9]+/(sec|second|min|minute|hour|day)$ ]]; then
    echo "Error: LOG_LIMIT invalid ('$LOG_LIMIT'). Expected format: N/(sec|min|hour|day) or empty." >&2
    exit 1
  fi
  if ! [[ "$LOG_BURST" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: LOG_BURST invalid ('$LOG_BURST'). Positive integer expected." >&2
    exit 1
  fi
fi

# --- Auto-detect WAN interface if not defined ---
# Used to scope the DOCKER-USER rule to inbound traffic only.
if [ -z "$WAN_INTERFACE" ]; then
  WAN_INTERFACE="$(ip -4 route get 8.8.8.8 2>/dev/null | awk '/dev/{for(i=1;i<=NF;i++)if($i=="dev"){print $(i+1);exit}}' || true)"
fi
if [ -n "$WAN_INTERFACE" ] && [[ ! "$WAN_INTERFACE" =~ ^[a-zA-Z0-9._-]+$ ]]; then
  echo "Error: WAN_INTERFACE invalid ('$WAN_INTERFACE')." >&2
  exit 1
fi
if [ "$WAN_INTERFACE" = "lo" ]; then
  echo "Warning: WAN_INTERFACE=lo detected; Docker inbound filtering would be ineffective." >&2
  echo "  Set WAN_INTERFACE explicitly in $CONF_FILE, or leave it empty to filter Docker ingress on all interfaces." >&2
  WAN_INTERFACE=""
fi

# --- ipset persistence validation ---
: "${PERSIST_IPSET:=1}"
: "${IPSET_SAVE_FILE:=/var/lib/ipshield/ipset.save}"
if ! [[ "$PERSIST_IPSET" =~ ^[01]$ ]]; then
  echo "Error: PERSIST_IPSET invalid ('$PERSIST_IPSET'). Expected 0 or 1." >&2
  exit 1
fi
if [ "$PERSIST_IPSET" -eq 1 ]; then
  if [[ "$IPSET_SAVE_FILE" != /* ]] || [[ "$IPSET_SAVE_FILE" =~ [[:space:]] ]]; then
    echo "Error: IPSET_SAVE_FILE invalid ('$IPSET_SAVE_FILE'). Absolute path without whitespace expected." >&2
    exit 1
  fi
fi

# --- Per-source resilience validation ---
# SOURCE_CACHE_DIR: where last-known-good per-source normalised data is kept.
# SOURCE_MIN_RATIO: fraction of the previous good count below which the new
#   download is suspected to be degraded; the cached copy is used instead. 0
#   disables the degradation check (cache only kicks in on download failure).
# SOURCE_CACHE_MAX_AGE: when the cache is older than this (days), the new
#   data is trusted even if degraded -- prevents permanent stickiness when a
#   source legitimately shrinks.
: "${SOURCE_CACHE_DIR:=/var/lib/ipshield/sources}"
: "${SOURCE_MIN_RATIO:=0.5}"
: "${SOURCE_CACHE_MAX_AGE:=14}"
if [[ "$SOURCE_CACHE_DIR" != /* ]] || [[ "$SOURCE_CACHE_DIR" =~ [[:space:]] ]]; then
  echo "Error: SOURCE_CACHE_DIR invalid ('$SOURCE_CACHE_DIR'). Absolute path without whitespace expected." >&2
  exit 1
fi
if ! [[ "$SOURCE_MIN_RATIO" =~ ^(0(\.[0-9]+)?|1(\.0+)?)$ ]]; then
  echo "Error: SOURCE_MIN_RATIO invalid ('$SOURCE_MIN_RATIO'). Decimal in [0, 1] expected." >&2
  exit 1
fi
if ! [[ "$SOURCE_CACHE_MAX_AGE" =~ ^[0-9]+$ ]]; then
  echo "Error: SOURCE_CACHE_MAX_AGE invalid ('$SOURCE_CACHE_MAX_AGE'). Non-negative integer (days) expected." >&2
  exit 1
fi

# --- Status file (outcome of the last refresh, read by the manager agent) ---
: "${STATUS_FILE:=/var/lib/ipshield/status}"
if [[ "$STATUS_FILE" != /* ]] || [[ "$STATUS_FILE" =~ [[:space:]] ]]; then
  echo "Error: STATUS_FILE invalid ('$STATUS_FILE'). Absolute path without whitespace expected." >&2
  exit 1
fi

# --- Manager files (optional, written by the ipshield manager agent) ---
: "${MANAGER_DIR:=/var/lib/ipshield/manager}"
if [[ "$MANAGER_DIR" != /* ]] || [[ "$MANAGER_DIR" =~ [[:space:]] ]]; then
  echo "Error: MANAGER_DIR invalid ('$MANAGER_DIR'). Absolute path without whitespace expected." >&2
  exit 1
fi
# MANAGER_EXEMPT: 0 ignores the exemptions sent by the manager.
# MANAGER_EXEMPT_MIN_PREFIX: rejects any exemption wider than this prefix.
: "${MANAGER_EXEMPT:=1}"
: "${MANAGER_EXEMPT_MIN_PREFIX:=24}"
if ! [[ "$MANAGER_EXEMPT" =~ ^[01]$ ]]; then
  echo "Error: MANAGER_EXEMPT invalid ('$MANAGER_EXEMPT'). Expected 0 or 1." >&2
  exit 1
fi
if ! [[ "$MANAGER_EXEMPT_MIN_PREFIX" =~ ^(0|[1-9][0-9]?)$ ]] || [ "$MANAGER_EXEMPT_MIN_PREFIX" -gt 32 ]; then
  echo "Error: MANAGER_EXEMPT_MIN_PREFIX invalid ('$MANAGER_EXEMPT_MIN_PREFIX'). Integer 0-32 expected." >&2
  exit 1
fi
# Upper bound on manager URLs: each one is a parallel download written to /run,
# so an unbounded list would let a compromised manager exhaust the host.
MANAGER_MAX_URLS=50
MANAGER_REVISION=0

# --- Derived variables ---
IPSET_TYPE="hash:net"
IPSET_FAMILY="inet"
# The lock lives in a root-only runtime dir (0700), NOT /run/lock: that dir is
# world-writable + sticky (mode 1777), so any local user could pre-create
# /run/lock/$SET_NAME.lock owned by themselves and — with fs.protected_regular=2
# (the modern default) — make root's "exec 9>" below fail with EACCES, silently
# aborting every scheduled refresh (and uninstall, which shares this lock).
LOCK_DIR="/run/ipshield"
LOCK_FILE="${LOCK_DIR}/${SET_NAME}.lock"
TMP_DIR="$(mktemp -d -p /run "${SET_NAME}.XXXXXX")"
UNIQ_FILE="${TMP_DIR}/uniq"
TMP_FILE="${TMP_DIR}/restore"
TEMP_SET="${SET_NAME}-tmp-$$"
WL_TEMP_SET="${WHITELIST_SET_NAME}-tmp-$$"
WL_FILE="${TMP_DIR}/whitelist"
WL_TMP_FILE="${TMP_DIR}/wl_restore"
CURL_OPTS=( -fsSL --compressed --connect-timeout 10 --max-time 30 --max-filesize 10485760 --retry 3 --retry-delay 2 --retry-all-errors )
# Hard cap on the bytes actually written per source. curl's --max-filesize only
# bounds the on-the-wire (compressed) transfer; with --compressed a source can
# decompress a tiny gzip into an arbitrarily large file and exhaust /run
# (tmpfs). head -c enforces the limit on the decompressed output written to
# disk. 64 MiB accommodates large legitimate sources (e.g. AbuseIPDB's
# s100-365d list is ~40 MiB / ~800K entries decompressed) while still bounding
# a bomb: --max-filesize already caps the compressed transfer at 10 MiB, and a
# source exceeding this decompressed cap is truncated, treated as a failed
# download, and falls back to its last-known-good cache.
MAX_DL_BYTES=67108864
MANAGER_BLOCK_FILE="${TMP_DIR}/manager.block"
MANAGER_EXEMPT_FILE="${TMP_DIR}/manager.exempt"
# Validated exemptions in canonical form, each one a "nomatch" set entry.
NOMATCH_FILE="${TMP_DIR}/nomatch"
MANAGER_REJECTED_FILE="${TMP_DIR}/manager.rejected"

if [ "${#TEMP_SET}" -gt 31 ]; then
  echo "Error: temporary set name too long (${#TEMP_SET} > 31)" >&2
  exit 1
fi
if [ "${#WL_TEMP_SET}" -gt 31 ]; then
  echo "Error: temporary whitelist set name too long (${#WL_TEMP_SET} > 31)" >&2
  exit 1
fi

# --- Functions ---
log() { echo "$*"; logger -t "update-ipshield" "$*" 2>/dev/null || true; }
err() { echo "$*" >&2; logger -t "update-ipshield" -p user.err "$*" 2>/dev/null || true; }
fmt_num() { printf "%d" "$1" | sed ':a;s/\([0-9]\)\([0-9]\{3\}\)\($\| \)/\1 \2\3/;ta'; }

# Status file state. STATUS_ARMED is only set once this run owns the lock, so
# that a refused run or a dry-run never overwrites the status. RUN_OK is only
# set on the last line: any other way out is a failure.
STATUS_ARMED=0
RUN_OK=0
NO_FIREWALL=0
STATUS_ENTRIES=""
SOURCE_FAILED=()
SOURCE_DEGRADED=()
# Manager lines this run left out, by status key: refused by validation
# (rejected_*), or dropped by a setting or a limit (ignored_*).
MANAGER_DISCARD_KEYS=(rejected_url ignored_url rejected_block rejected_exempt ignored_exempt)
declare -A MANAGER_DISCARDED=()

# Print field $1 of the previous status if it matches $2, else 0.
_status_previous() {
  local value=""
  if [ -f "$STATUS_FILE" ] && [ ! -L "$STATUS_FILE" ]; then
    value="$(awk -v key="$1" '$1==key{print $2; exit}' "$STATUS_FILE" 2>/dev/null)" || value=""
  fi
  [[ "$value" =~ $2 ]] || value=0
  printf '%s' "$value"
}

# Atomically replace the status file. $1: ok or fail.
# "no_firewall 1": the set was updated but no firewall uses it. Nothing is
# blocked, so the result is "fail" whatever $1 says.
# "entries", "applied_revision" and the discarded counts (absent if 0) describe
# what is in the set: a failed run carries over the previous values of those it
# did not change.
_write_status() {
  local entries="$STATUS_ENTRIES" revision="$MANAGER_REVISION"
  local content dir tmp url key count
  [ -n "$entries" ] || entries="$(_status_previous entries '^[1-9][0-9]{0,17}$')"
  [ "$1" = ok ] || revision="$(_status_previous applied_revision '^[1-9][0-9]{0,17}(\.[0-9a-f]{8})?$')"
  local result="$1"
  [ "$NO_FIREWALL" -eq 0 ] || result=fail
  content="time $(date +%s)
result $result
entries $entries
applied_revision $revision"
  for key in "${MANAGER_DISCARD_KEYS[@]}"; do
    count="${MANAGER_DISCARDED[$key]:-0}"
    [ "$1" = ok ] || count="$(_status_previous "$key" '^[1-9][0-9]{0,17}$')"
    [ "$count" -eq 0 ] || content+=$'\n'"$key $count"
  done
  [ "$NO_FIREWALL" -eq 0 ] || content+=$'\n'"no_firewall 1"
  for url in "${SOURCE_FAILED[@]}"; do
    [[ "$url" =~ [[:space:][:cntrl:]] ]] || content+=$'\n'"source_failed $url"
  done
  for url in "${SOURCE_DEGRADED[@]}"; do
    [[ "$url" =~ [[:space:][:cntrl:]] ]] || content+=$'\n'"source_degraded $url"
  done
  dir="${STATUS_FILE%/*}"
  mkdir -p "${dir:-/}" && tmp="$(mktemp -p "${dir:-/}" .status.XXXXXX)" || return 1
  if ! { printf '%s\n' "$content" > "$tmp" && chmod 600 "$tmp" && mv -fT "$tmp" "$STATUS_FILE"; }; then
    rm -f "$tmp"
    return 1
  fi
}

cleanup() {
  if [ "$STATUS_ARMED" -eq 1 ]; then
    local result=fail
    [ "$RUN_OK" -eq 0 ] || result=ok
    _write_status "$result" || err "Warning: cannot write status file $STATUS_FILE."
  fi
  rm -rf -- "$TMP_DIR" 2>/dev/null || true
  ipset destroy "$TEMP_SET" 2>/dev/null || true
  ipset destroy "$WL_TEMP_SET" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

need_cmd() { command -v "$1" >/dev/null 2>&1 || { err "Error: missing command: $1"; exit 1; }; }

# --- Manager files ---
# These files are DATA received over the network: they are only ever read line
# by line and validated, never sourced, evaluated or passed to a command.

# True if $1 is a directory only root can modify.
_is_root_only_dir() {
  local owner perms
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  owner="$(stat -c '%u' "$1")" && perms="$(stat -c '%a' "$1")" || return 1
  [ "$owner" = "0" ] && (( (8#$perms & 022) == 0 ))
}

# Summarise the lines of $MANAGER_REJECTED_FILE: one log entry per line would
# let a hostile file flood the journal. %q neutralises control characters.
# $1: url, block or exempt.
_report_manager_rejects() {
  local what="$1"
  local total line
  [ -s "$MANAGER_REJECTED_FILE" ] || return 0
  total="$(wc -l < "$MANAGER_REJECTED_FILE")"
  MANAGER_DISCARDED["rejected_$what"]="$total"
  err "Warning: manager: $(fmt_num "$total") $what line(s) rejected:"
  while IFS= read -r line; do
    err "Warning: manager:   $(printf '%q' "${line:0:200}")"
  done < <(head -n 5 "$MANAGER_REJECTED_FILE")
  [ "$total" -le 5 ] || err "Warning: manager:   ... and $(fmt_num "$((total - 5))") more."
}

# Snapshot a manager file of IPs/CIDRs ($1 -> $2) without its blank lines. Bare
# IPs become /32 here so rejected lines can be found by comparing with the
# parser output.
_snapshot_manager_cidrs() {
  sed -E -e '/^[[:space:]]*$/d' -e 's#^[0-9.]+$#&/32#' "$1" > "$2"
}

# Keep the lines of $1 that pass AWK_PROG (run with the -v assignment $3) and
# have a prefix >= $4, write them to $2 and report the others as "$5" lines.
_validate_manager_cidrs() {
  { grep -aE '^[0-9.]+/[0-9]+$' "$1" || true; } \
    | awk -v "$3" "$AWK_PROG" \
    | awk -F/ -v min="$4" '$2 + 0 >= min + 0' > "$2"
  grep -avxF -f "$2" "$1" > "$MANAGER_REJECTED_FILE" || true
  _report_manager_rejects "$5"
}

# Append the manager URLs to URLS and snapshot its block entries and exemptions.
# MANAGER_DIR/current is resolved once: the agent publishes a new revision by
# switching that link, so every file read here belongs to the same revision.
load_manager_files() {
  local base dir url next
  local url_count=0
  local over_limit=0
  local -a keys=()
  local -A seen=()

  [ -e "$MANAGER_DIR/current" ] || [ -L "$MANAGER_DIR/current" ] || return 0
  base="$(readlink -f "$MANAGER_DIR" || true)"
  dir="$(readlink -f "$MANAGER_DIR/current" || true)"
  # A direct child of MANAGER_DIR, so that these two checks cover the path.
  if [ -z "$dir" ] || [ "${dir%/*}" != "$base" ] \
     || ! _is_root_only_dir "$base" || ! _is_root_only_dir "$dir"; then
    err "Warning: manager files in $MANAGER_DIR ignored (missing, outside this directory, not owned by root, or group/world-writable)."
    return 0
  fi

  if [ -f "$dir/revision" ]; then
    IFS= read -r MANAGER_REVISION < "$dir/revision" || true
  fi
  if ! [[ "$MANAGER_REVISION" =~ ^[1-9][0-9]{0,17}(\.[0-9a-f]{8})?$ ]]; then
    err "Warning: manager: missing or invalid revision; reported as 0."
    MANAGER_REVISION=0
  fi

  if [ -f "$dir/urls" ]; then
    for url in "${URLS[@]}"; do
      [ -z "$url" ] || seen["$url"]=1
    done
    : > "$MANAGER_REJECTED_FILE"
    while IFS= read -r url || [ -n "$url" ]; do
      [[ "$url" =~ [^[:space:]] ]] || continue
      # URL characters only: no whitespace, and none of the {} [] that curl
      # would expand into many requests.
      if ! [[ "$url" =~ ^https://[A-Za-z0-9._~:/?#@!\$\&\'\(\)*+,\;=%-]+$ ]]; then
        printf '%s\n' "$url" >> "$MANAGER_REJECTED_FILE"
        continue
      fi
      [ -z "${seen["$url"]:-}" ] || continue
      if [ "$url_count" -ge "$MANAGER_MAX_URLS" ]; then
        seen["$url"]=1
        over_limit=$((over_limit + 1))
        continue
      fi
      seen["$url"]=1
      # URLS may be sparse: append after its last key.
      keys=("${!URLS[@]}")
      next=$(( keys[${#keys[@]} - 1] + 1 ))
      URLS[next]="$url"
      MANAGER_URL_KEYS[next]=1
      url_count=$((url_count + 1))
    done < "$dir/urls"
    _report_manager_rejects "url"
    if [ "$over_limit" -gt 0 ]; then
      MANAGER_DISCARDED[ignored_url]="$over_limit"
      err "Warning: manager: more than $MANAGER_MAX_URLS URLs received; the other $(fmt_num "$over_limit") are ignored."
    fi
  fi

  [ ! -f "$dir/block" ] || _snapshot_manager_cidrs "$dir/block" "$MANAGER_BLOCK_FILE"
  [ ! -f "$dir/exempt" ] || _snapshot_manager_cidrs "$dir/exempt" "$MANAGER_EXEMPT_FILE"
  log "Manager files: revision $MANAGER_REVISION, $url_count additional URL(s)."
}

# --- Active firewall detection ---
iptables_input_rules_present() {
  command -v iptables >/dev/null 2>&1 || return 1
  iptables -S INPUT 2>/dev/null | awk '$1 == "-A" { found=1 } END { exit(found ? 0 : 1) }'
}

nft_input_hook_present() {
  command -v nft >/dev/null 2>&1 || return 1
  nft list ruleset 2>/dev/null | awk '
    /hook input/ { in_input=1; next }
    in_input && /^[[:space:]]*}/ { in_input=0; next }
    in_input {
      line=$0
      sub(/^[[:space:]]+/, "", line)
      if (line != "" && line !~ /^#/) found=1
    }
    END { exit(found ? 0 : 1) }
  '
}

detect_firewall() {
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    echo "firewalld"
    return
  fi

  # Anchor the match so "Status: inactive" is not treated as "active".
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qE "^Status: active$"; then
    echo "ufw"
    return
  fi

  if command -v iptables >/dev/null 2>&1 && iptables -V 2>/dev/null | grep -q "(legacy)"; then
    echo "iptables"
    return
  fi

  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nftables 2>/dev/null; then
    echo "nftables"
    return
  fi
  if nft_input_hook_present; then
    echo "nftables"
    return
  fi

  if iptables_input_rules_present; then
    # Skip leftover ufw chains if ufw is installed but inactive
    if ! command -v ufw >/dev/null 2>&1 || ! iptables -L -n 2>/dev/null | grep -q "^Chain ufw-"; then
      echo "iptables"
      return
    fi
    # ufw service inactive but legacy ufw-* chains still present alongside
    # direct iptables rules. Refuse to apply iptables rules silently: the
    # operator should disable ufw cleanly or rerun setup-ipshield.sh.
    err "Warning: iptables rules detected but ufw-* chains remain; refusing to apply rules to avoid drift."
    err "  Run setup-ipshield.sh to disable the inactive ufw service or pick a coherent backend."
  fi

  echo "none"
}

# --- Docker detection (DOCKER-USER chain) ---
detect_docker() {
  iptables -L DOCKER-USER -n >/dev/null 2>&1
}

docker_iptables_chains_present() {
  local bin
  for bin in iptables iptables-nft iptables-legacy ip6tables ip6tables-nft ip6tables-legacy; do
    command -v "$bin" >/dev/null 2>&1 || continue
    "$bin" -t nat -S DOCKER >/dev/null 2>&1 && return 0
    "$bin" -S DOCKER-USER >/dev/null 2>&1 && return 0
  done
  return 1
}

require_iptables_nft_backend() {
  if ! iptables -V 2>/dev/null | grep -q "(nf_tables)"; then
    err "Error: nftables mode requires the iptables-nft backend."
    err "  Current backend: $(iptables -V 2>/dev/null || echo unknown)"
    err "  Run setup-ipshield.sh with nftables selected while Docker is stopped if a backend switch is needed."
    return 1
  fi
}

# --- Remove iptables rules matching a grep -E pattern on a chain ---
# Handles drift on any parameter (LOG_LIMIT, -i iface, etc.) by removing
# any rule that matches the pattern, regardless of its other flags.
_remove_matching_rules() {
  local chain="$1"
  local pattern="$2"
  local line rule_num n
  while true; do
    rule_num=""
    n=0
    while IFS= read -r line; do
      [[ "$line" == "-A $chain "* ]] || continue
      n=$((n + 1))
      if printf '%s\n' "$line" | grep -qE -- "$pattern"; then
        rule_num="$n"
        break
      fi
    done < <(iptables -S "$chain" 2>/dev/null || true)
    [ -z "$rule_num" ] && break
    # Guard the delete: a concurrent removal (e.g. Docker recreating DOCKER-USER)
    # between the scan and the -D would make it fail; under set -e that would
    # abort the whole run, and an un-deletable match would otherwise loop
    # forever. Break instead — the next run reconciles.
    iptables -D "$chain" "$rule_num" 2>/dev/null || break
  done
}

# --- Rule number (1-based, among the chain's -A rules) of the first rule
# matching the grep -E pattern $2. Prints nothing and returns 1 if none. ---
_rule_number() {
  local chain="$1"
  local pattern="$2"
  local line n=0
  while IFS= read -r line; do
    [[ "$line" == "-A $chain "* ]] || continue
    n=$((n + 1))
    if printf '%s\n' "$line" | grep -qE -- "$pattern"; then
      printf '%s\n' "$n"
      return 0
    fi
  done < <(iptables -S "$chain" 2>/dev/null || true)
  return 1
}

_firewalld_get_all_direct_rules() {
  if command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --permanent --direct --get-all-rules 2>/dev/null && return 0
  fi
  if command -v firewall-offline-cmd >/dev/null 2>&1; then
    firewall-offline-cmd --direct --get-all-rules 2>/dev/null && return 0
  fi
  return 1
}

_firewalld_parse_direct_rule_line() {
  local line="$1"
  local token=""
  local quote=""
  local char next
  local i=0
  local len=${#line}

  FIREWALLD_DIRECT_RULE_ARGS=()
  while [ "$i" -lt "$len" ]; do
    char="${line:i:1}"
    if [ -n "$quote" ]; then
      if [ "$char" = "$quote" ]; then
        quote=""
      elif [ "$quote" = '"' ] && [ "$char" = "\\" ] && [ $((i + 1)) -lt "$len" ]; then
        next="${line:i+1:1}"
        token+="$next"
        i=$((i + 1))
      else
        token+="$char"
      fi
    else
      case "$char" in
        "'"|'"') quote="$char" ;;
        [[:space:]])
          if [ -n "$token" ]; then
            FIREWALLD_DIRECT_RULE_ARGS+=("$token")
            token=""
          fi
          ;;
        "\\")
          if [ $((i + 1)) -lt "$len" ]; then
            next="${line:i+1:1}"
            token+="$next"
            i=$((i + 1))
          else
            token+="$char"
          fi
          ;;
        *) token+="$char" ;;
      esac
    fi
    i=$((i + 1))
  done
  if [ -n "$token" ]; then
    FIREWALLD_DIRECT_RULE_ARGS+=("$token")
  fi
}

_firewalld_remove_direct_rule() {
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --permanent --direct --remove-rule "$@" >/dev/null 2>&1; then
    return 0
  fi
  if command -v firewall-offline-cmd >/dev/null 2>&1 && firewall-offline-cmd --direct --remove-rule "$@" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

_firewalld_remove_set_rules_with_reload_hint() {
  local chain="$1"
  local set="$2"
  local line
  local changed=0
  while true; do
    line="$(_firewalld_get_all_direct_rules \
      | grep -E "^ipv4 filter $chain .*--match-set $set src" \
      | head -1 || true)"
    [ -z "$line" ] && break
    _firewalld_parse_direct_rule_line "$line"
    if ! _firewalld_remove_direct_rule "${FIREWALLD_DIRECT_RULE_ARGS[@]}"; then
      err "Warning: cannot remove firewalld direct rule: $line"
      # If at least one previous removal succeeded, the caller still needs to
      # reload/restart firewalld so runtime state matches the changed permanent
      # config as closely as possible.
      if [ "$changed" -eq 1 ]; then
        return 0
      fi
      return 1
    fi
    changed=1
  done
  if [ "$changed" -eq 1 ]; then
    return 0
  fi
  return 1
}

_firewalld_reload_or_restart() {
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1; then
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl restart firewalld >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

_remove_firewalld_block_rules() {
  local chain="$1"
  local line
  local removed=0
  while true; do
    line="$(_firewalld_get_all_direct_rules \
      | grep -E "^ipv4 filter $chain .*--match-set $SET_NAME src.*-j (LOG|DROP)" \
      | head -1 || true)"
    [ -z "$line" ] && break
    _firewalld_parse_direct_rule_line "$line"
    if ! _firewalld_remove_direct_rule "${FIREWALLD_DIRECT_RULE_ARGS[@]}"; then
      err "Warning: cannot remove firewalld direct rule: $line"
      err "Tip: inspect with 'firewall-cmd --permanent --direct --get-all-rules' and remove orphans manually with '--remove-rule'."
      [ "$removed" -eq 1 ] && return 0
      return 1
    fi
    removed=1
  done
  return 0
}

_remove_firewalld_set_rules() {
  local chain="$1"
  local set="$2"
  _firewalld_remove_set_rules_with_reload_hint "$chain" "$set"
}

# --- ufw before.rules hygiene ---
_ufw_referenced_sets() {
  [ -f /etc/ufw/before.rules ] || return 0
  grep -oE -- "--match-set [^ ]+ src" /etc/ufw/before.rules 2>/dev/null \
    | awk '{print $2}' \
    | sort -u
}

_ipset_exists() {
  local set="$1"
  ipset list -n 2>/dev/null | awk -v s="$set" '$0==s{found=1} END{exit(found?0:1)}'
}

_create_empty_ipset_if_missing() {
  local set="$1"
  _ipset_exists "$set" && return 1
  ipset create "$set" "$IPSET_TYPE" family "$IPSET_FAMILY" hashsize "$BASE_HASHSIZE" maxelem "$BASE_MAXELEM"
  return 0
}

_ufw_preflight_ipsets() {
  [ -f /etc/ufw/before.rules ] || return 0

  local changed=0
  local ref_set
  local orphans=()
  local snapshot=""

  while IFS= read -r ref_set; do
    [ -z "$ref_set" ] && continue
    case "$ref_set" in
      "$SET_NAME")
        if _create_empty_ipset_if_missing "$SET_NAME"; then
          log "ufw: created missing ipset $SET_NAME before firewall reload."
          changed=1
        fi
        ;;
      "$WHITELIST_SET_NAME")
        if [ "${#WHITELIST[@]}" -gt 0 ]; then
          if _create_empty_ipset_if_missing "$WHITELIST_SET_NAME"; then
            log "ufw: created missing ipset $WHITELIST_SET_NAME before firewall reload."
            changed=1
          fi
        else
          orphans+=("$ref_set")
        fi
        ;;
      *)
        if ! _ipset_exists "$ref_set"; then
          orphans+=("$ref_set")
        fi
        ;;
    esac
  done < <(_ufw_referenced_sets)

  if [ "${#orphans[@]}" -gt 0 ]; then
    cp /etc/ufw/before.rules /etc/ufw/before.rules.ipshield.bak
    snapshot="${TMP_DIR}/ufw-before.rules.preflight"
    cp /etc/ufw/before.rules "$snapshot"
    for ref_set in "${orphans[@]}"; do
      # Escape BRE metacharacters before interpolating into the sed pattern.
      # ipshield's own set names are [a-zA-Z0-9_-]-validated, but orphan names
      # parsed from before.rules may originate from other tools and could carry
      # regex-special chars that would mis-target or break the deletion.
      # '|' is escaped too: it is the sed address delimiter below.
      local ref_set_re
      ref_set_re="$(printf '%s' "$ref_set" | sed 's/[\\.[*^$|]/\\&/g')"
      sed -i "\\|^-A ufw-before-input .*--match-set $ref_set_re src |d" /etc/ufw/before.rules
    done
    log "ufw: removed orphan rule(s) referencing nonexistent or inactive ipset(s): ${orphans[*]}"
    changed=1
  fi

  if [ "$changed" -eq 1 ] && command -v ufw >/dev/null 2>&1; then
    if ! ufw reload; then
      if [ -n "$snapshot" ] && [ -f "$snapshot" ]; then
        cp "$snapshot" /etc/ufw/before.rules
        err "ufw: reload failed after preflight; restored /etc/ufw/before.rules snapshot."
      fi
      return 1
    fi
  fi
}

_ufw_preflight_ipsets_dry_run() {
  [ -f /etc/ufw/before.rules ] || return 0

  local ref_set
  local actions=0
  local refs=0

  while IFS= read -r ref_set; do
    [ -z "$ref_set" ] && continue
    refs=1
    case "$ref_set" in
      "$SET_NAME")
        if ! _ipset_exists "$SET_NAME"; then
          log "[DRY-RUN] ufw preflight: missing ipset $SET_NAME would be created before firewall reload."
          actions=1
        fi
        ;;
      "$WHITELIST_SET_NAME")
        if [ "${#WHITELIST[@]}" -gt 0 ]; then
          if ! _ipset_exists "$WHITELIST_SET_NAME"; then
            log "[DRY-RUN] ufw preflight: missing ipset $WHITELIST_SET_NAME would be created before firewall reload."
            actions=1
          fi
        else
          log "[DRY-RUN] ufw preflight: inactive whitelist rule(s) for $WHITELIST_SET_NAME would be removed from before.rules."
          actions=1
        fi
        ;;
      *)
        if ! _ipset_exists "$ref_set"; then
          log "[DRY-RUN] ufw preflight: orphan rule(s) referencing missing ipset $ref_set would be removed from before.rules."
          actions=1
        fi
        ;;
    esac
  done < <(_ufw_referenced_sets)

  if [ "$refs" -eq 1 ] && [ "$actions" -eq 0 ]; then
    log "[DRY-RUN] ufw preflight: no missing or inactive ipset reference detected."
  fi
}

_ufw_snapshot_before_rules() {
  local snapshot="$1"
  cp /etc/ufw/before.rules /etc/ufw/before.rules.ipshield.bak
  cp /etc/ufw/before.rules "$snapshot"
}

_ufw_reload_or_rollback() {
  local snapshot="$1"
  local action="$2"

  if ufw reload; then
    return 0
  fi

  err "ufw: reload failed after $action; restoring /etc/ufw/before.rules snapshot."
  cp "$snapshot" /etc/ufw/before.rules
  if ufw reload; then
    err "ufw: restored /etc/ufw/before.rules snapshot after reload failure."
  else
    err "ufw: reload still failing after rollback. Inspect /etc/ufw/before.rules manually."
  fi
  return 1
}

_save_persistent_ipsets() {
  [ "$PERSIST_IPSET" -eq 1 ] || return 0

  local save_dir save_tmp
  save_dir="$(dirname "$IPSET_SAVE_FILE")"
  mkdir -p "$save_dir"
  save_tmp="$(mktemp -p "$save_dir" ".ipset.save.XXXXXX")"

  if _ipset_exists "$SET_NAME"; then
    ipset save "$SET_NAME" > "$save_tmp"
  else
    : > "$save_tmp"
  fi
  if _ipset_exists "$WHITELIST_SET_NAME"; then
    ipset save "$WHITELIST_SET_NAME" >> "$save_tmp"
  fi

  chmod 600 "$save_tmp"
  mv "$save_tmp" "$IPSET_SAVE_FILE"
  # Fedora/RHEL run ipset under the iptables_t SELinux domain from systemd.
  # A generic var_lib_t save file is not readable there, so label the file when
  # the policy type exists. Ubuntu/Debian without SELinux simply skip this.
  if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled && command -v chcon >/dev/null 2>&1; then
    if ! chcon -t iptables_var_lib_t "$IPSET_SAVE_FILE" 2>/dev/null; then
      err "Warning: cannot label $IPSET_SAVE_FILE as iptables_var_lib_t. ipshield-restore.service may fail under SELinux."
    fi
  fi
  log "ipset persistence saved: $IPSET_SAVE_FILE"
}

# --- Idempotent insertion/update of LOG + DROP rules on an iptables chain ---
# $1: chain (INPUT, DOCKER-USER, ...)
# $2: optional interface (empty = no constraint). Used for DOCKER-USER to
#     filter only INBOUND traffic from the Internet (not container egress).
# Detects drift on LOG_LIMIT/LOG_BURST, conntrack state and on the
# presence/absence of -i.
_apply_iptables_rules() {
  local chain="$1"
  local iface="${2:-}"
  local actioned=0
  local failed=0

  local iface_args=()
  [ -n "$iface" ] && iface_args=( -i "$iface" )

  local state_args=( -m conntrack --ctstate NEW )

  local log_args=( "${iface_args[@]}" "${state_args[@]}" -m set --match-set "$SET_NAME" src )
  if [ -n "$LOG_LIMIT" ]; then
    log_args+=( -m limit --limit "$LOG_LIMIT" --limit-burst "$LOG_BURST" )
  fi
  log_args+=( -j LOG --log-prefix "BLOCKED: " --log-level 4 )

  local drop_args=( "${iface_args[@]}" "${state_args[@]}" -m set --match-set "$SET_NAME" src -j DROP )

  # LOG: if the exact rule (current values + iface) does not exist,
  # remove any existing ipshield LOG rule (generic pattern) then insert.
  if ! iptables -C "$chain" "${log_args[@]}" 2>/dev/null; then
    _remove_matching_rules "$chain" "--match-set $SET_NAME src.*-j LOG --log-prefix \"BLOCKED: \""
    if iptables -I "$chain" 1 "${log_args[@]}"; then
      actioned=1
    else
      err "Error: cannot insert the LOG rule in $chain."
      failed=1
    fi
  fi

  # DROP: same pattern (drift on -i possible). Insert it immediately AFTER the
  # LOG rule rather than at a hardcoded position 2: when a whitelist ACCEPT
  # occupies position 1, the LOG rule sits at position 2, and a fixed "insert at
  # 2" would place DROP before LOG (DROP wins, packets never reach LOG -> no
  # BLOCKED log line). Anchoring to LOG's actual position keeps LOG -> DROP.
  if ! iptables -C "$chain" "${drop_args[@]}" 2>/dev/null; then
    _remove_matching_rules "$chain" "--match-set $SET_NAME src.*-j DROP$"
    local log_pos drop_pos
    log_pos="$(_rule_number "$chain" "--match-set $SET_NAME src.*-j LOG --log-prefix \"BLOCKED: \"" || true)"
    if [ -n "$log_pos" ]; then
      drop_pos=$((log_pos + 1))
    else
      drop_pos=1
    fi
    if iptables -I "$chain" "$drop_pos" "${drop_args[@]}"; then
      actioned=1
    else
      err "Error: cannot insert the DROP rule in $chain."
      failed=1
    fi
  fi

  if [ "$failed" -eq 1 ]; then
    RULES_FAILED=1
    return 1
  fi
  if [ "$actioned" -eq 1 ]; then
    return 0
  fi
  return 1
}

# --- Idempotent insertion of the whitelist ACCEPT rule at position 1 ---
# $1: chain
# $2: optional interface (same as _apply_iptables_rules)
_apply_whitelist_iptables() {
  local chain="$1"
  local iface="${2:-}"
  local iface_args=()
  [ -n "$iface" ] && iface_args=( -i "$iface" )
  local accept_args=( "${iface_args[@]}" -m set --match-set "$WHITELIST_SET_NAME" src -j ACCEPT )

  # Check that the ACCEPT rule (with or without iface) is the first one
  local first_rule
  first_rule="$(iptables -S "$chain" 2>/dev/null | grep -E "^-A" | head -1 || true)"
  local expected_pattern
  if [ -n "$iface" ]; then
    expected_pattern="-i $iface .*--match-set $WHITELIST_SET_NAME src .*-j ACCEPT$"
  else
    expected_pattern="^-A $chain .*--match-set $WHITELIST_SET_NAME src .*-j ACCEPT$"
  fi
  if echo "$first_rule" | grep -qE -- "$expected_pattern"; then
    return
  fi

  # Otherwise: remove all variants (with or without iface) and reinsert at pos 1
  _remove_matching_rules "$chain" "--match-set $WHITELIST_SET_NAME src.*-j ACCEPT"
  if ! iptables -I "$chain" 1 "${accept_args[@]}"; then
    err "Error: cannot insert the whitelist ACCEPT rule in $chain."
    RULES_FAILED=1
  fi
}

# --- Remove whitelist ACCEPT rules (all occurrences, with or without iface) ---
_cleanup_whitelist_iptables() {
  local chain="$1"
  _remove_matching_rules "$chain" "--match-set $WHITELIST_SET_NAME src.*-j ACCEPT"
}

# --- Apply or clean up whitelist on an iptables chain ---
_whitelist_or_cleanup_iptables() {
  local chain="$1"
  local iface="${2:-}"
  if [ "${#WHITELIST[@]}" -gt 0 ]; then
    _apply_whitelist_iptables "$chain" "$iface"
  else
    _cleanup_whitelist_iptables "$chain"
  fi
}

# --- Apply or clean up whitelist on firewalld (returns 0 if action taken) ---
# $1: chain
# $2: optional interface (used for DOCKER-USER to scope the ACCEPT to inbound
#     traffic, mirroring _apply_whitelist_iptables). If empty, no -i is set
#     (legacy behaviour; matches INPUT and existing rules without iface).
_whitelist_or_cleanup_firewalld() {
  local chain="$1"
  local iface="${2:-}"
  local iface_args=()
  [ -n "$iface" ] && iface_args=( -i "$iface" )
  if [ "${#WHITELIST[@]}" -gt 0 ]; then
    if ! firewall-cmd --permanent --direct --query-rule ipv4 filter "$chain" 0 "${iface_args[@]}" -m set --match-set "$WHITELIST_SET_NAME" src -j ACCEPT >/dev/null 2>/dev/null; then
      _remove_firewalld_set_rules "$chain" "$WHITELIST_SET_NAME" || true
      if ! firewall-cmd --permanent --direct --add-rule ipv4 filter "$chain" 0 "${iface_args[@]}" -m set --match-set "$WHITELIST_SET_NAME" src -j ACCEPT >/dev/null; then
        err "Error: cannot add the firewalld whitelist ACCEPT rule in $chain."
        RULES_FAILED=1
      fi
      return 0
    fi
  else
    if _remove_firewalld_set_rules "$chain" "$WHITELIST_SET_NAME"; then
      return 0
    fi
  fi
  return 1
}

_warn_hidden_docker_chains() {
  if docker_iptables_chains_present; then
    err "Warning: Docker chains exist, but DOCKER-USER is not available in the current backend; Docker rules were not modified."
  fi
  return 0
}

# --- Firewall rules application ---
# Returns non-zero if any rule could not be applied. errexit is off inside this
# function when the caller tests its status, so rule commands report their
# failures through RULES_FAILED.
RULES_FAILED=0
apply_firewall_rules() {
  local fw="$1"

  local docker_protected=0
  RULES_FAILED=0

  # Warn if WAN interface could not be detected: DOCKER-USER will be filtered
  # without -i (legacy behaviour). Rules are still limited to ctstate NEW and
  # source-IP matching; the bogon filter prevents LAN/Docker source ranges from
  # being falsely blocked.
  if [ -z "$WAN_INTERFACE" ] && detect_docker; then
    err "Warning: WAN_INTERFACE not detected. The DOCKER-USER rule will filter"
    err "  in both directions. Set WAN_INTERFACE in $CONF_FILE to scope it."
  fi

  case "$fw" in
    iptables)
      _apply_iptables_rules INPUT && log "iptables rules added (LOG + DROP)."
      _whitelist_or_cleanup_iptables INPUT
      if detect_docker; then
        _apply_iptables_rules DOCKER-USER "$WAN_INTERFACE" && log "iptables DOCKER-USER rules added (LOG + DROP, inbound on ${WAN_INTERFACE:-all interfaces})."
        _whitelist_or_cleanup_iptables DOCKER-USER "$WAN_INTERFACE"
        docker_protected=1
      else
        _warn_hidden_docker_chains
      fi
      ;;

    nftables)
      # nftables cannot reference ipset sets natively (@set syntax only applies
      # to native nft sets). We use iptables (iptables-nft), which translates
      # commands to nft rules while supporting ipset matching via the kernel
      # xt_set module.
      need_cmd iptables
      require_iptables_nft_backend
      _apply_iptables_rules INPUT && log "nftables rules added via iptables-nft (LOG + DROP)."
      _whitelist_or_cleanup_iptables INPUT
      if detect_docker; then
        _apply_iptables_rules DOCKER-USER "$WAN_INTERFACE" && log "nftables DOCKER-USER rules added via iptables-nft (LOG + DROP, inbound on ${WAN_INTERFACE:-all interfaces})."
        _whitelist_or_cleanup_iptables DOCKER-USER "$WAN_INTERFACE"
        docker_protected=1
      else
        _warn_hidden_docker_chains
      fi
      ;;

    firewalld)
      local need_reload=0
      # First migrate away stale permanent DOCKER-USER direct rules. If
      # firewalld is already RUNNING_BUT_FAILED because Docker had not created
      # DOCKER-USER at boot, INPUT changes below would fail until this cleanup
      # is applied and firewalld is reloaded/restarted.
      if _remove_firewalld_set_rules DOCKER-USER "$SET_NAME"; then need_reload=1; fi
      if _remove_firewalld_set_rules DOCKER-USER "$WHITELIST_SET_NAME"; then need_reload=1; fi
      if [ "$need_reload" -eq 1 ]; then
        if ! _firewalld_reload_or_restart; then
          err "Error: cannot reload/restart firewalld after removing stale DOCKER-USER rules."
          return 1
        fi
        need_reload=0
      fi

      # Build LOG args according to LOG_LIMIT
      local fw_state_args=( -m conntrack --ctstate NEW )
      local fw_log_args=( "${fw_state_args[@]}" -m set --match-set "$SET_NAME" src )
      if [ -n "$LOG_LIMIT" ]; then
        fw_log_args+=( -m limit --limit "$LOG_LIMIT" --limit-burst "$LOG_BURST" )
      fi
      fw_log_args+=( -j LOG --log-prefix "BLOCKED: " --log-level 4 )

      # Direct-rule priorities: whitelist ACCEPT at 0 (added by
      # _whitelist_or_cleanup_firewalld), LOG at 1, DROP at 2. Strictly
      # increasing priorities guarantee the ACCEPT -> LOG -> DROP order (lower
      # priority is evaluated first), matching the other backends. A whitelisted
      # IP is therefore accepted before the LOG rule can tag it BLOCKED.
      if ! firewall-cmd --permanent --direct --query-rule ipv4 filter INPUT 1 "${fw_log_args[@]}" >/dev/null 2>/dev/null \
        || ! firewall-cmd --permanent --direct --query-rule ipv4 filter INPUT 2 "${fw_state_args[@]}" -m set --match-set "$SET_NAME" src -j DROP >/dev/null 2>/dev/null; then
        # Best-effort removal: the helper warns and tips on failure but returns 1;
        # guard it so a single un-removable orphan does not abort the whole run.
        _remove_firewalld_block_rules INPUT || true
        local add_failed=0
        firewall-cmd --permanent --direct --add-rule ipv4 filter INPUT 1 "${fw_log_args[@]}" >/dev/null || add_failed=1
        firewall-cmd --permanent --direct --add-rule ipv4 filter INPUT 2 "${fw_state_args[@]}" -m set --match-set "$SET_NAME" src -j DROP >/dev/null || add_failed=1
        need_reload=1
        if [ "$add_failed" -eq 0 ]; then
          log "firewalld rules added (LOG + DROP)."
        else
          err "Error: cannot add the firewalld INPUT rules."
          RULES_FAILED=1
        fi
      fi
      _whitelist_or_cleanup_firewalld INPUT && need_reload=1
      if [ "$need_reload" -eq 1 ] && ! _firewalld_reload_or_restart; then
        err "Error: cannot reload/restart firewalld after updating INPUT rules."
        return 1
      fi
      if detect_docker; then
        _apply_iptables_rules DOCKER-USER "$WAN_INTERFACE" && log "firewalld Docker rules added via iptables DOCKER-USER (LOG + DROP, inbound on ${WAN_INTERFACE:-all interfaces})."
        _whitelist_or_cleanup_iptables DOCKER-USER "$WAN_INTERFACE"
        docker_protected=1
      else
        _warn_hidden_docker_chains
      fi
      ;;

    ufw)
      local ufw_drop_line="-A ufw-before-input -m conntrack --ctstate NEW -m set --match-set $SET_NAME src -j DROP"
      local ufw_log_line
      if [ -n "$LOG_LIMIT" ]; then
        ufw_log_line="-A ufw-before-input -m conntrack --ctstate NEW -m set --match-set $SET_NAME src -m limit --limit $LOG_LIMIT --limit-burst $LOG_BURST -j LOG --log-prefix \"BLOCKED: \" --log-level 4"
      else
        ufw_log_line="-A ufw-before-input -m conntrack --ctstate NEW -m set --match-set $SET_NAME src -j LOG --log-prefix \"BLOCKED: \" --log-level 4"
      fi
      if ! grep -qF "$ufw_log_line" /etc/ufw/before.rules 2>/dev/null || ! grep -qF "$ufw_drop_line" /etc/ufw/before.rules 2>/dev/null; then
        local ufw_snapshot
        ufw_snapshot="${TMP_DIR}/ufw-before.rules.blocklist"
        _ufw_snapshot_before_rules "$ufw_snapshot"
        sed -i "\\|^-A ufw-before-input .*--match-set $SET_NAME src.*-j LOG|d;\\|^-A ufw-before-input .*--match-set $SET_NAME src.*-j DROP|d" /etc/ufw/before.rules
        sed -i "/*filter/,/COMMIT/ {
          /COMMIT/ i\\
$ufw_log_line\\
$ufw_drop_line
        }" /etc/ufw/before.rules
        if ! _ufw_reload_or_rollback "$ufw_snapshot" "blocklist rule update"; then
          return 1
        fi
        log "ufw rules added (LOG + DROP)."
      fi
      # Whitelist: add or remove from before.rules at the top of ufw-before-input
      local wl_marker="match-set $WHITELIST_SET_NAME src -j ACCEPT"
      local wl_present=0
      grep -q "$wl_marker" /etc/ufw/before.rules 2>/dev/null && wl_present=1
      if [ "${#WHITELIST[@]}" -gt 0 ] && [ "$wl_present" -eq 0 ]; then
        local ufw_snapshot
        ufw_snapshot="${TMP_DIR}/ufw-before.rules.whitelist-add"
        _ufw_snapshot_before_rules "$ufw_snapshot"
        # Insert the ACCEPT rule just before the FIRST ufw-before-input blocklist rule.
        # The "0,/pattern/" range scopes the inner /pattern/i action to the first match
        # only, otherwise sed would insert the ACCEPT before every matching rule (LOG + DROP).
        sed -i "0,/-A ufw-before-input .*--match-set $SET_NAME src/{
/-A ufw-before-input .*--match-set $SET_NAME src/i\\
-A ufw-before-input -m set --match-set $WHITELIST_SET_NAME src -j ACCEPT
}" /etc/ufw/before.rules
        if ! _ufw_reload_or_rollback "$ufw_snapshot" "whitelist rule insertion"; then
          return 1
        fi
        log "ufw whitelist rule added (ACCEPT)."
      elif [ "${#WHITELIST[@]}" -eq 0 ] && [ "$wl_present" -eq 1 ]; then
        local ufw_snapshot
        ufw_snapshot="${TMP_DIR}/ufw-before.rules.whitelist-remove"
        _ufw_snapshot_before_rules "$ufw_snapshot"
        sed -i "/^-A ufw-before-input .*--match-set $WHITELIST_SET_NAME src -j ACCEPT/d" /etc/ufw/before.rules
        if ! _ufw_reload_or_rollback "$ufw_snapshot" "whitelist rule removal"; then
          return 1
        fi
        log "ufw whitelist rule removed (ACCEPT)."
      fi
      # Docker uses iptables directly, outside ufw scope
      if detect_docker; then
        _apply_iptables_rules DOCKER-USER "$WAN_INTERFACE" && log "DOCKER-USER rules added (LOG + DROP, inbound on ${WAN_INTERFACE:-all interfaces})."
        _whitelist_or_cleanup_iptables DOCKER-USER "$WAN_INTERFACE"
        docker_protected=1
      else
        _warn_hidden_docker_chains
      fi
      ;;
  esac

  [ "$RULES_FAILED" -eq 0 ] || return 1
  if [ "$docker_protected" -eq 1 ]; then
    log "Docker detected: the DOCKER-USER chain is protected."
  fi
}

# --- Dependency check ---
need_cmd curl
need_cmd awk
need_cmd head
need_cmd sort
need_cmd ipset
need_cmd flock
need_cmd wc
need_cmd date
need_cmd comm
need_cmd sha256sum
need_cmd stat

# --- Lock ---
mkdir -p "$LOCK_DIR"
chmod 700 "$LOCK_DIR"
# Identify the trigger source so log entries are self-explanatory:
#   - APPLY_ONLY=1 is only set by ipshield-apply.service (boot fast path).
#   - INVOCATION_ID is set by systemd for any unit-driven run; combined with
#     APPLY_ONLY=0 that means ipshield.service (timer/boot-delayed full run).
#   - Neither: manual invocation from a shell.
trigger_label="manual"
if [ "$APPLY_ONLY" -eq 1 ]; then
  trigger_label="boot fast path (ipshield-apply.service)"
elif [ -n "${INVOCATION_ID:-}" ]; then
  trigger_label="systemd timer (ipshield.service)"
fi
log "--- Update on $(date '+%Y-%m-%d %H:%M:%S %Z') [trigger: $trigger_label] ---"

exec 9>"$LOCK_FILE"
flock -n 9 || { err "Error: another instance is already running."; exit 1; }
# The --apply-only fast path refreshes nothing: it leaves the status alone.
if [ "$DRY_RUN" -eq 0 ] && [ "$APPLY_ONLY" -eq 0 ]; then
  STATUS_ARMED=1
fi

# Repair ufw rules before network access. If ufw/iptables-nft failed during
# boot because ipsets were missing, this can restore firewall state before curl
# needs DNS responses.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qE "^Status: active$" && [ -f /etc/ufw/before.rules ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    _ufw_preflight_ipsets_dry_run
  else
    _ufw_preflight_ipsets
  fi
fi

# --- Apply-only fast path ---
# Called by ipshield-apply.service at boot, ordered after Docker, to attach
# LOG/DROP/ACCEPT rules to the ipset that ipshield-restore.service has
# already loaded from /var/lib/ipshield/ipset.save. Skips the ~30s
# download+parse+swap cycle so protection becomes active within seconds
# of Docker being up. Falls back to the full pipeline when the prerequisite
# ipset is missing or empty (corrupted save file, first boot after a fresh
# install, PERSIST_IPSET=0, etc.) so the system is never left unprotected.
if [ "$APPLY_ONLY" -eq 1 ]; then
  apply_only_ok=1
  apply_only_entries=0
  if ! ipset list -n 2>/dev/null | awk -v s="$SET_NAME" '$0==s{found=1} END{exit(found?0:1)}'; then
    err "Warning: --apply-only: ipset '$SET_NAME' does not exist. Falling back to full update."
    apply_only_ok=0
  else
    apply_only_entries="$(ipset list -t "$SET_NAME" 2>/dev/null | awk -F': ' '/Number of entries/{print $2+0; exit}')"
    if [ -z "$apply_only_entries" ] || [ "$apply_only_entries" -lt 1 ]; then
      err "Warning: --apply-only: ipset '$SET_NAME' is empty. Falling back to full update."
      apply_only_ok=0
    fi
  fi

  if [ "$apply_only_ok" -eq 1 ]; then
    log "--apply-only: attaching firewall rules to existing '$SET_NAME' ($(fmt_num "$apply_only_entries") entries)."
    DETECTED_FW="$(detect_firewall)"
    if [ "$DETECTED_FW" = "none" ]; then
      err "No firewall detected. The ipset is loaded but no blocking rule was applied."
      err "Run setup-ipshield.sh to install a firewall, or install one manually."
      exit 1
    fi
    if detect_docker; then
      log "Detected firewall: $DETECTED_FW (Docker present, DOCKER-USER chain found)"
    else
      log "Detected firewall: $DETECTED_FW"
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
      log "[DRY-RUN] --apply-only: rules would be (re)applied on $DETECTED_FW."
    else
      apply_firewall_rules "$DETECTED_FW"
    fi
    exit 0
  fi
  # Fallthrough: continue with the full pipeline below.
  if [ "$DRY_RUN" -eq 0 ]; then
    STATUS_ARMED=1
  fi
fi

# --- Manager URLs, block entries and exemptions ---
# MANAGER_URL_KEYS: keys of URLS that came from the manager.
declare -a MANAGER_URL_KEYS=()
load_manager_files

# --- HTTP source warning ---
for url in "${URLS[@]}"; do
  if [[ "$url" =~ ^http:// ]]; then
    err "Warning: HTTP (unencrypted) source: $url"
  fi
done

# --- Parallel downloads ---
fail=0
ok=0
declare -a DL_PIDS=()

for i in "${!URLS[@]}"; do
  # Pipe through head -c to bound the bytes written to /run (see MAX_DL_BYTES).
  # The subshell + pipefail turns curl's SIGPIPE (when head closes the pipe on
  # an oversized/decompression-bomb source) or any transfer error into a
  # non-zero status; wait below then treats it as a failed download. An explicit
  # subshell is required: for a backgrounded pipeline, `wait $!` would otherwise
  # only see head's exit status, never curl's.
  # Manager URLs are restricted to HTTPS, redirects included.
  url_curl_opts=( "${CURL_OPTS[@]}" )
  [ -z "${MANAGER_URL_KEYS[$i]:-}" ] || url_curl_opts+=( --proto '=https' )
  ( set -o pipefail
    curl "${url_curl_opts[@]}" "${URLS[$i]}" 2>"${TMP_DIR}/curl.${i}.err" \
      | head -c "$MAX_DL_BYTES" > "${TMP_DIR}/dl.${i}"
  ) &
  # Index by the URLS key (not +=) so the wait loop's ${DL_PIDS[$i]} stays
  # aligned even if URLS is a sparse array. Mirrors lookup-ip.sh.
  DL_PIDS[i]="$!"
done

declare -a DL_OK=()
for i in "${!URLS[@]}"; do
  if wait "${DL_PIDS[$i]}" 2>/dev/null; then
    ok=$((ok+1))
    DL_OK+=("$i")
    log "Download OK: ${URLS[$i]}"
  else
    curl_reason="$(awk 'NF { line=$0 } END { print line }' "${TMP_DIR}/curl.${i}.err" 2>/dev/null || true)"
    fail=$((fail+1))
    if [ -n "$curl_reason" ]; then
      err "ERROR: download failed: ${URLS[$i]} ($curl_reason)"
    else
      err "ERROR: download failed: ${URLS[$i]}"
    fi
  fi
done

# --- Failure policy ---
# Downloads that failed will be retried from the last-known-good cache below.
# A truly hopeless run (all failures + no cache) aborts after the LKG loop.
if [ "$fail" -ne 0 ]; then
  err "Warning: $fail source(s) unavailable. Will try last-known-good cache."
fi

# --- Sequential processing: fused awk (extraction + validation) + per-source stats ---
AWK_PROG='
function valid_ipv4(ip,   n,i,o) {
  n = split(ip, o, ".");
  if (n != 4) return 0;
  for (i=1; i<=4; i++) {
    if (o[i] !~ /^[0-9]+$/) return 0;
    if (o[i]+0 < 0 || o[i]+0 > 255) return 0;
    if (length(o[i]) > 1 && substr(o[i],1,1)=="0") return 0;
  }
  return 1;
}
function valid_cidr(p) {
  if (p !~ /^(0|[1-9][0-9]?)$/) return 0;
  return (p+0 >= 0 && p+0 <= 32);
}
function ip_to_int(ip,   o) {
  split(ip, o, ".");
  return o[1] * 16777216 + o[2] * 65536 + o[3] * 256 + o[4];
}
# Reject any entry whose range OVERLAPS a reserved range (RFC 6890) that
# should never appear in a public blocklist. Overlap -- not just base-address
# membership -- also catches wider covering blocks whose base address is NOT
# reserved: 172.0.0.0/8 covers the Docker bridge ranges and 192.160.0.0/11
# covers the 192.168/16 LAN. Prevents a catastrophic false positive (bogons
# by design as in FireHOL Level 1, or a corrupted source pushing a wide
# aggregate) from blocking the LAN or the Docker bridge.
BEGIN {
  nbogons = split("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4", bogons, " ");
  for (bi = 1; bi <= nbogons; bi++) {
    split(bogons[bi], bparts, "/");
    bsize = 2 ^ (32 - bparts[2]);
    bogon_start[bi] = ip_to_int(bparts[1]);
    bogon_end[bi] = bogon_start[bi] + bsize - 1;
  }
}
function overlaps_bogon(ip, prefix,   size, start, end, bi) {
  size = 2 ^ (32 - prefix);
  # Mask host bits so a non-canonical CIDR (e.g. 192.169.1.5/15) is tested
  # on its real network range.
  start = int(ip_to_int(ip) / size) * size;
  end = start + size - 1;
  for (bi = 1; bi <= nbogons; bi++) {
    if (start <= bogon_end[bi] && bogon_start[bi] <= end) return 1;
  }
  return 0;
}
{
  # Extraction: normalise spaces, take the first field that starts with a digit
  gsub(/[[:space:]]+/, " ");
  sub(/^[[:space:]]+/, "");
  if ($0 !~ /^[0-9]/) next;
  sub(/[;#].*$/, "");
  x = $1;
  sub(/^[[:space:]]+/, "", x);
  sub(/[[:space:]]+$/, "", x);
  if (x == "") next;

  # Validation + canonicalisation + bogon filter + min prefix safeguard.
  # allow_bogons=1 (via -v) for the whitelist: RFC1918 accepted, prefix unchecked.
  # min_prefix (via -v) rejects external entries with prefix < min_prefix
  # (e.g. /0 from a corrupted source would otherwise match every IP).
  if (index(x, "/")) {
    split(x, t, "/");
    if (valid_ipv4(t[1]) && valid_cidr(t[2]) && (allow_bogons || (!overlaps_bogon(t[1], t[2]+0) && t[2]+0 >= min_prefix))) print t[1] "/" t[2];
  } else {
    if (valid_ipv4(x) && (allow_bogons || !overlaps_bogon(x, 32))) print x "/32";
  }
}
'

# --- Per-source normalisation + last-known-good cache ---
# For each URL: normalise the freshly downloaded data, compare its line count
# to the cached last good count, and fall back to the cache when the source
# is degraded or unreachable. A stale cache (older than SOURCE_CACHE_MAX_AGE
# days) is bypassed so a legitimately shrinking source eventually wins.
if [ "$DRY_RUN" -eq 0 ]; then
  mkdir -p "$SOURCE_CACHE_DIR"
  chmod 700 "$SOURCE_CACHE_DIR"
fi

# Build the set of currently-active source hashes so we can prune orphan
# cache files left behind when the admin removes a URL from the config.
declare -A ACTIVE_HASHES=()
for url in "${URLS[@]}"; do
  h="$(printf '%s' "$url" | sha256sum | awk '{print $1}')"
  ACTIVE_HASHES[$h]=1
done

if [ -d "$SOURCE_CACHE_DIR" ]; then
  shopt -s nullglob
  for cache_path in "$SOURCE_CACHE_DIR"/*.list; do
    base="$(basename "$cache_path" .list)"
    if [ -z "${ACTIVE_HASHES[$base]:-}" ]; then
      if [ "$DRY_RUN" -eq 1 ]; then
        log "[DRY-RUN] LKG cache: orphan $cache_path would be removed (URL no longer in config)."
      else
        rm -f "$cache_path"
        log "Removed orphan LKG cache: $cache_path (URL no longer in config)."
      fi
    fi
  done
  shopt -u nullglob
fi

# Build a quick lookup table for DL_OK indices.
declare -A DL_OK_MAP=()
for ok_i in "${DL_OK[@]}"; do
  DL_OK_MAP[$ok_i]=1
done

declare -a SOURCES_USED=()
now_ts="$(date +%s)"

for i in "${!URLS[@]}"; do
  url="${URLS[$i]}"
  url_hash="$(printf '%s' "$url" | sha256sum | awk '{print $1}')"
  cache_file="${SOURCE_CACHE_DIR}/${url_hash}.list"
  src_out="${TMP_DIR}/src.${i}"

  new_count=0
  if [ -n "${DL_OK_MAP[$i]:-}" ]; then
    awk -v min_prefix="$BLOCKLIST_MIN_PREFIX" "$AWK_PROG" "${TMP_DIR}/dl.${i}" > "$src_out"
    new_count="$(wc -l < "$src_out")"
  fi

  use_cache_reason=""
  update_cache=0
  degraded=0   # downloaded, but much smaller than last time: not a failure

  if [ -z "${DL_OK_MAP[$i]:-}" ]; then
    use_cache_reason="download failed"
  elif [ "$new_count" -eq 0 ]; then
    use_cache_reason="download yielded 0 valid entries"
  elif [ -f "$cache_file" ] && [ -s "$cache_file" ]; then
    last_count="$(wc -l < "$cache_file")"
    threshold="$(awk -v lc="$last_count" -v r="$SOURCE_MIN_RATIO" 'BEGIN{printf "%d", lc*r}')"
    if [ "$new_count" -lt "$threshold" ]; then
      cache_mtime="$(stat -c %Y "$cache_file" 2>/dev/null || echo 0)"
      cache_age_days=$(( (now_ts - cache_mtime) / 86400 ))
      if [ "$cache_age_days" -ge "$SOURCE_CACHE_MAX_AGE" ]; then
        err "Warning: source $url degraded ($(fmt_num "$new_count") entries < $(fmt_num "$threshold"); last good $(fmt_num "$last_count")), but cache is stale (${cache_age_days}d >= ${SOURCE_CACHE_MAX_AGE}d). Refreshing baseline with new data."
        update_cache=1
      else
        degraded=1
        use_cache_reason="degraded ($(fmt_num "$new_count") entries < $(fmt_num "$threshold") = $(fmt_num "$last_count") x $SOURCE_MIN_RATIO)"
      fi
    else
      update_cache=1
    fi
  else
    update_cache=1
  fi

  if [ -n "$use_cache_reason" ]; then
    if [ "$degraded" -eq 1 ]; then SOURCE_DEGRADED+=("$url"); else SOURCE_FAILED+=("$url"); fi
    if [ -f "$cache_file" ] && [ -s "$cache_file" ]; then
      cache_mtime="$(stat -c %Y "$cache_file" 2>/dev/null || echo 0)"
      cache_age_days=$(( (now_ts - cache_mtime) / 86400 ))
      if [ "$cache_age_days" -ge "$SOURCE_CACHE_MAX_AGE" ]; then
        err "Error: source $url $use_cache_reason; cached LKG is stale (${cache_age_days}d >= ${SOURCE_CACHE_MAX_AGE}d). Excluding this source."
        rm -f "$src_out"
        continue
      fi
      cp "$cache_file" "$src_out"
      cached_count="$(wc -l < "$src_out")"
      err "Warning: source $url $use_cache_reason; using cached LKG ($(fmt_num "$cached_count") entries, ${cache_age_days}d old)."
    else
      err "Error: source $url $use_cache_reason; no cached LKG available. Excluding this source."
      rm -f "$src_out"
      continue
    fi
  elif [ "$update_cache" -eq 1 ] && [ "$DRY_RUN" -eq 0 ]; then
    cache_tmp="$(mktemp -p "$SOURCE_CACHE_DIR" ".${url_hash}.XXXXXX")"
    cp "$src_out" "$cache_tmp"
    chmod 600 "$cache_tmp"
    mv "$cache_tmp" "$cache_file"
  fi

  SOURCES_USED+=("$i")
  src_count="$(wc -l < "$src_out")"
  if [ "$VERBOSE" -eq 1 ]; then
    log "  Source $((i+1))/${#URLS[@]}: $(fmt_num "$src_count") valid entries -- ${url}"
  fi
done

if [ "${#SOURCES_USED[@]}" -eq 0 ]; then
  err "Error: no source produced data (downloads failed and no usable cached LKG). Aborting update."
  exit 1
fi

# --- WHITELIST entries validation (same rules as external lists) ---
if [ "${#WHITELIST[@]}" -gt 0 ]; then
  : > "$WL_FILE"
  invalid_wl=()
  too_wide_wl=()
  for entry in "${WHITELIST[@]}"; do
    # allow_bogons=1: the whitelist may contain RFC1918 (LAN management)
    canonical="$(printf '%s\n' "$entry" | awk -v allow_bogons=1 "$AWK_PROG")"
    if [ -z "$canonical" ]; then
      invalid_wl+=("$entry")
      continue
    fi
    # Safeguard: reject overly broad prefixes (typo /0 = total bypass)
    prefix="${canonical##*/}"
    if [ "$prefix" -lt "$WHITELIST_MIN_PREFIX" ]; then
      too_wide_wl+=("$entry (canonical: $canonical, prefix /$prefix < threshold /$WHITELIST_MIN_PREFIX)")
      continue
    fi
    printf '%s\n' "$canonical" >> "$WL_FILE"
  done
  if [ "${#invalid_wl[@]}" -gt 0 ]; then
    err "Error: invalid WHITELIST entry(ies):"
    for entry in "${invalid_wl[@]}"; do
      err "  - '$entry'"
    done
    exit 1
  fi
  if [ "${#too_wide_wl[@]}" -gt 0 ]; then
    err "Error: WHITELIST entry(ies) with overly wide prefix (massive bypass risk):"
    for entry in "${too_wide_wl[@]}"; do
      err "  - $entry"
    done
    err "To allow a shorter CIDR prefix (wider trusted range), lower WHITELIST_MIN_PREFIX in the config."
    exit 1
  fi
  # Dedup + sort
  sort -u "$WL_FILE" -o "$WL_FILE"
  wl_count="$(wc -l < "$WL_FILE")"
  log "Whitelist: $(fmt_num "$wl_count") entry(ies)."
fi

# --- Manager block entries (same parser and safeguards as external lists) ---
if [ -s "$MANAGER_BLOCK_FILE" ]; then
  _validate_manager_cidrs "$MANAGER_BLOCK_FILE" "${TMP_DIR}/src.manager" \
    "min_prefix=$BLOCKLIST_MIN_PREFIX" 0 "block"
  log "Manager block entries: $(fmt_num "$(wc -l < "${TMP_DIR}/src.manager")") accepted."
fi

cat "${TMP_DIR}"/src.* 2>/dev/null | sort -u > "$UNIQ_FILE" || true

if [ ! -s "$UNIQ_FILE" ]; then
  err "Error: no valid IP/CIDR retrieved. Aborting."
  exit 1
fi

entries_count="$(wc -l < "$UNIQ_FILE")"

# --- Minimum safety threshold ---
if [ "$entries_count" -lt "$MIN_ENTRIES" ]; then
  err "Error: only $(fmt_num "$entries_count") entries (minimum expected: $(fmt_num "$MIN_ENTRIES")). Possible source anomaly. Aborting."
  exit 1
fi

# --- Manager exemptions ---
# An exemption lifts the ipshield block only: no ACCEPT rule is involved, the
# rest of the firewall still applies. In a hash:net set the most specific prefix
# wins, so the blocked entries contained in an exempted range are removed, and
# the range itself is added as "nomatch" to cut a hole in any wider blocked one.
# Done after the MIN_ENTRIES check, which is about the health of the sources.
exempt_count=0
: > "$NOMATCH_FILE"
if [ -s "$MANAGER_EXEMPT_FILE" ] && [ "$MANAGER_EXEMPT" -eq 0 ]; then
  MANAGER_DISCARDED[ignored_exempt]="$(wc -l < "$MANAGER_EXEMPT_FILE")"
  log "Manager exemptions ignored (MANAGER_EXEMPT=0)."
elif [ -s "$MANAGER_EXEMPT_FILE" ]; then
  # Reserved ranges are accepted: they are never blocked, so exempting one has no
  # effect. /0 is always refused: hash:net cannot store it.
  exempt_min="$MANAGER_EXEMPT_MIN_PREFIX"
  [ "$exempt_min" -gt 0 ] || exempt_min=1
  _validate_manager_cidrs "$MANAGER_EXEMPT_FILE" "${TMP_DIR}/exempt.valid" \
    "allow_bogons=1" "$exempt_min" "exempt"
  # Clear the host bits, as ipset does, so that duplicates are counted once.
  awk -F'[./]' '{
    size = 2 ^ (32 - $5)
    n = int(($1 * 16777216 + $2 * 65536 + $3 * 256 + $4) / size) * size
    print int(n / 16777216) "." int(n / 65536) % 256 "." int(n / 256) % 256 "." n % 256 "/" $5
  }' "${TMP_DIR}/exempt.valid" | sort -u > "$NOMATCH_FILE"
  exempt_count="$(wc -l < "$NOMATCH_FILE")"

  if [ "$exempt_count" -gt 0 ]; then
    # One hash lookup per exempted prefix length instead of one interval test
    # per exemption: the blocklist can hold a million entries. The key is
    # formatted explicitly because mawk may round large numbers.
    awk -F'[./]' '
      { ip = $1 * 16777216 + $2 * 65536 + $3 * 256 + $4 }
      FNR == NR { size[$5 + 0] = 2 ^ (32 - $5); exempt[$5 + 0, sprintf("%.0f", ip)] = 1; next }
      {
        for (p in size)
          if (p + 0 <= $5 + 0 && ((p + 0, sprintf("%.0f", int(ip / size[p]) * size[p])) in exempt)) next
        print
      }
    ' "$NOMATCH_FILE" "$UNIQ_FILE" > "${UNIQ_FILE}.kept"
    mv "${UNIQ_FILE}.kept" "$UNIQ_FILE"
  fi
  kept_count="$(wc -l < "$UNIQ_FILE")"
  log "Manager exemptions: $(fmt_num "$exempt_count") accepted, $(fmt_num "$((entries_count - kept_count))") blocked entry(ies) removed."
  entries_count="$kept_count"
fi

# --- Compute hashsize / maxelem ---
# Exemptions are set members too.
members_count=$(( entries_count + exempt_count ))
calc_maxelem=$(( members_count + members_count / 4 + 10000 ))
if [ "$calc_maxelem" -lt "$BASE_MAXELEM" ]; then
  IPSET_MAXELEM="$BASE_MAXELEM"
else
  IPSET_MAXELEM="$calc_maxelem"
fi

target_hs=$(( (members_count + 3) / 4 ))
hs=1024
while [ "$hs" -lt "$target_hs" ]; do
  hs=$((hs * 2))
done
if [ "$hs" -lt "$BASE_HASHSIZE" ]; then
  hs="$BASE_HASHSIZE"
fi
IPSET_HASHSIZE="$hs"

log "Valid entries : $(fmt_num "$entries_count")"
log "ipset params  : hashsize=$(fmt_num "$IPSET_HASHSIZE") maxelem=$(fmt_num "$IPSET_MAXELEM")"

# --- Dry-run mode ---
if [ "$DRY_RUN" -eq 1 ]; then
  log "[DRY-RUN] $(fmt_num "$entries_count") entries would be applied."
  # In dry-run, also show the diff report if the set exists
  if ipset list -n 2>/dev/null | awk -v s="$SET_NAME" '$0==s{found=1} END{exit(found?0:1)}'; then
    # Pipe straight to file (avoids holding 1M+ entries in a variable)
    ipset list "$SET_NAME" 2>/dev/null \
      | awk '/^Members:/{p=1;next} p && !/ nomatch$/{x=$1; if (x!="" && index(x,"/")==0) x=x"/32"; if (x!="") print x}' \
      | sort -u > "${TMP_DIR}/old_members"
    added="$(comm -13 "${TMP_DIR}/old_members" "$UNIQ_FILE" | wc -l)"
    removed="$(comm -23 "${TMP_DIR}/old_members" "$UNIQ_FILE" | wc -l)"
    unchanged="$(comm -12 "${TMP_DIR}/old_members" "$UNIQ_FILE" | wc -l)"
    log "Diff: +$(fmt_num "$added") added, -$(fmt_num "$removed") removed, =$(fmt_num "$unchanged") unchanged"
  fi
  # Whitelist: announce what would happen
  if [ "${#WHITELIST[@]}" -gt 0 ]; then
    log "[DRY-RUN] Whitelist: $(fmt_num "$(wc -l < "$WL_FILE")") entry(ies) would be applied (set $WHITELIST_SET_NAME, ACCEPT rule)."
  else
    if ipset list -n 2>/dev/null | awk -v s="$WHITELIST_SET_NAME" '$0==s{found=1} END{exit(found?0:1)}'; then
      log "[DRY-RUN] Empty whitelist: set $WHITELIST_SET_NAME and the ACCEPT rule would be removed."
    fi
  fi
  # Show the detected firewall even in dry-run
  DETECTED_FW="$(detect_firewall)"
  log "[DRY-RUN] Detected firewall: $DETECTED_FW"
  if detect_docker; then
    log "[DRY-RUN] Docker detected: rules would also be applied on DOCKER-USER."
  fi
  exit 0
fi

# --- Existing set check (ipset list -t = headers only, no member dump) ---
SET_EXISTS=0
if ipset list -n 2>/dev/null | awk -v s="$SET_NAME" '$0==s{found=1} END{exit(found?0:1)}'; then
  SET_EXISTS=1
  set_header="$(ipset list -t "$SET_NAME" 2>/dev/null)"
  existing_type="$(echo "$set_header" | awk -F': ' '/^Type: /{print $2; exit}')"
  existing_family="$(echo "$set_header" | awk -F': ' '/^Header: /{h=$2} END{if (h ~ /family inet6/) print "inet6"; else if (h ~ /family inet/) print "inet"; else print ""}')"
  if [ "$existing_type" != "$IPSET_TYPE" ] || [ "$existing_family" != "$IPSET_FAMILY" ]; then
    err "Error: set '$SET_NAME' exists but type/family incompatible (type=$existing_type family=$existing_family). Expected: type=$IPSET_TYPE family=$IPSET_FAMILY. Aborting."
    exit 1
  fi
fi

# --- Generate restore file ---
{
  echo "create $TEMP_SET $IPSET_TYPE family $IPSET_FAMILY hashsize $IPSET_HASHSIZE maxelem $IPSET_MAXELEM"
  awk -v set="$TEMP_SET" '{print "add " set " " $1 " -exist"}' "$UNIQ_FILE"
  awk -v set="$TEMP_SET" '{print "add " set " " $1 " nomatch -exist"}' "$NOMATCH_FILE"
} > "$TMP_FILE"

if [ "$(wc -l < "$TMP_FILE")" -le 1 ]; then
  err "Error: no entry to add in restore. Aborting."
  exit 1
fi

# --- Diff report (verbose only, pipe straight to file) ---
if [ "$VERBOSE" -eq 1 ]; then
  if [ "$SET_EXISTS" -eq 1 ]; then
    member_count="$(echo "$set_header" | awk -F': ' '/Number of entries/{print $2+0; exit}')"
    if [ "$member_count" -gt 0 ]; then
      ipset list "$SET_NAME" 2>/dev/null \
        | awk '/^Members:/{p=1;next} p && !/ nomatch$/{x=$1; if (x!="" && index(x,"/")==0) x=x"/32"; if (x!="") print x}' \
        | sort -u > "${TMP_DIR}/old_members"
      added="$(comm -13 "${TMP_DIR}/old_members" "$UNIQ_FILE" | wc -l)"
      removed="$(comm -23 "${TMP_DIR}/old_members" "$UNIQ_FILE" | wc -l)"
      unchanged="$(comm -12 "${TMP_DIR}/old_members" "$UNIQ_FILE" | wc -l)"
      log "Diff: +$(fmt_num "$added") added, -$(fmt_num "$removed") removed, =$(fmt_num "$unchanged") unchanged"
    fi
  else
    log "Diff: +$(fmt_num "$entries_count") added (new set)"
  fi
fi

# --- Ensure final set exists (required for swap) ---
if [ "$SET_EXISTS" -eq 0 ]; then
  ipset create "$SET_NAME" "$IPSET_TYPE" family "$IPSET_FAMILY" hashsize "$IPSET_HASHSIZE" maxelem "$IPSET_MAXELEM"
fi

# --- Destroy temp set if it exists ---
ipset destroy "$TEMP_SET" 2>/dev/null || true

# --- Atomic swap ---
ipset restore < "$TMP_FILE"
ipset swap "$SET_NAME" "$TEMP_SET"
ipset destroy "$TEMP_SET"

total="$(ipset list -t "$SET_NAME" 2>/dev/null | awk -F': ' '/Number of entries/{print $2; exit}')"
STATUS_ENTRIES=$((total - exempt_count))
log "Total blocked IPs: $(fmt_num "$STATUS_ENTRIES")"

# --- Whitelist: atomic build/swap if non-empty ---
WL_SET_EXISTS=0
if ipset list -n 2>/dev/null | awk -v s="$WHITELIST_SET_NAME" '$0==s{found=1} END{exit(found?0:1)}'; then
  WL_SET_EXISTS=1
fi

if [ "${#WHITELIST[@]}" -gt 0 ]; then
  # Same compatibility guard as the blocklist set: an existing set with a
  # different type/family would make 'ipset swap' fail mid-run with a cryptic
  # kernel error. Fail early with a clear message instead.
  if [ "$WL_SET_EXISTS" -eq 1 ]; then
    wl_set_header="$(ipset list -t "$WHITELIST_SET_NAME" 2>/dev/null)"
    wl_existing_type="$(echo "$wl_set_header" | awk -F': ' '/^Type: /{print $2; exit}')"
    wl_existing_family="$(echo "$wl_set_header" | awk -F': ' '/^Header: /{h=$2} END{if (h ~ /family inet6/) print "inet6"; else if (h ~ /family inet/) print "inet"; else print ""}')"
    if [ "$wl_existing_type" != "$IPSET_TYPE" ] || [ "$wl_existing_family" != "$IPSET_FAMILY" ]; then
      err "Error: set '$WHITELIST_SET_NAME' exists but type/family incompatible (type=$wl_existing_type family=$wl_existing_family). Expected: type=$IPSET_TYPE family=$IPSET_FAMILY. Aborting."
      exit 1
    fi
  fi
  wl_entries="$(wc -l < "$WL_FILE")"
  wl_maxelem=$(( wl_entries + 100 ))
  [ "$wl_maxelem" -lt 256 ] && wl_maxelem=256
  wl_hashsize=1024
  while [ "$wl_hashsize" -lt "$(( (wl_entries + 3) / 4 ))" ]; do
    wl_hashsize=$((wl_hashsize * 2))
  done
  {
    echo "create $WL_TEMP_SET $IPSET_TYPE family $IPSET_FAMILY hashsize $wl_hashsize maxelem $wl_maxelem"
    awk -v set="$WL_TEMP_SET" '{print "add " set " " $1 " -exist"}' "$WL_FILE"
  } > "$WL_TMP_FILE"

  if [ "$WL_SET_EXISTS" -eq 0 ]; then
    ipset create "$WHITELIST_SET_NAME" "$IPSET_TYPE" family "$IPSET_FAMILY" hashsize "$wl_hashsize" maxelem "$wl_maxelem"
    WL_SET_EXISTS=1
  fi
  ipset destroy "$WL_TEMP_SET" 2>/dev/null || true
  ipset restore < "$WL_TMP_FILE"
  ipset swap "$WHITELIST_SET_NAME" "$WL_TEMP_SET"
  ipset destroy "$WL_TEMP_SET"
  log "Whitelist active: $(fmt_num "$wl_entries") entry(ies) in $WHITELIST_SET_NAME."
fi

# Save persistence before applying firewall rules: the ipsets are already valid
# and atomically swapped; firewall application can fail independently.
_save_persistent_ipsets
PERSISTENCE_REFRESH_NEEDED=0
FW_APPLY_FAILED=0

# --- Firewall rules check / apply ---
DETECTED_FW="$(detect_firewall)"
if [ "$DETECTED_FW" != "none" ]; then
  if detect_docker; then
    log "Detected firewall: $DETECTED_FW (Docker present, DOCKER-USER chain found)"
  else
    log "Detected firewall: $DETECTED_FW"
  fi
  # Capture a firewall-apply failure (e.g. firewalld/ufw reload error) instead
  # of letting set -e abort here: the empty-whitelist teardown and the
  # persistence refresh below must still run so the saved ipset state stays
  # consistent. The failure is re-raised as a non-zero exit at the very end.
  if ! apply_firewall_rules "$DETECTED_FW"; then
    FW_APPLY_FAILED=1
  fi
else
  NO_FIREWALL=1
  err "No firewall detected. IPs are in the ipset but no blocking rule is active."
  err "Run setup-ipshield.sh to install a firewall, or install one manually."
fi

# --- Empty whitelist: destroy the set after rules have been removed ---
if [ "${#WHITELIST[@]}" -eq 0 ] && [ "$WL_SET_EXISTS" -eq 1 ]; then
  if ipset destroy "$WHITELIST_SET_NAME" 2>/dev/null; then
    log "Empty whitelist: ipset $WHITELIST_SET_NAME destroyed."
    PERSISTENCE_REFRESH_NEEDED=1
  else
    err "Warning: cannot destroy $WHITELIST_SET_NAME (still referenced?)."
  fi
fi

if [ "$PERSISTENCE_REFRESH_NEEDED" -eq 1 ]; then
  _save_persistent_ipsets
fi

if [ "$FW_APPLY_FAILED" -eq 1 ]; then
  err "Error: firewall rule application failed. The ipsets are updated and persisted,"
  err "  but blocking rules may be incomplete; the next run will retry."
  exit 1
fi

RUN_OK=1
