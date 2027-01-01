#!/bin/bash
# ipshield v1.3.1
set -euo pipefail
umask 077

# Ensure /sbin and /usr/sbin are in PATH (ipset, iptables, ufw, firewall-cmd,
# nft live there on Debian/Ubuntu). Same rationale as update-ipshield.sh.
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin${PATH:+:$PATH}"

# --- Usage / help ---
usage() {
  cat <<'EOF'
Usage: uninstall-ipshield.sh [OPTIONS]

Removes ipshield blocking rules and destroys the associated ipsets.
Defaults to dry-run mode (shows what would be done, without modifying
anything).

Options:
  --apply             Actually apply the uninstall (otherwise dry-run).
  -c, --config FILE   Configuration file path (default: /etc/ipshield.conf).
  -h, --help          Show this help.

This script:
  - removes ipshield rules (LOG + DROP blocklist, ACCEPT whitelist) on INPUT
    and DOCKER-USER (if Docker is present);
  - destroys ipsets $SET_NAME and $WHITELIST_SET_NAME;
  - removes ipshield/orphan rules from /etc/ufw/before.rules line by line (ufw)
    and the before.rules backups left by setup/update;
  - removes ipshield.timer, ipshield.service, ipshield-restore.service,
    ipshield-apply.service, ipshield-safe-ports.service, the
    nftables.service drop-in, and the safe-ports configuration files;
  - restores /etc/nftables.conf from its .ipshield.bak backup when present;
  - removes the rsyslog filter (30-ipshield.conf) and logrotate configs;
  - removes the manager agent (ipshield-agent.timer, ipshield-agent.service,
    /etc/ipshield-agent), what it received and recorded
    (/var/lib/ipshield/manager, /var/lib/ipshield/agent.state) and the refresh
    status file (/var/lib/ipshield/status);
  - optionally removes /etc/ipshield.conf and the ipset save file
    (separate prompt -- user-editable data);
  - optionally removes /var/log/update-ipshield.log + /var/log/ipshield.log
    and their rotated copies (separate prompt -- historical data).

It does NOT uninstall the firewall or any packages (ipset, iptables, etc.).
EOF
  exit 0
}

# --- Root check ---
if [ "$(id -u)" -ne 0 ]; then
  echo "Error: this script must be run as root." >&2
  exit 1
fi

# --- CLI parsing ---
APPLY=0
CONF_FILE="/etc/ipshield.conf"

while [ $# -gt 0 ]; do
  case "$1" in
    --apply)         APPLY=1; shift ;;
    -c|--config)
      [ $# -ge 2 ] || { echo "Error: --config requires an argument." >&2; exit 1; }
      CONF_FILE="$2"; shift 2 ;;
    -h|--help)       usage ;;
    *)               echo "Unknown option: $1" >&2; usage ;;
  esac
done

# --- Defaults ---
SET_NAME="blacklist"

# --- Source config (same checks as update-ipshield.sh) ---
if [ -f "$CONF_FILE" ]; then
  conf_owner="$(stat -c '%u' "$CONF_FILE")"
  conf_perms="$(stat -c '%a' "$CONF_FILE")"
  if [ "$conf_owner" != "0" ]; then
    echo "Error: $CONF_FILE is not owned by root (uid=$conf_owner)." >&2
    exit 1
  fi
  if (( (8#$conf_perms & 022) != 0 )); then
    echo "Error: $CONF_FILE is group/world-writable (perms=$conf_perms)." >&2
    exit 1
  fi
  # shellcheck source=/dev/null
  . "$CONF_FILE"
fi

# SET_NAME validation
if [[ ! "$SET_NAME" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  echo "Error: SET_NAME invalid ('$SET_NAME')." >&2
  exit 1
fi
if [ "${#SET_NAME}" -gt 31 ]; then
  echo "Error: SET_NAME too long (${#SET_NAME} > 31)." >&2
  exit 1
fi
: "${WHITELIST_SET_NAME:=${SET_NAME}-allow}"
if [[ ! "$WHITELIST_SET_NAME" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  echo "Error: WHITELIST_SET_NAME invalid ('$WHITELIST_SET_NAME')." >&2
  exit 1
fi
if [ "${#WHITELIST_SET_NAME}" -gt 31 ]; then
  echo "Error: WHITELIST_SET_NAME too long (${#WHITELIST_SET_NAME} > 31)." >&2
  exit 1
fi
: "${PERSIST_IPSET:=1}"
: "${IPSET_SAVE_FILE:=/var/lib/ipshield/ipset.save}"
: "${SOURCE_CACHE_DIR:=/var/lib/ipshield/sources}"
# lookup-ip.sh writes its blocklist mirror cache to /var/cache/ipshield/lookup
# when run as root (the non-root path under $XDG_CACHE_HOME is per-user and
# cannot be cleaned by this script). The path is hardcoded in lookup-ip.sh, so
# match it verbatim here rather than expose a knob no one will tune.
LOOKUP_CACHE_DIR="/var/cache/ipshield/lookup"
# Same defaults as update-ipshield.sh; a value it would refuse is not followed.
: "${MANAGER_DIR:=/var/lib/ipshield/manager}"
[[ "$MANAGER_DIR" == /* && ! "$MANAGER_DIR" =~ [[:space:]] ]] || MANAGER_DIR="/var/lib/ipshield/manager"
: "${STATUS_FILE:=/var/lib/ipshield/status}"
[[ "$STATUS_FILE" == /* && ! "$STATUS_FILE" =~ [[:space:]] ]] || STATUS_FILE="/var/lib/ipshield/status"

# --- Lock shared with update-ipshield.sh (anti-race against ipshield.timer) ---
# Without this lock, a scheduled update-ipshield.sh run could re-create the rules
# between uninstall removing them and destroying the ipsets, leaving a
# partially-installed state.
# Root-only runtime dir (0700), shared with update-ipshield.sh. Not /run/lock:
# that dir is world-writable + sticky, letting a local user squat the lock file
# and block this script's "exec 9>" under fs.protected_regular=2. Must match the
# path used by update-ipshield.sh so the two still exclude each other.
LOCK_DIR="/run/ipshield"
LOCK_FILE="${LOCK_DIR}/${SET_NAME}.lock"
mkdir -p "$LOCK_DIR"
chmod 700 "$LOCK_DIR"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "Error: update-ipshield.sh is already running; retry in a few seconds." >&2
  exit 1
fi

# --- Functions ---
log() { echo "$*"; }
err() { echo "$*" >&2; }

# --- Uniform yes/no prompt with default ---
# Usage: ask_yes_no "Question" yes|no
# Returns: 0 if yes, 1 if no. Empty input = default. Invalid input = re-ask.
ask_yes_no() {
  local prompt="$1"
  local default="$2"
  local hint
  if [ "$default" = "yes" ]; then
    hint="[Yes/no]"
  else
    hint="[yes/No]"
  fi
  local ans
  while true; do
    read -rp "$prompt $hint: " ans
    [ -z "$ans" ] && ans="$default"
    case "${ans,,}" in
      yes|y) return 0 ;;
      no|n)  return 1 ;;
      *) echo "  Invalid answer. Type yes/no (or Enter for [$default])." ;;
    esac
  done
}

if [ "$APPLY" -eq 1 ]; then
  PREFIX=""
else
  PREFIX="[DRY-RUN] "
fi

# --- Firewall detection ---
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
    echo "firewalld"; return
  fi
  # Anchor the match so "Status: inactive" is not treated as "active".
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qE "^Status: active$"; then
    echo "ufw"; return
  fi
  if command -v iptables >/dev/null 2>&1 && iptables -V 2>/dev/null | grep -q "(legacy)"; then
    echo "iptables"; return
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nftables 2>/dev/null; then
    echo "nftables"; return
  fi
  if nft_input_hook_present; then
    echo "nftables"; return
  fi
  if iptables_input_rules_present; then
    if ! command -v ufw >/dev/null 2>&1 || ! iptables -L -n 2>/dev/null | grep -q "^Chain ufw-"; then
      echo "iptables"; return
    fi
  fi
  echo "none"
}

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

# --- iptables removal (idempotent, removes all occurrences) ---
remove_matching_iptables_rules() {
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
    # Guard the delete: a concurrent removal between the scan and the -D would
    # make it fail and abort the run under set -e (and an un-deletable match
    # would loop forever). Break instead.
    iptables -D "$chain" "$rule_num" 2>/dev/null || break
  done
}

remove_iptables_rules() {
  local chain="$1"
  # Whitelist ACCEPT, with or without interface constraints.
  remove_matching_iptables_rules "$chain" "--match-set $WHITELIST_SET_NAME src.*-j ACCEPT"
  # Blacklist LOG/DROP: generic removal (any limit/conntrack values)
  remove_matching_iptables_rules "$chain" "--match-set $SET_NAME src.*-j (LOG|DROP)"
}

# --- firewalld --direct removal (generic: matches any limit values) ---
firewalld_get_all_direct_rules() {
  if command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --permanent --direct --get-all-rules 2>/dev/null && return 0
  fi
  if command -v firewall-offline-cmd >/dev/null 2>&1; then
    firewall-offline-cmd --direct --get-all-rules 2>/dev/null && return 0
  fi
  return 1
}

firewalld_parse_direct_rule_line() {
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

firewalld_remove_direct_rule() {
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --permanent --direct --remove-rule "$@" >/dev/null 2>&1; then
    return 0
  fi
  if command -v firewall-offline-cmd >/dev/null 2>&1 && firewall-offline-cmd --direct --remove-rule "$@" >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

remove_firewalld_rules() {
  local chain="$1"
  local changed=0
  local line
  while true; do
    line="$(firewalld_get_all_direct_rules \
      | grep -E "^ipv4 filter $chain .*--match-set ($SET_NAME|$WHITELIST_SET_NAME) src" \
      | head -1 || true)"
    [ -z "$line" ] && break
    firewalld_parse_direct_rule_line "$line"
    if ! firewalld_remove_direct_rule "${FIREWALLD_DIRECT_RULE_ARGS[@]}"; then
      err "Warning: cannot remove firewalld direct rule: $line"
      [ "$changed" -eq 1 ] && return 0
      return 1
    fi
    changed=1
  done
  if [ "$changed" -eq 1 ]; then
    return 0
  fi
  return 1
}

# >>> manager agent
# Fixed paths of agent-ipshield.sh.
AGENT_DIR="/etc/ipshield-agent"
AGENT_TIMER="/etc/systemd/system/ipshield-agent.timer"
AGENT_SERVICE="/etc/systemd/system/ipshield-agent.service"
AGENT_STATE_FILE="/var/lib/ipshield/agent.state"

list_agent_artifacts() {
  local path
  for path in "$AGENT_TIMER" "$AGENT_SERVICE" "$AGENT_DIR" "$MANAGER_DIR" "$STATUS_FILE" "$AGENT_STATE_FILE"; do
    [ ! -e "$path" ] || echo "$path"
  done
}

remove_agent_units() {
  [ -f "$AGENT_TIMER" ] || [ -f "$AGENT_SERVICE" ] || return 0
  [ ! -f "$AGENT_TIMER" ] || systemctl disable --now ipshield-agent.timer 2>/dev/null || true
  [ ! -f "$AGENT_SERVICE" ] || systemctl stop ipshield-agent.service 2>/dev/null || true
  rm -f -- "$AGENT_TIMER" "$AGENT_SERVICE" || err "Warning: cannot remove the agent units."
  systemctl daemon-reload 2>/dev/null || true
}

remove_agent_files() {
  local base target
  rm -rf -- "$AGENT_DIR" || err "Warning: cannot remove $AGENT_DIR."
  # In MANAGER_DIR, only what the agent creates is deleted (rules, the "current"
  # link, its target and rev.*): a mistyped MANAGER_DIR costs nothing.
  if [ -d "$MANAGER_DIR" ]; then
    base="$(readlink -f "$MANAGER_DIR")"
    if [ -L "$base/current" ]; then
      target="$(readlink -f "$base/current" || true)"
      rm -f -- "$base/current" || err "Warning: cannot remove $base/current."
      if [ -n "$target" ] && [ "${target%/*}" = "$base" ]; then
        rm -rf -- "$target" || err "Warning: cannot remove $target."
      fi
    fi
    [ ! -f "$base/rules" ] || rm -f -- "$base/rules" || err "Warning: cannot remove $base/rules."
    rm -rf -- "$base"/rev.* || err "Warning: cannot remove $base/rev.*."
    rmdir "$MANAGER_DIR" 2>/dev/null || err "Warning: $MANAGER_DIR kept: it is not empty, or is a link."
  fi
  rm -f -- "$STATUS_FILE" "$AGENT_STATE_FILE" || err "Warning: cannot remove the status and agent state files."
}
# <<< manager agent

# --- Display existing ipshield rules ---
show_iptables_rules() {
  local chain="$1"
  iptables -S "$chain" 2>/dev/null | grep -E -- "--match-set ($SET_NAME|$WHITELIST_SET_NAME) src" || true
}

# --- Firewall detection and action plan ---
FW="$(detect_firewall)"
log "Detected firewall: $FW"

DOCKER_PRESENT=0
if command -v iptables >/dev/null 2>&1 && detect_docker; then
  DOCKER_PRESENT=1
  log "Docker detected: the DOCKER-USER chain will also be cleaned."
elif docker_iptables_chains_present; then
  log "Docker chains detected outside the current iptables backend; only current-backend ipshield rules can be cleaned."
fi

echo ""
log "${PREFIX}--- ipshield rules to remove ---"
case "$FW" in
  iptables|nftables|ufw)
    if command -v iptables >/dev/null 2>&1; then
      rules_input="$(show_iptables_rules INPUT)"
      if [ -n "$rules_input" ]; then
        echo "  INPUT:"
        echo "$rules_input" | awk '{print "    " $0}'
      else
        echo "  INPUT: no ipshield rule present."
      fi
      if [ "$DOCKER_PRESENT" -eq 1 ]; then
        rules_docker="$(show_iptables_rules DOCKER-USER)"
        if [ -n "$rules_docker" ]; then
          echo "  DOCKER-USER:"
          echo "$rules_docker" | awk '{print "    " $0}'
        else
          echo "  DOCKER-USER: no ipshield rule present."
        fi
      fi
    fi
    if [ "$FW" = "ufw" ] && [ -f /etc/ufw/before.rules ]; then
      ufw_rules="$(grep -E "match-set ($SET_NAME|$WHITELIST_SET_NAME) src" /etc/ufw/before.rules || true)"
      if [ -n "$ufw_rules" ]; then
        echo "  /etc/ufw/before.rules:"
        echo "$ufw_rules" | awk '{print "    " $0}'
      else
        echo "  /etc/ufw/before.rules: no ipshield rule present."
      fi
    fi
    ;;
  firewalld)
    fw_rules="$(firewalld_get_all_direct_rules | grep -E "match-set ($SET_NAME|$WHITELIST_SET_NAME) src" || true)"
    if [ -n "$fw_rules" ]; then
      echo "$fw_rules" | awk '{print "    " $0}'
    else
      echo "  No ipshield rule (firewalld --direct) present."
    fi
    ;;
  none)
    echo "  (no active firewall)"
    ;;
esac

echo ""
log "${PREFIX}--- ipsets to destroy ---"
for set in "$SET_NAME" "$WHITELIST_SET_NAME"; do
  if ipset list -n 2>/dev/null | awk -v s="$set" '$0==s{found=1} END{exit(found?0:1)}'; then
    count="$(ipset list -t "$set" 2>/dev/null | awk -F': ' '/Number of entries/{print $2; exit}')"
    echo "  $set ($count entry(ies))"
  else
    echo "  $set: absent"
  fi
done

echo ""
log "${PREFIX}--- rsyslog + logrotate configs ---"
log_configs_list=(/etc/rsyslog.d/30-ipshield.conf /etc/logrotate.d/update-ipshield /etc/logrotate.d/ipshield)
log_configs_found=0
for f in "${log_configs_list[@]}"; do
  if [ -f "$f" ]; then
    echo "  $f"
    log_configs_found=1
  fi
done
if [ "$log_configs_found" -eq 0 ]; then
  echo "  (none)"
elif [ "$APPLY" -eq 1 ]; then
  echo "  -> will be removed automatically."
fi

echo ""
log "${PREFIX}--- log files ---"
log_files=()
for pattern in /var/log/update-ipshield.log* /var/log/ipshield.log*; do
  for f in $pattern; do
    [ -e "$f" ] && log_files+=("$f")
  done
done
if [ "${#log_files[@]}" -gt 0 ]; then
  for f in "${log_files[@]}"; do
    echo "  $f"
  done
  [ "$APPLY" -eq 1 ] && echo "  -> a separate prompt will offer to remove them."
else
  echo "  (none)"
fi
echo "  Note: journald/kernel entries are not purged; journal vacuuming is global."

echo ""
log "${PREFIX}--- configuration + persistence files ---"
data_files=()
if [ -f "$CONF_FILE" ]; then
  data_files+=("$CONF_FILE")
fi
if [ -n "${IPSET_SAVE_FILE:-}" ] && [ -f "$IPSET_SAVE_FILE" ]; then
  data_files+=("$IPSET_SAVE_FILE")
fi
# Per-source LKG cache: list the directory if it exists with content.
source_cache_present=0
if [ -n "${SOURCE_CACHE_DIR:-}" ] && [ -d "$SOURCE_CACHE_DIR" ]; then
  if [ -n "$(ls -A "$SOURCE_CACHE_DIR" 2>/dev/null || true)" ]; then
    source_cache_present=1
  fi
fi
# lookup-ip.sh blocklist mirror cache (root path only).
lookup_cache_present=0
if [ -d "$LOOKUP_CACHE_DIR" ]; then
  if [ -n "$(ls -A "$LOOKUP_CACHE_DIR" 2>/dev/null || true)" ]; then
    lookup_cache_present=1
  fi
fi
if [ "${#data_files[@]}" -gt 0 ] || [ "$source_cache_present" -eq 1 ] || [ "$lookup_cache_present" -eq 1 ]; then
  for f in "${data_files[@]}"; do
    echo "  $f"
  done
  if [ "$source_cache_present" -eq 1 ]; then
    cache_count="$(find "$SOURCE_CACHE_DIR" -maxdepth 1 -type f 2>/dev/null | wc -l)"
    echo "  $SOURCE_CACHE_DIR/ ($cache_count cached source file(s))"
  fi
  if [ "$lookup_cache_present" -eq 1 ]; then
    lookup_count="$(find "$LOOKUP_CACHE_DIR" -maxdepth 1 -type f 2>/dev/null | wc -l)"
    echo "  $LOOKUP_CACHE_DIR/ ($lookup_count lookup-ip cached source file(s))"
  fi
  [ "$APPLY" -eq 1 ] && echo "  -> a separate prompt will offer to remove them."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- systemd restore service ---"
restore_service="/etc/systemd/system/ipshield-restore.service"
if [ -f "$restore_service" ]; then
  echo "  $restore_service"
  [ "$APPLY" -eq 1 ] && echo "  -> will be removed automatically."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- systemd apply service ---"
apply_service_preview="/etc/systemd/system/ipshield-apply.service"
if [ -f "$apply_service_preview" ]; then
  echo "  $apply_service_preview"
  [ "$APPLY" -eq 1 ] && echo "  -> will be removed automatically."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- systemd timer + service ---"
timer_preview="/etc/systemd/system/ipshield.timer"
update_service_preview="/etc/systemd/system/ipshield.service"
timer_artifacts=()
[ -f "$timer_preview" ] && timer_artifacts+=("$timer_preview")
[ -f "$update_service_preview" ] && timer_artifacts+=("$update_service_preview")
if [ "${#timer_artifacts[@]}" -gt 0 ]; then
  for f in "${timer_artifacts[@]}"; do
    echo "  $f"
  done
  [ "$APPLY" -eq 1 ] && echo "  -> will be removed automatically."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- manager agent + refresh status ---"
agent_artifacts="$(list_agent_artifacts)"
if [ -n "$agent_artifacts" ]; then
  echo "$agent_artifacts" | awk '{print "  " $0}'
  [ "$APPLY" -eq 1 ] && echo "  -> will be removed automatically."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- nftables.service drop-in ---"
nft_dropin_preview="/etc/systemd/system/nftables.service.d/ipshield.conf"
if [ -f "$nft_dropin_preview" ]; then
  echo "  $nft_dropin_preview"
  [ "$APPLY" -eq 1 ] && echo "  -> will be removed automatically (restores default ExecStop)."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- /etc/nftables.conf patch ---"
nft_conf_preview="/etc/nftables.conf"
nft_conf_bak_preview="${nft_conf_preview}.ipshield.bak"
nft_conf_patched=0
if [ -f "$nft_conf_preview" ] && grep -qE '^[[:space:]]*#[[:space:]]*flush ruleset[[:space:]]+# disabled by ipshield' "$nft_conf_preview"; then
  nft_conf_patched=1
fi
if [ "$nft_conf_patched" -eq 1 ] || [ -f "$nft_conf_bak_preview" ]; then
  [ "$nft_conf_patched" -eq 1 ] && echo "  $nft_conf_preview (flush ruleset commented out by ipshield)"
  [ -f "$nft_conf_bak_preview" ] && echo "  $nft_conf_bak_preview"
  [ "$APPLY" -eq 1 ] && echo "  -> the original conf will be restored from the .ipshield.bak backup."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- safe-ports persistence ---"
safe_ports_service_preview="/etc/systemd/system/ipshield-safe-ports.service"
safe_ports_artifacts=()
[ -f "$safe_ports_service_preview" ] && safe_ports_artifacts+=("$safe_ports_service_preview")
[ -f /etc/ipshield/safe-ports.nft ] && safe_ports_artifacts+=("/etc/ipshield/safe-ports.nft")
[ -f /etc/ipshield/safe-ports.v4 ] && safe_ports_artifacts+=("/etc/ipshield/safe-ports.v4")
if [ "${#safe_ports_artifacts[@]}" -gt 0 ]; then
  for f in "${safe_ports_artifacts[@]}"; do
    echo "  $f"
  done
  [ "$APPLY" -eq 1 ] && echo "  -> will be removed automatically."
else
  echo "  (none)"
fi

echo ""
log "${PREFIX}--- ufw before.rules backups ---"
ufw_backup_files=()
for f in /etc/ufw/before.rules.ipshield.bak /etc/ufw/before.rules.ipshield-transition.bak; do
  [ -f "$f" ] && ufw_backup_files+=("$f")
done
if [ "${#ufw_backup_files[@]}" -gt 0 ]; then
  for f in "${ufw_backup_files[@]}"; do
    echo "  $f"
  done
  [ "$APPLY" -eq 1 ] && echo "  -> will be removed automatically."
else
  echo "  (none)"
fi

echo ""

# --- Dry-run mode: exit here ---
if [ "$APPLY" -eq 0 ]; then
  log "[DRY-RUN] To actually apply: re-run with --apply"
  exit 0
fi

# --- Confirmation ---
if ! ask_yes_no "Confirm uninstall?" no; then
  log "Cancelled."
  exit 0
fi

# --- Apply ---
# The manager agent goes first: a running exchange could write its files again.
if [ -n "$agent_artifacts" ]; then
  log "Removing the manager agent and the refresh status..."
  agent_attached=0
  [ ! -e "$AGENT_DIR/token" ] || agent_attached=1
  remove_agent_units
  # Lock of agent-ipshield.sh, for an exchange started by hand.
  exec 8>/run/ipshield-agent.lock
  flock -w 120 8 || err "Warning: an agent exchange is still running."
  remove_agent_files
  log "Manager agent and refresh status removed."
  [ "$agent_attached" -eq 0 ] || log "Revoke this server in the manager console too."
  echo ""
fi

log "Removing rules..."
case "$FW" in
  iptables|nftables)
    remove_iptables_rules INPUT
    if [ "$DOCKER_PRESENT" -eq 1 ]; then
      remove_iptables_rules DOCKER-USER
    fi
    ;;
  firewalld)
    need_reload=0
    if remove_firewalld_rules INPUT; then need_reload=1; fi
    if remove_firewalld_rules DOCKER-USER; then need_reload=1; fi
    [ "$need_reload" -eq 1 ] && { firewall-cmd --reload >/dev/null || err "Warning: firewall-cmd --reload failed; firewalld runtime rules may be stale (re-run 'firewall-cmd --reload')."; }
    if [ "$DOCKER_PRESENT" -eq 1 ]; then
      remove_iptables_rules DOCKER-USER
    fi
    # Also sweep direct INPUT rules left by a previous iptables/nftables-backend
    # install (firewall switched without uninstalling first). Without this the
    # stale rules keep referencing the ipset and its destroy below fails.
    # Harmless on pure firewalld installs: the permanent direct rules were
    # already removed and reloaded above, so only orphans can match.
    remove_iptables_rules INPUT
    ;;
  ufw)
    # Remove ipshield rules from before.rules line-by-line (more robust than
    # restoring a generic backup, which can be stale: it may reference sets
    # that have since been destroyed -- e.g. blacklist-allow after a previous
    # WHITELIST=() run -- making "ufw reload" fail with "Set X doesn't exist"
    # and leaving the firewall in a partial state).
    # Targets: current SET_NAME, current WHITELIST_SET_NAME, plus any orphan
    # set name (referenced in before.rules but not present in `ipset list`).
    if [ -f /etc/ufw/before.rules ]; then
      sets_to_remove=()
      while IFS= read -r ref_set; do
        [ -z "$ref_set" ] && continue
        if [ "$ref_set" = "$SET_NAME" ] || [ "$ref_set" = "$WHITELIST_SET_NAME" ]; then
          sets_to_remove+=("$ref_set")
          continue
        fi
        if ! ipset list -n 2>/dev/null | awk -v s="$ref_set" '$0==s{f=1} END{exit(f?0:1)}'; then
          sets_to_remove+=("$ref_set")
        fi
      done < <(grep -oE -- "--match-set [^ ]+ src" /etc/ufw/before.rules 2>/dev/null | awk '{print $2}' | sort -u)

      if [ "${#sets_to_remove[@]}" -gt 0 ]; then
        # Snapshot for rollback if ufw reload fails.
        snapshot=/etc/ufw/before.rules.ipshield.uninstall.snapshot
        cp /etc/ufw/before.rules "$snapshot"
        for ref_set in "${sets_to_remove[@]}"; do
          # Escape BRE metacharacters (and '|', the sed address delimiter):
          # orphan names parsed from before.rules may come from other tools and
          # carry regex-special chars that would mis-target or break the
          # deletion. Same hardening as _ufw_preflight_ipsets in
          # update-ipshield.sh.
          ref_set_re="$(printf '%s' "$ref_set" | sed 's/[\\.[*^$|]/\\&/g')"
          sed -i "\\|^-A ufw-before-input .*--match-set $ref_set_re src |d" /etc/ufw/before.rules
        done
        log "Removed ipshield/orphan rules from /etc/ufw/before.rules: ${sets_to_remove[*]}"
        if ! ufw reload; then
          err "ufw reload failed; restoring pre-uninstall snapshot."
          cp "$snapshot" /etc/ufw/before.rules || err "Failed to restore the before.rules snapshot; inspect /etc/ufw/before.rules manually."
          ufw reload || err "ufw reload still failing after rollback. Inspect /etc/ufw/before.rules manually."
        fi
        rm -f "$snapshot"
      fi
    fi
    if [ "$DOCKER_PRESENT" -eq 1 ]; then
      remove_iptables_rules DOCKER-USER
    fi
    # Also sweep direct INPUT rules left by a previous iptables/nftables-backend
    # install (firewall switched without uninstalling first). Without this the
    # stale rules keep referencing the ipset and its destroy below fails.
    # Harmless on pure ufw installs: ipshield rules live in ufw-before-input
    # (already cleaned above), and INPUT only carries ufw jump rules that never
    # match the ipshield patterns.
    remove_iptables_rules INPUT
    ;;
esac

log "Destroying ipsets..."
for set in "$SET_NAME" "$WHITELIST_SET_NAME"; do
  if ipset list -n 2>/dev/null | awk -v s="$set" '$0==s{found=1} END{exit(found?0:1)}'; then
    if ipset destroy "$set" 2>/dev/null; then
      log "  $set destroyed."
    else
      err "  $set: cannot destroy (still referenced?)."
    fi
  fi
done

# --- ipset restore service removal (auto) ---
if [ -f "$restore_service" ]; then
  echo ""
  log "Removing ipshield-restore.service..."
  systemctl disable --now ipshield-restore.service 2>/dev/null || true
  rm -f "$restore_service"
  systemctl daemon-reload 2>/dev/null || true
  log "ipshield-restore.service removed."
fi

# --- Apply service removal (auto) ---
apply_service="/etc/systemd/system/ipshield-apply.service"
if [ -f "$apply_service" ]; then
  echo ""
  log "Removing ipshield-apply.service..."
  systemctl disable --now ipshield-apply.service 2>/dev/null || true
  rm -f "$apply_service"
  systemctl daemon-reload 2>/dev/null || true
  log "ipshield-apply.service removed."
fi

# --- nftables persistence drop-in removal (auto) ---
nft_dropin_path="/etc/systemd/system/nftables.service.d/ipshield.conf"
nft_dropin_dir="$(dirname "$nft_dropin_path")"
if [ -f "$nft_dropin_path" ]; then
  echo ""
  log "Removing nftables.service drop-in..."
  log "Note: this restores the default ExecStop=nft flush ruleset,"
  log "which will wipe iptables-nft tables on the next systemctl restart."
  rm -f "$nft_dropin_path"
  rmdir "$nft_dropin_dir" 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  log "nftables.service drop-in removed."
fi

# --- /etc/nftables.conf restore (auto) ---
nft_conf_path="/etc/nftables.conf"
nft_conf_bak="${nft_conf_path}.ipshield.bak"
nft_conf_was_patched=0
if [ -f "$nft_conf_path" ] && grep -qE '^[[:space:]]*#[[:space:]]*flush ruleset[[:space:]]+# disabled by ipshield' "$nft_conf_path"; then
  nft_conf_was_patched=1
fi
if [ "$nft_conf_was_patched" -eq 1 ] || [ -f "$nft_conf_bak" ]; then
  echo ""
  if [ -f "$nft_conf_bak" ]; then
    cp -a "$nft_conf_bak" "$nft_conf_path"
    rm -f "$nft_conf_bak"
    log "Restored $nft_conf_path from backup."
  else
    log "No $nft_conf_bak backup found; leaving $nft_conf_path untouched. Edit it manually if needed."
  fi
fi

# --- safe-ports service + config removal (auto) ---
safe_ports_service="/etc/systemd/system/ipshield-safe-ports.service"
safe_ports_files=()
[ -f /etc/ipshield/safe-ports.nft ] && safe_ports_files+=("/etc/ipshield/safe-ports.nft")
[ -f /etc/ipshield/safe-ports.v4 ] && safe_ports_files+=("/etc/ipshield/safe-ports.v4")
if [ -f "$safe_ports_service" ] || [ "${#safe_ports_files[@]}" -gt 0 ]; then
  echo ""
  log "Removing safe-ports persistence..."
  log "Note: this does NOT close already-open ports in the running firewall;"
  log "it only stops them from being reapplied at the next boot."
  if [ -f "$safe_ports_service" ]; then
    systemctl disable --now ipshield-safe-ports.service 2>/dev/null || true
    rm -f "$safe_ports_service"
    systemctl daemon-reload 2>/dev/null || true
  fi
  for f in "${safe_ports_files[@]}"; do
    rm -f "$f"
  done
  rmdir /etc/ipshield 2>/dev/null || true
  log "Safe-ports persistence removed."
fi

# --- systemd timer + service removal (auto) ---
update_timer="/etc/systemd/system/ipshield.timer"
update_service="/etc/systemd/system/ipshield.service"
if [ -f "$update_timer" ] || [ -f "$update_service" ]; then
  echo ""
  log "Removing ipshield.timer + ipshield.service..."
  systemctl disable --now ipshield.timer 2>/dev/null || true
  rm -f "$update_timer" "$update_service"
  # systemd keeps /var/lib/systemd/timers/stamp-<unit>.timer across
  # disable+rm. If left behind, a reinstall sees the stale stamp, considers
  # OnBootSec=2min already satisfied in this boot session and OnCalendar
  # slots not missed, and the freshly enabled timer waits silently until
  # the next 00/08/16:00 slot -- leaving the host unprotected for up to 8h.
  rm -f /var/lib/systemd/timers/stamp-ipshield.timer
  systemctl daemon-reload 2>/dev/null || true
  log "ipshield.timer + ipshield.service removed."
fi

# --- ufw before.rules backup removal (auto) ---
if [ "${#ufw_backup_files[@]}" -gt 0 ]; then
  echo ""
  log "Removing ufw before.rules backups..."
  for f in "${ufw_backup_files[@]}"; do
    rm -f "$f"
    log "  $f removed."
  done
fi

# --- Optional config + persistence file removal ---
if [ "${#data_files[@]}" -gt 0 ] || [ "$source_cache_present" -eq 1 ] || [ "$lookup_cache_present" -eq 1 ]; then
  echo ""
  log "ipshield configuration + persistence files found:"
  for f in "${data_files[@]}"; do
    echo "    $f"
  done
  if [ "$source_cache_present" -eq 1 ]; then
    echo "    $SOURCE_CACHE_DIR/ (per-source last-known-good cache)"
  fi
  if [ "$lookup_cache_present" -eq 1 ]; then
    echo "    $LOOKUP_CACHE_DIR/ (lookup-ip blocklist mirror cache)"
  fi
  if ask_yes_no "Remove them?" yes; then
    for f in "${data_files[@]}"; do
      if rm -f "$f" 2>/dev/null; then
        log "  $f removed."
      else
        err "  Cannot remove $f."
      fi
    done
    if [ "$source_cache_present" -eq 1 ]; then
      # Strip the LKG cache contents and the dir itself. Keep the operation
      # scoped: only touch the configured path (never recurse blindly).
      find "$SOURCE_CACHE_DIR" -maxdepth 1 -type f -delete 2>/dev/null || true
      rmdir "$SOURCE_CACHE_DIR" 2>/dev/null || true
      log "  $SOURCE_CACHE_DIR/ removed."
    fi
    if [ "$lookup_cache_present" -eq 1 ]; then
      # Same scoping as the LKG cache: only top-level files in the
      # hardcoded lookup cache directory, no recursion.
      find "$LOOKUP_CACHE_DIR" -maxdepth 1 -type f -delete 2>/dev/null || true
      rmdir "$LOOKUP_CACHE_DIR" 2>/dev/null || true
      log "  $LOOKUP_CACHE_DIR/ removed."
      # Also drop the /var/cache/ipshield/ parent if empty.
      rmdir /var/cache/ipshield 2>/dev/null || true
    fi
    # Drop the persistence parent directory only when empty: leftover empty
    # /var/lib/ipshield/ was visible after the runtime uninstall on the VM.
    if [ -n "${IPSET_SAVE_FILE:-}" ]; then
      save_dir="$(dirname "$IPSET_SAVE_FILE")"
      case "$save_dir" in
        /var/lib/ipshield|/var/lib/ipshield/)
          rmdir "$save_dir" 2>/dev/null || true
          ;;
      esac
    fi
  else
    log "Configuration + persistence files kept."
  fi
fi

# --- rsyslog + logrotate config removal (auto) ---
log_configs=(/etc/rsyslog.d/30-ipshield.conf /etc/logrotate.d/update-ipshield /etc/logrotate.d/ipshield)
present_log_configs=()
for f in "${log_configs[@]}"; do
  [ -f "$f" ] && present_log_configs+=("$f")
done
if [ "${#present_log_configs[@]}" -gt 0 ]; then
  echo ""
  log "Removing rsyslog filter + logrotate configs..."
  restart_rsyslog=0
  for f in "${present_log_configs[@]}"; do
    if rm -f "$f" 2>/dev/null; then
      log "  $f removed."
      [[ "$f" == /etc/rsyslog.d/* ]] && restart_rsyslog=1
    else
      err "  Cannot remove $f."
    fi
  done
  if [ "$restart_rsyslog" -eq 1 ]; then
    if systemctl restart rsyslog 2>/dev/null; then
      log "rsyslog restarted."
    else
      err "Cannot restart rsyslog."
    fi
  fi
fi

# --- Optional log file removal ---
if [ "${#log_files[@]}" -gt 0 ]; then
  echo ""
  log "ipshield log files found:"
  for f in "${log_files[@]}"; do
    echo "    $f"
  done
  log "Journald/kernel entries are not purged; journal vacuuming is global."
  if ask_yes_no "Remove ipshield log files?" yes; then
    for f in "${log_files[@]}"; do
      if rm -f "$f" 2>/dev/null; then
        log "  $f removed."
      else
        err "  Cannot remove $f."
      fi
    done
  else
    log "Log files kept."
  fi
fi

echo ""
log "Uninstall complete."
