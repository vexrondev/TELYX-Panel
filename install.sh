#!/usr/bin/env bash
# =============================================================================
#  TELYX installer and manager
#
#  Install (interactive menu):
#    sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/vexrondev/TELYX-Panel/main/install.sh)"
#
#  Scripted use:
#    sudo bash install.sh --install | --password | --update | --uninstall | --status | --check
#
#  Optional environment variables:
#    TELYX_DOMAIN           domain name for the panel (certificate from Let's Encrypt)
#    TELYX_PUBLIC_HOST      server IP address when no domain is used
#    TELYX_WEB_PORT         HTTPS port of the panel                 (default 8443)
#    TELYX_PORT             loopback port of the panel service      (default 8080)
#    TELYX_PROXY_PORT       public TCP port of the proxy            (default 443)
#    TELYX_ADMIN_USER       panel username for the first install    (default: random)
#    TELYX_ADMIN_PASSWORD   panel password for the first install    (default: random)
#    TELYX_BINARY           prebuilt telyx binary (skips building)
#    TELYX_CADDY_BINARY     prebuilt caddy binary (skips download)
#    TELYX_ARCHIVE_URL      source archive (advanced)
# =============================================================================
set -uo pipefail
umask 077

readonly REPO_SLUG="vexrondev/TELYX-Panel"
readonly RELEASE_API_URL="${TELYX_RELEASE_API_URL:-https://api.github.com/repos/${REPO_SLUG}/releases/latest}"
readonly MIN_FREE_KB=1048576          # 1 GiB needed to compile TELYX
readonly REPO_VERSION_URL="${TELYX_VERSION_URL:-https://raw.githubusercontent.com/${REPO_SLUG}/main/VERSION}"
SOURCE_VERSION=""
SOURCE_FINGERPRINT=""
readonly CADDY_API_URL="${TELYX_CADDY_API_URL:-https://api.github.com/repos/caddyserver/caddy/releases/latest}"
readonly GO_ROOT="/usr/local/go"
readonly GO_MIN_MINOR=24
readonly UNIT=telyx.service
readonly WEB_UNIT=telyx-web.service
readonly SERVICE_USER=telyx

PREFIX="${TELYX_PREFIX:-/opt/telyx}"
STATE_DIR="${TELYX_STATE_DIR:-/var/lib/telyx}"
CONF_DIR="${TELYX_CONF_DIR:-/etc/telyx}"
SYSTEMD_DIR="${TELYX_SYSTEMD_DIR:-/etc/systemd/system}"
SKIP_SYSTEMD="${TELYX_SKIP_SYSTEMD:-0}"
SKIP_ROOT_CHECK="${TELYX_SKIP_ROOT_CHECK:-0}"
ADMIN_PASSWORD="${TELYX_ADMIN_PASSWORD:-}"
unset TELYX_ADMIN_PASSWORD

# Runtime state (set by read_configuration / configure_web)
PANEL_PORT=8080
PROXY_PORT=443
WEB_PORT=8443
PUBLIC_HOST=""
WEB_MODE=""            # "domain" or "ip"
TEMP_DIR=""
SOURCE_TMP=""
SOURCE_DIR=""
RELEASE=""
PREVIOUS=""
PREVIOUS_ACTIVE=0
PREVIOUS_ENABLED=0
ACTIVATING=0
COMMITTED=0
CREATED_AUTH=0
INSTALL_USER=""
INSTALL_PASSWORD=""

# ------------------------------------------------------------------ output ---
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RST=$'\e[0m'; C_BOLD=$'\e[1m'; C_TEAL=$'\e[38;5;37m'; C_GOLD=$'\e[38;5;178m'
  C_GREEN=$'\e[38;5;78m'; C_RED=$'\e[38;5;203m'; C_GREY=$'\e[38;5;244m'
else
  C_RST=""; C_BOLD=""; C_TEAL=""; C_GOLD=""; C_GREEN=""; C_RED=""; C_GREY=""
fi
info() { printf '%s  %s\n' "${C_TEAL}›${C_RST}" "$*"; }
ok()   { printf '%s  %s\n' "${C_GREEN}✔${C_RST}" "$*"; }
warn() { printf '%s  %s\n' "${C_GOLD}!${C_RST}" "$*" >&2; }
fail() { printf '%s  %s\n' "${C_RED}✖${C_RST}" "$*" >&2; return 1; }
rule() { printf '%s%s%s\n' "$C_GREY" "────────────────────────────────────────────────────────────" "$C_RST"; }

banner() {
  printf '%s' "${C_TEAL}${C_BOLD}"
  cat <<'ART'
████████╗███████╗██╗     ██╗   ██╗██╗  ██╗
╚══██╔══╝██╔════╝██║     ╚██╗ ██╔╝╚██╗██╔╝
   ██║   █████╗  ██║      ╚████╔╝  ╚███╔╝
   ██║   ██╔══╝  ██║       ╚██╔╝   ██╔██╗
   ██║   ███████╗███████╗   ██║   ██╔╝ ██╗
   ╚═╝   ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝
ART
  printf '%s' "$C_RST"
  printf '  %sTelegram proxy and control panel%s\n' "$C_BOLD" "$C_RST"
  printf '  %s%s%s\n\n' "$C_GREY" "https://github.com/${REPO_SLUG}" "$C_RST"
}

# --------------------------------------------------------------- cleanup -----
rollback() {
  local failed=0
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    if systemctl is-active --quiet "$UNIT"; then systemctl stop "$UNIT" || failed=1; fi
    if [[ "$PREVIOUS_ENABLED" == 0 ]] && systemctl is-enabled --quiet "$UNIT"; then
      systemctl disable "$UNIT" || failed=1
    fi
  fi
  if [[ -n "$PREVIOUS" ]]; then
    point_to_release "$PREVIOUS" || failed=1
  else
    rm -f -- "$PREFIX/current" || failed=1
  fi
  if [[ -e "$TEMP_DIR/previous.service" || -L "$TEMP_DIR/previous.service" ]]; then
    replace_file "$TEMP_DIR/previous.service" "$SYSTEMD_DIR/$UNIT" 0644 || failed=1
  else
    rm -f -- "$SYSTEMD_DIR/$UNIT" || failed=1
  fi
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    systemctl daemon-reload || failed=1
    if [[ "$PREVIOUS_ACTIVE" == 1 ]]; then systemctl start "$UNIT" || failed=1; fi
  fi
  if [[ "$failed" == 0 ]]; then
    info "The previous TELYX service configuration was restored."
  else
    fail "Rollback was incomplete. Check: systemctl status $UNIT" || true
  fi
}

cleanup() {
  if [[ "$ACTIVATING" == 1 && "$COMMITTED" == 0 ]]; then rollback; fi
  if [[ "$COMMITTED" == 0 && "$CREATED_AUTH" == 1 ]]; then rm -f -- "$STATE_DIR/auth.json"; fi
  if [[ -n "$RELEASE" && "$COMMITTED" == 0 && "$(readlink -- "$PREFIX/current" 2>/dev/null)" != "$RELEASE" ]]; then
    rm -rf -- "$RELEASE"
  fi
  [[ -n "$TEMP_DIR" ]] && rm -rf -- "$TEMP_DIR"
  [[ -n "$SOURCE_TMP" ]] && rm -rf -- "$SOURCE_TMP"
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --------------------------------------------------------------- helpers -----
replace_file() {
  local source="$1" destination="$2" mode="$3" temporary
  temporary="$(mktemp "${destination%/*}/.telyx.XXXXXXXX")" || return 1
  if [[ -L "$source" ]]; then
    if ! rm -f -- "$temporary" || ! ln -s -- "$(readlink -- "$source")" "$temporary"; then
      rm -f -- "$temporary"; return 1
    fi
  elif ! install -m "$mode" -- "$source" "$temporary"; then
    rm -f -- "$temporary"; return 1
  fi
  if ! mv -fT -- "$temporary" "$destination"; then rm -f -- "$temporary"; return 1; fi
}

point_to_release() {
  local target="$1" temporary="$PREFIX/.current.${RELEASE##*/}"
  rm -f -- "$temporary" && ln -s -- "$target" "$temporary" && mv -fT -- "$temporary" "$PREFIX/current"
}

require_root() {
  if [[ "$EUID" != 0 && ( "$SKIP_ROOT_CHECK" != 1 || "$SKIP_SYSTEMD" != 1 ) ]]; then
    fail "This action needs root. Run it with sudo."
    return 1
  fi
}

validate_paths() {
  local path
  for path in "$PREFIX" "$CONF_DIR" "$STATE_DIR" "$SYSTEMD_DIR"; do
    if [[ ! "$path" =~ ^/[A-Za-z0-9._/-]+$ || "$(realpath -m -- "$path")" != "$path" ]]; then
      fail "TELYX directories must be canonical absolute paths without spaces: $path"
      return 1
    fi
  done
}

valid_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }

valid_ipv4() {
  local ip="$1" octet
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for octet in "${BASH_REMATCH[@]:1}"; do (( 10#$octet <= 255 )) || return 1; done
}

valid_ip_or_host() {
  local value="$1"
  [[ "$value" =~ ^[A-Za-z0-9._:-]{1,253}$ ]] || return 1
  [[ "$value" == *:* ]] && return 0
  valid_ipv4 "$value" && return 0
  valid_domain "$value"
}

valid_domain() {
  local domain="$1"
  [[ ${#domain} -le 253 ]] || return 1
  [[ "$domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]] || return 1
  valid_ipv4 "$domain" && return 1
  return 0
}

valid_username() { [[ "$1" =~ ^[A-Za-z0-9_.-]{1,32}$ ]]; }

is_installed() { [[ -x "$PREFIX/current/telyx" && -f "$STATE_DIR/auth.json" ]]; }

installed_version() {
  if [[ -f "$PREFIX/current/VERSION" ]]; then head -n1 -- "$PREFIX/current/VERSION"; else echo "unknown"; fi
}

ask_yes_no() {
  # ask_yes_no QUESTION DEFAULT(y|n) -> returns 0 for yes
  local question="$1" default="${2:-n}" answer hint="[y/N]"
  [[ "$default" == y ]] && hint="[Y/n]"
  read -r -p "$question $hint " answer || return 1
  answer="${answer:-$default}"
  [[ "$answer" =~ ^[Yy]([Ee][Ss])?$ ]]
}

random_username() {
  python3 -c 'import secrets,string; a=string.ascii_lowercase+string.digits; print("telyx"+"".join(secrets.choice(a) for _ in range(5)))'
}

random_password() {
  python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("".join(secrets.choice(a) for _ in range(20)))'
}

detect_public_ip() {
  local ip=""
  if command -v curl >/dev/null 2>&1; then
    ip="$(curl -4fsS --max-time 6 https://api.ipify.org 2>/dev/null || true)"
  fi
  if ! valid_ipv4 "$ip" && command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)"
  fi
  valid_ipv4 "$ip" && printf '%s' "$ip"
  return 0
}

check_commands() {
  local cmd missing=()
  for cmd in python3 curl tar install realpath flock openssl sort; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  if (( ${#missing[@]} > 0 )); then
    fail "Missing required tools: ${missing[*]}. Install them and run again."
    return 1
  fi
}

# ------------------------------------------------------------ configuration --
read_configuration() {
  local file="$CONF_DIR/listeners.conf" key value
  if [[ -L "$file" || ( -e "$file" && ! -f "$file" ) ]]; then
    fail "Expected a regular file at $file."; return 1
  fi
  if [[ -f "$file" ]]; then
    while IFS='=' read -r key value || [[ -n "$key" ]]; do
      case "$key" in
        PANEL_PORT) PANEL_PORT="$value" ;;
        PROXY_PORT) PROXY_PORT="$value" ;;
        WEB_PORT)   WEB_PORT="$value" ;;
        PUBLIC_HOST) PUBLIC_HOST="$value" ;;
        WEB_MODE)   WEB_MODE="$value" ;;
      esac
    done <"$file"
  fi
  PANEL_PORT="${TELYX_PORT:-$PANEL_PORT}"
  PROXY_PORT="${TELYX_PROXY_PORT:-$PROXY_PORT}"
  WEB_PORT="${TELYX_WEB_PORT:-$WEB_PORT}"
  if ! valid_port "$PANEL_PORT" || ! valid_port "$PROXY_PORT" || ! valid_port "$WEB_PORT"; then
    fail "Ports must be numbers from 1 to 65535."
    return 1
  fi
  PANEL_PORT="$((10#$PANEL_PORT))"; PROXY_PORT="$((10#$PROXY_PORT))"; WEB_PORT="$((10#$WEB_PORT))"
  if (( PANEL_PORT < 1024 || PANEL_PORT == PROXY_PORT || PANEL_PORT == WEB_PORT || PROXY_PORT == WEB_PORT )); then
    fail "Panel (loopback), proxy and HTTPS ports must all be different; the loopback port must be 1024 or higher."
    return 1
  fi
}

write_configuration() {
  local temporary
  temporary="$(mktemp "$TEMP_DIR/listeners.XXXXXXXX")" || return 1
  printf 'PANEL_PORT=%s\nPROXY_PORT=%s\nWEB_PORT=%s\nPUBLIC_HOST=%s\nWEB_MODE=%s\n' \
    "$PANEL_PORT" "$PROXY_PORT" "$WEB_PORT" "$PUBLIC_HOST" "$WEB_MODE" >"$temporary" || return 1
  replace_file "$temporary" "$CONF_DIR/listeners.conf" 0640
}

managed_directory() {
  local mode="$1" owner="$2" path="$3"
  if [[ -L "$path" ]]; then fail "Expected a directory, found a symbolic link: $path"; return 1; fi
  if [[ "$EUID" == 0 ]]; then
    install -d -m "$mode" -o "$owner" -g "$owner" -- "$path"
  else
    install -d -m "$mode" -- "$path"
  fi
}

lock_installation() {
  mkdir -p -- "$CONF_DIR" || return 1
  exec 9>"$CONF_DIR/.install.lock" || return 1
  flock -n 9 || { fail "Another TELYX operation is already running."; return 1; }
}

initialize_locations() {
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    command -v systemctl >/dev/null || { fail "This installer requires systemd."; return 1; }
    if ! getent group "$SERVICE_USER" >/dev/null; then groupadd --system "$SERVICE_USER" || return 1; fi
    if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
      useradd --system --gid "$SERVICE_USER" --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER" || return 1
    fi
  fi
  local owner=root
  [[ "$SKIP_SYSTEMD" != 1 ]] && owner="$SERVICE_USER"
  managed_directory 0755 root "$PREFIX" && managed_directory 0755 root "$PREFIX/bin" &&
    managed_directory 0755 root "$PREFIX/releases" && managed_directory 0700 "$owner" "$STATE_DIR" &&
    managed_directory 0700 "$owner" "$STATE_DIR/caddy" && managed_directory 0700 "$owner" "$STATE_DIR/caddy/config" &&
    managed_directory 0700 "$owner" "$STATE_DIR/caddy/data" || return 1
  managed_directory 0750 root "$CONF_DIR" || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then chown root:"$SERVICE_USER" "$CONF_DIR" || return 1; fi
  if [[ ! -d "$SYSTEMD_DIR" ]]; then managed_directory 0755 root "$SYSTEMD_DIR" || return 1; fi
  lock_installation
}

as_service() {
  if [[ "$SKIP_SYSTEMD" == 1 ]]; then "$@"; else runuser -u "$SERVICE_USER" -g "$SERVICE_USER" -- "$@"; fi
}

# ------------------------------------------------------- source and tooling --
local_source_dir() {
  local candidate=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    candidate="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  fi
  if [[ -n "$candidate" && -f "$candidate/go.mod" && -d "$candidate/cmd/telyx" && -f "$candidate/VERSION" ]]; then
    printf '%s' "$candidate"
  fi
}

valid_release_version() { [[ "$1" =~ ^[A-Za-z0-9._+-]{1,64}$ ]]; }

release_version() {
  local tag="$1"
  if [[ "$tag" =~ ^v\.([0-9]+(\.[0-9]+)+)$ ]]; then
    printf '%s' "${BASH_REMATCH[1]}"
  else
    printf '%s' "${tag#v}"
  fi
}

fingerprint_local_source() {
  python3 - "$SOURCE_DIR" "${TELYX_BINARY:-}" <<'PY'
import hashlib
import os
import sys
from pathlib import Path

source = Path(sys.argv[1])
binary = sys.argv[2]
fingerprint = hashlib.sha256()

def add_file(label, path):
    if not path.is_file():
        raise OSError(f"Not a regular file: {path}")
    content = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            content.update(block)
    fingerprint.update(os.fsencode(label) + b"\0" + content.digest())

def raise_walk_error(error):
    raise error

try:
    inputs = [source / "VERSION", source / "deploy/telyx.service.in"]
    if binary:
        add_file("prebuilt/telyx", Path(binary))
    else:
        inputs.append(source / "go.mod")
        if (source / "go.sum").is_file():
            inputs.append(source / "go.sum")
        for folder in ("cmd", "internal", "web"):
            for directory, _, filenames in os.walk(source / folder, onerror=raise_walk_error):
                inputs.extend(Path(directory) / name for name in filenames)
    for path in sorted(inputs):
        add_file(path.relative_to(source).as_posix(), path)
except OSError as error:
    sys.exit(f"Could not fingerprint the local build inputs: {error}")
print(fingerprint.hexdigest())
PY
}

latest_release_tag() {
  # Prints the tag of the newest GitHub release (for example v3.3.1), or nothing.
  curl -fsSL --connect-timeout 10 --max-time 15 "$RELEASE_API_URL" 2>/dev/null \
    | python3 -c 'import json,sys
try:
    print(json.load(sys.stdin).get("tag_name", ""))
except Exception:
    pass' 2>/dev/null
}

ensure_source() {
  [[ -n "$SOURCE_DIR" ]] && return 0
  SOURCE_DIR="$(local_source_dir)"
  if [[ -n "$SOURCE_DIR" ]]; then
    SOURCE_FINGERPRINT="$(fingerprint_local_source)" || return 1
    return 0
  fi
  local tag archive
  tag="$(latest_release_tag)"
  if [[ -n "${TELYX_ARCHIVE_URL:-}" ]]; then
    archive="$TELYX_ARCHIVE_URL"
  elif [[ -n "$tag" ]]; then
    archive="https://github.com/${REPO_SLUG}/archive/refs/tags/${tag}.tar.gz"
  else
    archive="https://github.com/${REPO_SLUG}/archive/refs/heads/main.tar.gz"
    warn "No GitHub release was found; building the main branch."
  fi
  SOURCE_TMP="$(mktemp -d -t telyx-source.XXXXXXXX)" || return 1
  info "Downloading TELYX source from GitHub …"
  curl -fsSL --retry 2 --connect-timeout 15 --max-time 300 -o "$SOURCE_TMP/source.tar.gz" "$archive" \
    || { fail "Could not download TELYX from GitHub. Check the internet connection."; return 1; }
  mkdir -- "$SOURCE_TMP/src" && tar -xzf "$SOURCE_TMP/source.tar.gz" -C "$SOURCE_TMP/src" --strip-components=1 \
    || { fail "The downloaded archive is invalid."; return 1; }
  if [[ ! -f "$SOURCE_TMP/src/go.mod" || ! -d "$SOURCE_TMP/src/cmd/telyx" || ! -f "$SOURCE_TMP/src/VERSION" ]]; then
    fail "The downloaded source is incomplete."
    return 1
  fi
  SOURCE_DIR="$SOURCE_TMP/src"
  if [[ -n "$tag" ]]; then SOURCE_VERSION="$(release_version "$tag")"; fi
  if [[ -z "$SOURCE_VERSION" ]]; then SOURCE_VERSION="$(head -n1 -- "$SOURCE_DIR/VERSION" | tr -d '\r')"; fi
  return 0
}

check_disk_space() {
  local free_kb mount
  free_kb="$(df -Pk -- "$PREFIX" | awk 'NR==2 {print $4}')"
  mount="$(df -P -- "$PREFIX" | awk 'NR==2 {print $6}')"
  if [[ -z "$free_kb" || "$free_kb" -lt "$MIN_FREE_KB" ]]; then
    fail "Not enough free disk space on $mount: TELYX needs at least 1 GB to build. Free space and run again."
    return 1
  fi
}

go_version_ok() {
  local output
  output="$("$1" version 2>/dev/null)" || return 1
  if [[ "$output" =~ go([0-9]+)\.([0-9]+) ]]; then
    local major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}"
    (( major > 1 || ( major == 1 && minor >= GO_MIN_MINOR ) ))
  else
    return 1
  fi
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'amd64' ;;
    aarch64|arm64) printf 'arm64' ;;
    *) fail "Unsupported CPU architecture: $(uname -m)"; return 1 ;;
  esac
}

ensure_go() {
  if [[ -x "$GO_ROOT/bin/go" ]] && go_version_ok "$GO_ROOT/bin/go"; then return 0; fi
  if command -v go >/dev/null 2>&1 && go_version_ok "$(command -v go)"; then return 0; fi
  info "Installing the official stable Go toolchain …"
  local arch json file sha tmp status
  arch="$(detect_arch)" || return 1
  json="$(curl -fsSL --connect-timeout 15 'https://go.dev/dl/?mode=json')" || { fail "Could not reach go.dev."; return 1; }
  read -r file sha <<<"$(python3 -c '
import json, sys
arch = sys.argv[1]
for release in json.load(sys.stdin):
    if not release.get("stable"):
        continue
    for item in release.get("files", []):
        if item.get("os") == "linux" and item.get("arch") == arch and item.get("kind") == "archive":
            print(item["filename"], item["sha256"])
            sys.exit(0)
sys.exit(1)' "$arch" <<<"$json")" || { fail "No stable Go archive was found for $arch."; return 1; }
  tmp="$(mktemp -d -t telyx-go.XXXXXXXX)" || return 1
  curl -fsSL --connect-timeout 15 --max-time 900 -o "$tmp/$file" "https://go.dev/dl/$file" \
    || { rm -rf -- "$tmp"; fail "Downloading Go failed."; return 1; }
  if [[ "$(sha256_of "$tmp/$file")" != "$sha" ]]; then
    rm -rf -- "$tmp"; fail "The Go archive checksum does not match."; return 1
  fi
  rm -rf -- "$GO_ROOT" && tar -C /usr/local -xzf "$tmp/$file"
  status=$?
  rm -rf -- "$tmp"
  (( status == 0 )) || { fail "Installing Go failed."; return 1; }
  go_version_ok "$GO_ROOT/bin/go" || { fail "The installed Go is older than 1.$GO_MIN_MINOR."; return 1; }
  ok "Installed $("$GO_ROOT/bin/go" version)"
}

# checksum_for CHECKSUM_FILE ASSET_NAME -> prints the SHA-256 published for that file.
# Accepts "hash  name", "hash *name", "hash ./name" and "hash path/name" lines.
checksum_for() {
  python3 - "$1" "$2" <<'PY'
import os, sys
path, wanted = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as fh:
    for line in fh:
        parts = line.split()
        if len(parts) < 2 or len(parts[0]) != 64:
            continue
        name = os.path.basename(parts[-1].lstrip("*"))
        if name == wanted:
            print(parts[0].lower())
            sys.exit(0)
sys.exit(1)
PY
}

# sha256_of FILE -> prints the SHA-256 of FILE.
sha256_of() {
  python3 - "$1" <<'PY'
import hashlib, sys
digest = hashlib.sha256()
with open(sys.argv[1], "rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        digest.update(chunk)
print(digest.hexdigest())
PY
}

# verify_sha256 CHECKSUM_FILE NAME FILE -> success only when the published digest matches.
verify_sha256() {
  local expected actual
  expected="$(checksum_for "$1" "$2")" || return 1
  actual="$(sha256_of "$3")" || return 1
  [[ "$actual" == "$expected" ]]
}

api_asset_digest() {
  # api_asset_digest RELEASE_JSON ASSET_NAME -> prints the sha256 GitHub publishes for it, or nothing.
  python3 -c '
import json, sys
name = sys.argv[1]
for asset in json.load(sys.stdin).get("assets", []):
    if asset.get("name") == name and str(asset.get("digest", "")).startswith("sha256:"):
        print(asset["digest"].split(":", 1)[1].lower())
        break
' "$2" <<<"$1" 2>/dev/null
}

caddy_archive_ok() {
  # caddy_archive_ok ARCHIVE CHECKSUM_FILE ASSET API_DIGEST
  # Accepts the archive when its SHA-256 equals the published checksum or GitHub's asset digest.
  local archive="$1" checksums="$2" asset="$3" api="$4" expected actual
  actual="$(sha256_of "$archive")" || return 1
  expected="$(checksum_for "$checksums" "$asset" 2>/dev/null || true)"
  if [[ -n "$expected" && "$actual" == "$expected" ]]; then return 0; fi
  if [[ -n "$api" && "$actual" == "$api" ]]; then
    warn "The checksum file does not match this archive; GitHub's published digest matches, so the archive is accepted."
    return 0
  fi
  warn "Expected ${expected:-<no entry in checksum file>} (checksum file) / ${api:-<no digest>} (GitHub)."
  warn "Downloaded archive hashes to $actual."
  return 1
}

ensure_caddy() {
  # Caddy is the HTTPS front end for the panel. It is installed under PREFIX/bin.
  local target="$PREFIX/bin/caddy" arch json tag version asset checksums
  if [[ -n "${TELYX_CADDY_BINARY:-}" ]]; then
    [[ -f "$TELYX_CADDY_BINARY" ]] || { fail "TELYX_CADDY_BINARY is not a file."; return 1; }
    install -m 0755 -- "$TELYX_CADDY_BINARY" "$target" || return 1
  elif [[ -x "$target" ]] && "$target" version >/dev/null 2>&1; then
    return 0
  else
    arch="$(detect_arch)" || return 1
    info "Downloading the Caddy HTTPS server …"
    json="$(curl -fsSL --connect-timeout 15 "$CADDY_API_URL")" || { fail "Could not reach the Caddy release API."; return 1; }
    tag="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])' <<<"$json")" \
      || { fail "Could not read the Caddy release."; return 1; }
    version="${tag#v}"
    asset="caddy_${version}_linux_${arch}.tar.gz"
    checksums="caddy_${version}_checksums.txt"
    local work
    work="$(mktemp -d -t telyx-caddy.XXXXXXXX)" || return 1
    local base="${TELYX_CADDY_DOWNLOAD_BASE:-https://github.com/caddyserver/caddy/releases/download/${tag}}"
    curl -fsSL --connect-timeout 15 --max-time 300 -o "$work/$asset" "$base/$asset" \
      && curl -fsSL --connect-timeout 15 -o "$work/$checksums" "$base/$checksums" \
      || { rm -rf -- "$work"; fail "Downloading Caddy failed."; return 1; }
    local digest attempt verified=0
    digest="$(api_asset_digest "$json" "$asset")"
    for attempt in 1 2; do
      if caddy_archive_ok "$work/$asset" "$work/$checksums" "$asset" "$digest"; then verified=1; break; fi
      if (( attempt == 1 )); then
        warn "Verification failed; downloading the Caddy archive again …"
        curl -fsSL --connect-timeout 15 --max-time 300 -o "$work/$asset" "$base/$asset" || break
      fi
    done
    if (( verified == 0 )); then
      rm -rf -- "$work"; fail "Caddy could not be verified. Installation stopped; nothing was changed."; return 1
    fi
    tar -xzf "$work/$asset" -C "$work" caddy && install -m 0755 -- "$work/caddy" "$target"
    local status=$?
    rm -rf -- "$work"
    (( status == 0 )) || { fail "Installing Caddy failed."; return 1; }
  fi
  "$target" version >/dev/null 2>&1 || { fail "The Caddy binary does not run."; return 1; }
  ok "Caddy is ready ($("$target" version 2>/dev/null | head -n1))"
}

build_release() {
  local build_user="" build_uid builder_home builder_path account version built_version
  version="${SOURCE_VERSION:-$(head -n1 -- "$SOURCE_DIR/VERSION")}" || return 1
  if ! valid_release_version "$version"; then fail "The VERSION file is invalid."; return 1; fi
  if [[ -n "${TELYX_BINARY:-}" ]]; then
    [[ -f "$TELYX_BINARY" ]] || { fail "TELYX_BINARY must be a file."; return 1; }
    install -m 0755 -- "$TELYX_BINARY" "$RELEASE/telyx" || return 1
  else
    check_disk_space || return 1
    ensure_go || return 1
    info "Building TELYX $version …"
    if [[ "$EUID" == 0 ]]; then
      builder_path="$GO_ROOT/bin:/usr/local/bin:/usr/bin:/bin"
      if [[ "${SUDO_UID:-}" =~ ^[1-9][0-9]*$ ]]; then
        build_user="$(id -un "$SUDO_UID")" || return 1
      else
        build_user=nobody
      fi
      if ! build_uid="$(id -u "$build_user")" || [[ "$build_uid" == 0 ]]; then
        fail "Building needs an unprivileged account."
        return 1
      fi
      account="$(getent passwd "$build_user")" || return 1
      IFS=: read -r _ _ _ _ _ builder_home _ <<<"$account"
      builder_path="$GO_ROOT/bin:$builder_home/.local/bin:/usr/local/bin:/usr/bin:/bin"
      mkdir -m 0700 -- "$TEMP_DIR/build" "$TEMP_DIR/build/home" "$TEMP_DIR/build/tmp" || return 1
      chmod 0711 -- "$TEMP_DIR" || return 1
      cp -R -- "$SOURCE_DIR/go.mod" "$SOURCE_DIR/cmd" "$SOURCE_DIR/internal" "$SOURCE_DIR/web" "$TEMP_DIR/build/" || return 1
      if [[ -f "$SOURCE_DIR/go.sum" ]]; then cp -- "$SOURCE_DIR/go.sum" "$TEMP_DIR/build/" || return 1; fi
      chown -R -- "$build_uid:$(id -g "$build_user")" "$TEMP_DIR/build" || return 1
      runuser -u "$build_user" -- env -i PATH="$builder_path" HOME="$TEMP_DIR/build/home" GOENV=off \
        TMPDIR="$TEMP_DIR/build/tmp" GOTMPDIR="$TEMP_DIR/build/tmp" \
        CGO_ENABLED=0 GOTOOLCHAIN=local GOCACHE="$TEMP_DIR/build/cache" GOMODCACHE="$TEMP_DIR/build/modules" \
        go -C "$TEMP_DIR/build" build -trimpath -buildvcs=false -ldflags "-X=main.version=$version" \
        -o "$TEMP_DIR/build/telyx" ./cmd/telyx \
        || { fail "Building TELYX failed. The compiler output is shown above."; return 1; }
    else
      mkdir -m 0700 -- "$TEMP_DIR/build" || return 1
      CGO_ENABLED=0 GOTOOLCHAIN=local GOTMPDIR="$TEMP_DIR/build" go -C "$SOURCE_DIR" build -trimpath -buildvcs=false \
        -ldflags "-X=main.version=$version" -o "$TEMP_DIR/build/telyx" ./cmd/telyx \
        || { fail "Building TELYX failed."; return 1; }
    fi
    install -m 0755 -- "$TEMP_DIR/build/telyx" "$RELEASE/telyx" || return 1
  fi
  built_version="$(as_service "$RELEASE/telyx" --version)" || {
    fail "Could not read the TELYX binary version."
    return 1
  }
  if [[ "$built_version" != "$version" ]]; then
    fail "The TELYX binary does not match the requested version $version."
    return 1
  fi
  printf '%s\n' "$version" >"$RELEASE/VERSION" && chmod 0644 -- "$RELEASE/VERSION" || return 1
  if [[ -n "$SOURCE_FINGERPRINT" ]]; then
    local fingerprint_after_build
    fingerprint_after_build="$(fingerprint_local_source)" || return 1
    if [[ "$fingerprint_after_build" != "$SOURCE_FINGERPRINT" ]]; then
      fail "The local build inputs changed during the build. Run the installer again."
      return 1
    fi
    printf '%s\n' "$SOURCE_FINGERPRINT" >"$RELEASE/SOURCE_SHA256" && chmod 0644 -- "$RELEASE/SOURCE_SHA256" || return 1
  fi
}

# ------------------------------------------------------------ HTTPS setup ----
prompt_web_port() {
  local value
  if [[ -n "${TELYX_WEB_PORT:-}" ]]; then WEB_PORT="$TELYX_WEB_PORT"; fi
  if [[ ! -t 0 ]]; then
    valid_port "$WEB_PORT" || { fail "TELYX_WEB_PORT is invalid."; return 1; }
    return 0
  fi
  while true; do
    read -r -p "HTTPS port for the panel [$WEB_PORT]: " value || return 1
    value="${value:-$WEB_PORT}"
    if valid_port "$value" && (( 10#$value != PROXY_PORT && 10#$value != PANEL_PORT )); then
      WEB_PORT="$((10#$value))"; return 0
    fi
    warn "Choose a port from 1 to 65535 that is not used by the proxy or the loopback panel."
  done
}

configure_web() {
  # Sets WEB_MODE, PUBLIC_HOST and WEB_PORT. Used by install and by update when needed.
  local detected domain dns_ip answer host
  detected="$(detect_public_ip)"

  if [[ -n "${TELYX_DOMAIN:-}" ]]; then
    domain="${TELYX_DOMAIN,,}"
    valid_domain "$domain" || { fail "TELYX_DOMAIN is not a valid domain name."; return 1; }
    WEB_MODE=domain; PUBLIC_HOST="$domain"
  elif [[ -t 0 ]]; then
    echo
    if ask_yes_no "Do you have a domain name that points to this server?" n; then
      while true; do
        read -r -p "Domain name (for example panel.example.com): " domain || return 1
        domain="${domain,,}"
        if valid_domain "$domain"; then break; fi
        warn "Enter a valid domain name, without http:// and without an IP address."
      done
      dns_ip="$(getent ahostsv4 "$domain" 2>/dev/null | awk 'NR==1 {print $1}')"
      if [[ -n "$detected" && "$dns_ip" != "$detected" ]]; then
        warn "$domain resolves to '${dns_ip:-nothing}', but this server's public IP is '${detected:-unknown}'."
        warn "A Let's Encrypt certificate needs the domain to point here, and port 80 open."
        if ! ask_yes_no "Continue anyway?" n; then return 1; fi
      fi
      WEB_MODE=domain; PUBLIC_HOST="$domain"
    else
      WEB_MODE=ip
      host="${TELYX_PUBLIC_HOST:-$detected}"
      while true; do
        if [[ -n "$host" ]] && valid_ip_or_host "$host"; then break; fi
        read -r -p "Public IP address of this server: " host || return 1
      done
      PUBLIC_HOST="$host"
      warn "No domain: a self-signed certificate will be created for $PUBLIC_HOST."
      warn "Your browser will show a one-time security warning. Accept it to open the panel."
    fi
  else
    if [[ -n "${TELYX_PUBLIC_HOST:-}" ]] && valid_ip_or_host "$TELYX_PUBLIC_HOST"; then
      host="$TELYX_PUBLIC_HOST"
    elif valid_ipv4 "$detected"; then
      host="$detected"
    else
      fail "Set TELYX_DOMAIN or TELYX_PUBLIC_HOST; the public address cannot be detected."
      return 1
    fi
    if [[ "$host" == *.* && ! "$host" =~ ^[0-9.]+$ ]]; then WEB_MODE=domain; else WEB_MODE=ip; fi
    PUBLIC_HOST="$host"
  fi
  prompt_web_port || return 1
  if [[ "$WEB_MODE" == domain ]]; then
    warn "Let's Encrypt validates the domain over port 80, so port 80 must be reachable from the internet."
  fi
  ok "HTTPS for the panel: $WEB_MODE → https://$PUBLIC_HOST:$WEB_PORT/"
}

write_tls_material() {
  # IP mode only: a self-signed certificate that names this server's address.
  local dir="$CONF_DIR/tls" previous_host="" group=root
  [[ "$SKIP_SYSTEMD" != 1 ]] && group="$SERVICE_USER"
  install -d -m 0750 -o root -g "$group" -- "$dir" || return 1
  if [[ -f "$dir/host.txt" ]]; then previous_host="$(cat -- "$dir/host.txt")"; fi
  if [[ -f "$dir/panel.crt" && -f "$dir/panel.key" && "$previous_host" == "$PUBLIC_HOST" ]]; then
    return 0
  fi
  local san
  if valid_ipv4 "$PUBLIC_HOST" || [[ "$PUBLIC_HOST" == *:* ]]; then san="IP:$PUBLIC_HOST"; else san="DNS:$PUBLIC_HOST"; fi
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -keyout "$TEMP_DIR/panel.key" -out "$TEMP_DIR/panel.crt" -subj "/CN=TELYX Panel" \
    -addext "subjectAltName=$san" >/dev/null 2>&1 || { fail "Creating the self-signed certificate failed."; return 1; }
  printf '%s' "$PUBLIC_HOST" >"$TEMP_DIR/host.txt"
  chmod 0640 -- "$TEMP_DIR/panel.key" || return 1
  replace_file "$TEMP_DIR/panel.key" "$dir/panel.key" 0640 || return 1
  replace_file "$TEMP_DIR/panel.crt" "$dir/panel.crt" 0644 || return 1
  replace_file "$TEMP_DIR/host.txt" "$dir/host.txt" 0644 || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then chown root:"$SERVICE_USER" "$dir/panel.key" || return 1; fi
}

render_caddyfile() {
  local file="$TEMP_DIR/Caddyfile"
  if [[ "$WEB_MODE" == domain ]]; then
    cat >"$file" <<EOF
# Generated by the TELYX installer. Changes are overwritten on update.
{
	admin off
}

https://$PUBLIC_HOST:$WEB_PORT {
	encode zstd gzip
	reverse_proxy 127.0.0.1:$PANEL_PORT
}
EOF
  else
    cat >"$file" <<EOF
# Generated by the TELYX installer. Changes are overwritten on update.
{
	admin off
	auto_https off
}

https://$PUBLIC_HOST:$WEB_PORT {
	tls $CONF_DIR/tls/panel.crt $CONF_DIR/tls/panel.key
	encode zstd gzip
	reverse_proxy 127.0.0.1:$PANEL_PORT
}
EOF
  fi
  "$PREFIX/bin/caddy" validate --config "$file" --adapter caddyfile >/dev/null 2>&1 \
    || { fail "The generated HTTPS configuration is invalid."; return 1; }
  replace_file "$file" "$CONF_DIR/Caddyfile" 0640 || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then chown root:"$SERVICE_USER" "$CONF_DIR/Caddyfile" || return 1; fi
}

render_units() {
  local content
  content="$(cat -- "$SOURCE_DIR/deploy/telyx.service.in")" || return 1
  content="${content//@PREFIX@/$PREFIX}"
  content="${content//@STATE_DIR@/$STATE_DIR}"
  content="${content//@PANEL_PORT@/$PANEL_PORT}"
  content="${content//@PROXY_PORT@/$PROXY_PORT}"
  content="${content//@PUBLIC_HOST@/$PUBLIC_HOST}"
  printf '%s\n' "$content" >"$TEMP_DIR/telyx.service" || return 1
  cat >"$TEMP_DIR/telyx-web.service" <<EOF
[Unit]
Description=TELYX HTTPS front end for the control panel
Documentation=https://github.com/$REPO_SLUG
After=network-online.target $UNIT
Wants=network-online.target
Requires=$UNIT

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$STATE_DIR
Environment=XDG_CONFIG_HOME=$STATE_DIR/caddy/config
Environment=XDG_DATA_HOME=$STATE_DIR/caddy/data
ExecStart=$PREFIX/bin/caddy run --config $CONF_DIR/Caddyfile --adapter caddyfile
ExecReload=$PREFIX/bin/caddy reload --config $CONF_DIR/Caddyfile --adapter caddyfile
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ReadOnlyPaths=$PREFIX $CONF_DIR
ReadWritePaths=$STATE_DIR

[Install]
WantedBy=multi-user.target
EOF
}

# ---------------------------------------------------------------- activation -
activate() {
  local attempt
  if [[ -L "$PREFIX/current" ]]; then
    PREVIOUS="$(readlink -- "$PREFIX/current")" || return 1
  elif [[ -e "$PREFIX/current" ]]; then
    fail "$PREFIX/current exists and is not a release link."; return 1
  fi
  if [[ -e "$SYSTEMD_DIR/$UNIT" || -L "$SYSTEMD_DIR/$UNIT" ]]; then
    cp -a -- "$SYSTEMD_DIR/$UNIT" "$TEMP_DIR/previous.service" || return 1
  fi
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    if systemctl is-active --quiet "$UNIT"; then PREVIOUS_ACTIVE=1; fi
    if systemctl is-enabled --quiet "$UNIT"; then PREVIOUS_ENABLED=1; fi
  fi
  render_units || return 1
  ACTIVATING=1
  point_to_release "$RELEASE" && replace_file "$TEMP_DIR/telyx.service" "$SYSTEMD_DIR/$UNIT" 0644 || return 1
  if [[ "$WEB_MODE" == ip ]]; then write_tls_material || return 1; fi
  render_caddyfile || return 1
  replace_file "$TEMP_DIR/telyx-web.service" "$SYSTEMD_DIR/$WEB_UNIT" 0644 || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    systemctl daemon-reload || return 1
    systemctl restart "$UNIT" || return 1
    for attempt in {1..25}; do
      if as_service "$RELEASE/telyx" health --panel-addr="127.0.0.1:$PANEL_PORT" >/dev/null 2>&1; then break; fi
      if [[ "$attempt" == 25 ]]; then fail "The TELYX service did not pass its health check. See: journalctl -u $UNIT"; return 1; fi
      sleep 1
    done
    systemctl enable --quiet "$UNIT" || return 1
    systemctl restart "$WEB_UNIT" || return 1
    systemctl enable --quiet "$WEB_UNIT" || return 1
    check_https || {
      if [[ "$?" == 1 ]]; then
        warn "HTTPS is not answering yet. For a domain, the first certificate can take a minute: journalctl -u $WEB_UNIT -n 50"
      fi
    }
  fi
  write_configuration || return 1
  COMMITTED=1
}

check_https() {
  local attempt reply code observed expected path=login.html
  expected="$("$PREFIX/current/telyx" --panel-revision 2>/dev/null)" || expected=""
  if [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    path=healthz
  else
    expected=""
  fi
  for attempt in {1..60}; do
    reply="$(curl -ksS --noproxy '*' -D - -o /dev/null -w '%{http_code}' --max-time 5 \
      --resolve "$PUBLIC_HOST:$WEB_PORT:127.0.0.1" "https://$PUBLIC_HOST:$WEB_PORT/$path" 2>/dev/null)" || reply=""
    code="${reply##*$'\n'}"
    if [[ "$code" == 200 ]]; then
      if [[ -n "$expected" ]]; then
        observed="$(awk 'tolower($0) ~ /^x-telyx-panel-revision:/ {
          sub(/^[^:]*:[ \t]*/, ""); sub(/[ \t\r]+$/, ""); print
        }' <<<"$reply")"
        if [[ "$observed" != "$expected" ]]; then
          warn "HTTPS responded on port $WEB_PORT but did not serve the installed panel revision."
          return 2
        fi
      fi
      ok "HTTPS panel responds on port $WEB_PORT"
      return 0
    fi
    sleep 1
  done
  return 1
}

open_firewall() {
  [[ "$SKIP_SYSTEMD" == 1 ]] && return 0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw allow "$PROXY_PORT/tcp" >/dev/null && ufw allow "$WEB_PORT/tcp" >/dev/null
    if [[ "$WEB_MODE" == domain ]]; then ufw allow 80/tcp >/dev/null; fi
    ok "Opened the required ports in ufw."
  else
    warn "Make sure these ports are open in your firewall: TCP $PROXY_PORT (proxy), TCP $WEB_PORT (panel)$( [[ "$WEB_MODE" == domain ]] && printf ', TCP 80 (certificate)')."
  fi
}

# ------------------------------------------------------------- credentials ---
set_password() {
  # set_password BINARY USER PASSWORD [REPLACE_USER]
  local binary="$1" account="$2" password="$3" replace="${4:-}"
  local args=(set-password --state-dir="$STATE_DIR" --user="$account" --password-stdin)
  if [[ -n "$replace" ]]; then args+=(--replace-user="$replace"); fi
  if [[ "$password" == *$'\n'* ]]; then fail "The password cannot contain a line break."; return 1; fi
  printf '%s\n' "$password" | as_service "$binary" "${args[@]}" >/dev/null
}

prompt_new_password() {
  # Runs inside $(...): everything shown to the user must go to the terminal (stderr).
  local first second
  while true; do
    IFS= read -rs -p "New password (at least 8 characters): " first || return 1
    printf '\n' >&2
    if (( ${#first} < 8 )); then warn "The password must be at least 8 characters."; continue; fi
    IFS= read -rs -p "Repeat the password: " second || return 1
    printf '\n' >&2
    if [[ "$first" != "$second" ]]; then warn "The passwords do not match."; continue; fi
    printf '%s' "$first"
    return 0
  done
}

administrator_names() {
  python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    for name in sorted(json.load(fh)["users"]):
        print(name)' "$STATE_DIR/auth.json"
}

# ------------------------------------------------------------------ actions --
install_release() {
  require_root || return 1
  validate_paths || return 1
  if [[ "$(uname -s)" != Linux ]]; then fail "TELYX installs on Linux only."; return 1; fi
  check_commands || return 1
  if is_installed; then
    fail "TELYX is already installed. Use option 2 to change the login or option 3 to update."
    return 1
  fi
  initialize_locations && read_configuration || return 1
  configure_web || return 1
  ensure_source || return 1
  TEMP_DIR="$(mktemp -d "$PREFIX/.install.XXXXXXXX")" || return 1
  RELEASE="$(mktemp -d "$PREFIX/releases/release.XXXXXXXX")" || return 1
  chmod 0755 -- "$RELEASE" || return 1
  build_release || return 1
  ensure_caddy || return 1

  INSTALL_USER="${TELYX_ADMIN_USER:-$(random_username)}"
  if [[ -n "$ADMIN_PASSWORD" ]]; then INSTALL_PASSWORD="$ADMIN_PASSWORD"; else INSTALL_PASSWORD="$(random_password)"; fi
  valid_username "$INSTALL_USER" || { fail "The panel username is invalid."; return 1; }
  (( ${#INSTALL_PASSWORD} >= 8 )) || { fail "The panel password must be at least 8 characters."; return 1; }
  info "Creating the panel administrator account …"
  set_password "$RELEASE/telyx" "$INSTALL_USER" "$INSTALL_PASSWORD" || { fail "Creating the administrator account failed."; return 1; }
  CREATED_AUTH=1
  info "Starting the services …"
  activate || return 1
  CREATED_AUTH=0
  open_firewall
  print_install_summary "$(cat -- "$RELEASE/VERSION")"
}

print_install_summary() {
  local version="$1"
  echo
  rule
  printf '  %sTELYX %s is installed.%s\n\n' "$C_GREEN$C_BOLD" "$version" "$C_RST"
  printf '  %sPanel address%s   https://%s:%s/\n' "$C_BOLD" "$C_RST" "$PUBLIC_HOST" "$WEB_PORT"
  printf '  %sUsername%s        %s\n' "$C_BOLD" "$C_RST" "$INSTALL_USER"
  printf '  %sPassword%s        %s\n' "$C_BOLD" "$C_RST" "$INSTALL_PASSWORD"
  printf '  %sProxy%s           %s:%s  (TCP)\n\n' "$C_BOLD" "$C_RST" "$PUBLIC_HOST" "$PROXY_PORT"
  if [[ "$WEB_MODE" == ip ]]; then
    printf '  %sNote:%s the panel uses a self-signed certificate for this IP address.\n' "$C_GOLD" "$C_RST"
    printf '        Your browser shows one warning; accept it to continue.\n'
  else
    printf '  %sNote:%s the certificate is issued automatically by Let%ss Encrypt.\n' "$C_GREEN" "$C_RST" "'"
  fi
  printf '  %sAlternative (no certificate):%s ssh -N -L %s:127.0.0.1:%s user@%s\n' \
    "$C_GREY" "$C_RST" "$PANEL_PORT" "$PANEL_PORT" "$PUBLIC_HOST"
  rule
  printf '  %sSave the password now. You can change it from the menu at any time.%s\n' "$C_GOLD" "$C_RST"
}

change_credentials() {
  require_root || return 1
  validate_paths || return 1
  if ! is_installed; then fail "TELYX is not installed."; return 1; fi
  lock_installation || return 1
  local names count old new password choice
  names="$(administrator_names)" || { fail "Could not read the administrator list."; return 1; }
  count="$(printf '%s\n' "$names" | sed '/^$/d' | wc -l)"
  if (( count == 0 )); then
    old=""
  elif (( count == 1 )); then
    old="$names"
  else
    info "Administrator accounts:"
    printf '%s\n' "$names" | nl -ba
    read -r -p "Number of the account to replace: " choice || return 1
    old="$(printf '%s\n' "$names" | sed -n "${choice}p")"
    [[ -n "$old" ]] || { fail "Invalid choice."; return 1; }
  fi
  while true; do
    read -r -p "New username [${old:-admin}]: " new || return 1
    new="${new:-${old:-admin}}"
    if valid_username "$new"; then break; fi
    warn "Use 1 to 32 letters, digits, dots, underscores or hyphens."
  done
  password="$(prompt_new_password)" || return 1
  set_password "$PREFIX/current/telyx" "$new" "$password" "$old" || { fail "Changing the login failed."; return 1; }
  ok "Username and password updated. Sign in again with the new details."
  printf '  %sUsername:%s %s\n' "$C_BOLD" "$C_RST" "$new"
}

update_action() {
  require_root || return 1
  validate_paths || return 1
  if ! is_installed; then fail "TELYX is not installed. Run the installation first."; return 1; fi
  check_commands || return 1
  initialize_locations && read_configuration || return 1
  local current latest version_source=latest
  current="$(installed_version)"
  info "Installed version: $current"
  SOURCE_DIR="$(local_source_dir)"
  SOURCE_VERSION=""
  SOURCE_FINGERPRINT=""
  if [[ -n "$SOURCE_DIR" ]]; then
    version_source="local source"
    latest="$(head -n1 -- "$SOURCE_DIR/VERSION")" || return 1
    latest="${latest%$'\r'}"
    if ! valid_release_version "$latest"; then fail "The VERSION file is invalid."; return 1; fi
    SOURCE_VERSION="$latest"
  else
    latest="$(release_version "$(latest_release_tag)")"
    if [[ -z "$latest" ]]; then
      latest="$(curl -fsSL --connect-timeout 10 --max-time 15 "$REPO_VERSION_URL" 2>/dev/null | head -n1 | tr -d '\r')" || latest=""
      latest="$(release_version "$latest")"
    fi
  fi
  if [[ "$current" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$latest" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
    ! printf '%s\n' "$current" "$latest" | LC_ALL=C sort -VC; then
    if [[ "$version_source" == "local source" ]]; then
      fail "Local source version $latest is older than installed version $current."
      return 1
    fi
    ok "Installed version $current is newer than the available release $latest."
    return 0
  fi
  if [[ -n "$SOURCE_DIR" ]]; then
    SOURCE_FINGERPRINT="$(fingerprint_local_source)" || return 1
  fi
  if [[ -n "$latest" && "$latest" == "$current" && -f "$CONF_DIR/Caddyfile" &&
    ( -z "$SOURCE_FINGERPRINT" || ( -f "$PREFIX/current/SOURCE_SHA256" &&
      "$(cat -- "$PREFIX/current/SOURCE_SHA256" 2>/dev/null)" == "$SOURCE_FINGERPRINT" ) ) ]]; then
    ok "TELYX is already on the $version_source version ($current)."
    return 0
  fi
  if [[ -n "$latest" ]]; then info "${version_source^} version: $latest"; fi

  if [[ -z "$WEB_MODE" ]]; then
    info "This installation predates HTTPS support. Choose the HTTPS settings now."
    configure_web || return 1
  fi
  TEMP_DIR="$(mktemp -d "$PREFIX/.update.XXXXXXXX")" || return 1
  ensure_source || return 1
  RELEASE="$(mktemp -d "$PREFIX/releases/release.XXXXXXXX")" || return 1
  chmod 0755 -- "$RELEASE" || return 1
  build_release || return 1
  ensure_caddy || return 1
  PREVIOUS=""
  activate || return 1
  ok "TELYX updated: $current → $(cat -- "$RELEASE/VERSION")"
  open_firewall
  prune_releases
}

prune_releases() {
  # Keep the current release and the three most recent others.
  local keep=3 dir kept=0 current
  local -a all
  mapfile -t all < <(ls -1dt -- "$PREFIX"/releases/release.* 2>/dev/null)
  current="$(readlink -- "$PREFIX/current" 2>/dev/null || true)"
  for dir in "${all[@]}"; do
    [[ "$dir" == "$current" ]] && continue
    kept=$((kept + 1))
    if (( kept > keep )); then rm -rf -- "$dir"; fi
  done
  return 0
}

uninstall_all() {
  require_root || return 1
  validate_paths || return 1
  if ! ask_yes_no "Remove TELYX completely? All accounts, settings and certificates will be deleted." n; then
    info "Uninstall cancelled."
    return 2
  fi
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    systemctl stop "$WEB_UNIT" "$UNIT" 2>/dev/null || true
    systemctl disable "$WEB_UNIT" "$UNIT" 2>/dev/null || true
  fi
  rm -f -- "$SYSTEMD_DIR/$UNIT" "$SYSTEMD_DIR/$WEB_UNIT" || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then systemctl daemon-reload || true; fi
  rm -rf -- "$PREFIX" "$CONF_DIR" "$STATE_DIR" || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    userdel "$SERVICE_USER" 2>/dev/null || true
    groupdel "$SERVICE_USER" 2>/dev/null || true
  fi
  ok "TELYX has been removed from this server."
  return 0
}

show_status() {
  if [[ ! -x "$PREFIX/current/telyx" ]]; then info "TELYX is not installed."; return 1; fi
  info "Installed version: $(installed_version)"
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    info "TELYX service:     $(systemctl is-active "$UNIT" 2>/dev/null || true)"
    info "HTTPS service:     $(systemctl is-active "$WEB_UNIT" 2>/dev/null || true)"
  fi
}

check_health() {
  validate_paths && read_configuration || return 1
  if [[ ! -x "$PREFIX/current/telyx" ]]; then fail "TELYX is not installed."; return 1; fi
  "$PREFIX/current/telyx" health --panel-addr="127.0.0.1:$PANEL_PORT" || return 1
  if [[ -z "$PUBLIC_HOST" ]]; then warn "The HTTPS host is not configured."; return 1; fi
  check_https || {
    local status=$?
    if [[ "$status" == 1 ]]; then warn "The HTTPS front end did not answer."; fi
    return "$status"
  }
}

# ----------------------------------------------------------------- menu ------
pause_menu() {
  printf '\n'
  read -r -p "Press Enter to return to the menu… " _ || true
}

show_menu() {
  clear 2>/dev/null || true
  banner
  if is_installed; then
    printf '  %sStatus:%s installed (version %s)\n' "$C_BOLD" "$C_RST" "$(installed_version)"
    if read_configuration 2>/dev/null && [[ -n "$PUBLIC_HOST" ]]; then
      printf '  %sPanel:%s  %shttps://%s:%s/%s\n' "$C_BOLD" "$C_RST" "$C_GREEN" "$PUBLIC_HOST" "$WEB_PORT" "$C_RST"
    fi
    printf '\n'
  else
    printf '  %sStatus:%s not installed\n\n' "$C_BOLD" "$C_RST"
  fi
  printf '  %s1)%s Install TELYX (one step)\n' "$C_GOLD" "$C_RST"
  printf '  %s2)%s Change panel username and password\n' "$C_GOLD" "$C_RST"
  printf '  %s3)%s Update TELYX\n' "$C_GOLD" "$C_RST"
  printf '  %s4)%s Uninstall TELYX completely\n' "$C_GOLD" "$C_RST"
  printf '  %s0)%s Exit\n\n' "$C_GREY" "$C_RST"
}

run_menu() {
  if [[ ! -t 0 ]]; then
    fail "The menu needs an interactive terminal. Use --install, --update, --password or --uninstall instead."
    return 1
  fi
  local choice status
  while true; do
    show_menu
    read -r -p "Choose an option: " choice || { printf '\n'; return 0; }
    case "$choice" in
      1) install_release; pause_menu ;;
      2) change_credentials; pause_menu ;;
      3) update_action; pause_menu ;;
      4)
        uninstall_all
        status=$?
        if (( status == 0 )); then return 0; fi
        if (( status != 2 )); then pause_menu; fi
        ;;
      0|q|Q) printf '%s  Goodbye.%s\n' "$C_TEAL" "$C_RST"; return 0 ;;
      *) warn "Unknown option. Choose 0 to 4."; sleep 1 ;;
    esac
  done
}

usage() {
  cat <<'HELP'
Usage: sudo bash install.sh [--install | --password | --update | --uninstall | --status | --check]

Without an option the interactive menu is shown.
  --install     Install TELYX with HTTPS for the panel
  --password    Change the panel username and password
  --update      Update TELYX from local source or the latest GitHub release
  --uninstall   Remove TELYX completely (asks for confirmation)
  --status      Show the installed version and service state
  --check       Check the panel and its HTTPS front end
HELP
}

main() {
  case "${1:-}" in
    "")          run_menu ;;
    --install)   install_release ;;
    --password)  change_credentials ;;
    --update)    update_action ;;
    --uninstall) uninstall_all ;;
    --status)    show_status ;;
    --check)     check_health ;;
    -h|--help)   usage ;;
    *) usage >&2; return 2 ;;
  esac
}

main "$@"
