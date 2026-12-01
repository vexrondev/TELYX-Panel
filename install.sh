#!/usr/bin/env bash
# Install TELYX on a Linux host running systemd.
set -uo pipefail
umask 077

SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PREFIX="${TELYX_PREFIX:-/opt/telyx}"
STATE_DIR="${TELYX_STATE_DIR:-/var/lib/telyx}"
CONF_DIR="${TELYX_CONF_DIR:-/etc/telyx}"
SYSTEMD_DIR="${TELYX_SYSTEMD_DIR:-/etc/systemd/system}"
SKIP_SYSTEMD="${TELYX_SKIP_SYSTEMD:-0}"
SKIP_ROOT_CHECK="${TELYX_SKIP_ROOT_CHECK:-0}"
ADMIN_PASSWORD="${TELYX_ADMIN_PASSWORD:-}"
unset TELYX_ADMIN_PASSWORD

UNIT=telyx.service
TEMP_DIR=""
RELEASE=""
PREVIOUS=""
PREVIOUS_ACTIVE=0
PREVIOUS_ENABLED=0
ACTIVATING=0
COMMITTED=0

fail() { printf 'TELYX: %s\n' "$*" >&2; return 1; }
info() { printf 'TELYX: %s\n' "$*"; }

replace_file() {
  local source="$1" destination="$2" mode="$3" temporary
  temporary="$(mktemp "${destination%/*}/.telyx.XXXXXXXX")" || return 1
  if [[ -L "$source" ]]; then
    if ! rm -f -- "$temporary" || ! ln -s -- "$(readlink -- "$source")" "$temporary"; then
      rm -f -- "$temporary"
      return 1
    fi
  elif ! install -m "$mode" -- "$source" "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  if ! mv -fT -- "$temporary" "$destination"; then
    rm -f -- "$temporary"
    return 1
  fi
}

point_to_release() {
  local target="$1" temporary="$PREFIX/.current.${RELEASE##*/}"
  rm -f -- "$temporary" && ln -s -- "$target" "$temporary" && mv -fT -- "$temporary" "$PREFIX/current"
}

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
    info "Activation rolled back to the previous service configuration."
  else
    fail "Rollback was incomplete. Inspect systemctl status $UNIT." || true
  fi
}

cleanup() {
  if [[ "$ACTIVATING" == 1 && "$COMMITTED" == 0 ]]; then rollback; fi
  if [[ -n "$RELEASE" && "$COMMITTED" == 0 && "$(readlink -- "$PREFIX/current" 2>/dev/null)" != "$RELEASE" ]]; then
    rm -rf -- "$RELEASE"
  fi
  if [[ -n "$TEMP_DIR" ]]; then rm -rf -- "$TEMP_DIR"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

require_root() {
  if [[ "$EUID" != 0 && ( "$SKIP_ROOT_CHECK" != 1 || "$SKIP_SYSTEMD" != 1 ) ]]; then
    fail "Installation and password changes require root."
  fi
}

validate_paths() {
  local path
  for path in "$PREFIX" "$CONF_DIR" "$STATE_DIR" "$SYSTEMD_DIR"; do
    if [[ ! "$path" =~ ^/[A-Za-z0-9._/-]+$ || "$(realpath -m -- "$path")" != "$path" ]]; then
      fail "Use canonical absolute paths without spaces for TELYX installation directories."
      return 1
    fi
  done
}

valid_port() {
  [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 ))
}

read_configuration() {
  local settings="$CONF_DIR/listeners.conf"
  PANEL_PORT=8080
  PROXY_PORT=443
  PUBLIC_HOST=""
  if [[ -L "$settings" || ( -e "$settings" && ! -f "$settings" ) ]]; then
    fail "Expected a regular file at $settings."
    return 1
  fi
  if [[ -f "$settings" ]]; then IFS=' ' read -r PANEL_PORT PROXY_PORT PUBLIC_HOST <"$settings" || return 1; fi
  PANEL_PORT="${TELYX_PORT:-$PANEL_PORT}"
  PROXY_PORT="${TELYX_PROXY_PORT:-$PROXY_PORT}"
  PUBLIC_HOST="${TELYX_PUBLIC_HOST-$PUBLIC_HOST}"
  if ! valid_port "$PANEL_PORT" || ! valid_port "$PROXY_PORT" || (( 10#$PANEL_PORT < 1024 || 10#$PANEL_PORT == 10#$PROXY_PORT )); then
    fail "Use distinct ports from 1–65535 and a panel port of at least 1024."
    return 1
  fi
  if [[ ! "$PUBLIC_HOST" =~ ^[A-Za-z0-9._:-]{0,253}$ ]]; then
    fail "TELYX_PUBLIC_HOST must be an unbracketed hostname or IP address."
    return 1
  fi
  PANEL_PORT="$((10#$PANEL_PORT))"
  PROXY_PORT="$((10#$PROXY_PORT))"
}

managed_directory() {
  local mode="$1" owner="$2" path="$3"
  if [[ -L "$path" ]]; then fail "Expected a managed directory, found a symbolic link: $path"; return 1; fi
  if [[ "$EUID" == 0 ]]; then
    install -d -m "$mode" -o "$owner" -g "$owner" -- "$path"
  else
    install -d -m "$mode" -- "$path"
  fi
}

initialize_locations() {
  local owner=root
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    command -v systemctl >/dev/null || { fail "This installer requires systemd."; return 1; }
    if ! getent group telyx >/dev/null; then groupadd --system telyx || return 1; fi
    if ! id -u telyx >/dev/null 2>&1; then
      useradd --system --gid telyx --no-create-home --shell /usr/sbin/nologin telyx || return 1
    fi
    if [[ "$(id -u telyx)" == 0 ]]; then fail "The TELYX service requires an unprivileged user."; return 1; fi
    owner=telyx
  fi
  managed_directory 0755 root "$PREFIX" && managed_directory 0755 root "$PREFIX/releases" &&
    managed_directory 0750 root "$CONF_DIR" && managed_directory 0700 "$owner" "$STATE_DIR" || return 1
  if [[ ! -d "$SYSTEMD_DIR" ]]; then managed_directory 0755 root "$SYSTEMD_DIR" || return 1; fi
  lock_installation
}

lock_installation() {
  exec 9>"$CONF_DIR/.install.lock" || return 1
  flock -n 9 || { fail "Another TELYX installer is running."; return 1; }
}

as_service() {
  if [[ "$SKIP_SYSTEMD" == 1 ]]; then "$@"; else runuser -u telyx -g telyx -- "$@"; fi
}

build_release() {
  local build_user build_uid builder_home builder_path account version=dev
  if [[ -f "$SOURCE_DIR/VERSION" ]]; then read -r version <"$SOURCE_DIR/VERSION" || return 1; fi
  if [[ ! "$version" =~ ^[A-Za-z0-9._+-]{1,64}$ ]]; then fail "Invalid local release VERSION."; return 1; fi
  if [[ -n "${TELYX_BINARY:-}" ]]; then
    if [[ ! -f "$TELYX_BINARY" ]]; then fail "TELYX_BINARY must name a trusted local binary."; return 1; fi
    install -m 0755 -- "$TELYX_BINARY" "$RELEASE/telyx" || return 1
  else
    if [[ ! -f "$SOURCE_DIR/go.mod" || ! -d "$SOURCE_DIR/cmd/telyx" ]]; then
      fail "The local release is missing Go source files."
      return 1
    fi
    if [[ "$EUID" == 0 ]]; then
      builder_path=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin
      if [[ "${SUDO_UID:-}" =~ ^[1-9][0-9]*$ ]]; then
        build_user="$(id -un "$SUDO_UID")" || return 1
        account="$(getent passwd "$build_user")" || return 1
        IFS=: read -r _ _ _ _ _ builder_home _ <<<"$account"
        builder_path="$builder_home/go/bin:$builder_home/.local/bin:$builder_path"
      else
        build_user=nobody
      fi
      if ! build_uid="$(id -u "$build_user")" || [[ "$build_uid" == 0 ]]; then
        fail "An unprivileged build account is required. Provide a trusted TELYX_BINARY if none is available."
        return 1
      fi
      mkdir -m 0700 -- "$TEMP_DIR/build" || return 1
      chmod 0711 -- "$TEMP_DIR" || return 1
      cp -R -- "$SOURCE_DIR/go.mod" "$SOURCE_DIR/cmd" "$SOURCE_DIR/internal" "$SOURCE_DIR/web" "$TEMP_DIR/build/" || return 1
      if [[ -f "$SOURCE_DIR/go.sum" ]]; then cp -- "$SOURCE_DIR/go.sum" "$TEMP_DIR/build/" || return 1; fi
      chown -R -- "$build_uid:$(id -g "$build_user")" "$TEMP_DIR/build" || return 1
      info "Building Go source as $build_user."
      runuser -u "$build_user" -- env -i PATH="$builder_path" GOENV=off \
        CGO_ENABLED=0 GOTOOLCHAIN=local GOCACHE="$TEMP_DIR/build/cache" GOMODCACHE="$TEMP_DIR/build/modules" \
        go -C "$TEMP_DIR/build" build -trimpath -buildvcs=false -ldflags "-X=main.version=$version" -o "$TEMP_DIR/build/telyx" ./cmd/telyx || {
        fail "Go build failed. Install the Go version listed in go.mod for the build account or provide a trusted TELYX_BINARY."
        return 1
      }
    else
      mkdir -m 0700 -- "$TEMP_DIR/build" || return 1
      CGO_ENABLED=0 GOTOOLCHAIN=local go -C "$SOURCE_DIR" build -trimpath -buildvcs=false \
        -ldflags "-X=main.version=$version" -o "$TEMP_DIR/build/telyx" ./cmd/telyx || return 1
    fi
    install -m 0755 -- "$TEMP_DIR/build/telyx" "$RELEASE/telyx" || return 1
  fi
  printf '%s\n' "$version" >"$RELEASE/VERSION"
  chmod 0644 -- "$RELEASE/VERSION"
}

set_password() {
  local binary="$1" account="${TELYX_ADMIN_USER:-admin}" password="$ADMIN_PASSWORD" confirmation
  if [[ -z "$password" ]]; then
    if [[ ! -t 0 ]]; then fail "Set TELYX_ADMIN_PASSWORD for a noninteractive password change."; return 1; fi
    IFS= read -rs -p "Password for $account: " password || return 1
    printf '\n'
    IFS= read -rs -p 'Repeat password: ' confirmation || return 1
    printf '\n'
    if [[ "$password" != "$confirmation" ]]; then fail "Passwords do not match."; return 1; fi
  fi
  if [[ "$password" == *$'\n'* ]]; then fail "The password must fit on one line."; return 1; fi
  printf '%s\n' "$password" | as_service "$binary" set-password --state-dir="$STATE_DIR" --user="$account" --password-stdin || return 1
  info "Password updated for $account."
}

render_unit() {
  local template="$SOURCE_DIR/deploy/telyx.service.in" content
  if [[ ! -f "$template" ]]; then fail "The local release is missing the systemd template."; return 1; fi
  content="$(cat -- "$template")" || return 1
  content="${content//@PREFIX@/$PREFIX}"
  content="${content//@STATE_DIR@/$STATE_DIR}"
  content="${content//@PANEL_PORT@/$PANEL_PORT}"
  content="${content//@PROXY_PORT@/$PROXY_PORT}"
  content="${content//@PUBLIC_HOST@/$PUBLIC_HOST}"
  printf '%s\n' "$content" >"$TEMP_DIR/telyx.service"
}

activate() {
  local attempt
  if [[ -L "$PREFIX/current" ]]; then
    PREVIOUS="$(readlink -- "$PREFIX/current")" || return 1
  elif [[ -e "$PREFIX/current" ]]; then
    fail "The release pointer at $PREFIX/current is occupied."
    return 1
  fi
  if [[ -e "$SYSTEMD_DIR/$UNIT" || -L "$SYSTEMD_DIR/$UNIT" ]]; then
    if [[ ! -f "$SYSTEMD_DIR/$UNIT" && ! -L "$SYSTEMD_DIR/$UNIT" ]]; then
      fail "Expected a service file at $SYSTEMD_DIR/$UNIT."
      return 1
    fi
    cp -a -- "$SYSTEMD_DIR/$UNIT" "$TEMP_DIR/previous.service" || return 1
  fi
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    if systemctl is-active --quiet "$UNIT"; then PREVIOUS_ACTIVE=1; fi
    if systemctl is-enabled --quiet "$UNIT"; then PREVIOUS_ENABLED=1; fi
  fi
  render_unit || return 1
  printf '%s %s %s\n' "$PANEL_PORT" "$PROXY_PORT" "$PUBLIC_HOST" >"$TEMP_DIR/listeners.conf" || return 1
  ACTIVATING=1
  point_to_release "$RELEASE" && replace_file "$TEMP_DIR/telyx.service" "$SYSTEMD_DIR/$UNIT" 0644 || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    systemctl daemon-reload && systemctl restart "$UNIT" || return 1
    for attempt in {1..20}; do
      if as_service "$RELEASE/telyx" health --panel-addr="127.0.0.1:$PANEL_PORT" >/dev/null 2>&1; then break; fi
      if [[ "$attempt" == 20 ]]; then fail "The updated service did not pass its local health check."; return 1; fi
      sleep 1
    done
    systemctl enable "$UNIT" || return 1
  fi
  replace_file "$TEMP_DIR/listeners.conf" "$CONF_DIR/listeners.conf" 0640 || return 1
  COMMITTED=1
  info "Installed release $(cat -- "$RELEASE/VERSION")."
  info "Panel address http://127.0.0.1:$PANEL_PORT/"
}

install_release() {
  require_root && validate_paths || return 1
  if [[ "$(uname -s)" != Linux ]]; then fail "This installer runs on Linux."; return 1; fi
  if [[ "$1" == update && ! -x "$PREFIX/current/telyx" ]]; then fail "Run --install before updating."; return 1; fi
  if [[ ! -f "$STATE_DIR/auth.json" && ! -t 0 && -z "$ADMIN_PASSWORD" ]]; then
    fail "Set TELYX_ADMIN_PASSWORD for a noninteractive install."
    return 1
  fi
  initialize_locations && read_configuration || return 1
  TEMP_DIR="$(mktemp -d -t telyx-install.XXXXXXXX)" || return 1
  RELEASE="$(mktemp -d "$PREFIX/releases/release.XXXXXXXX")" || return 1
  chmod 0755 -- "$RELEASE" && build_release || return 1
  if [[ ! -f "$STATE_DIR/auth.json" ]]; then set_password "$RELEASE/telyx" || return 1; fi
  activate
}

change_password() {
  require_root && validate_paths || return 1
  if [[ ! -x "$PREFIX/current/telyx" ]]; then fail "TELYX is not installed."; return 1; fi
  lock_installation && set_password "$PREFIX/current/telyx"
}

show_status() {
  if [[ ! -f "$PREFIX/current/VERSION" ]]; then info "TELYX is not installed."; return 1; fi
  info "Installed release $(cat -- "$PREFIX/current/VERSION")."
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then systemctl is-active "$UNIT"; fi
}

check_health() {
  validate_paths && read_configuration || return 1
  if [[ ! -x "$PREFIX/current/telyx" ]]; then fail "TELYX is not installed."; return 1; fi
  "$PREFIX/current/telyx" health --panel-addr="127.0.0.1:$PANEL_PORT"
}

usage() {
  cat <<'HELP'
Usage: sudo bash install.sh [--install | --password | --update | --status | --check | --help]

--install   Build and install this local TELYX source tree.
--password  Change the panel password for TELYX_ADMIN_USER (default admin).
--update    Activate a new local release with rollback on startup failure.
--status    Show the installed release and service status.
--check     Check the loopback TELYX service.

Set TELYX_ADMIN_PASSWORD for noninteractive password setup or changes.
Optional: TELYX_BINARY (trusted local binary), TELYX_PORT (loopback panel port),
TELYX_PROXY_PORT (public proxy TCP port), TELYX_PUBLIC_HOST (for generated links).
HELP
}

main() {
  if [[ $# -eq 0 ]]; then
    if [[ ! -t 0 ]]; then fail "Choose --install, --password, --update, --status or --check."; return 1; fi
    printf '%s\n' 'TELYX' '1) Install' '2) Change panel password' '3) Update from this local release' '4) Check health' '0) Exit'
    local selection
    read -r -p 'Choose an action: ' selection || return 1
    case "$selection" in
      1) install_release install ;;
      2) change_password ;;
      3) install_release update ;;
      4) check_health ;;
      0) return 0 ;;
      *) fail "Unknown menu option." ;;
    esac
    return
  fi
  if [[ $# -ne 1 ]]; then usage >&2; return 2; fi
  case "$1" in
    --install) install_release install ;;
    --password) change_password ;;
    --update) install_release update ;;
    --status) show_status ;;
    --check) check_health ;;
    -h|--help) usage ;;
    *) usage >&2; return 2 ;;
  esac
}

main "$@"
