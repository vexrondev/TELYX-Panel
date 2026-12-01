#!/usr/bin/env bash
# =============================================================================
#  TELYX installer and manager
#
#  Install with one command (interactive menu):
#    sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/vexrondev/TELYX-Panel/main/install.sh)"
#
#  Scripted use:
#    sudo bash install.sh --install | --password | --update | --uninstall | --status | --check
#
#  Optional environment variables (all optional):
#    TELYX_PUBLIC_HOST     public hostname or IP used in proxy links
#    TELYX_PORT            loopback panel port            (default 8080)
#    TELYX_PROXY_PORT      public proxy TCP port          (default 443)
#    TELYX_ADMIN_USER      panel username on first install (default: random)
#    TELYX_ADMIN_PASSWORD  panel password for unattended use
#    TELYX_BINARY          use this prebuilt telyx binary instead of building
#    TELYX_ARCHIVE_URL     source archive to download (advanced)
# =============================================================================
set -uo pipefail
umask 077

readonly REPO_SLUG="vexrondev/TELYX-Panel"
readonly REPO_ARCHIVE_URL="${TELYX_ARCHIVE_URL:-https://github.com/${REPO_SLUG}/archive/refs/heads/main.tar.gz}"
readonly REPO_VERSION_URL="${TELYX_VERSION_URL:-https://raw.githubusercontent.com/${REPO_SLUG}/main/VERSION}"
readonly GO_ROOT="/usr/local/go"
readonly GO_MIN_MINOR=24

PREFIX="${TELYX_PREFIX:-/opt/telyx}"
STATE_DIR="${TELYX_STATE_DIR:-/var/lib/telyx}"
CONF_DIR="${TELYX_CONF_DIR:-/etc/telyx}"
SYSTEMD_DIR="${TELYX_SYSTEMD_DIR:-/etc/systemd/system}"
SKIP_SYSTEMD="${TELYX_SKIP_SYSTEMD:-0}"
SKIP_ROOT_CHECK="${TELYX_SKIP_ROOT_CHECK:-0}"
ADMIN_PASSWORD="${TELYX_ADMIN_PASSWORD:-}"
unset TELYX_ADMIN_PASSWORD

readonly UNIT=telyx.service
readonly SERVICE_USER=telyx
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
PANEL_PORT=8080
PROXY_PORT=443
PUBLIC_HOST=""
INSTALL_USER=""
INSTALL_PASSWORD=""

# ---------------------------------------------------------------- output ----
if [[ -t 1 ]]; then
  C_RST=$'\e[0m'; C_BOLD=$'\e[1m'; C_TEAL=$'\e[38;5;37m'; C_GOLD=$'\e[38;5;178m'
  C_GREEN=$'\e[38;5;78m'; C_RED=$'\e[38;5;203m'; C_GREY=$'\e[38;5;244m'
else
  C_RST=""; C_BOLD=""; C_TEAL=""; C_GOLD=""; C_GREEN=""; C_RED=""; C_GREY=""
fi
info() { printf '%s  %s\n' "${C_TEAL}›${C_RST}" "$*"; }
ok()   { printf '%s  %s\n' "${C_GREEN}✔${C_RST}" "$*"; }
warn() { printf '%s  %s\n' "${C_GOLD}!${C_RST}" "$*" >&2; }
fail() { printf '%s  %s\n' "${C_RED}✖${C_RST}" "$*" >&2; return 1; }

banner() {
  printf '%s' "$C_TEAL$C_BOLD"
  cat <<'ART'
  _____ _____ _     __   __
 |_   _| ____| |    \ \ / /
   | | |  _| | |     \ V /
   | | | |___| |___   | |
   |_| |_____|_____|  |_|
ART
  printf '%s' "$C_RST"
  printf '  %sTELYX%s · پنل و سرور پروکسی تلگرام · %shttps://github.com/%s%s\n\n' \
    "$C_BOLD" "$C_RST" "$C_GREY" "$REPO_SLUG" "$C_RST"
}

# ---------------------------------------------------------------- cleanup ---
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
    info "The previous service configuration was restored."
  else
    fail "Rollback was incomplete. Inspect: systemctl status $UNIT" || true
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

# ---------------------------------------------------------------- helpers ---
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
    fail "این کار نیاز به دسترسی root دارد. با sudo اجرا کنید."
    return 1
  fi
}

validate_paths() {
  local path
  for path in "$PREFIX" "$CONF_DIR" "$STATE_DIR" "$SYSTEMD_DIR"; do
    if [[ ! "$path" =~ ^/[A-Za-z0-9._/-]+$ || "$(realpath -m -- "$path")" != "$path" ]]; then
      fail "Use canonical absolute paths without spaces for TELYX directories: $path"
      return 1
    fi
  done
}

valid_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }

valid_public_host() {
  local host="$1"
  [[ "$host" =~ ^[A-Za-z0-9._:-]{1,253}$ ]] || return 1
  [[ "$host" == *:* ]] && return 0
  [[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

valid_username() { [[ "$1" =~ ^[A-Za-z0-9_.-]{1,32}$ ]]; }

is_installed() { [[ -x "$PREFIX/current/telyx" && -f "$STATE_DIR/auth.json" ]]; }

installed_version() {
  if [[ -f "$PREFIX/current/VERSION" ]]; then head -n1 -- "$PREFIX/current/VERSION"; else echo "—"; fi
}

ask_yes_no() {
  # Returns 0 for y/yes (any case), 1 otherwise.
  local answer
  read -r -p "$1 [y/n]: " answer || return 1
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
  if [[ -z "$ip" ]] && command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1)"
  fi
  printf '%s' "$ip"
}

read_configuration() {
  local settings="$CONF_DIR/listeners.conf"
  if [[ -L "$settings" || ( -e "$settings" && ! -f "$settings" ) ]]; then
    fail "Expected a regular file at $settings."; return 1
  fi
  if [[ -f "$settings" ]]; then
    IFS=' ' read -r PANEL_PORT PROXY_PORT PUBLIC_HOST <"$settings" || return 1
  fi
  PANEL_PORT="${TELYX_PORT:-$PANEL_PORT}"
  PROXY_PORT="${TELYX_PROXY_PORT:-$PROXY_PORT}"
  PUBLIC_HOST="${TELYX_PUBLIC_HOST:-$PUBLIC_HOST}"
  if ! valid_port "$PANEL_PORT" || ! valid_port "$PROXY_PORT" \
     || (( 10#$PANEL_PORT < 1024 || 10#$PANEL_PORT == 10#$PROXY_PORT )); then
    fail "Use distinct ports from 1–65535 and a panel port of at least 1024."
    return 1
  fi
  PANEL_PORT="$((10#$PANEL_PORT))"
  PROXY_PORT="$((10#$PROXY_PORT))"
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
  flock -n 9 || { fail "Another TELYX operation is running."; return 1; }
}

initialize_locations() {
  local owner=root
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    command -v systemctl >/dev/null || { fail "این نصب‌کننده به systemd نیاز دارد."; return 1; }
    if ! getent group "$SERVICE_USER" >/dev/null; then groupadd --system "$SERVICE_USER" || return 1; fi
    if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
      useradd --system --gid "$SERVICE_USER" --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER" || return 1
    fi
    owner="$SERVICE_USER"
  fi
  managed_directory 0755 root "$PREFIX" && managed_directory 0755 root "$PREFIX/releases" &&
    managed_directory 0750 root "$CONF_DIR" && managed_directory 0700 "$owner" "$STATE_DIR" || return 1
  if [[ ! -d "$SYSTEMD_DIR" ]]; then managed_directory 0755 root "$SYSTEMD_DIR" || return 1; fi
  lock_installation
}

as_service() {
  if [[ "$SKIP_SYSTEMD" == 1 ]]; then "$@"; else runuser -u "$SERVICE_USER" -g "$SERVICE_USER" -- "$@"; fi
}

# ----------------------------------------------------- source and Go ----------
local_source_dir() {
  local candidate=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    candidate="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
  fi
  if [[ -n "$candidate" && -f "$candidate/go.mod" && -d "$candidate/cmd/telyx" && -f "$candidate/VERSION" ]]; then
    printf '%s' "$candidate"
  fi
}

ensure_source() {
  [[ -n "$SOURCE_DIR" ]] && return 0
  SOURCE_DIR="$(local_source_dir)"
  [[ -n "$SOURCE_DIR" ]] && return 0
  command -v curl >/dev/null 2>&1 || { fail "curl لازم است."; return 1; }
  command -v tar >/dev/null 2>&1 || { fail "tar لازم است."; return 1; }
  SOURCE_TMP="$(mktemp -d -t telyx-source.XXXXXXXX)" || return 1
  info "دانلود کد TELYX از GitHub …"
  curl -fsSL --retry 2 --connect-timeout 15 --max-time 300 -o "$SOURCE_TMP/source.tar.gz" "$REPO_ARCHIVE_URL" \
    || { fail "دانلود از GitHub انجام نشد. اتصال اینترنت را بررسی کنید."; return 1; }
  mkdir -- "$SOURCE_TMP/src" && tar -xzf "$SOURCE_TMP/source.tar.gz" -C "$SOURCE_TMP/src" --strip-components=1 \
    || { fail "فایل دانلودشده معتبر نیست."; return 1; }
  if [[ ! -f "$SOURCE_TMP/src/go.mod" || ! -d "$SOURCE_TMP/src/cmd/telyx" || ! -f "$SOURCE_TMP/src/VERSION" ]]; then
    fail "سورس دانلودشده کامل نیست."
    return 1
  fi
  SOURCE_DIR="$SOURCE_TMP/src"
}

go_version_ok() {
  local output major minor
  output="$("$1" version 2>/dev/null)" || return 1
  if [[ "$output" =~ go([0-9]+)\.([0-9]+) ]]; then
    major="${BASH_REMATCH[1]}"; minor="${BASH_REMATCH[2]}"
    (( major > 1 || ( major == 1 && minor >= GO_MIN_MINOR ) ))
  else
    return 1
  fi
}

ensure_go() {
  if [[ -x "$GO_ROOT/bin/go" ]] && go_version_ok "$GO_ROOT/bin/go"; then return 0; fi
  if command -v go >/dev/null 2>&1 && go_version_ok "$(command -v go)"; then return 0; fi
  info "نصب Go (نسخه‌ی پایدار رسمی) …"
  local arch json file sha tmp
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail "معماری CPU برای نصب خودکار Go پشتیبانی نمی‌شود."; return 1 ;;
  esac
  command -v curl >/dev/null 2>&1 || { fail "curl لازم است."; return 1; }
  json="$(curl -fsSL --connect-timeout 15 'https://go.dev/dl/?mode=json')" \
    || { fail "دسترسی به go.dev انجام نشد."; return 1; }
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
sys.exit(1)' "$arch" <<<"$json")" || { fail "فایل نصب Go پیدا نشد."; return 1; }
  tmp="$(mktemp -d -t telyx-go.XXXXXXXX)" || return 1
  curl -fsSL --connect-timeout 15 --max-time 600 -o "$tmp/$file" "https://go.dev/dl/$file" \
    || { rm -rf -- "$tmp"; fail "دانلود Go انجام نشد."; return 1; }
  if ! printf '%s  %s\n' "$sha" "$tmp/$file" | sha256sum -c --status; then
    rm -rf -- "$tmp"; fail "checksum فایل Go درست نیست."; return 1
  fi
  rm -rf -- "$GO_ROOT" && tar -C /usr/local -xzf "$tmp/$file"
  local status=$?
  rm -rf -- "$tmp"
  (( status == 0 )) || { fail "نصب Go انجام نشد."; return 1; }
  go_version_ok "$GO_ROOT/bin/go" || { fail "Go نصب‌شده نسخه‌ی لازم را ندارد."; return 1; }
  ok "Go نصب شد: $("$GO_ROOT/bin/go" version)"
}

build_release() {
  local build_user build_uid builder_home builder_path account version
  version="$(head -n1 -- "$SOURCE_DIR/VERSION")" || return 1
  if [[ ! "$version" =~ ^[A-Za-z0-9._+-]{1,64}$ ]]; then fail "VERSION نامعتبر است."; return 1; fi
  if [[ -n "${TELYX_BINARY:-}" ]]; then
    if [[ ! -f "$TELYX_BINARY" ]]; then fail "TELYX_BINARY باید یک فایل معتبر باشد."; return 1; fi
    install -m 0755 -- "$TELYX_BINARY" "$RELEASE/telyx" || return 1
  else
    ensure_go || return 1
    if [[ "$EUID" == 0 ]]; then
      builder_path="$GO_ROOT/bin:/usr/local/bin:/usr/bin:/bin"
      if [[ "${SUDO_UID:-}" =~ ^[1-9][0-9]*$ ]]; then
        build_user="$(id -un "$SUDO_UID")" || return 1
        account="$(getent passwd "$build_user")" || return 1
        IFS=: read -r _ _ _ _ _ builder_home _ <<<"$account"
        builder_path="$GO_ROOT/bin:$builder_home/.local/bin:/usr/local/bin:/usr/bin:/bin"
      else
        build_user=nobody
      fi
      if ! build_uid="$(id -u "$build_user")" || [[ "$build_uid" == 0 ]]; then
        fail "برای ساخت به یک کاربر غیر root نیاز است."
        return 1
      fi
      mkdir -m 0700 -- "$TEMP_DIR/build" "$TEMP_DIR/build/home" || return 1
      chmod 0711 -- "$TEMP_DIR" || return 1
      cp -R -- "$SOURCE_DIR/go.mod" "$SOURCE_DIR/cmd" "$SOURCE_DIR/internal" "$SOURCE_DIR/web" "$TEMP_DIR/build/" || return 1
      if [[ -f "$SOURCE_DIR/go.sum" ]]; then cp -- "$SOURCE_DIR/go.sum" "$TEMP_DIR/build/" || return 1; fi
      chown -R -- "$build_uid:$(id -g "$build_user")" "$TEMP_DIR/build" || return 1
      info "ساخت TELYX با کاربر $build_user …"
      runuser -u "$build_user" -- env -i PATH="$builder_path" HOME="$TEMP_DIR/build/home" GOENV=off \
        CGO_ENABLED=0 GOTOOLCHAIN=local GOCACHE="$TEMP_DIR/build/cache" GOMODCACHE="$TEMP_DIR/build/modules" \
        go -C "$TEMP_DIR/build" build -trimpath -buildvcs=false -ldflags "-X=main.version=$version" \
        -o "$TEMP_DIR/build/telyx" ./cmd/telyx \
        || { fail "ساخت TELYX انجام نشد."; return 1; }
    else
      mkdir -m 0700 -- "$TEMP_DIR/build" || return 1
      CGO_ENABLED=0 GOTOOLCHAIN=local go -C "$SOURCE_DIR" build -trimpath -buildvcs=false \
        -ldflags "-X=main.version=$version" -o "$TEMP_DIR/build/telyx" ./cmd/telyx || return 1
    fi
    install -m 0755 -- "$TEMP_DIR/build/telyx" "$RELEASE/telyx" || return 1
  fi
  printf '%s\n' "$version" >"$RELEASE/VERSION" && chmod 0644 -- "$RELEASE/VERSION"
}

render_unit() {
  local template="$SOURCE_DIR/deploy/telyx.service.in" content
  [[ -f "$template" ]] || { fail "قالب سرویس در سورس پیدا نشد."; return 1; }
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
    fail "مسیر $PREFIX/current اشغال است."; return 1
  fi
  if [[ -e "$SYSTEMD_DIR/$UNIT" || -L "$SYSTEMD_DIR/$UNIT" ]]; then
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
    for attempt in {1..25}; do
      if as_service "$RELEASE/telyx" health --panel-addr="127.0.0.1:$PANEL_PORT" >/dev/null 2>&1; then break; fi
      if [[ "$attempt" == 25 ]]; then fail "سرویس جدید بررسی سلامت را پاس نکرد."; return 1; fi
      sleep 1
    done
    systemctl enable "$UNIT" || return 1
  fi
  replace_file "$TEMP_DIR/listeners.conf" "$CONF_DIR/listeners.conf" 0640 || return 1
  COMMITTED=1
}

# --------------------------------------------------------- credentials -------
set_password() {
  # set_password BINARY USER PASSWORD [REPLACE_USER]
  local binary="$1" account="$2" password="$3" replace="${4:-}"
  local args=(set-password --state-dir="$STATE_DIR" --user="$account" --password-stdin)
  if [[ -n "$replace" ]]; then args+=(--replace-user="$replace"); fi
  if [[ "$password" == *$'\n'* ]]; then fail "رمز نباید خط جدید داشته باشد."; return 1; fi
  printf '%s\n' "$password" | as_service "$binary" "${args[@]}" >/dev/null || return 1
}

prompt_new_password() {
  # Runs inside $(...): everything shown to the user must go to the terminal (stderr).
  local first second
  while true; do
    IFS= read -rs -p "رمز جدید (حداقل ۸ کاراکتر): " first || return 1
    printf '\n' >&2
    if (( ${#first} < 8 )); then warn "رمز باید حداقل ۸ کاراکتر باشد."; continue; fi
    IFS= read -rs -p "تکرار رمز: " second || return 1
    printf '\n' >&2
    if [[ "$first" != "$second" ]]; then warn "رمزها یکسان نیستند."; continue; fi
    printf '%s' "$first"
    return 0
  done
}

administrator_names() {
  python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    print("\n".join(sorted(json.load(fh)["users"])))' "$STATE_DIR/auth.json"
}

# ----------------------------------------------------------------- actions ---
install_release() {
  require_root || return 1
  validate_paths || return 1
  if [[ "$(uname -s)" != Linux ]]; then fail "این نصب‌کننده فقط روی Linux اجرا می‌شود."; return 1; fi
  if is_installed; then
    fail "TELYX از قبل نصب است. برای تغییر یوزر یا رمز گزینه‌ی ۲ و برای به‌روزرسانی گزینه‌ی ۳ را بزنید."
    return 1
  fi
  initialize_locations && read_configuration || return 1

  if [[ -z "$PUBLIC_HOST" ]]; then
    local detected
    detected="$(detect_public_ip)"
    if [[ -t 0 ]]; then
      while true; do
        read -r -p "آدرس عمومی سرور برای لینک‌های اتصال [${detected:-دامنه یا IP را وارد کنید}]: " PUBLIC_HOST || return 1
        PUBLIC_HOST="${PUBLIC_HOST:-$detected}"
        if [[ -n "$PUBLIC_HOST" ]] && valid_public_host "$PUBLIC_HOST"; then break; fi
        warn "آدرس معتبر نیست؛ یک دامنه یا IP وارد کنید."
        PUBLIC_HOST=""
      done
    elif [[ -n "$detected" ]] && valid_public_host "$detected"; then
      PUBLIC_HOST="$detected"
      warn "TELYX_PUBLIC_HOST تنظیم نشده بود؛ از آدرس تشخیص‌داده‌شده $PUBLIC_HOST استفاده شد."
    else
      fail "TELYX_PUBLIC_HOST را تنظیم کنید؛ آدرس عمومی قابل تشخیص نیست."
      return 1
    fi
  fi
  if ! valid_public_host "$PUBLIC_HOST"; then fail "TELYX_PUBLIC_HOST نامعتبر است."; return 1; fi

  TEMP_DIR="$(mktemp -d -t telyx-install.XXXXXXXX)" || return 1
  ensure_source || return 1
  RELEASE="$(mktemp -d "$PREFIX/releases/release.XXXXXXXX")" || return 1
  chmod 0755 -- "$RELEASE" || return 1

  # Credentials are created before the release is activated; they are only shown after success.
  INSTALL_USER="${TELYX_ADMIN_USER:-$(random_username)}"
  if [[ -n "$ADMIN_PASSWORD" ]]; then INSTALL_PASSWORD="$ADMIN_PASSWORD"; else INSTALL_PASSWORD="$(random_password)"; fi
  if ! valid_username "$INSTALL_USER"; then fail "TELYX_ADMIN_USER نامعتبر است."; return 1; fi

  build_release || return 1
  info "تنظیم حساب مدیر …"
  set_password "$RELEASE/telyx" "$INSTALL_USER" "$INSTALL_PASSWORD" || { fail "تنظیم حساب مدیر انجام نشد."; return 1; }
  CREATED_AUTH=1
  info "راه‌اندازی سرویس …"
  activate || return 1
  CREATED_AUTH=0

  local version
  version="$(cat -- "$RELEASE/VERSION")"
  print_install_summary "$version"
}

print_install_summary() {
  local version="$1"
  printf '\n%s════════════════════════════════════════════════════════════%s\n' "$C_TEAL" "$C_RST"
  printf '  %sTELYX %s نصب شد%s\n\n' "$C_GREEN$C_BOLD" "$version" "$C_RST"
  printf '  %sآدرس پنل%s         http://127.0.0.1:%s/   (از طریق SSH تونل، بخش پایین را ببینید)\n' "$C_BOLD" "$C_RST" "$PANEL_PORT"
  printf '  %sیوزر پنل%s         %s\n' "$C_BOLD" "$C_RST" "$INSTALL_USER"
  printf '  %sرمز پنل%s          %s\n' "$C_BOLD" "$C_RST" "$INSTALL_PASSWORD"
  printf '  %sپورت پروکسی%s      %s   (آدرس عمومی: %s)\n\n' "$C_BOLD" "$C_RST" "$PROXY_PORT" "$PUBLIC_HOST"
  printf '  %sدسترسی به پنل از کامپیوتر خودتان:%s\n' "$C_GREY" "$C_RST"
  printf '    ssh -N -L %s:127.0.0.1:%s user@%s\n' "$PANEL_PORT" "$PANEL_PORT" "$PUBLIC_HOST"
  printf '  سپس مرورگر: http://127.0.0.1:%s/\n' "$PANEL_PORT"
  printf '%s════════════════════════════════════════════════════════════%s\n' "$C_TEAL" "$C_RST"
  printf '  %sرمز را همین‌جا ذخیره کنید. بعدا می‌توانید از منو تغییرش دهید.%s\n' "$C_GOLD" "$C_RST"
}

change_credentials() {
  require_root || return 1
  validate_paths || return 1
  if ! is_installed; then fail "TELYX نصب نیست."; return 1; fi
  lock_installation || return 1

  local names count old new password binary="$PREFIX/current/telyx"
  names="$(administrator_names)" || { fail "فایل حساب‌ها خوانده نشد."; return 1; }
  count="$(printf '%s\n' "$names" | sed '/^$/d' | wc -l)"
  if (( count == 0 )); then
    old=""
  elif (( count == 1 )); then
    old="$names"
  else
    info "حساب‌های موجود:"
    printf '%s\n' "$names" | nl -ba
    read -r -p "شماره‌ی حسابی که تغییر می‌کند: " choice || return 1
    old="$(printf '%s\n' "$names" | sed -n "${choice}p")"
    if [[ -z "$old" ]]; then fail "شماره‌ی نامعتبر است."; return 1; fi
  fi

  while true; do
    read -r -p "یوزر جدید [${old:-admin}]: " new || return 1
    new="${new:-${old:-admin}}"
    if valid_username "$new"; then break; fi
    warn "یوزر فقط می‌تواند حروف انگلیسی، عدد و . _ - باشد (حداکثر ۳۲ کاراکتر)."
  done
  password="$(prompt_new_password)" || return 1
  set_password "$binary" "$new" "$password" "$old" || { fail "تغییر یوزر یا رمز انجام نشد."; return 1; }
  ok "یوزر و رمز پنل به‌روز شد. لطفا دوباره با اطلاعات جدید وارد شوید."
  printf '  %sیوزر:%s %s\n' "$C_BOLD" "$C_RST" "$new"
}

update_action() {
  require_root || return 1
  validate_paths || return 1
  if ! is_installed; then fail "TELYX نصب نیست. ابتدا نصب را انجام دهید."; return 1; fi
  initialize_locations && read_configuration || return 1
  local current latest
  current="$(installed_version)"
  latest="$(curl -fsSL --connect-timeout 10 --max-time 15 "$REPO_VERSION_URL" 2>/dev/null | head -n1 | tr -d '\r')" || latest=""
  info "نسخه‌ی نصب‌شده: $current"
  if [[ -n "$latest" && "$latest" == "$current" ]]; then
    ok "پنل روی آخرین نسخه ($current) است."
    return 0
  fi
  if [[ -n "$latest" ]]; then info "نسخه‌ی جدید: $latest"; fi

  TEMP_DIR="$(mktemp -d -t telyx-update.XXXXXXXX)" || return 1
  ensure_source || return 1
  RELEASE="$(mktemp -d "$PREFIX/releases/release.XXXXXXXX")" || return 1
  chmod 0755 -- "$RELEASE" || return 1
  build_release || return 1
  PREVIOUS=""
  if [[ -L "$PREFIX/current" ]]; then PREVIOUS="$(readlink -- "$PREFIX/current")"; fi
  activate || return 1
  ok "پنل به‌روز شد: $current → $(cat -- "$RELEASE/VERSION")"
  prune_releases
}

prune_releases() {
  # Keep the current release and the three most recent others.
  local keep=3 dir
  local -a all
  mapfile -t all < <(ls -1dt -- "$PREFIX"/releases/release.* 2>/dev/null)
  local current
  current="$(readlink -- "$PREFIX/current" 2>/dev/null || true)"
  local kept=0
  for dir in "${all[@]}"; do
    if [[ "$dir" == "$current" ]]; then continue; fi
    kept=$((kept + 1))
    if (( kept > keep )); then rm -rf -- "$dir"; fi
  done
  return 0
}

uninstall_all() {
  require_root || return 1
  validate_paths || return 1
  if ! ask_yes_no "آیا می‌خواهید TELYX کامل از سرور حذف شود؟ (همه‌ی حساب‌ها و تنظیمات پاک می‌شوند)"; then
    info "حذف انجام نشد."
    return 2
  fi
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    systemctl stop "$UNIT" 2>/dev/null || true
    systemctl disable "$UNIT" 2>/dev/null || true
  fi
  rm -f -- "$SYSTEMD_DIR/$UNIT" || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then systemctl daemon-reload || true; fi
  rm -rf -- "$PREFIX" "$CONF_DIR" "$STATE_DIR" || return 1
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then
    userdel "$SERVICE_USER" 2>/dev/null || true
    groupdel "$SERVICE_USER" 2>/dev/null || true
  fi
  ok "TELYX کامل از سرور حذف شد."
  return 0
}

show_status() {
  if [[ ! -x "$PREFIX/current/telyx" ]]; then info "TELYX نصب نیست."; return 1; fi
  info "نسخه‌ی نصب‌شده: $(installed_version)"
  if [[ "$SKIP_SYSTEMD" != 1 ]]; then systemctl is-active "$UNIT" || true; fi
}

check_health() {
  validate_paths && read_configuration || return 1
  if [[ ! -x "$PREFIX/current/telyx" ]]; then fail "TELYX نصب نیست."; return 1; fi
  "$PREFIX/current/telyx" health --panel-addr="127.0.0.1:$PANEL_PORT"
}

# ------------------------------------------------------------------- menu ----
pause_menu() {
  printf '\n'
  read -r -p "برای بازگشت به منو Enter بزنید…" _ || true
}

show_menu() {
  clear 2>/dev/null || true
  banner
  if is_installed; then
    printf '  %sوضعیت:%s نصب شده · نسخه %s\n\n' "$C_BOLD" "$C_RST" "$(installed_version)"
  else
    printf '  %sوضعیت:%s نصب نشده\n\n' "$C_BOLD" "$C_RST"
  fi
  printf '  %s1)%s نصب TELYX (یک‌مرحله‌ای)\n' "$C_GOLD" "$C_RST"
  printf '  %s2)%s تغییر یوزر و رمز پنل\n' "$C_GOLD" "$C_RST"
  printf '  %s3)%s به‌روزرسانی پنل\n' "$C_GOLD" "$C_RST"
  printf '  %s4)%s حذف کامل TELYX از سرور\n' "$C_GOLD" "$C_RST"
  printf '  %s0)%s خروج\n\n' "$C_GREY" "$C_RST"
}

run_menu() {
  if [[ ! -t 0 ]]; then
    fail "منوی تعاملی نیاز به ترمینال دارد. از گزینه‌های --install یا --update استفاده کنید."
    return 1
  fi
  local choice status
  while true; do
    show_menu
    read -r -p "گزینه‌ی خود را انتخاب کنید: " choice || { printf '\n'; return 0; }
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
      0|q|Q) printf '%s  خداحافظ.%s\n' "$C_TEAL" "$C_RST"; return 0 ;;
      *) warn "گزینه‌ی نامعتبر است."; sleep 1 ;;
    esac
  done
}

usage() {
  cat <<'HELP'
Usage: sudo bash install.sh [--install | --password | --update | --uninstall | --status | --check]

Without options an interactive menu is shown.
  --install    Install TELYX (random administrator username and password are created)
  --password   Change the administrator username and password
  --update     Update TELYX from the latest source
  --uninstall  Remove TELYX completely (asks for confirmation)
  --status     Show the installed version and service state
  --check      Check the loopback panel health
HELP
}

main() {
  case "${1:-}" in
    "") run_menu ;;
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
