#!/usr/bin/env bash
#
#  Hakhamaneh Tunnel - installer, updater and management menu
#
#  Run it once (public repository):
#    bash <(curl -fsSL https://raw.githubusercontent.com/vexrondev/hakhamaneh-tunnel/main/install.sh)
#  Private repository: export HT_TOKEN first (a fine-grained GitHub token
#  with read-only Contents access to this repository only), then:
#    bash <(curl -fsSL -H "Authorization: Bearer $HT_TOKEN" \
#      https://raw.githubusercontent.com/vexrondev/hakhamaneh-tunnel/main/install.sh)
#  HT_TOKEN is read from the environment only; it is never printed or stored.
#  Then, at any time:
#    sudo hakhamaneh-tunnel
#
set -Eeuo pipefail

# ============================================================================
#  Project settings
#  HT_REPO, HT_PANEL_VERSION and HT_ASSET_BASE can be overridden with
#  environment variables (for mirrors); values are validated before use.
# ============================================================================
readonly HT_REPO="${HT_REPO:-vexrondev/hakhamaneh-tunnel}"

readonly PANEL_BIN="/usr/local/bin/hakhamaneh-panel"
readonly MENU_BIN="/usr/local/bin/hakhamaneh-tunnel"
readonly CONF_DIR="/etc/hakhamaneh-tunnel"
readonly CONF_FILE="${CONF_DIR}/config.json"
readonly ADMIN_NOTE_FILE="/root/hakhamaneh-tunnel-admin.txt"
readonly VERSION_FILE="${CONF_DIR}/version"
readonly TLS_DIR="${CONF_DIR}/tls"
readonly SERVICE="hakhamaneh-tunnel-panel"
readonly UNIT_FILE="/etc/systemd/system/${SERVICE}.service"
readonly PROFILES_DIR="${CONF_DIR}/profiles"
# --- Legacy (previous name) locations, used only for migration/uninstall ---
# Installs from before the rename to Hakhamaneh Tunnel used these paths,
# service and screen-session names. migrate_legacy() moves their data to the
# locations above; nothing here is used by a fresh install.
readonly LEGACY_CONF_DIR="/etc/ghost-tunnel"
readonly LEGACY_PANEL_BIN="/usr/local/bin/ghost-panel"
readonly LEGACY_MENU_BIN="/usr/local/bin/ghost-tunnel"
readonly LEGACY_SERVICE="ghost-tunnel-panel"
readonly LEGACY_UNIT_FILE="/etc/systemd/system/ghost-tunnel-panel.service"
readonly LEGACY_SYSCTL_FILE="/etc/sysctl.d/99-ghost-tunnel.conf"
readonly LEGACY_RENEW_HOOK="/etc/letsencrypt/renewal-hooks/deploy/ghost-tunnel.sh"
readonly LEGACY_BBR_MODULES="/etc/modules-load.d/ghost-tunnel-bbr.conf"
readonly LEGACY_ADMIN_NOTE_FILE="/root/ghost-tunnel-admin.txt"
readonly LEGACY_RUN_DIR="/run/ghost-tunnel"
# Even older installs kept a separate Python core here; removed on uninstall.
readonly LEGACY_CORE_DIR="/opt/ghost-tunnel"
readonly SYSCTL_FILE="/etc/sysctl.d/99-hakhamaneh-tunnel.conf"
readonly RENEW_HOOK="/etc/letsencrypt/renewal-hooks/deploy/hakhamaneh-tunnel.sh"
readonly RUN_DIR="/run/hakhamaneh-tunnel"
readonly MENU_RELOAD_FLAG="${RUN_DIR}/menu-reload"
readonly DEFAULT_PORT=8443

# ----------------------------------------------------------------------------
#  Terminal output
# ----------------------------------------------------------------------------
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""
fi

info(){ printf '%s[i]%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok(){ printf '%s[✓]%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn(){ printf '%s[!]%s %s\n' "$C_YELLOW" "$C_RESET" "$*"; }
fail(){ printf '%s[✗]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; return 1; }
step(){ printf '\n%s==>%s %s%s%s\n' "$C_CYAN" "$C_RESET" "$C_BOLD" "$*" "$C_RESET"; }

print_box(){
  local title="$1"; shift
  local line="============================================================"
  printf '\n%s%s%s\n' "$C_GREEN" "$line" "$C_RESET"
  printf '  %s%s%s\n' "$C_BOLD" "$title" "$C_RESET"
  printf '%s%s%s\n' "$C_GREEN" "$line" "$C_RESET"
  local l
  for l in "$@"; do printf '  %s\n' "$l"; done
  printf '%s%s%s\n\n' "$C_GREEN" "$line" "$C_RESET"
}

# ----------------------------------------------------------------------------
#  Input
# ----------------------------------------------------------------------------
ask(){ # ask PROMPT [DEFAULT]  -> prints the answer
  local prompt="$1" default="${2:-}" reply
  if [[ -n "$default" ]]; then
    IFS= read -r -p "${prompt} [${default}]: " reply < /dev/tty || return 1
    printf '%s\n' "${reply:-$default}"
  else
    IFS= read -r -p "${prompt}: " reply < /dev/tty || return 1
    printf '%s\n' "$reply"
  fi
}

ask_secret(){ # ask_secret PROMPT -> prints the answer, input is hidden
  local prompt="$1" reply
  IFS= read -r -s -p "${prompt}: " reply < /dev/tty || return 1
  printf '\n' > /dev/tty
  printf '%s\n' "$reply"
}

confirm(){ # confirm QUESTION -> 0 yes, 1 no, 2 input closed (EOF)
  local q="$1" answer
  while true; do
    IFS= read -r -p "${q} [y/n]: " answer < /dev/tty || return 2
    case "${answer,,}" in
      y|yes) return 0 ;;
      n|no) return 1 ;;
      *) warn "Please answer y or n." ;;
    esac
  done
}

pause(){ read -r -p "Press Enter to return to the menu..." _ < /dev/tty || true; }

# ----------------------------------------------------------------------------
#  Checks and small helpers
# ----------------------------------------------------------------------------
have(){ command -v "$1" >/dev/null 2>&1; }

require_root(){
  if [[ "$(id -u)" -ne 0 ]]; then
    fail "Run this as root:  sudo hakhamaneh-tunnel"
    exit 1
  fi
}

require_tty(){
  if [[ ! -r /dev/tty ]]; then
    fail "An interactive terminal is required."
    exit 1
  fi
}

apt_install(){
  have apt-get || { fail "This installer supports Debian and Ubuntu (apt-get)."; return 1; }
  export DEBIAN_FRONTEND=noninteractive
  local log
  log="$(mktemp)" || { fail "Could not create a temporary file."; return 1; }
  if ! apt-get update -y >"$log" 2>&1; then
    warn "apt-get update reported errors; continuing."
  fi
  if ! apt-get install -y --no-install-recommends "$@" >"$log" 2>&1; then
    fail "Could not install packages: $*"
    tail -n 20 "$log" >&2 || true
    rm -f "$log"
    return 1
  fi
  rm -f "$log"
}

# Extra curl arguments for GitHub requests. When HT_TOKEN is set (private
# repository), requests to GitHub carry it as a bearer token. The token is
# only ever read from the environment: it is never printed or written to disk.
gh_auth_args(){ # gh_auth_args URL -> prints nothing; sets GH_AUTH_ARGS
  GH_AUTH_ARGS=()
  if [[ -n "${HT_TOKEN:-}" ]]; then
    case "$1" in
      https://api.github.com/*|https://github.com/*|https://raw.githubusercontent.com/*)
        GH_AUTH_ARGS=(-H "Authorization: Bearer ${HT_TOKEN}") ;;
    esac
  fi
}

private_repo_hint(){
  if [[ -z "${HT_TOKEN:-}" ]]; then
    warn "If ${HT_REPO} is a private repository, export HT_TOKEN (a fine-grained GitHub token with read-only Contents access to that repository) and run again with: sudo -E hakhamaneh-tunnel"
  fi
}

download(){ # download URL DEST [ACCEPT]
  if [[ "$1" != https://* && "${HT_ALLOW_HTTP:-}" != "1" ]]; then
    fail "Refusing a non-HTTPS download: $1 (set HT_ALLOW_HTTP=1 only for a mirror you trust)"
    return 1
  fi
  # Never let a redirect downgrade HTTPS to plain HTTP. Only an operator who
  # explicitly opted into an HTTP mirror (HT_ALLOW_HTTP=1) gets http allowed.
  local -a proto_args=(--proto '=https' --proto-redir '=https')
  if [[ "${HT_ALLOW_HTTP:-}" == "1" ]]; then
    proto_args=(--proto '=https,http' --proto-redir '=https,http')
  fi
  local -a accept_args=()
  if [[ -n "${3:-}" ]]; then
    accept_args=(-H "Accept: $3")
  fi
  gh_auth_args "$1"
  if (( ${#GH_AUTH_ARGS[@]} == 0 )); then
    curl -fsSL "${proto_args[@]}" "${accept_args[@]}" --retry 3 --connect-timeout 15 --max-time 300 -o "$2" "$1"
    return $?
  fi
  # Authenticated request: do not follow the redirect with the token header
  # attached (GitHub redirects asset downloads to a signed URL, and a second
  # Authorization header there is rejected). Ask GitHub where to go, then
  # fetch that signed URL without the token.
  local headers status location
  headers="$(mktemp)"
  status="$(curl -sS "${proto_args[@]}" "${GH_AUTH_ARGS[@]}" "${accept_args[@]}" \
    --retry 3 --connect-timeout 15 --max-time 300 \
    -D "$headers" -o "$2" -w '%{http_code}' "$1")" || { rm -f "$headers"; return 1; }
  if [[ "$status" == 3* ]]; then
    location="$(sed -n 's/^[Ll]ocation: *//p' "$headers" | head -n 1 | tr -d '\r')"
    rm -f "$headers"
    if [[ -z "$location" ]]; then
      return 1
    fi
    download "$location" "$2"
    return $?
  fi
  rm -f "$headers"
  [[ "$status" == 2* ]]
}

detect_arch(){
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) fail "Unsupported CPU architecture: $(uname -m)"; return 1 ;;
  esac
}

is_ipv4(){
  local ip="$1" o
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do
    # Reject leading zeros: other tools read them as octal or reject them.
    if [[ ${#o} -gt 1 && "$o" == 0* ]]; then return 1; fi
    (( 10#$o <= 255 )) || return 1
  done
  [[ "$ip" != "0.0.0.0" && "$ip" != "255.255.255.255" ]]
}

is_domain(){ [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]; }

port_in_use(){ ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E ":$1\$" >/dev/null; }

public_ip(){
  local url ip
  for url in https://api.ipify.org https://ifconfig.me https://icanhazip.com; do
    ip="$(curl -fsS --proto '=https' --proto-redir '=https' --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if is_ipv4 "$ip"; then
      echo "$ip"
      return 0
    fi
  done
  return 1
}

is_installed(){ [[ -x "$PANEL_BIN" && -f "$CONF_FILE" ]]; }

valid_version(){ [[ "${1:-}" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

installed_version(){
  # Prints vX.Y.Z from the version file, or "unknown" when the file is
  # missing or corrupt. A corrupt value must never be treated as version
  # 0.0.0, or a downgrade could slip past the update check.
  local v=""
  if [[ -f "$VERSION_FILE" ]]; then v="$(head -n 1 "$VERSION_FILE" | tr -d '[:space:]')"; fi
  if valid_version "$v"; then printf 'v%s\n' "${v#v}"; else printf 'unknown\n'; fi
}

binary_version(){ # binary_version PATH -> prints vX.Y.Z or "unknown"
  local v=""
  if [[ -x "$1" ]]; then v="$("$1" version 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"; fi
  if valid_version "$v"; then printf 'v%s\n' "${v#v}"; else printf 'unknown\n'; fi
}

resolve_installed_version(){
  # Version file first; if it is missing/corrupt, ask the panel binary.
  local v
  v="$(installed_version)"
  if [[ "$v" == "unknown" ]]; then v="$(binary_version "$PANEL_BIN")"; fi
  printf '%s\n' "$v"
}

write_version_file(){ # write_version_file TAG
  local tmp="${VERSION_FILE}.tmp.$$"
  printf '%s\n' "$1" > "$tmp" || { fail "Could not write ${VERSION_FILE}."; rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$VERSION_FILE" || { fail "Could not write ${VERSION_FILE}."; rm -f "$tmp"; return 1; }
}

conf_get(){ # conf_get KEY -> prints value from the panel config
  [[ -f "$CONF_FILE" ]] || return 1
  local value
  value="$(tr -d '\n' < "$CONF_FILE" | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1)"
  if [[ -z "$value" ]]; then
    value="$(tr -d '\n' < "$CONF_FILE" | sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p" | head -n 1)"
  fi
  [[ -n "$value" ]] || return 1
  printf '%s\n' "$value"
}

# ----------------------------------------------------------------------------
#  Releases
# ----------------------------------------------------------------------------
latest_release_tag(){
  if [[ -n "${HT_PANEL_VERSION:-}" ]]; then
    valid_version "$HT_PANEL_VERSION" || return 1
    printf 'v%s\n' "${HT_PANEL_VERSION#v}"
    return 0
  fi
  local json
  gh_auth_args "https://api.github.com/repos/${HT_REPO}/releases/latest"
  json="$(curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 10 \
    "${GH_AUTH_ARGS[@]}" -H 'Accept: application/vnd.github+json' \
    "https://api.github.com/repos/${HT_REPO}/releases/latest" 2>/dev/null)" || { private_repo_hint; return 1; }
  local tag
  tag="$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' <<<"$json" | head -n 1)"
  [[ -n "$tag" ]] || return 1
  echo "$tag"
}

# version_gt A B -> true when A is a newer x.y.z version than B
version_gt(){
  local a="${1#v}" b="${2#v}" i x y
  local -a pa pb
  IFS=. read -r -a pa <<<"$a"
  IFS=. read -r -a pb <<<"$b"
  for i in 0 1 2; do
    x="${pa[i]:-0}"; y="${pb[i]:-0}"
    [[ "$x" =~ ^[0-9]+$ ]] || x=0
    [[ "$y" =~ ^[0-9]+$ ]] || y=0
    if (( 10#$x > 10#$y )); then return 0; fi
    if (( 10#$x < 10#$y )); then return 1; fi
  done
  return 1
}

asset_base(){ # asset_base TAG
  echo "${HT_ASSET_BASE:-https://github.com/${HT_REPO}/releases/download/$1}"
}

# release_asset_id TAG NAME -> numeric asset id from the GitHub API (private
# repositories cannot use the public browser download URL).
release_asset_id(){
  local json
  gh_auth_args "https://api.github.com/repos/${HT_REPO}/releases/tags/$1"
  json="$(curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 10 \
    "${GH_AUTH_ARGS[@]}" -H 'Accept: application/vnd.github+json' \
    "https://api.github.com/repos/${HT_REPO}/releases/tags/$1" 2>/dev/null)" || return 1
  # Each asset object carries "id" before "name"; track the last id seen.
  tr ',' '\n' <<<"$json" | awk -v want="$2" '
    /"id":/ { line=$0; sub(/.*"id": */,"",line); sub(/[^0-9].*/,"",line); id=line }
    /"name":/ { line=$0; sub(/.*"name": *"/,"",line); sub(/".*/,"",line);
                if (line == want && id != "") { print id; exit } }'
}

download_asset(){ # download_asset TAG NAME DEST
  if [[ -n "${HT_TOKEN:-}" && -z "${HT_ASSET_BASE:-}" ]]; then
    local id
    id="$(release_asset_id "$1" "$2")" || return 1
    [[ "$id" =~ ^[0-9]+$ ]] || return 1
    download "https://api.github.com/repos/${HT_REPO}/releases/assets/${id}" "$3" "application/octet-stream"
    return $?
  fi
  download "$(asset_base "$1")/$2" "$3"
}

_fetch_panel_into(){ # _fetch_panel_into TAG DEST TMPDIR ASSET BASE
  local tag="$1" dest="$2" tmp="$3" asset="$4" base="$5"

  info "Downloading panel ${tag} (${asset#hakhamaneh-panel-linux-})..."
  download_asset "$tag" "$asset" "${tmp}/${asset}" || { fail "Could not download ${asset} from ${base}"; private_repo_hint; return 1; }
  download_asset "$tag" "checksums.txt" "${tmp}/checksums.txt" || { fail "Could not download checksums.txt"; private_repo_hint; return 1; }

  awk -v f="$asset" '{ n = $2; sub(/^\*/, "", n); if (n == f) print }' "${tmp}/checksums.txt" > "${tmp}/one.sha"
  if [[ ! -s "${tmp}/one.sha" ]]; then
    fail "No checksum entry for ${asset}."
    return 1
  fi
  if ! (cd "$tmp" && sha256sum -c one.sha >/dev/null 2>&1); then
    fail "Checksum mismatch. The download was discarded."
    return 1
  fi
  local staged="${dest}.new.$$"
  install -m 0755 "${tmp}/${asset}" "$staged" || { fail "Could not install the panel program to ${dest}."; return 1; }
  if [[ "$(binary_version "$staged")" != "v${tag#v}" ]]; then
    fail "The downloaded panel does not report version ${tag}. The download was discarded."
    rm -f "$staged"
    return 1
  fi
  mv -f "$staged" "$dest" || { fail "Could not install the panel program to ${dest}."; rm -f "$staged"; return 1; }
}

fetch_panel_binary(){ # fetch_panel_binary TAG DEST
  local tag="$1" dest="$2" arch asset tmp rc=0
  arch="$(detect_arch)" || return 1
  asset="hakhamaneh-panel-linux-${arch}"
  tmp="$(mktemp -d)"
  _fetch_panel_into "$tag" "$dest" "$tmp" "$asset" "$(asset_base "$tag")" || rc=$?
  rm -rf "$tmp"
  return "$rc"
}

# The menu is root code, so it is fetched as a release asset and verified
# against the release checksums, exactly like the panel binary. It is never
# taken unverified from a branch.
update_menu_script(){ # update_menu_script [TAG]
  local tag="${1:-$(installed_version)}" tmp base
  if [[ "$tag" == "unknown" ]]; then
    tag="$(latest_release_tag)" || { warn "The management menu could not be refreshed. The current version was kept."; return 1; }
  fi
  base="$(asset_base "$tag")"
  tmp="$(mktemp -d)"
  if download_asset "$tag" "install.sh" "${tmp}/install.sh" \
     && download_asset "$tag" "checksums.txt" "${tmp}/checksums.txt" \
     && awk '{ n = $2; sub(/^\*/, "", n); if (n == "install.sh") print }' "${tmp}/checksums.txt" > "${tmp}/one.sha" \
     && [[ -s "${tmp}/one.sha" ]] \
     && (cd "$tmp" && sha256sum -c one.sha >/dev/null 2>&1) \
     && [[ "$(head -n1 "${tmp}/install.sh")" == '#!'*bash* ]] && bash -n "${tmp}/install.sh" 2>/dev/null; then
    if cmp -s "${tmp}/install.sh" "$MENU_BIN" 2>/dev/null; then
      ok "Management menu is already up to date (${tag})."
    else
      # Write beside the command and rename, so the running menu is never overwritten in place.
      if ! install -m 0755 "${tmp}/install.sh" "${MENU_BIN}.new"; then
        warn "The management menu could not be written. The current version was kept."
        rm -rf "$tmp"
        return 1
      fi
      if ! mv -f "${MENU_BIN}.new" "$MENU_BIN"; then
        warn "The management menu could not be replaced. The current version was kept."
        rm -f "${MENU_BIN}.new"
        rm -rf "$tmp"
        return 1
      fi
      if ! mkdir -p "$RUN_DIR" || ! : > "$MENU_RELOAD_FLAG"; then
        warn "Management menu updated, but it could not be told to reload. Exit and run sudo hakhamaneh-tunnel again."
        rm -rf "$tmp"
        return 1
      fi
      ok "Management menu updated. It reloads now."
    fi
    rm -rf "$tmp"
    return 0
  fi
  warn "The management menu could not be refreshed and verified. The current version was kept."
  rm -rf "$tmp"
  return 1
}

install_menu_command(){
  local src="${BASH_SOURCE[0]:-}"
  # When run as bash <(curl ...), BASH_SOURCE is a pipe (/dev/fd/...) that has
  # already been consumed; copying it would install an empty command. Only a
  # real regular file can be copied, anything else is downloaded verified.
  if [[ -n "$src" && -f "$src" && "$src" != /dev/fd/* && "$src" != /proc/self/fd/* ]]; then
    if [[ "$(readlink -f "$src")" != "$(readlink -f "$MENU_BIN" 2>/dev/null || echo "$MENU_BIN")" ]]; then
      install -m 0755 "$src" "$MENU_BIN" || return 1
    fi
    ok "Command installed: hakhamaneh-tunnel"
    return 0
  fi
  update_menu_script
}

healthz_version(){
  # /healthz answers {"status":"ok","version":"vX.Y.Z"}.
  local port body v
  port="$(conf_get port)" || return 1
  body="$(curl -ksf --proto '=https' --max-time 3 "https://127.0.0.1:${port}/healthz" 2>/dev/null)" || return 1
  v="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' <<<"$body" | head -n 1)"
  valid_version "$v" || return 1
  printf 'v%s\n' "${v#v}"
}

wait_for_panel(){
  local port i
  port="$(conf_get port)" || return 1
  for i in $(seq 1 30); do
    if curl -ksf --proto '=https' --max-time 3 "https://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_for_panel_version(){ # wait_for_panel_version TAG
  local want="v${1#v}" i got
  for i in $(seq 1 30); do
    got="$(healthz_version || true)"
    if [[ "$got" == "$want" ]]; then return 0; fi
    sleep 1
  done
  return 1
}

service_main_pid(){
  local pid
  pid="$(systemctl show -p MainPID --value "$SERVICE" 2>/dev/null || true)"
  if [[ "$pid" =~ ^[0-9]+$ ]]; then printf '%s\n' "$pid"; else printf '0\n'; fi
}

# ----------------------------------------------------------------------------
#  Certificates and service
# ----------------------------------------------------------------------------
make_self_signed(){ # make_self_signed IP
  local ip="$1"
  install -d -m 700 "$TLS_DIR" || { fail "Could not create ${TLS_DIR}."; return 1; }
  ( umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
      -keyout "${TLS_DIR}/key.pem" -out "${TLS_DIR}/cert.pem" \
      -subj "/CN=${ip}" -addext "subjectAltName=IP:${ip}" >/dev/null 2>&1
  ) || { fail "Could not create the self-signed certificate."; return 1; }
  chmod 600 "${TLS_DIR}/key.pem" || { fail "Could not protect ${TLS_DIR}/key.pem."; return 1; }
}

issue_letsencrypt(){ # issue_letsencrypt DOMAIN EMAIL
  local domain="$1" email="$2"
  local -a args=()
  if [[ -n "$email" ]]; then
    args+=(-m "$email")
  else
    args+=(--register-unsafely-without-email)
  fi
  apt_install certbot || return 1
  if port_in_use 80; then
    fail "Port 80 is in use. Certbot needs it briefly to verify the domain. Free it and try again."
    return 1
  fi
  if ! certbot certonly --standalone --non-interactive --agree-tos \
       "${args[@]}" -d "$domain" --keep-until-expiring; then
    fail "The certificate request failed. Check that the domain points to this server and port 80 is reachable."
    return 1
  fi
}

install_renew_hook(){
  mkdir -p "$(dirname "$RENEW_HOOK")" || { fail "Could not create $(dirname "$RENEW_HOOK")."; return 1; }
  cat >"$RENEW_HOOK" <<'EOF' || { fail "Could not write the certificate renewal hook ${RENEW_HOOK}."; return 1; }
#!/usr/bin/env bash
# Restart the panel after certbot renews its certificate.
systemctl try-restart hakhamaneh-tunnel-panel.service
EOF
  chmod 755 "$RENEW_HOOK" || { fail "Could not make ${RENEW_HOOK} executable."; return 1; }
}

write_unit(){
  cat >"$UNIT_FILE" <<EOF || { fail "Could not write the service unit ${UNIT_FILE}."; return 1; }
[Unit]
Description=Hakhamaneh Tunnel control panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${PANEL_BIN} serve --config ${CONF_FILE}
Restart=always
RestartSec=3
LimitNOFILE=1048576
# Hardening that does not block what the panel needs (root, sysctl, screen, systemd-run).
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
# Only the panel process is stopped on restart. Tunnels run in their own
# screen sessions and keep running while the panel restarts or updates.
KillMode=process

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload || { fail "systemctl daemon-reload failed after writing ${UNIT_FILE}."; return 1; }
}

# ----------------------------------------------------------------------------
#  Tunnel status helpers
# ----------------------------------------------------------------------------
tunnel_running(){ # tunnel_running ID
  screen -ls 2>/dev/null | awk -v id="$1" \
    '$1 ~ ("[.]htunnel_" id "$") && index($0, "Dead") == 0 { found = 1 } END { exit found ? 0 : 1 }'
}

count_tunnels(){ # prints "TOTAL RUNNING"
  local total=0 running=0 f id
  if [[ -d "$PROFILES_DIR" ]]; then
    for f in "$PROFILES_DIR"/*.env; do
      [[ -e "$f" ]] || continue
      total=$((total + 1))
      id="$(basename "$f" .env)"
      if tunnel_running "$id"; then running=$((running + 1)); fi
    done
  fi
  echo "$total $running"
}


# ----------------------------------------------------------------------------
#  Migration from the previous name
# ----------------------------------------------------------------------------
legacy_tunnel_running(){ # legacy_tunnel_running ID
  screen -ls 2>/dev/null | awk -v id="$1" \
    '$1 ~ ("[.]gtunnel_" id "$") && index($0, "Dead") == 0 { found = 1 } END { exit found ? 0 : 1 }'
}

# Prints the full "pid.name" of every live screen session whose name matches
# the awk pattern $1 (for example '[.]gtunnel_'). Sessions must always be
# addressed by their full pid.name: a bare name is ambiguous when several
# sessions share it, and screen then refuses or quits the wrong one.
list_tunnel_sessions(){ # list_tunnel_sessions AWK_PATTERN
  have screen || return 0
  screen -ls 2>/dev/null | awk -v pat="$1" \
    '$1 ~ pat && index($0, "Dead") == 0 { print $1 }' || true
}

quit_tunnel_sessions(){ # quit_tunnel_sessions AWK_PATTERN
  local sess
  while read -r sess; do
    [[ -n "$sess" ]] || continue
    screen -S "$sess" -X quit >/dev/null 2>&1 || true
  done < <(list_tunnel_sessions "$1")
  # Give screen a moment to drop the sessions, then quit any stragglers.
  sleep 1
  while read -r sess; do
    [[ -n "$sess" ]] || continue
    screen -S "$sess" -X quit >/dev/null 2>&1 || true
  done < <(list_tunnel_sessions "$1")
  sleep 1
  [[ -z "$(list_tunnel_sessions "$1")" ]]
}

wait_service_inactive(){ # wait_service_inactive SERVICE
  local i state
  have systemctl || return 0
  for i in $(seq 1 15); do
    state="$(systemctl is-active "$1" 2>/dev/null || true)"
    if [[ "$state" != "active" && "$state" != "activating" && "$state" != "deactivating" ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# Recursively merges SRC into DST without ever overwriting a file that is
# already in DST. This is what makes profiles/ and tls/ safe when a partial
# new directory already exists: files that only exist on one side are moved,
# files that exist on both sides stay behind in SRC and are reported loudly.
# Returns 0 only when SRC was fully merged and removed.
merge_tree(){ # merge_tree SRC DST
  local src="$1" dst="$2" item name leftovers=0
  install -d -m 700 "$dst" || { warn "Could not create ${dst}."; return 1; }
  for item in "$src"/* "$src"/.[!.]* "$src"/..?*; do
    [[ -e "$item" || -L "$item" ]] || continue
    name="$(basename "$item")"
    if [[ ! -e "${dst}/${name}" && ! -L "${dst}/${name}" ]]; then
      mv "$item" "${dst}/${name}" || { warn "Could not move ${item} to ${dst}/${name}."; leftovers=1; }
    elif [[ -d "$item" && ! -L "$item" && -d "${dst}/${name}" && ! -L "${dst}/${name}" ]]; then
      merge_tree "$item" "${dst}/${name}" || leftovers=1
    else
      warn "LEFT BEHIND, not overwritten (a file with this name already exists in the new location): ${item}"
      leftovers=1
    fi
  done
  if ! rmdir "$src" 2>/dev/null; then
    if [[ -d "$src" ]]; then leftovers=1; fi
  fi
  return "$leftovers"
}

legacy_leftovers_exist(){
  [[ -e "$LEGACY_CONF_DIR" || -e "$LEGACY_PANEL_BIN" || -e "$LEGACY_MENU_BIN" \
     || -e "$LEGACY_UNIT_FILE" || -e "$LEGACY_ADMIN_NOTE_FILE" \
     || -e "$LEGACY_SYSCTL_FILE" || -e "$LEGACY_RENEW_HOOK" \
     || -e "$LEGACY_BBR_MODULES" \
     || -e "/etc/systemd/system/multi-user.target.wants/${LEGACY_SERVICE}.service" ]]
}

write_migrated_marker(){ # write_migrated_marker DEST [ID ...]
  local dest="$1"; shift
  local tmp="${dest}.tmp.$$"
  if (( $# > 0 )); then
    printf '%s\n' "$@" > "$tmp" || { fail "Could not write ${dest}."; rm -f "$tmp"; return 1; }
  else
    : > "$tmp" || { fail "Could not write ${dest}."; rm -f "$tmp"; return 1; }
  fi
  chmod 600 "$tmp" || { fail "Could not protect ${dest}."; rm -f "$tmp"; return 1; }
  mv -f "$tmp" "$dest" || { fail "Could not write ${dest}."; rm -f "$tmp"; return 1; }
}

# Moves an install made under the previous name to the Hakhamaneh Tunnel
# locations. Safe by construction:
#   * preflight (architecture, systemd, screen, readability) runs before
#     anything is stopped or moved;
#   * running tunnels are recorded in .migrated-running BEFORE the legacy
#     service or sessions are stopped, and the new panel restarts them on
#     its first start;
#   * configuration, profiles and certificates are moved/merged, never
#     overwritten; anything left behind is reported loudly;
#   * the old service, unit, binaries and menu command are removed only
#     after the data has been moved;
#   * an interrupted migration (new config plus legacy leftovers) is
#     resumed on the next run instead of being skipped.
migrate_legacy(){
  # Nothing to do unless there is a legacy install, or a new config already
  # exists with legacy leftovers beside it. The second case is an
  # interrupted migration: resume it instead of no-oping, so leftovers are
  # merged/cleaned and recorded tunnels are not forgotten.
  if [[ ! -f "$CONF_FILE" && ! -f "${LEGACY_CONF_DIR}/config.json" && ! -x "$LEGACY_PANEL_BIN" ]]; then
    return 0
  fi
  if [[ -f "$CONF_FILE" ]] && ! legacy_leftovers_exist; then
    return 0
  fi
  if [[ -f "$CONF_FILE" ]]; then
    step "Finishing the interrupted migration to Hakhamaneh Tunnel"
  else
    step "Migrating the previous installation to Hakhamaneh Tunnel"
  fi

  # --- Preflight, before anything is stopped or moved. A failure here
  # leaves the legacy install exactly as it was, still running. ---
  detect_arch >/dev/null || { fail "Migration stopped before changing anything: unsupported architecture."; return 1; }
  have systemctl || { fail "Migration stopped before changing anything: systemd is required."; return 1; }
  if [[ -f "${LEGACY_CONF_DIR}/config.json" && ! -r "${LEGACY_CONF_DIR}/config.json" ]]; then
    fail "Migration stopped before changing anything: ${LEGACY_CONF_DIR}/config.json cannot be read."
    return 1
  fi
  if [[ ! -w /etc ]]; then
    fail "Migration stopped before changing anything: /etc is not writable."
    return 1
  fi
  if ! have screen && { [[ -d "${LEGACY_CONF_DIR}/profiles" ]] || [[ -d "$PROFILES_DIR" ]]; }; then
    info "Installing screen first, so running tunnels can be recorded and stopped safely..."
    apt_install screen || { fail "Migration stopped before changing anything: screen could not be installed."; return 1; }
  fi
  # Remember the legacy panel version before its binary is removed, so a
  # missing/corrupt version file can be repaired from the binary itself and
  # the downgrade check in the install step has a real version to compare.
  local legacy_version
  legacy_version="$(binary_version "$LEGACY_PANEL_BIN")"
  # Prove a usable release exists BEFORE stopping anything: resolve the
  # tag, refuse a downgrade/unknown version, and download+verify the new
  # panel to a staging path. Failure here leaves the legacy install running.
  if [[ ! -x "$PANEL_BIN" ]]; then
    local pre_tag pre_current
    pre_current="$legacy_version"
    if [[ "$pre_current" == "unknown" && -f "${LEGACY_CONF_DIR}/version" ]]; then
      pre_current="$(head -n 1 "${LEGACY_CONF_DIR}/version" | tr -d '[:space:]')"
      if valid_version "$pre_current"; then pre_current="v${pre_current#v}"; else pre_current="unknown"; fi
    fi
    pre_tag="$(latest_release_tag)" || { fail "Migration stopped before changing anything: could not read the latest release from GitHub (${HT_REPO})."; return 1; }
    if valid_version "$pre_current" && version_gt "$pre_current" "$pre_tag"; then
      fail "Migration stopped before changing anything: the available release (${pre_tag}) is older than the installed version (${pre_current}). Refusing to downgrade."
      return 1
    fi
    if [[ "$pre_current" == "unknown" && -z "${HT_PANEL_VERSION:-}" ]]; then
      fail "Migration stopped before changing anything: the installed version cannot be determined, so a downgrade cannot be ruled out. Set HT_PANEL_VERSION explicitly if you are sure which version to install."
      return 1
    fi
    fetch_panel_binary "$pre_tag" "${PANEL_BIN}.staged" || { fail "Migration stopped before changing anything: the new panel could not be downloaded and verified."; return 1; }
    printf '%s\n' "$pre_tag" > "${PANEL_BIN}.staged.tag" || { fail "Migration stopped before changing anything: could not record the staged panel version."; return 1; }
  fi

  # Remember which tunnels are running so the new panel can restart them.
  # Ids already recorded by an interrupted migration are kept (union), and
  # running legacy sessions are recorded even without a profile file.
  local -a running_ids=()
  local -A seen_ids=()
  local f id sess marker
  for marker in "${CONF_DIR}/.migrated-running" "${LEGACY_CONF_DIR}/.migrated-running"; do
    if [[ -f "$marker" ]]; then
      while read -r id; do
        id="$(printf '%s' "$id" | tr -d '[:space:]')"
        if [[ -n "$id" && -z "${seen_ids[$id]:-}" ]]; then
          seen_ids["$id"]=1
          running_ids+=("$id")
        fi
      done < "$marker"
    fi
  done
  for f in "${LEGACY_CONF_DIR}/profiles"/*.env "$PROFILES_DIR"/*.env; do
    [[ -e "$f" ]] || continue
    id="$(basename "$f" .env)"
    if legacy_tunnel_running "$id" && [[ -z "${seen_ids[$id]:-}" ]]; then
      seen_ids["$id"]=1
      running_ids+=("$id")
    fi
  done
  while read -r sess; do
    [[ -n "$sess" ]] || continue
    id="${sess##*.gtunnel_}"
    if [[ -n "$id" && "$id" != "$sess" && -z "${seen_ids[$id]:-}" ]]; then
      seen_ids["$id"]=1
      running_ids+=("$id")
    fi
  done < <(list_tunnel_sessions '[.]gtunnel_')

  # Write the marker BEFORE stopping the legacy service or any session, so
  # an interruption from here on can always resume with the tunnel list
  # intact. It goes in the legacy directory (and moves with it) when that
  # exists, otherwise directly in the new directory.
  local marker_dest
  if [[ -d "$LEGACY_CONF_DIR" && ! -f "$CONF_FILE" ]]; then
    marker_dest="${LEGACY_CONF_DIR}/.migrated-running"
  else
    install -d -m 700 "$CONF_DIR" || { fail "Migration stopped before changing anything: could not create ${CONF_DIR}."; return 1; }
    marker_dest="${CONF_DIR}/.migrated-running"
  fi
  write_migrated_marker "$marker_dest" "${running_ids[@]}" || return 1
  # The ids from both markers are unioned above, so a second marker file
  # would only collide during the merge; remove it now.
  for marker in "${CONF_DIR}/.migrated-running" "${LEGACY_CONF_DIR}/.migrated-running"; do
    if [[ "$marker" != "$marker_dest" && -f "$marker" ]]; then
      rm -f "$marker" || warn "Could not remove the duplicate migration marker ${marker}."
    fi
  done
  if (( ${#running_ids[@]} > 0 )); then
    info "Tunnels that were running will restart automatically: ${running_ids[*]}"
  fi

  # Stop the old panel first so its watchdog cannot relaunch tunnels, then
  # stop the old tunnel sessions; the new panel restarts the recorded ones.
  # Verify both are really gone before moving or deleting anything.
  systemctl disable --now "$LEGACY_SERVICE" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/multi-user.target.wants/${LEGACY_SERVICE}.service" || \
    warn "Could not remove the legacy service enable symlink; it was left behind."
  if ! wait_service_inactive "$LEGACY_SERVICE"; then
    fail "The legacy panel service is still active, so migration stopped. Nothing was moved or deleted; run Install again to resume."
    return 1
  fi
  if ! quit_tunnel_sessions '[.]gtunnel_'; then
    fail "Some legacy tunnel sessions are still running ($(list_tunnel_sessions '[.]gtunnel_' | tr '\n' ' ')), so migration stopped. Nothing was moved or deleted; run Install again to resume."
    return 1
  fi

  # Move the data. The whole directory moves at once when possible so the
  # config, profiles, certificates and version file stay together. When a
  # partial new directory exists, merge recursively (profiles/ and tls/
  # included) and never overwrite a file.
  local merge_leftovers=0
  if [[ -d "$LEGACY_CONF_DIR" ]]; then
    if [[ -d "$CONF_DIR" ]]; then
      merge_tree "$LEGACY_CONF_DIR" "$CONF_DIR" || merge_leftovers=1
    else
      mv "$LEGACY_CONF_DIR" "$CONF_DIR" || { fail "Could not move ${LEGACY_CONF_DIR}. Migration stopped; run Install again to resume."; return 1; }
    fi
  fi
  install -d -m 700 "$CONF_DIR" "$TLS_DIR" "$PROFILES_DIR" || { fail "Could not create ${CONF_DIR}. Migration stopped; run Install again to resume."; return 1; }

  # The marker must end up next to the new config, with the full union of
  # ids, whatever path the merge took.
  write_migrated_marker "${CONF_DIR}/.migrated-running" "${running_ids[@]}" || return 1

  # Point stored paths (certificates, profiles) at the new directory.
  if [[ -f "$CONF_FILE" ]]; then
    sed -i "s|${LEGACY_CONF_DIR}|${CONF_DIR}|g" "$CONF_FILE" || { fail "Could not update paths in ${CONF_FILE}. Migration stopped; run Install again to resume."; return 1; }
    chmod 600 "$CONF_FILE" || { fail "Could not protect ${CONF_FILE}."; return 1; }
  fi

  # Repair a missing/corrupt version file from the legacy binary's version.
  if [[ "$(installed_version)" == "unknown" && "$legacy_version" != "unknown" ]]; then
    write_version_file "$legacy_version" || return 1
  fi

  # Tuning/renewal files move to their new names when present. Failures are
  # reported and the legacy file is kept, never silently dropped.
  if [[ -f "$LEGACY_SYSCTL_FILE" ]]; then
    if [[ ! -f "$SYSCTL_FILE" ]]; then
      mv "$LEGACY_SYSCTL_FILE" "$SYSCTL_FILE" || { warn "Could not move ${LEGACY_SYSCTL_FILE} to ${SYSCTL_FILE}; it was left behind."; merge_leftovers=1; }
    else
      rm -f "$LEGACY_SYSCTL_FILE" || { warn "Could not remove the duplicate ${LEGACY_SYSCTL_FILE}; it was left behind."; merge_leftovers=1; }
    fi
  fi
  if [[ -f "$LEGACY_BBR_MODULES" ]]; then
    if [[ ! -f "/etc/modules-load.d/hakhamaneh-tunnel-bbr.conf" ]]; then
      mv "$LEGACY_BBR_MODULES" "/etc/modules-load.d/hakhamaneh-tunnel-bbr.conf" || { warn "Could not move ${LEGACY_BBR_MODULES}; it was left behind."; merge_leftovers=1; }
    else
      rm -f "$LEGACY_BBR_MODULES" || { warn "Could not remove the duplicate ${LEGACY_BBR_MODULES}; it was left behind."; merge_leftovers=1; }
    fi
  fi
  if [[ -f "$LEGACY_RENEW_HOOK" ]]; then
    if install_renew_hook; then
      rm -f "$LEGACY_RENEW_HOOK" || { warn "Could not remove ${LEGACY_RENEW_HOOK}; it was left behind."; merge_leftovers=1; }
    else
      warn "The new renewal hook could not be written, so ${LEGACY_RENEW_HOOK} was kept."; merge_leftovers=1
    fi
  fi
  # The admin note holds a password: move it, and if a new note already
  # exists still remove the legacy copy (with a warning) instead of leaving
  # a second credentials file behind.
  if [[ -f "$LEGACY_ADMIN_NOTE_FILE" ]]; then
    if [[ ! -f "$ADMIN_NOTE_FILE" ]]; then
      mv "$LEGACY_ADMIN_NOTE_FILE" "$ADMIN_NOTE_FILE" || { warn "Could not move ${LEGACY_ADMIN_NOTE_FILE} to ${ADMIN_NOTE_FILE}; it was left behind."; merge_leftovers=1; }
    else
      warn "A new credentials note already exists at ${ADMIN_NOTE_FILE}, so the legacy note ${LEGACY_ADMIN_NOTE_FILE} is being removed."
      rm -f "$LEGACY_ADMIN_NOTE_FILE" || { warn "Could not remove ${LEGACY_ADMIN_NOTE_FILE}; remove it by hand, it contains a password."; merge_leftovers=1; }
    fi
  fi

  # Remove the old service, unit, binaries and menu command, reporting any
  # failure instead of claiming a clean migration.
  local -a rm_failures=()
  local path
  for path in "$LEGACY_UNIT_FILE" "$LEGACY_PANEL_BIN" "${LEGACY_PANEL_BIN}.new" \
              "${LEGACY_PANEL_BIN}.bak" "$LEGACY_MENU_BIN" "${LEGACY_MENU_BIN}.new" \
              /usr/local/bin/Ghost-Tunnel.8 \
              "/etc/systemd/system/multi-user.target.wants/${LEGACY_SERVICE}.service"; do
    rm -f "$path" || rm_failures+=("$path")
    if [[ -e "$path" || -L "$path" ]]; then rm_failures+=("$path"); fi
  done
  rm -rf "$LEGACY_RUN_DIR" || rm_failures+=("$LEGACY_RUN_DIR")
  if [[ -e "$LEGACY_RUN_DIR" ]]; then rm_failures+=("$LEGACY_RUN_DIR"); fi
  systemctl daemon-reload >/dev/null 2>&1 || warn "systemctl daemon-reload failed after removing the legacy unit."

  if (( merge_leftovers != 0 )); then
    warn "Some legacy files were LEFT BEHIND (see warnings above; colliding files stay in ${LEGACY_CONF_DIR}). They were not overwritten or deleted; review them by hand."
  fi
  if (( ${#rm_failures[@]} > 0 )); then
    warn "These legacy files could not be removed and were left behind: ${rm_failures[*]}"
  fi
  if (( merge_leftovers != 0 || ${#rm_failures[@]} > 0 )); then
    fail "Migration moved your data, but leftovers remain (see warnings above). Fix them, then run Install again to finish."
    return 1
  fi
  ok "Previous installation migrated. Configuration, tunnels and certificates were kept."
  if (( ${#running_ids[@]} > 0 )) && is_installed && [[ "$(systemctl is-active "$SERVICE" 2>/dev/null || true)" == "active" ]]; then
    info "Restarting the panel so the migrated tunnels restart now..."
    if systemctl restart "$SERVICE" && wait_for_panel; then
      ok "Panel restarted; migrated tunnels are restarting."
    else
      warn "The panel could not be restarted, so migrated tunnels will restart at its next start."
    fi
  fi
}

# ============================================================================
#  Actions
# ============================================================================
do_install(){
  migrate_legacy || return 1
  if [[ -f "$CONF_FILE" ]] && ! is_installed; then
    # A migrated (or partial) install: config and tunnels exist, the new
    # panel program does not. Finish the install without touching the data.
    have systemctl || { fail "systemd is required."; return 1; }
    detect_arch >/dev/null || return 1
    step "Installing the Hakhamaneh Tunnel panel program"
    apt_install screen curl openssl ca-certificates iproute2 || return 1
    local mtag mcurrent
    mcurrent="$(resolve_installed_version)"
    mtag="$(latest_release_tag)" || { fail "Could not read the latest release from GitHub (${HT_REPO})."; return 1; }
    # The same downgrade guard as Update: a migrated/partial install must
    # not silently go backwards, and an unknown version (missing/corrupt
    # version file, no binary to ask) is refused rather than guessed.
    if valid_version "$mcurrent" && version_gt "$mcurrent" "$mtag"; then
      fail "The available release (${mtag}) is older than the migrated version (${mcurrent}). Refusing to downgrade; nothing was changed."
      return 1
    fi
    if [[ "$mcurrent" == "unknown" && -z "${HT_PANEL_VERSION:-}" ]]; then
      fail "The migrated version cannot be determined (version file missing or corrupt), so a downgrade cannot be ruled out. Nothing was changed. Set HT_PANEL_VERSION explicitly if you are sure which version to install."
      return 1
    fi
    if [[ -x "${PANEL_BIN}.staged" && "$(cat "${PANEL_BIN}.staged.tag" 2>/dev/null)" == "$mtag" ]]; then
      mv -f "${PANEL_BIN}.staged" "$PANEL_BIN" || { fail "Could not install the staged panel program."; return 1; }
      rm -f "${PANEL_BIN}.staged.tag"
    else
      rm -f "${PANEL_BIN}.staged" "${PANEL_BIN}.staged.tag"
      fetch_panel_binary "$mtag" "$PANEL_BIN" || return 1
    fi
    write_version_file "$mtag" || return 1
    write_unit || return 1
    systemctl enable --now "$SERVICE" >/dev/null 2>&1 || { fail "The panel service could not be started. Open [5] Logs for details."; return 1; }
    if ! wait_for_panel; then
      fail "The panel did not answer. Open [5] Logs for details."
      return 1
    fi
    install_menu_command || warn "The panel is running, but the hakhamaneh-tunnel command could not be installed."
    print_box "Migration complete" \
      "Panel address : https://$(conf_get address || echo '?'):$(conf_get port || echo '?')" \
      "Username      : $(conf_get username || echo admin)" \
      "Menu command  : sudo hakhamaneh-tunnel"
    info "Your tunnels and settings were kept. Tunnels that were running restart automatically."
    return 0
  fi
  if is_installed; then
    # Even when the panel is running, make sure the service unit and the
    # menu command actually exist; a half-deleted install must self-heal.
    if [[ ! -f "$UNIT_FILE" ]]; then
      warn "The service unit is missing. Recreating it..."
      write_unit || return 1
      systemctl enable "$SERVICE" >/dev/null 2>&1 || warn "The panel service could not be enabled."
    fi
    if [[ ! -x "$MENU_BIN" ]]; then
      install_menu_command || warn "The hakhamaneh-tunnel command could not be installed."
    fi
    if wait_for_panel; then
      warn "Hakhamaneh Tunnel is already installed and running (version $(resolve_installed_version))."
      info "Use [2] Update to upgrade, or [4] Uninstall for a clean reinstall."
      return 0
    fi
    # A previous install stopped halfway (binary and config exist, but the
    # panel does not answer). Repair it instead of refusing to continue.
    warn "Hakhamaneh Tunnel is installed but the panel is not answering. Repairing..."
    if [[ "$(binary_version "$PANEL_BIN")" == "unknown" ]]; then
      warn "The panel program is damaged. Downloading it again..."
      local rtag
      rtag="$(installed_version)"
      if [[ "$rtag" == "unknown" ]]; then
        rtag="$(latest_release_tag)" || { fail "Could not read the latest release from GitHub (${HT_REPO})."; return 1; }
      fi
      fetch_panel_binary "$rtag" "$PANEL_BIN" || return 1
      write_version_file "$rtag" || return 1
    fi
    write_unit || return 1
    systemctl enable "$SERVICE" >/dev/null 2>&1 || warn "The panel service could not be enabled."
    systemctl restart "$SERVICE" || warn "The panel service could not be restarted."
    install_menu_command || warn "The hakhamaneh-tunnel command could not be installed."
    if wait_for_panel; then
      ok "Repair complete. The panel is running at https://$(conf_get address):$(conf_get port)"
      return 0
    fi
    fail "The panel still does not answer. Open [5] Logs for details."
    return 1
  fi
  have systemctl || { fail "systemd is required."; return 1; }
  detect_arch >/dev/null || return 1

  step "1/5  Installing required packages"
  apt_install screen curl openssl ca-certificates iproute2 || return 1
  install -d -m 700 "$CONF_DIR" "$TLS_DIR" "$PROFILES_DIR" || { fail "Could not create ${CONF_DIR}."; return 1; }

  step "2/5  Panel address and certificate"
  local address cert_file key_file email domain_answer=0
  # confirm returns 1 for "no" and 2 for EOF; capture it without depending
  # on errexit being off inside the menu's "( do_install ) || true".
  confirm "Do you have a domain name that points to this server?" || domain_answer=$?
  if [[ $domain_answer -eq 2 ]]; then
    fail "Installation cancelled."
    return 1
  fi
  if [[ $domain_answer -eq 0 ]]; then
    address="$(ask "Domain (for example panel.example.com)")" || return 1
    address="${address,,}"
    is_domain "$address" || { fail "Invalid domain: ${address}"; return 1; }
    email="$(ask "E-mail for certificate notices (optional, press Enter to skip)" "")" || return 1
    issue_letsencrypt "$address" "$email" || return 1
    cert_file="/etc/letsencrypt/live/${address}/fullchain.pem"
    key_file="/etc/letsencrypt/live/${address}/privkey.pem"
    install_renew_hook || return 1
    ok "Trusted certificate issued for ${address}."
  else
    address="$(public_ip || true)"
    if [[ -z "$address" ]]; then
      address="$(ask "Could not detect the public IP. Enter this server's IPv4 address")" || return 1
    fi
    is_ipv4 "$address" || { fail "Invalid IPv4 address: ${address}"; return 1; }
    make_self_signed "$address" || return 1
    cert_file="${TLS_DIR}/cert.pem"
    key_file="${TLS_DIR}/key.pem"
    ok "Panel address set to IP: ${address}"
    warn "An IP address cannot get a trusted certificate. Your browser will show a warning; you can continue past it."
  fi

  local port
  while true; do
    port="$(ask "Panel HTTPS port" "$DEFAULT_PORT")" || return 1
    if [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )); then
      port=$((10#$port))
      if [[ $port -eq 80 ]]; then
        warn "Port 80 is reserved for certificate renewal. Choose another port."
      elif port_in_use "$port"; then
        warn "Port ${port} is already in use. Choose another port."
      else
        break
      fi
    else
      warn "Enter a number from 1 to 65535."
    fi
  done

  step "3/5  Panel program"
  local tag
  tag="$(latest_release_tag)" || {
    fail "Could not read the latest release from GitHub (${HT_REPO}). For a mirror, set HT_PANEL_VERSION and HT_ASSET_BASE."
    return 1
  }
  fetch_panel_binary "$tag" "$PANEL_BIN" || return 1
  write_version_file "$tag" || return 1
  ok "Panel ${tag} installed."

  step "4/5  Administrator account"
  account_setup "$address" "$port" "$cert_file" "$key_file" || return 1

  step "5/5  Starting the panel service"
  write_unit || return 1
  if ! systemctl enable --now "$SERVICE" >/dev/null 2>&1; then
    fail "The panel service could not be started. Recent log lines:"
    journalctl -u "$SERVICE" -n 20 --no-pager || true
    return 1
  fi
  if ! wait_for_panel; then
    fail "The panel did not answer. Open [5] Logs for details."
    return 1
  fi
  ok "Panel is running."
  # The service is up: a menu-command failure is a warning, not a failed
  # install (same as the migration and repair paths).
  install_menu_command || warn "The panel is running, but the hakhamaneh-tunnel command could not be installed. Run this installer again to retry."

  print_box "Installation complete" \
    "Panel address : https://${address}:${port}" \
    "Username      : ${SETUP_USERNAME:-$(conf_get username || echo admin)}" \
    "Password      : the one you just set" \
    "Menu command  : sudo hakhamaneh-tunnel"
  info "Open the panel address in your browser and sign in."
}

do_update(){
  migrate_legacy || return 1
  if [[ -f "$CONF_FILE" ]] && ! is_installed; then
    do_install
    return $?
  fi
  is_installed || { fail "Hakhamaneh Tunnel is not installed. Choose [1] Install first."; return 1; }
  local current latest
  # Version file first, then ask the binary. "unknown" must never be
  # compared as 0.0.0, or an update could silently be a downgrade.
  current="$(resolve_installed_version)"
  info "Installed version : ${current}"
  info "Checking GitHub for a newer release..."
  latest="$(latest_release_tag)" || { fail "Could not reach GitHub (${HT_REPO}). Check the server's internet access."; return 1; }

  if [[ "$current" != "unknown" && "${latest#v}" == "${current#v}" ]]; then
    ok "Already up to date (${latest})."
    update_menu_script "$latest" || true
    return 0
  fi
  if [[ "$current" == "unknown" && -z "${HT_PANEL_VERSION:-}" ]]; then
    fail "The installed version cannot be determined (version file missing or corrupt, and the panel binary did not report a version), so a downgrade cannot be ruled out. Nothing was changed. Set HT_PANEL_VERSION explicitly if you are sure which version to install."
    return 1
  fi
  if [[ "$current" != "unknown" ]] && ! version_gt "$latest" "$current"; then
    warn "The latest release (${latest}) is not newer than the installed version (${current}). Nothing was changed."
    return 0
  fi

  warn "A new version is available: ${latest} (installed: ${current}). Updating now..."

  fetch_panel_binary "$latest" "${PANEL_BIN}.new" || return 1
  if ! cp -f "$PANEL_BIN" "${PANEL_BIN}.bak"; then
    fail "Could not back up the current panel, so the update was not started."
    rm -f "${PANEL_BIN}.new"
    return 1
  fi
  write_unit || { fail "The service unit could not be refreshed, so the update was not started."; rm -f "${PANEL_BIN}.new"; return 1; }
  local old_pid new_pid
  old_pid="$(service_main_pid)"
  if ! mv -f "${PANEL_BIN}.new" "$PANEL_BIN"; then
    fail "Could not replace the panel program, so the update was not started."
    rm -f "${PANEL_BIN}.new" "${PANEL_BIN}.bak"
    return 1
  fi

  # Success requires ALL of: the restart command succeeding, a new process
  # (MainPID changed), and /healthz reporting the new version. Anything
  # else is an update failure and rolls back; the backup is only deleted
  # after the new panel is verified running.
  local update_ok=1
  if ! systemctl restart "$SERVICE"; then
    warn "The panel service could not be restarted with the new version."
    update_ok=0
  elif ! wait_for_panel_version "$latest"; then
    warn "The new panel did not answer /healthz with version ${latest}."
    update_ok=0
  else
    new_pid="$(service_main_pid)"
    if [[ "$new_pid" == "0" ]] || { [[ "$old_pid" != "0" ]] && [[ "$new_pid" == "$old_pid" ]]; }; then
      warn "The panel process did not change (MainPID ${old_pid} -> ${new_pid}), so the new version is not confirmed running."
      update_ok=0
    fi
  fi
  if (( update_ok == 1 )) && ! write_version_file "$latest"; then
    update_ok=0
  fi
  if (( update_ok == 1 )); then
    rm -f "${PANEL_BIN}.bak" || warn "The update succeeded, but the backup ${PANEL_BIN}.bak could not be removed."
    update_menu_script "$latest" || true
    ok "Panel updated to ${latest} and is running. Tunnels were not affected."
    return 0
  fi

  warn "Restoring the previous version..."
  if ! mv -f "${PANEL_BIN}.bak" "$PANEL_BIN"; then
    fail "The update failed AND the previous panel could not be restored from ${PANEL_BIN}.bak. Restore it by hand and restart ${SERVICE}."
    return 1
  fi
  if valid_version "$current"; then
    write_version_file "$current" || warn "The version file could not be restored to ${current}."
  fi
  if systemctl restart "$SERVICE" && { ! valid_version "$current" || wait_for_panel_version "$current"; }; then
    fail "The update was rolled back to ${current}, which is running again. Open [5] Logs for details."
  else
    fail "The update failed and the previous version does not answer either. Open [5] Logs for details."
  fi
  return 1
}

do_uninstall(){
  warn "This removes the panel, the hakhamaneh-tunnel command, every tunnel profile and all running tunnels."
  local answer=0
  confirm "Delete Hakhamaneh Tunnel completely from this server?" || answer=$?
  if [[ $answer -ne 0 ]]; then
    info "Uninstall cancelled. Returning to the main menu."
    return 0
  fi

  step "Stopping the panel and tunnels"
  # Stop the panels first, so their watchdogs cannot relaunch tunnels while
  # they are being removed. Sessions are quit by their full pid.name,
  # including orphans and sessions left over from the previous name.
  systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
  systemctl disable --now "$LEGACY_SERVICE" >/dev/null 2>&1 || true
  local sessions_ok=1
  quit_tunnel_sessions '[.](htunnel|gtunnel|hrandom)_' || sessions_ok=0
  # Verify everything is really stopped BEFORE deleting anything: deleting
  # profiles under a still-running tunnel would leave an orphan tunnel
  # running with no way to manage it.
  if ! wait_service_inactive "$SERVICE" || ! wait_service_inactive "$LEGACY_SERVICE"; then
    fail "A panel service is still active, so nothing was deleted. Stop it by hand (systemctl stop ${SERVICE} ${LEGACY_SERVICE}) and run Uninstall again."
    return 1
  fi
  if (( sessions_ok == 0 )); then
    fail "These tunnel sessions are still running, so nothing was deleted: $(list_tunnel_sessions '[.](htunnel|gtunnel|hrandom)_' | tr '\n' ' ')Quit them by hand (screen -S <pid.name> -X quit) and run Uninstall again."
    return 1
  fi
  ok "Panel and tunnel sessions stopped."

  step "Removing the panel"
  local -a rm_failures=()
  local path
  for path in "$UNIT_FILE" "$LEGACY_UNIT_FILE" \
              "/etc/systemd/system/multi-user.target.wants/${SERVICE}.service" \
              "/etc/systemd/system/multi-user.target.wants/${LEGACY_SERVICE}.service" \
              "$PANEL_BIN" "${PANEL_BIN}.new" "${PANEL_BIN}.bak" "$SYSCTL_FILE" "$RENEW_HOOK" \
              "/etc/modules-load.d/hakhamaneh-tunnel-bbr.conf" "${MENU_BIN}.new" \
              /usr/local/bin/Ghost-Tunnel.8 \
              "$ADMIN_NOTE_FILE" "$LEGACY_ADMIN_NOTE_FILE" \
              "$LEGACY_PANEL_BIN" "${LEGACY_PANEL_BIN}.new" "${LEGACY_PANEL_BIN}.bak" \
              "$LEGACY_MENU_BIN" "${LEGACY_MENU_BIN}.new" "${LEGACY_MENU_BIN}.bak" "${MENU_BIN}.bak" \
              "$LEGACY_SYSCTL_FILE" "$LEGACY_RENEW_HOOK" "$LEGACY_BBR_MODULES"; do
    rm -f "$path" || rm_failures+=("$path")
    if [[ -e "$path" || -L "$path" ]]; then rm_failures+=("$path"); fi
  done
  rm -rf "/etc/systemd/system/${SERVICE}.service.d" "/etc/systemd/system/${LEGACY_SERVICE}.service.d" \
    || rm_failures+=("systemd drop-in directories")
  local custom_profiles
  custom_profiles="$(conf_get profiles_dir 2>/dev/null || true)"
  if [[ -n "$custom_profiles" && "$custom_profiles" == /* && "$custom_profiles" != "/" \
        && "$custom_profiles" != "$PROFILES_DIR" && "$custom_profiles" == */profiles* ]]; then
    rm -rf "$custom_profiles" || rm_failures+=("$custom_profiles")
    if [[ -e "$custom_profiles" ]]; then rm_failures+=("$custom_profiles"); fi
  fi
  systemctl daemon-reload >/dev/null 2>&1 || warn "systemctl daemon-reload failed after removing the service units."
  rm -f "$MENU_RELOAD_FLAG" || true
  for path in "$CONF_DIR" "$LEGACY_CORE_DIR" "$LEGACY_CONF_DIR" "$LEGACY_RUN_DIR"; do
    rm -rf "$path" || rm_failures+=("$path")
    if [[ -e "$path" ]]; then rm_failures+=("$path"); fi
  done
  rm -f "$MENU_BIN" || rm_failures+=("$MENU_BIN")
  if [[ -e "$MENU_BIN" ]]; then rm_failures+=("$MENU_BIN"); fi

  info "Let's Encrypt certificates were kept (managed by certbot)."
  info "BBR and the enlarged socket buffers stay active in the running kernel until the next reboot; their persistent settings were removed."
  if (( ${#rm_failures[@]} > 0 )); then
    fail "Uninstall finished, but these files could not be removed and were left behind: ${rm_failures[*]}"
    return 1
  fi
  ok "Panel, configuration and tunnel profiles removed."
  ok "Hakhamaneh Tunnel has been uninstalled."
}

tunnel_status(){
  if [[ ! -d "$PROFILES_DIR" ]] || ! compgen -G "${PROFILES_DIR}/*.env" >/dev/null; then
    info "No tunnels are configured."
    return 0
  fi
  local f id role label state
  printf '  %-10s %-8s %s\n' "TUNNEL" "ROLE" "STATUS"
  for f in "$PROFILES_DIR"/*.env; do
    id="$(basename "$f" .env)"
    role="$(grep -E '^ROLE=' "$f" | head -n1 | cut -d= -f2 || true)"
    label="EU"
    [[ "$role" == "iran" ]] && label="Iran"
    if tunnel_running "$id"; then
      state="${C_GREEN}running${C_RESET}"
    else
      state="${C_RED}stopped${C_RESET}"
    fi
    printf '  %-10s %-8s %s\n' "$id" "$label" "$state"
  done
}

do_logs(){
  local choice
  while true; do
    clear 2>/dev/null || true
    printf '%s========================================================%s\n' "$C_CYAN" "$C_RESET"
    printf '  %sLogs%s\n' "$C_BOLD" "$C_RESET"
    printf '%s========================================================%s\n' "$C_CYAN" "$C_RESET"
    printf '  [1] Panel log (last 200 lines)\n'
    printf '  [2] Live panel log (Ctrl+C to stop)\n'
    printf '  [3] Tunnel status\n'
    printf '  [0] Back\n\n'
    choice="$(ask "Select")" || return 0
    case "$choice" in
      1)
        journalctl -u "$SERVICE" -n 200 --no-pager || true
        pause
        ;;
      2)
        trap ':' INT
        journalctl -u "$SERVICE" -f || true
        trap - INT
        ;;
      3)
        echo
        tunnel_status
        pause
        ;;
      0) return 0 ;;
      *) warn "Invalid choice." ; sleep 1 ;;
    esac
  done
}

# ============================================================================
#  Main menu
# ============================================================================
show_header(){
  local status="Not installed" svc="-" addr="-" total running
  if is_installed; then
    status="${C_GREEN}✔${C_RESET} Installed ($(installed_version))"
    svc="$(systemctl is-active "$SERVICE" 2>/dev/null || true)"
    if [[ "$svc" == "active" ]]; then
      svc="${C_GREEN}✔${C_RESET} active"
    else
      svc="${C_RED}✘${C_RESET} ${svc:-unknown}"
    fi
    addr="https://$(conf_get address 2>/dev/null || echo '?'):$(conf_get port 2>/dev/null || echo '?')"
  else
    status="${C_RED}✘${C_RESET} Not installed"
  fi
  read -r total running <<<"$(count_tunnels)"

  clear 2>/dev/null || true
  printf '%s========================================================%s\n' "$C_CYAN" "$C_RESET"
  printf '  %s%sHakhamaneh Tunnel%s\n' "$C_BOLD" "$C_CYAN" "$C_RESET"
  printf '%s========================================================%s\n' "$C_CYAN" "$C_RESET"
  printf '  %-10s : %s\n' "Panel" "$status"
  printf '  %-10s : %s\n' "Service" "$svc"
  printf '  %-10s : %s\n' "Address" "$addr"
  printf '  %-10s : %s configured, %s running\n' "Tunnels" "$total" "$running"
  printf '%s--------------------------------------------------------%s\n' "$C_DIM" "$C_RESET"
  printf '  [1] Install\n'
  printf '  [2] Update\n'
  printf '  [3] Change admin username and password\n'
  printf '  [4] Uninstall\n'
  printf '  [5] Logs\n'
  printf '  [6] Exit\n'
  printf '%s--------------------------------------------------------%s\n' "$C_DIM" "$C_RESET"
}

SETUP_USERNAME=""
ACCOUNT_CHANGED=1
account_setup(){ # account_setup ADDRESS PORT CERT_FILE KEY_FILE
  local address="$1" port="$2" cert_file="$3" key_file="$4"
  local username pass1 pass2 existing answer
  existing="$(conf_get username 2>/dev/null || true)"
  answer=0
  if [[ -n "$existing" ]]; then
    confirm "Do you want to change the username and password?" || answer=$?
    if [[ $answer -eq 2 ]]; then
      fail "Cancelled."
      return 1
    fi
  fi
  if [[ -n "$existing" && $answer -ne 0 ]]; then
    SETUP_USERNAME="$existing"
    ACCOUNT_CHANGED=0
    "$PANEL_BIN" setup --keep-credentials --config "$CONF_FILE" --address "$address" --port "$port" \
      --cert "$cert_file" --key "$key_file" </dev/null >/dev/null \
      || { fail "Saving the panel settings failed."; return 1; }
    ok "The current administrator account is kept."
  else
    while true; do
      username="$(ask "Username" "${existing:-admin}")" || return 1
      if [[ "$username" =~ ^[A-Za-z0-9_.-]{3,32}$ ]]; then break; fi
      warn "Use 3 to 32 letters, digits, dot, dash or underscore."
    done
    while true; do
      pass1="$(ask_secret "Password (at least 12 characters)")" || return 1
      if (( ${#pass1} < 12 )); then
        warn "The password is too short."
        continue
      fi
      if (( ${#pass1} > 1024 )); then
        warn "The password is too long (maximum 1024 characters)."
        continue
      fi
      pass2="$(ask_secret "Repeat the password")" || return 1
      if [[ "$pass1" != "$pass2" ]]; then
        warn "The passwords do not match."
        continue
      fi
      break
    done
    printf '%s\n' "$pass1" | "$PANEL_BIN" setup \
      --config "$CONF_FILE" --address "$address" --port "$port" --username "$username" \
      --cert "$cert_file" --key "$key_file" >/dev/null \
      || { fail "Saving the panel settings failed."; return 1; }

    local save_answer=0
    confirm "Save the username and password to ${ADMIN_NOTE_FILE} (readable by root only)?" || save_answer=$?
    if [[ $save_answer -eq 0 ]]; then
      (
        umask 077
        printf 'Panel URL : https://%s:%s/\nUsername  : %s\nPassword  : %s\n' \
          "$address" "$port" "$username" "$pass1" > "${ADMIN_NOTE_FILE}.tmp.$$" \
          && mv -f "${ADMIN_NOTE_FILE}.tmp.$$" "$ADMIN_NOTE_FILE"
      ) || { rm -f "${ADMIN_NOTE_FILE}.tmp.$$"; fail "The credentials file could not be written."; return 1; }
      chmod 600 "$ADMIN_NOTE_FILE" || { fail "The credentials file could not be protected (chmod 600 ${ADMIN_NOTE_FILE})."; return 1; }
      ok "Credentials saved to ${ADMIN_NOTE_FILE} (root only)."
    else
      warn "The password was not saved. Write it down now, it cannot be shown again."
      if [[ -f "$ADMIN_NOTE_FILE" ]]; then
        # The password just changed, so an older note now holds a stale
        # password. Say so, and offer to remove it instead of leaving a
        # wrong credentials file behind.
        warn "The existing note ${ADMIN_NOTE_FILE} now contains the OLD password and is stale."
        local remove_answer=0
        confirm "Remove the stale note ${ADMIN_NOTE_FILE}?" || remove_answer=$?
        if [[ $remove_answer -eq 0 ]]; then
          rm -f "$ADMIN_NOTE_FILE" || warn "The stale note ${ADMIN_NOTE_FILE} could not be removed; remove it by hand."
          if [[ ! -e "$ADMIN_NOTE_FILE" ]]; then ok "Stale credentials note removed."; fi
        else
          warn "The stale note was kept at ${ADMIN_NOTE_FILE}. It does not contain the new password."
        fi
      fi
    fi
    unset pass1 pass2
    SETUP_USERNAME="$username"
    ACCOUNT_CHANGED=1
    ok "Administrator account saved."
  fi
}

do_account(){
  if ! is_installed; then
    fail "The panel is not installed. Install it first."
    return 1
  fi
  local address port cert_file key_file
  address="$(conf_get address)" || { fail "The panel settings cannot be read."; return 1; }
  port="$(conf_get port)" || { fail "The panel settings cannot be read."; return 1; }
  cert_file="$(conf_get cert_file)" || { fail "The panel settings cannot be read."; return 1; }
  key_file="$(conf_get key_file)" || { fail "The panel settings cannot be read."; return 1; }
  account_setup "$address" "$port" "$cert_file" "$key_file" || return 1
  if [[ "${ACCOUNT_CHANGED:-1}" -eq 0 ]]; then
    ok "The administrator account was kept. Nothing changed."
    return 0
  fi
  systemctl restart "$SERVICE" >/dev/null 2>&1 || { fail "The panel could not be restarted. The new account takes effect at the next start."; return 1; }
  if ! wait_for_panel; then
    fail "The panel did not answer after the restart. Open [5] Logs for details."
    return 1
  fi
  ok "The panel restarted with the administrator account."
}

main(){
  case "${1:-}" in
    "" ) ;;
    -h|--help|help)
      printf 'Hakhamaneh Tunnel management menu.\nUsage: sudo hakhamaneh-tunnel\n'
      return 0
      ;;
    *)
      printf 'Unknown argument: %s\nUsage: sudo hakhamaneh-tunnel\n' "$1" >&2
      return 2
      ;;
  esac
  require_root
  require_tty

  # One menu session at a time: concurrent install/update/uninstall runs
  # would race each other. The lock is taken BEFORE the reload flag is
  # deleted, so a second session cannot delete a flag the first one is
  # about to act on. flock is required: install it, or refuse to run
  # unlocked.
  mkdir -p "$RUN_DIR" || { fail "Could not create ${RUN_DIR}."; exit 1; }
  if ! have flock; then
    warn "flock (util-linux) is missing; installing it so menu sessions cannot race each other..."
    apt_install util-linux || { fail "flock is required but could not be installed. Install util-linux and try again."; exit 1; }
  fi
  have flock || { fail "flock is required but was not found. Install util-linux and try again."; exit 1; }
  exec 9>"${RUN_DIR}/menu.lock" || { fail "Could not open ${RUN_DIR}/menu.lock."; exit 1; }
  if ! flock -n 9; then
    fail "Another Hakhamaneh Tunnel menu session is already running."
    exit 1
  fi
  rm -f "$MENU_RELOAD_FLAG" || warn "Could not clear ${MENU_RELOAD_FLAG}."

  while true; do
    show_header
    local choice
    choice="$(ask "Select an option")" || exit 0
    case "$choice" in
      1) ( do_install ) || true; pause ;;
      2) ( do_update ) || true; pause ;;
      3) ( do_account ) || true; pause ;;
      4) ( do_uninstall ) || true; pause ;;
      5) ( do_logs ) || true ;;
      6) ok "Goodbye."; exit 0 ;;
      *) warn "Invalid choice: ${choice}"; sleep 1 ;;
    esac
    if [[ -f "$MENU_RELOAD_FLAG" ]]; then
      rm -f "$MENU_RELOAD_FLAG" || warn "Could not clear ${MENU_RELOAD_FLAG}."
      if [[ -x "$MENU_BIN" ]]; then
        exec "$MENU_BIN"
      fi
      warn "The menu was updated but ${MENU_BIN} is not executable. Exit and run sudo hakhamaneh-tunnel again."
    fi
  done
}

main "$@"
