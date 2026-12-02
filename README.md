# TELYX

TELYX is a Go MTProto proxy for Telegram with a Persian and English web panel.
The sign-in and panel designs are embedded in the Go binary. The panel reads
live counters and manages the accounts used by the same proxy process.

## Linux installation

On a Linux server with systemd, run this single command:

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/vexrondev/TELYX-Panel/main/install.sh)"
```

The installer shows an English menu:

| Option | What it does |
| --- | --- |
| 1) Install | Installs Go and Caddy if needed, builds TELYX, starts the services, and creates a random panel username and password. The summary shows the panel address, username and password once. |
| 2) Change panel username and password | Replaces the login. The old login stops working immediately. |
| 3) Update TELYX | Updates from the extracted source or the latest GitHub release. The update keeps accounts and settings and rolls back if TELYX fails to start. |
| 4) Uninstall | Asks for confirmation. `n` returns to the menu; `y` removes TELYX completely, including accounts and certificates. |

### HTTPS for the panel

The installer asks whether you have a domain name pointing to this server:

- **Yes:** enter the domain. The panel is served at `https://your-domain:8443/`
  with a certificate issued automatically by Let's Encrypt. Ports 80 and 8443
  must be reachable from the internet, and the domain must point to the server.
- **No (default):** the panel is served at `https://<server IP>:8443/` with a
  self-signed certificate for that IP. Your browser shows a one-time warning;
  accept it to open the panel.

The proxy listens on TCP 443. The panel's service listens only on
`127.0.0.1:8080`; Caddy is the only public HTTPS entry point.

If you prefer not to use the public HTTPS port, open an SSH tunnel and use
`http://127.0.0.1:8080/` in your browser:

```bash
ssh -N -L 8080:127.0.0.1:8080 user@your-server
```

### Scripted use

```bash
sudo bash install.sh --install     # install
sudo bash install.sh --password    # change username and password
sudo bash install.sh --update      # update
sudo bash install.sh --uninstall   # remove completely (asks for confirmation)
sudo bash install.sh --status      # versions and service state
sudo bash install.sh --check       # health check of the panel and HTTPS
```

Optional environment variables: `TELYX_DOMAIN` (domain name), `TELYX_PUBLIC_HOST`
(server IP when no domain is used), `TELYX_WEB_PORT` (HTTPS port, default 8443),
`TELYX_PROXY_PORT` (default 443), `TELYX_PORT` (loopback panel port, default 8080),
`TELYX_ADMIN_USER` and `TELYX_ADMIN_PASSWORD` (choose your own first login),
`TELYX_BINARY` (use a prebuilt TELYX binary with the package's version) and
`TELYX_CADDY_BINARY` (use a prebuilt Caddy binary).

Accounts and settings are in `/var/lib/telyx`; configuration and certificates are
in `/etc/telyx`.

### Upgrade from a source ZIP

On the server with TELYX already installed, extract the ZIP and run these
commands from the directory containing `install.sh`, `go.mod`, and `VERSION`.

```bash
sudo bash install.sh --update
sudo bash install.sh --status
sudo bash install.sh --check
```

The installer builds the version in the extracted directory and reuses the
existing administrator login, proxy accounts, settings, and HTTPS setup.
It also applies a same-version ZIP when the installed release predates source
verification or its build inputs differ. Repeating the update with the same
verified source skips the rebuild.
The health check confirms that the HTTPS front end serves the installed
panel revision on builds that report it.

## Source layout

| Path | Purpose |
| --- | --- |
| `cmd/telyx/` | Executable and service entry point |
| `internal/core/` | MTProto listener, authentication and relay |
| `internal/manage/` | Accounts, limits, usage, settings and management API |
| `internal/panel/` | Web server, administrator sign-in and session handling |
| `web/` | Two supplied HTML pages and the offline QR encoder |
| `install.sh` and `deploy/` | Installer, HTTPS front end setup and systemd service template |

The repository contains source, tests, and notices. Runtime state and built
binaries are ignored by Git.

## Proxy and panel behavior

- TELYX uses the `dd` padded-intermediate MTProto transport and relays to
  built-in Telegram data center addresses. Client links and QR codes use the
  configured public endpoint. A password for the administration panel is
  independent of each proxy account secret.
- The panel manages account expiry, traffic quota, periodic quota reset,
  simultaneous connection and active IP limits, per-connection speed limits,
  secret rotation, and bulk actions. Traffic and quota counters use decimal
  GB. Reset periods and traffic history use UTC. Traffic is checkpointed
  every five seconds and saved on a graceful shutdown.
- Sponsor settings record local channel metadata. Telegram advertisement
  propagation, Fake TLS, and the previous engine's advanced management API
  are outside this Go version. The Telegram bot screen verifies bot
  credentials and can send a requested test message. It does not run a
  background bot or store the bot token.
- A separate 2FA option is not implemented. Keep administrative access behind
  the default loopback listener and forward it over SSH.

## Development

```bash
go test ./...
go vet ./...
mkdir -p bin
go build -o bin/telyx ./cmd/telyx
read -rs -p "Administrator password: " telyx_password
printf '\n'
printf '%s\n' "$telyx_password" | ./bin/telyx set-password --state-dir ./state --user admin --password-stdin
unset telyx_password
./bin/telyx serve --state-dir ./state --panel-addr 127.0.0.1:8080 \
  --proxy-addr 127.0.0.1:1443 --public-host 127.0.0.1
```

See [NOTICE.md](NOTICE.md) for the third-party components and their terms.
