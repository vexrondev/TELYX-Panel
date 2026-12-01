# TELYX

TELYX is a Go MTProto proxy for Telegram with a Persian and English web panel.
The sign-in and panel designs are embedded in the Go binary. The panel reads
live counters and manages the accounts used by the same proxy process.

## Linux installation

On a Linux server with systemd, run this single command:

```bash
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/vexrondev/TELYX-Panel/main/install.sh)"
```

The installer shows an interactive menu:

| Option | What it does |
| --- | --- |
| 1) Install | Downloads TELYX, installs Go 1.24 if needed, builds, sets up the `telyx` service, and creates a random panel username and password. The summary shows the address, username and password once. |
| 2) Change username and password | Replaces the panel login with the username and password you choose. The old login stops working immediately. |
| 3) Update | Compares the installed version with the latest release and updates when a newer version exists. Accounts and settings are kept; a failed start rolls back. |
| 4) Uninstall | Asks `y/n`. `n` returns to the menu. `y` removes TELYX completely, including accounts and data. |

The installer asks for the public hostname or IP address used in proxy links. It
suggests the server's public IP; press Enter to accept it.

The proxy listens on TCP 443. The administrator panel listens only on
`127.0.0.1:8080`. Open it from your own computer through an SSH tunnel:

```bash
ssh -N -L 8080:127.0.0.1:8080 user@your-server
```

Then open `http://127.0.0.1:8080/` in your browser and sign in with the
username and password from the installation summary.

### Scripted use

```bash
sudo bash install.sh --install     # install
sudo bash install.sh --password    # change username and password
sudo bash install.sh --update      # update
sudo bash install.sh --uninstall   # remove completely (asks for confirmation)
sudo bash install.sh --status      # version and service state
sudo bash install.sh --check       # loopback health check
```

Optional environment variables: `TELYX_PUBLIC_HOST` (public address),
`TELYX_PORT` (loopback panel port, default 8080), `TELYX_PROXY_PORT` (default
443), `TELYX_ADMIN_USER` and `TELYX_ADMIN_PASSWORD` (set your own first
account for unattended installs), and `TELYX_BINARY` (use a prebuilt binary
instead of building).

Accounts and settings live in `/var/lib/telyx`; configuration is in
`/etc/telyx`.

## Source layout

| Path | Purpose |
| --- | --- |
| `cmd/telyx/` | Executable and service entry point |
| `internal/core/` | MTProto listener, authentication and relay |
| `internal/manage/` | Accounts, limits, usage, settings and management API |
| `internal/panel/` | Web server, administrator sign-in and session handling |
| `web/` | Two supplied HTML pages and the offline QR encoder |
| `install.sh` and `deploy/` | Installer and systemd service template |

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
