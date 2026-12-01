# TELYX

TELYX is a Go MTProto proxy for Telegram with a Persian and English web panel.
The sign-in and panel designs are embedded in the Go binary. The panel reads
live counters and manages the accounts used by the same proxy process.

## Linux installation

Use a systemd host and Go 1.24 or newer. Extract the source or clone the
repository, then run this from its root with sudo access.

```bash
sudo bash install.sh --install
```

Set `TELYX_PUBLIC_HOST` to the hostname or IP address that Telegram clients
can reach. The installer prompts for this too. The default proxy port is TCP
443. The administrator panel listens on `127.0.0.1:8080`. The `telyx` systemd
service runs both listeners as an unprivileged user.

Forward the panel port using SSH and open `http://127.0.0.1:8080/` on your
device. Create a proxy account before sharing its connection link.

```bash
ssh -N -L 8080:127.0.0.1:8080 user@your-server
```

Use `sudo bash install.sh --check` to check the service and its listeners.
Use `sudo bash install.sh --password` to change the administrator password.
To update, extract the new source into a separate directory and run
`sudo bash install.sh --update` from that directory. The installation uses
the local source and keeps accounts and settings under `/var/lib/telyx`.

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
