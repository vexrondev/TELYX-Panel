# Hakhamaneh Tunnel — هخامنش تانل

Reverse-tunnel manager for an **EU server** and an **Iran server**, with a web control panel.

- Repository: https://github.com/vexrondev/hakhamaneh-tunnel
- The management menu is a Bash script (`install.sh`).
- The panel is a single Go program. Its only external dependencies (quic-go
  and golang.org/x/crypto, used by Random Tunnel) are listed in
  `panel/go.mod`; the downloadable source archive also vendors them in
  `panel/vendor`, so that copy builds offline with `go build ./...` in
  `panel/`. The web images are stored base64-encoded (`panel/web/*.b64`) so
  the repository contains only text files; the panel decodes them at startup.

## Requirements

- A server running **Debian or Ubuntu** (x86_64 or arm64), with root access.
- A domain name pointing to the server, or the server's public IP address.
- Port 80 (for the domain certificate) and the panel port (default `8443`) open in the firewall.

## Install

This repository is private, so installation needs your own GitHub token.
Create a fine-grained token that can read only this repository:

1. GitHub → Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token.
2. Repository access: **Only select repositories** → `hakhamaneh-tunnel`.
3. Repository permissions: **Contents: Read-only**. Nothing else.
4. Copy the token and keep it private; never post it anywhere.

Log in to the server as `root`, put the token in `HT_TOKEN` (replace
`<TOKEN>` with your token) and run:

```bash
export HT_TOKEN='<TOKEN>'
bash <(curl -fsSL -H "Authorization: Bearer $HT_TOKEN" https://raw.githubusercontent.com/vexrondev/hakhamaneh-tunnel/main/install.sh)
```

The installer reads `HT_TOKEN` from the environment only; it never prints
or stores it. For later updates from the management menu, export it again
and keep it through sudo:

```bash
export HT_TOKEN='<TOKEN>'
sudo -E hakhamaneh-tunnel
```

If the repository is ever made public, the same command works without a
token: `bash <(curl -fsSL https://raw.githubusercontent.com/vexrondev/hakhamaneh-tunnel/main/install.sh)`.

Then choose **1 Install** and answer the questions. On a server that already
has an installation under the previous name, **1 Install** migrates it instead
(see *Upgrading from the previous name*); on a half-finished or stopped
installation it repairs it; if the panel is already installed and running it
says so and changes nothing.

1. **Server address**: a domain name, or the server's IPv4 address.
2. **Panel port**: press Enter to keep `8443`.
3. **Administrator account**: choose a username and a password of at least 12 characters.
4. The panel service starts automatically.

Then create a tunnel on each server: an **Iran** tunnel on the Iran server and an **EU** tunnel on the EU server, with the same bridge port, sync port and **tunnel secret** on both sides. The secret protects the tunnel ports, so only your two servers can use them. Use the panel's Generate button on one server and paste the same secret on the other.

### Several EU servers to one Iran server

Create **one tunnel per EU server**: on the Iran server, one Iran tunnel for each EU server, and on each EU server its matching EU tunnel. Every tunnel needs its **own bridge/sync ports** (the panel suggests a free pair automatically) and the same secret on both of its sides (use a different secret for each tunnel). Port 80 is reserved for certificate issuance and renewal and cannot be used by a tunnel. Upgrade all servers together so every side runs the same version.

If two EU servers run a service on the same port (for example 443 on each), only one tunnel can forward that port on the Iran server. The panel shows a clear conflict note on the other tunnel naming the tunnel that owns the port, and that tunnel takes the port over automatically if the owner stops. To forward the same service from several EU servers at once, give the service a different port on each EU server.

### Random Tunnel (تانل رندوم)

Random Tunnel is a separate core in its own panel section. Instead of one
fixed path it keeps **twelve paths** between the two servers and always
uses the best one. The paths are listed in the panel's preference order;
`B` is the tunnel's base port:

| Path | Port | When it helps |
|---|---|---|
| tcp-mux | TCP B | Normal conditions (multiplexed streams over one TCP connection) |
| h2 | TCP B+6 | Looks like HTTP/2 web traffic, for when raw paths are blocked or throttled |
| wss | TCP B+1 | Plain TLS gets reset (WebSocket over TLS) |
| grpc | TCP B+7 | gRPC framing over HTTP/2, for networks that only pass web services |
| quic | UDP B+2 | Heavy TCP loss while UDP is open |
| trojan | TCP B+8 | Looks like ordinary HTTPS |
| noise | TCP B+3 | TLS or certificate trouble (Noise-style encrypted channel) |
| ssh | TCP B+11 | SSH channel, for when only SSH is allowed |
| rudp | UDP B+4 | Extreme loss while UDP is open (reliable UDP) |
| shadowsocks | TCP B+9 | Lightweight AEAD encryption, for when TLS has trouble on the path |
| noise-udp | UDP B+10 | Noise encryption over UDP, for when TCP suffers loss |
| tcp | TCP B+5 | Survival mode (plain TCP per connection, with retries) |

To connect two servers: on the **Iran** panel open **تانل رندوم**, create a
tunnel (foreign server address, base port, secret), copy the **pairing
code**, then on the **foreign** panel create a Random Tunnel and paste the
code. Start the foreign side, then press **Start** on the Iran side: it
tests every path (connectivity and ping), scores them, uses the best, and
switches automatically to an alternative path if the active one drops —
with hysteresis so it does not flap between paths. If every path fails it
backs off and keeps retrying. Both servers must be upgraded together to
this version for Random Tunnel — an older panel on either side does not
know all twelve paths; the normal tunnels are unaffected.

Each Random Tunnel uses **twelve consecutive ports** from its base port
`B`: open **TCP B, B+1, B+3, B+5, B+6, B+7, B+8, B+9, B+11** and
**UDP B+2, B+4, B+10** in the foreign server's firewall. Every path is authenticated with the tunnel secret; there is no
unauthenticated path. Forwarded service ports follow the same ownership
rules as normal tunnels: if another tunnel already forwards a port, the
panel names the owner instead of failing silently.

Open the panel in a browser:

```
https://YOUR-SERVER-ADDRESS:8443
```

If you used an IP address, the browser shows a warning because the certificate is self-signed. This is expected; continue to the panel.

## Management menu

Run this command on the server at any time:

```bash
sudo hakhamaneh-tunnel
```

| Option | What it does |
|---|---|
| 1 Install | Installs the panel; also migrates a previous-name installation and repairs a half-finished or stopped one |
| 2 Update | Updates the panel and the menu (refuses a downgrade; rolls back if the new panel does not start) |
| 3 Change admin username and password | Changes the panel login |
| 4 Uninstall | Removes the panel, its settings, **every tunnel profile and all running tunnels** |
| 5 Logs | Shows the panel logs |
| 6 Exit | Closes the menu |

## Releases

Each version is published under **Releases** with the files `hakhamaneh-panel-linux-amd64`, `hakhamaneh-panel-linux-arm64`, `install.sh` and `checksums.txt`. Before installing a downloaded panel or management menu, the installer verifies its SHA-256 checksum against the `checksums.txt` published in the same release, and downloads are HTTPS-only (redirects to plain HTTP are refused). The checksum proves the file matches what was published in that release; it is not an independent signature. Note the first `install.sh` above is fetched over HTTPS from GitHub and is not checksum-verified before it runs.

## Upgrading from the previous name

Older installs used a different name, service and folders. Choosing
**1 Install** (or **2 Update**) on such a server migrates it automatically:
the configuration, tunnel profiles and certificates are moved to
`/etc/hakhamaneh-tunnel` — merged file by file when a partial new folder
already exists, never overwriting a file that is already there — the old
service, unit, binaries and menu command are then removed, and tunnels that
were running are restarted under the new name. Your tunnels, ports and
secrets keep working. Files that cannot be moved because a file with the same
name already exists in the new folder are left in the old folder and reported
with a warning, not deleted; the old credentials note is moved to
`/root/hakhamaneh-tunnel-admin.txt`, or removed with a warning if a new note
already exists. If migration is interrupted, running **1 Install** again
resumes and finishes it.

**Uninstall** deletes the panel, the configuration, every tunnel profile and
the credentials notes, and stops all running tunnels. Let's Encrypt
certificates are kept (they are managed by certbot). BBR and the enlarged
socket buffers stay active in the running kernel until the next reboot; only
their persistent settings are removed.

## Help

If the installation stops with an error, open an issue in this repository and include the error message. Never post your administrator password or any private key.
