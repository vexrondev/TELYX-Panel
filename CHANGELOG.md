# Changelog

## 3.3.7
- Plain 32-hex secrets (such as links issued by the MTProxy bot) are accepted in addition to the
  padded `dd` links the panel generates. The secret check is unchanged. Not compiled in this
  environment; run `go vet ./... && go test ./...` before release.

## 3.3.6

- Groups account settings, credentials and Telegram links into tabs in the user editor.
- Keeps the sign-in and panel layouts in the same order in English and Persian. Uses a shared TELYX mark and shows search in Users, Inbounds and the Activity Log.
- Samples server metrics continuously and restores recent dashboard history on reload, sign-in or restart.
- Routes assigned sponsor tags through Telegram's Middle Proxy and keeps a direct route available if the tagged connection cannot be established.

## 3.3.5

- Keeps the dashboard focused on live server monitoring. Traffic, user status, and activity remain available on their own pages.
- Improves Persian wording, including the Activity Log and form labels.
- Redesigns the Inbounds list for mobile, with live statuses and contextual controls.

## 3.3.4

- Verifies the running panel's embedded UI during installation and health checks.
- Uses the source fingerprint to distinguish two local archives with the same version.
- Recognizes dotted public release prefixes when comparing versions.

## 3.3.3

- Refreshes the dashboard, navigation, and mobile sign-in screen.
- Shows live users after their connected sessions carry proxy traffic and preserves the open section on reload.
- Manages sponsored channels from Users and supports assigning a new channel directly from the user form.
- Adds persistent MTProto listeners that share user credentials and limits. User links and QR codes can target a running listener.
- Supports upgrades from an extracted source ZIP.

## 3.3.1
- The installer uses the newest GitHub release as the TELYX version and downloads that release.
- Building checks for at least 1 GB of free disk space and keeps its temporary files on the install disk
  (fixes "no space left on device" when /tmp is small).
- The menu shows the panel address; the banner is readable on phones.
- Caddy and Go downloads are verified against their published SHA-256 checksums or GitHub's asset digest;
  a damaged download is retried once, and a failed check stops the installation with nothing changed.

