# Changelog

## 3.3.1
- The installer uses the newest GitHub release as the TELYX version and downloads that release.
- Building checks for at least 1 GB of free disk space and keeps its temporary files on the install disk
  (fixes "no space left on device" when /tmp is small).
- The menu shows the panel address; the banner is readable on phones.
- Caddy and Go downloads are verified against their published SHA-256 checksums or GitHub's asset digest;
  a damaged download is retried once, and a failed check stops the installation with nothing changed.

