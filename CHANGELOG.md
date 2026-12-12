# Changelog

All notable changes, newest first. Versions follow [Semantic Versioning](https://semver.org).

## 0.1.0 (2026-12-12)

First release.

- Writes the certificate chain and the private key of one domain (`--domain`) from Traefik's ACME storage
  (`--acme-file`, Traefik v2 / v3 format) as PEM files (`--out-dir`, `--cert-name` mode 644, `--key-name` mode 600).
- Picks, of all matching certificates (main domain or SANs, wildcards included; `--resolver` to limit the search),
  the one that expires last, and only if its key belongs to it and it is valid for the domain.
- Checks the storage every `--interval` (30 s) and rewrites the files only when the certificate changed, atomically
  (temporary file + rename); a broken or missing storage keeps the files as they are. `--once` for a single run.
- Warns when the certificate expires within `--expiry-warning` (14 days), logs an error after it expired; repeated
  at most once an hour.
- The ACME account and its private key are never read out.
- `--healthcheck` for the image's HEALTHCHECK (last successful check within three intervals).
- Logging with `log/slog`: `--log-level` (per component: `main`, `dump`), `--log-format` text / json; key
  material never logged.
- Image `ghcr.io/extoor/traefik-certs-dumper`: scratch, UID 65532, linux/amd64 + linux/arm64, 0 HIGH / CRITICAL by
  trivy; release archives for Linux and macOS.
