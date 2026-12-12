**English** | [Українська](README.uk.md) | [Русский](README.ru.md)

# traefik-certs-dumper

<p align="center">
  <a href="https://github.com/extoor/traefik-certs-dumper/actions/workflows/ci.yml?query=branch%3Amain"><img src="https://github.com/extoor/traefik-certs-dumper/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/extoor/traefik-certs-dumper/actions/workflows/checks.yml?query=branch%3Amain"><img src="https://github.com/extoor/traefik-certs-dumper/actions/workflows/checks.yml/badge.svg?branch=main" alt="Checks (gitleaks)"></a>
  <a href="https://github.com/extoor/traefik-certs-dumper/actions/workflows/images.yml?query=branch%3Amain"><img src="https://github.com/extoor/traefik-certs-dumper/actions/workflows/images.yml/badge.svg?branch=main" alt="Docker images"></a>
  <a href="https://github.com/extoor/traefik-certs-dumper/actions/workflows/scan.yml"><img src="https://github.com/extoor/traefik-certs-dumper/actions/workflows/scan.yml/badge.svg" alt="Image scan (trivy)"></a>
  <a href="https://github.com/extoor/traefik-certs-dumper/actions/workflows/codeql.yml?query=branch%3Amain"><img src="https://github.com/extoor/traefik-certs-dumper/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL"></a>
  <br>
  <a href="https://github.com/extoor/traefik-certs-dumper/releases/latest"><img src="https://img.shields.io/github/v/release/extoor/traefik-certs-dumper?sort=semver" alt="Release"></a>
  <a href="https://github.com/extoor/traefik-certs-dumper/pkgs/container/traefik-certs-dumper"><img src="https://img.shields.io/badge/ghcr.io-extoor%2Ftraefik--certs--dumper-2496ed?logo=docker&logoColor=white" alt="ghcr.io/extoor/traefik-certs-dumper"></a>
  <img src="https://img.shields.io/badge/image-scratch%20%C2%B7%20amd64%20%C2%B7%20arm64-2496ed?logo=docker&logoColor=white" alt="scratch, amd64, arm64">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="Dependencies: 0">
  <img src="https://img.shields.io/github/go-mod/go-version/extoor/traefik-certs-dumper?logo=go" alt="Go">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
</p>

Writes the **certificate and private key of one domain** from [Traefik](https://traefik.io)'s ACME storage
(`acme.json`) as two PEM files, for a service that needs the same certificate as plain files: a mail server, a
database, an MQTT broker. It checks the storage at an interval and rewrites the files only when the certificate
changed (Traefik renewed it), atomically.

An independent small program (not a fork of [ldez/traefik-certs-dumper](https://github.com/ldez/traefik-certs-dumper),
which dumps every certificate): one static Go binary, standard library only, on a `scratch` image.

## What it does

- Reads the storage of Traefik v2 / v3: `{"<resolver>": {"Certificates": [{"domain": …, "certificate": …, "key": …}]}}`.
  Only `Certificates` is read: **the ACME account and its private key are never read out**.
- Picks, of all certificates whose main domain or SANs match `--domain` (wildcards included, `--resolver` limits the
  search to one resolver), the one that **expires last**, and only if its key belongs to it and it is valid for the
  domain.
- Writes `cert.pem` (the chain as Traefik stores it, mode 644) and `key.pem` (mode 600) into `--out-dir`, through a
  temporary file and a rename: a reader never sees half a file. Unchanged files are not touched.
- A broken, missing or unreadable storage keeps the files as they are (an error in the log).
- Warns when the certificate expires within 14 days (once an hour), logs an error after it expired.
- Never logs key material.

The service that reads the files must load them again after a renewal (most read them at start: restart it, or use
its own reload). The dumper does not restart other containers: that would need the Docker socket.

## Settings

Every flag has an environment variable.

| Flag | Variable | Default | |
|---|---|---|---|
| `--acme-file` | `TCD_ACME_FILE` | `/traefik/acme.json` | Traefik's ACME storage |
| `--domain` | `TCD_DOMAIN` | — | domain whose certificate is written (required) |
| `--resolver` | `TCD_RESOLVER` | all | only this certificate resolver |
| `--out-dir` | `TCD_OUT_DIR` | `/output` | directory of the PEM files |
| `--cert-name` | `TCD_CERT_NAME` | `cert.pem` | certificate chain, mode 644 |
| `--key-name` | `TCD_KEY_NAME` | `key.pem` | private key, mode 600 |
| `--interval` | `TCD_INTERVAL` | `30s` | how often the storage is checked (1s..24h) |
| `--expiry-warning` | `TCD_EXPIRY_WARNING` | `336h` | warn when the certificate expires within this time |
| `--once` | `TCD_ONCE` | `false` | check once and exit (0 written or unchanged, 1 failed) |
| `--health-file` | `TCD_HEALTH_FILE` | `/tmp/traefik-certs-dumper.health` | time of the last successful check |
| `--healthcheck` | | | exit 0 if a check succeeded within 3 intervals (the image's HEALTHCHECK) |
| `--log-level` | `TCD_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`; per component: `info,dump=debug` (components `main`, `dump`) |
| `--log-format` | `TCD_LOG_FORMAT` | `text` | `text` (key=value) or `json` |
| `--version` | | | print the version |

## Docker Compose

The container needs read access to the storage (Traefik keeps it at mode 600: run the dumper as the owner of the
file) and write access to the output directory.

```yaml
services:
  traefik-certs-dumper:
    image: ghcr.io/extoor/traefik-certs-dumper:0.1.0   # pin the digest as well: 0.1.0@sha256:…
    environment:
      TCD_ACME_FILE: /traefik/acme.json
      TCD_DOMAIN: mail.example.org
    user: "1000:1000"            # owner of acme.json and of the output volume
    read_only: true
    tmpfs: [/tmp:size=1m,uid=1000,gid=1000,mode=0700]   # health file
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    network_mode: none           # it needs no network
    mem_limit: 32m
    pids_limit: 32
    volumes:
      - ./traefik/acme:/traefik:ro
      - certs:/output
    restart: unless-stopped

  mail:
    volumes:
      - certs:/data/certs:ro     # cert.pem, key.pem

volumes:
  certs:
```

A volume that already holds files of another owner: give it to the dumper's user once, e.g.
`docker run --rm -v <project>_certs:/v alpine chown -R 1000:1000 /v`.

## Build and check

```bash
make build        # bin/traefik-certs-dumper
make check        # gofmt, vet, staticcheck, tests (-race), govulncheck
```

Images are built only by GitHub Actions (`images.yml`): linux/amd64 + linux/arm64, scanned with trivy before the push
(any HIGH / CRITICAL fails the build), tested in a read-only container without capabilities, attested; tags `sha-…`,
`X.Y.Z`, `X.Y`, `latest` (main), `weekly-…`. A daily scan of `latest` (`scan.yml`). Release archives for Linux and
macOS with `SHA256SUMS` and a provenance attestation (`release.yml`, GoReleaser):

```bash
gh attestation verify traefik-certs-dumper_<version>_linux_amd64.tar.gz -R extoor/traefik-certs-dumper
```

Every change bumps [VERSION](VERSION) and adds a [CHANGELOG](CHANGELOG.md) entry.

## License

[MIT](LICENSE)
