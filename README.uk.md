[English](README.md) | **Українська** | [Русский](README.ru.md)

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

Записує **сертифікат і закритий ключ одного домену** зі сховища ACME [Traefik](https://traefik.io) (`acme.json`)
у два PEM-файли — для сервісу, якому потрібен той самий сертифікат у вигляді звичайних файлів: поштового сервера, бази
даних, MQTT-брокера. Перевіряє сховище з заданим інтервалом і переписує файли лише тоді, коли сертифікат змінився
(Traefik його оновив), атомарно.

Окрема невелика програма (не форк [ldez/traefik-certs-dumper](https://github.com/ldez/traefik-certs-dumper), який
вивантажує всі сертифікати): один статичний бінарник Go, лише стандартна бібліотека, образ `scratch`.

## Що робить

- Читає сховище Traefik v2 / v3: `{"<resolver>": {"Certificates": [{"domain": …, "certificate": …, "key": …}]}}`.
  Читається лише `Certificates`: **обліковий запис ACME та його закритий ключ ніколи не вивантажуються**.
- З усіх сертифікатів, чий основний домен або SAN збігаються з `--domain` (з wildcard; `--resolver` обмежує пошук
  одним resolver), бере той, що **закінчується найпізніше**, і лише якщо ключ належить йому, а сертифікат дійсний для
  домену.
- Записує `cert.pem` (ланцюжок, як його зберігає Traefik, права 644) і `key.pem` (права 600) у `--out-dir` через
  тимчасовий файл і перейменування: читач ніколи не побачить половину файлу. Незмінені файли не чіпає.
- Пошкоджене, відсутнє чи недоступне сховище залишає файли як є (помилка в лозі).
- Попереджає, коли до кінця строку сертифіката менше 14 днів (раз на годину), після закінчення пише помилку.
- Ніколи не пише ключі в лог.

Сервіс, що читає файли, має завантажити їх знову після оновлення (більшість читає їх під час старту: перезапустіть його
або використайте його власне перезавантаження). Dumper не перезапускає інші контейнери: для цього потрібен Docker socket.

## Налаштування

Кожен прапорець має змінну оточення.

| Прапорець | Змінна | Типово | |
|---|---|---|---|
| `--acme-file` | `TCD_ACME_FILE` | `/traefik/acme.json` | сховище ACME Traefik |
| `--domain` | `TCD_DOMAIN` | — | домен, сертифікат якого записується (обов'язково) |
| `--resolver` | `TCD_RESOLVER` | усі | лише цей resolver сертифікатів |
| `--out-dir` | `TCD_OUT_DIR` | `/output` | каталог PEM-файлів |
| `--cert-name` | `TCD_CERT_NAME` | `cert.pem` | ланцюжок сертифікатів, права 644 |
| `--key-name` | `TCD_KEY_NAME` | `key.pem` | закритий ключ, права 600 |
| `--interval` | `TCD_INTERVAL` | `30s` | як часто перевіряється сховище (1s..24h) |
| `--expiry-warning` | `TCD_EXPIRY_WARNING` | `336h` | попередження, коли до кінця строку сертифіката менше цього часу |
| `--once` | `TCD_ONCE` | `false` | перевірити один раз і вийти (0 записано або без змін, 1 помилка) |
| `--health-file` | `TCD_HEALTH_FILE` | `/tmp/traefik-certs-dumper.health` | час останньої успішної перевірки |
| `--healthcheck` | | | код 0, якщо перевірка вдалася протягом 3 інтервалів (HEALTHCHECK образу) |
| `--log-level` | `TCD_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`; для компонента: `info,dump=debug` (компоненти `main`, `dump`) |
| `--log-format` | `TCD_LOG_FORMAT` | `text` | `text` (key=value) or `json` |
| `--version` | | | показати версію |

## Docker Compose

Контейнеру потрібне читання сховища (Traefik тримає його з правами 600: запускайте dumper від власника файлу) і запис у
каталог для файлів.

```yaml
services:
  traefik-certs-dumper:
    image: ghcr.io/extoor/traefik-certs-dumper:0.1.0   # закріпіть і digest: 0.1.0@sha256:…
    environment:
      TCD_ACME_FILE: /traefik/acme.json
      TCD_DOMAIN: mail.example.org
    user: "1000:1000"            # власник acme.json і тому для файлів
    read_only: true
    tmpfs: [/tmp:size=1m,uid=1000,gid=1000,mode=0700]   # файл стану
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    network_mode: none           # мережа не потрібна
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

Том, у якому вже є файли іншого власника: один раз передайте його користувачу dumper, наприклад
`docker run --rm -v <project>_certs:/v alpine chown -R 1000:1000 /v`.

## Збірка і перевірка

```bash
make build        # bin/traefik-certs-dumper
make check        # gofmt, vet, staticcheck, tests (-race), govulncheck
```

Образи збирає лише GitHub Actions (`images.yml`): linux/amd64 + linux/arm64, перевірка trivy до публікації (будь-яка
HIGH / CRITICAL зупиняє збірку), тест у контейнері лише для читання без capabilities, атестація; теги `sha-…`,
`X.Y.Z`, `X.Y`, `latest` (main), `weekly-…`. Щоденне сканування `latest` (`scan.yml`). Архіви релізів для Linux і
macOS із `SHA256SUMS` та атестацією походження (`release.yml`, GoReleaser):

```bash
gh attestation verify traefik-certs-dumper_<version>_linux_amd64.tar.gz -R extoor/traefik-certs-dumper
```

Кожна зміна підвищує [VERSION](VERSION) і додає запис у [CHANGELOG](CHANGELOG.md).

## Ліцензія

[MIT](LICENSE)
