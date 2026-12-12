[English](README.md) | [Українська](README.uk.md) | **Русский**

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

Записывает **сертификат и закрытый ключ одного домена** из хранилища ACME [Traefik](https://traefik.io) (`acme.json`)
в два PEM-файла — для сервиса, которому нужен тот же сертификат в виде обычных файлов: почтового сервера, базы данных,
MQTT-брокера. Проверяет хранилище с заданным интервалом и переписывает файлы только когда сертификат изменился
(Traefik его обновил), атомарно.

Отдельная небольшая программа (не форк [ldez/traefik-certs-dumper](https://github.com/ldez/traefik-certs-dumper),
который выгружает все сертификаты): один статический бинарник Go, только стандартная библиотека, образ `scratch`.

## Что делает

- Читает хранилище Traefik v2 / v3: `{"<resolver>": {"Certificates": [{"domain": …, "certificate": …, "key": …}]}}`.
  Читается только `Certificates`: **аккаунт ACME и его закрытый ключ никогда не выгружаются**.
- Из всех сертификатов, у которых основной домен или SAN совпадают с `--domain` (с wildcard; `--resolver` ограничивает
  поиск одним resolver), берёт тот, что **истекает позже всех**, и только если ключ принадлежит ему, а сертификат
  действителен для домена.
- Пишет `cert.pem` (цепочка, как её хранит Traefik, права 644) и `key.pem` (права 600) в `--out-dir` через временный
  файл и переименование: читатель никогда не увидит половину файла. Неизменённые файлы не трогает.
- Повреждённое, отсутствующее или недоступное хранилище оставляет файлы как есть (ошибка в логе).
- Предупреждает, когда до конца срока сертификата меньше 14 дней (раз в час), после истечения пишет ошибку.
- Никогда не пишет ключи в лог.

Сервис, читающий файлы, должен загрузить их заново после обновления (большинство читает их при старте: перезапустите его
или используйте его собственную перезагрузку). Dumper не перезапускает другие контейнеры: для этого нужен Docker socket.

## Настройки

У каждого флага есть переменная окружения.

| Флаг | Переменная | По умолчанию | |
|---|---|---|---|
| `--acme-file` | `TCD_ACME_FILE` | `/traefik/acme.json` | хранилище ACME Traefik |
| `--domain` | `TCD_DOMAIN` | — | домен, сертификат которого записывается (обязательно) |
| `--resolver` | `TCD_RESOLVER` | все | только этот resolver сертификатов |
| `--out-dir` | `TCD_OUT_DIR` | `/output` | каталог PEM-файлов |
| `--cert-name` | `TCD_CERT_NAME` | `cert.pem` | цепочка сертификатов, права 644 |
| `--key-name` | `TCD_KEY_NAME` | `key.pem` | закрытый ключ, права 600 |
| `--interval` | `TCD_INTERVAL` | `30s` | как часто проверяется хранилище (1s..24h) |
| `--expiry-warning` | `TCD_EXPIRY_WARNING` | `336h` | предупреждение, когда до конца срока сертификата меньше этого времени |
| `--once` | `TCD_ONCE` | `false` | проверить один раз и выйти (0 записано или без изменений, 1 ошибка) |
| `--health-file` | `TCD_HEALTH_FILE` | `/tmp/traefik-certs-dumper.health` | время последней успешной проверки |
| `--healthcheck` | | | код 0, если проверка удалась в пределах 3 интервалов (HEALTHCHECK образа) |
| `--log-level` | `TCD_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`; для компонента: `info,dump=debug` (компоненты `main`, `dump`) |
| `--log-format` | `TCD_LOG_FORMAT` | `text` | `text` (key=value) or `json` |
| `--version` | | | показать версию |

## Docker Compose

Контейнеру нужно чтение хранилища (Traefik держит его с правами 600: запускайте dumper от владельца файла) и запись в
каталог для файлов.

```yaml
services:
  traefik-certs-dumper:
    image: ghcr.io/extoor/traefik-certs-dumper:0.1.0   # закрепите и digest: 0.1.0@sha256:…
    environment:
      TCD_ACME_FILE: /traefik/acme.json
      TCD_DOMAIN: mail.example.org
    user: "1000:1000"            # владелец acme.json и тома для файлов
    read_only: true
    tmpfs: [/tmp:size=1m,uid=1000,gid=1000,mode=0700]   # файл состояния
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    network_mode: none           # сеть не нужна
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

Том, в котором уже есть файлы другого владельца: один раз передайте его пользователю dumper, например
`docker run --rm -v <project>_certs:/v alpine chown -R 1000:1000 /v`.

## Сборка и проверка

```bash
make build        # bin/traefik-certs-dumper
make check        # gofmt, vet, staticcheck, tests (-race), govulncheck
```

Образы собирает только GitHub Actions (`images.yml`): linux/amd64 + linux/arm64, проверка trivy до публикации (любая
HIGH / CRITICAL останавливает сборку), тест в контейнере только для чтения без capabilities, аттестация; теги `sha-…`,
`X.Y.Z`, `X.Y`, `latest` (main), `weekly-…`. Ежедневное сканирование `latest` (`scan.yml`). Архивы релизов для Linux и
macOS с `SHA256SUMS` и аттестацией происхождения (`release.yml`, GoReleaser):

```bash
gh attestation verify traefik-certs-dumper_<version>_linux_amd64.tar.gz -R extoor/traefik-certs-dumper
```

Каждое изменение повышает [VERSION](VERSION) и добавляет запись в [CHANGELOG](CHANGELOG.md).

## Лицензия

[MIT](LICENSE)
