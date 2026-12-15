# nginx-proxy-manager-extended

[![ci](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml/badge.svg)](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml)

`npme` is a reverse proxy manager with an admin server, an HTTP API and an encrypted configuration database (SQLite or PostgreSQL). It runs as one small container for `linux/amd64` and `linux/arm64`.

Independent project, not affiliated with Nginx Proxy Manager; it can import an NPM configuration (planned).

## Quick start

```sh
docker run -d --name npme \
  -p 8081:8081 \
  -v npme-data:/data \
  -e NPME_MASTER_KEY=<your key> \
  ghcr.io/niclas3332/nginx-proxy-manager-extended:latest
```

`NPME_MASTER_KEY` is just random text of at least 32 characters — nothing special, any password generator works (or run `npme genkey`). Keep a copy: without it, stored passwords and API keys can't be decrypted.

On first start, `npme` prints a one-time setup code. Read it with:

```sh
docker logs npme
```

Open `https://<host>:8081` and enter the setup code to create the admin user.

The admin UI uses a self-signed certificate on port 8081. A browser warning is expected. The certificate's SHA-256 fingerprint is in the log, so you can compare it.

By default only loopback, private and link-local addresses can reach the admin port. Change this with `NPME_ADMIN_ALLOW`.

`npme healthcheck` probes `https://127.0.0.1:<port>/healthz`. The image uses it as its Docker `HEALTHCHECK`.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NPME_MASTER_KEY` | none | Master key, at least 32 characters. Set this or `NPME_MASTER_KEY_FILE`. |
| `NPME_MASTER_KEY_FILE` | none | Path to a file that contains the master key. |
| `NPME_DATA_DIR` | `/data` | Directory for the SQLite file and other data. |
| `NPME_DB_DRIVER` | `sqlite` | `sqlite` or `postgres`. |
| `NPME_DB_DSN` | `file:/data/config.db` (SQLite) | Database DSN. Required for `postgres`. |
| `NPME_ADMIN_LISTEN` | `:8081` | Address of the admin server (HTTPS). |
| `NPME_ADMIN_ALLOW` | loopback and private ranges | Comma-separated CIDRs that may reach the admin port. |
| `NPME_ADMIN_HOSTNAMES` | none | Comma-separated extra hostnames for the admin certificate. |
| `NPME_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |

## Development

```sh
make test       # unit tests
make check      # vet, OpenAPI drift check, tests, PostgreSQL tests (needs Docker), govulncheck
make openapi    # regenerate api/openapi.yaml
```

## Roadmap

Planned for the next phases: nginx hosts, certificates, tracking, web UI, MCP server and the NPM importer.

## License

MIT, see [LICENSE](LICENSE).
