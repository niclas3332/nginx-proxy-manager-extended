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

Values passed with `-e` are visible in `docker inspect`. To avoid this, put the key in a file (a Docker secret or a mounted file) and set `NPME_MASTER_KEY_FILE` to its path instead, for example `-e NPME_MASTER_KEY_FILE=/run/secrets/npme_master_key`.

The container runs as uid 10001. If you use a bind mount instead of a named volume (for example `/mnt/user/appdata/npme` on Unraid), the directory must be writable for this user: `chown -R 10001:10001 <dir>`.

On first start, `npme` prints a one-time setup code. Read it with:

```sh
docker logs npme
```

Claim the instance with the setup code. This creates the admin user (password: at least 12 characters):

```sh
curl -k -X POST https://<host>:8081/api/v1/setup/claim -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d '{"code":"XXXX-XXXX-XXXX","username":"admin","password":"..."}'
```

You can also send this request from the API docs at `https://<host>:8081/api/docs`. A web UI follows in a later version.

The admin UI uses a self-signed certificate on port 8081. A browser warning is expected. The certificate's SHA-256 fingerprint is in the log, so you can compare it.

By default only loopback, private and link-local addresses can reach the admin port. Change this with `NPME_ADMIN_ALLOW`.

`npme healthcheck` probes `https://127.0.0.1:<port>/healthz`. The image uses it as its Docker `HEALTHCHECK`.

## Security

- With `-p 8081:8081`, Docker may present clients (especially over IPv6, or with Docker Desktop or rootless Docker) with an internal address inside `172.16.0.0/12`, which the default allowlist accepts. On a server that is reachable from the internet, bind the port to a LAN or VPN IP or to 127.0.0.1 (`-p 192.168.1.10:8081:8081` / `-p 127.0.0.1:8081:8081`) and set `NPME_ADMIN_ALLOW`. The active allowlist is logged at startup.
- A token created with an API token must have an expiry, and it can't expire later than the token that created it. Revoking a token does not revoke tokens it created; they expire no later than it.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NPME_MASTER_KEY` | none | Master key, at least 32 characters. Set this or `NPME_MASTER_KEY_FILE`. |
| `NPME_MASTER_KEY_FILE` | none | Path to a file that contains the master key, for example a Docker secret. |
| `NPME_DATA_DIR` | `/data` | Directory for the SQLite file and other data. |
| `NPME_DB_DRIVER` | `sqlite` | `sqlite` or `postgres`. |
| `NPME_DB_DSN` | `file:/data/config.db` (SQLite) | Database DSN. Required for `postgres`. |
| `NPME_ADMIN_LISTEN` | `:8081` | Address of the admin server (HTTPS). |
| `NPME_ADMIN_ALLOW` | loopback and private ranges | Comma-separated CIDRs that may reach the admin port. `127.0.0.0/8` and `::1/128` are always added, so the Docker health check keeps working. |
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
