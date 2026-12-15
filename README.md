# nginx-proxy-manager-extended

[![ci](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml/badge.svg)](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml)

`npme` is a reverse proxy manager with an admin server, an HTTP API and an encrypted configuration database (SQLite or PostgreSQL). It runs as one small container for `linux/amd64` and `linux/arm64`.

Independent project, not affiliated with Nginx Proxy Manager; it can import an NPM configuration (planned).

## Quick start

```sh
docker run -d --name npme \
  -p 80:8080 \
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

## Proxy hosts

The image contains nginx. `npme` writes the nginx config, checks it with `nginx -t` and reloads nginx. A broken config is never activated; the previous one stays active.

Ports in the container:

- `8080`: public HTTP, served by nginx for your hosts (HTTPS comes with certificates, a later version).
- `8081`: admin server and API (HTTPS, self-signed).

How to reach your containers depends on the network mode:

- Bridge network (default): publish the port, for example `-p 80:8080`. To reach other containers by name, put `npme` and those containers in the same user-defined bridge network (`docker network create mynet`, then `--network mynet`).
- Own IP (macvlan): set `NPME_HTTP_PORT=80`. Docker 20.10+ lets the non-root `npme` user bind ports below 1024 inside the container's own network (bridge, macvlan). With `--network host` keep port 8080. If nginx cannot bind, the container log shows `bind() ... Permission denied`. To reach containers by name, also join a second bridge network (`docker network connect mynet npme`).

Create your first proxy host. Log in, then send the host. Replace `example.com`, `app` and the password:

```sh
curl -sk -c cookies.txt -X POST https://<host>:8081/api/v1/auth/login -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d '{"username":"admin","password":"..."}'

curl -sk -b cookies.txt -X POST https://<host>:8081/api/v1/hosts -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d '{"name":"My app","kind":"proxy","domains":["app.example.com"],"proxy":{"scheme":"http","forward_host":"app","forward_port":8080},"network":{"mode":"everyone"}}'
```

Delete `cookies.txt` afterwards.

Instead of the cookie you can use an API token: `-H 'Authorization: Bearer npme_...'` (then `X-NPME-Request` is not needed). The answer has a diff of the nginx config. Add `?dry_run=true` to the URL to check a change and see the diff without saving it.

Check nginx with `GET /api/v1/nginx/status`.

Network restriction: set `network.mode` per host to `everyone`, `local`, `vpn` or `custom` (your own CIDRs). `network.deny` is `403` (default), `404` or `close`.

With `-p 80:8080` on the default bridge network, IPv6 clients can arrive with the Docker gateway address and pass `local`. For reliable local-only hosts, bind the port to a LAN IP (`-p 192.168.1.10:80:8080`) or use macvlan or host networking.

Proxy profiles tell nginx which addresses may send the real client IP (for example Cloudflare or a proxy in front of `npme`). Needs the `settings:write` scope.

- Only trust addresses that really are your proxy. A generic `X-Forwarded-For` profile with a broad range (your whole LAN, all Docker networks) lets any client in that range fake its IP. Behind Cloudflare, prefer Cloudflare Tunnel or Authenticated Origin Pulls; the Cloudflare IP list alone is not proof that a request came through your account.
- Custom nginx snippets (scope `hosts:snippets`) are full trust: a snippet can read every file the `npme` user can read, including the database and the master key file. Treat `hosts:snippets` like full admin.
- The image runs `tini` as PID 1: it forwards stop signals to `npme` and cleans up leftover processes.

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
| `NPME_HTTP_PORT` | `8080` | Public HTTP port of nginx inside the container. |
| `NPME_NGINX_BIN` | `nginx` | nginx binary. |
| `NPME_NGINX_STREAM_MODULE` | `/usr/lib/nginx/modules/ngx_stream_module.so` if the file exists, otherwise none | Path of the nginx stream module. Without it, stream hosts are not possible. |
| `NPME_RESOLVER` | first `nameserver` in `/etc/resolv.conf` | DNS server nginx uses to look up upstream names. |
| `NPME_RUN_DIR` | `/tmp/npme` | Directory for the nginx pid file, temp files and cache. |
| `NPME_NGINX` | `on` | `off` starts no nginx and only runs the admin API. |

## Development

```sh
make test       # unit tests
make check      # vet, OpenAPI drift check, tests, PostgreSQL tests (needs Docker), govulncheck
make openapi    # regenerate api/openapi.yaml
```

## Roadmap

Planned for the next phases: certificates and HTTPS, tracking, web UI, MCP server and the NPM importer.

## License

MIT, see [LICENSE](LICENSE).
