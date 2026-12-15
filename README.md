# nginx-proxy-manager-extended

[![ci](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml/badge.svg)](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml)

`npme` is a reverse proxy manager with an admin server, an HTTP API and an encrypted configuration database (SQLite or PostgreSQL). It runs as one small container for `linux/amd64` and `linux/arm64`.

Independent project, not affiliated with Nginx Proxy Manager; it can import an NPM configuration (planned).

## Quick start

```sh
docker run -d --name npme \
  -p 80:8080 \
  -p 443:8443 \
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

- `8080`: public HTTP, served by nginx for your hosts (`NPME_HTTP_PORT`).
- `8443`: public HTTPS, served by nginx for hosts with a certificate (`NPME_HTTPS_PORT`).
- `8081`: admin server and API (HTTPS, self-signed).

How to reach your containers depends on the network mode:

- Bridge network (default): publish the port, for example `-p 80:8080`. To reach other containers by name, put `npme` and those containers in the same user-defined bridge network (`docker network create mynet`, then `--network mynet`).
- Own IP (macvlan): set `NPME_HTTP_PORT=80` and `NPME_HTTPS_PORT=443`. Docker 20.10+ lets the non-root `npme` user bind ports below 1024 inside the container's own network (bridge, macvlan). With `--network host` keep ports 8080 and 8443. If nginx cannot bind, the container log shows `bind() ... Permission denied`. To reach containers by name, also join a second bridge network (`docker network connect mynet npme`).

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

- `X-Forwarded-Proto` is trusted from the ranges of all enabled proxy profiles, for every host (also hosts that use other profiles). It only decides whether `force_https` redirects a plain HTTP request.
- Only trust addresses that really are your proxy. A generic `X-Forwarded-For` profile with a broad range (your whole LAN, all Docker networks) lets any client in that range fake its IP. Behind Cloudflare, prefer Cloudflare Tunnel or Authenticated Origin Pulls; the Cloudflare IP list alone is not proof that a request came through your account.
- Custom nginx snippets (scope `hosts:snippets`) are full trust: a snippet can read every file the `npme` user can read, including the database and the master key file. Treat `hosts:snippets` like full admin.
- The image runs `tini` as PID 1: it forwards stop signals to `npme` and cleans up leftover processes.

## Certificates and HTTPS

A host gets HTTPS when it has a certificate: set `certificate_id` on the host. Optional `tls` settings: `force_https` (redirect HTTP to HTTPS), `http2`, `hsts` and `hsts_subdomains`. A host is HTTP-only until its certificate has been issued; it switches to HTTPS on its own once the certificate is there. Requests under `/.well-known/acme-challenge/` are never redirected and never blocked by a network restriction or an access list.

Certificates need the scopes `certs:read`, `certs:write` and `certs:delete`. There are three kinds:

- **Let's Encrypt with HTTP-01** (`"challenge":"http"`): the public port 80 must be forwarded to `NPME_HTTP_PORT` (8080) and be reachable from the internet for every domain of the certificate. No wildcards.

  ```sh
  curl -sk -b cookies.txt -X POST https://<host>:8081/api/v1/certificates -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d '{"name":"App","source":"acme","domains":["app.example.com"],"challenge":"http","email":"you@example.com"}'
  ```

- **Let's Encrypt with DNS-01** (`"challenge":"dns"`): works without an open port and is needed for wildcards (`*.example.com`). First store a DNS credential for your DNS provider. `GET /api/v1/dns-providers` lists the providers and the fields each one needs. Credential values are stored encrypted and are never returned. An update with `values` replaces all stored values (send every setting again, also to change one); an update without `values` keeps them (rename only).

  ```sh
  curl -sk -b cookies.txt -X POST https://<host>:8081/api/v1/dns-credentials -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d '{"name":"Cloudflare","provider":"cloudflare","values":{"CF_DNS_API_TOKEN":"..."}}'

  curl -sk -b cookies.txt -X POST https://<host>:8081/api/v1/certificates -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d '{"name":"Wildcard","source":"acme","domains":["example.com","*.example.com"],"challenge":"dns","dns_credential_id":"<id>","email":"you@example.com"}'
  ```

- **Custom upload** (`"source":"custom"`): your own certificate chain (leaf first) and private key in PEM. The domains are read from the certificate. It is served at once and never renewed by `npme`. RSA keys under 2048 bits and certificates signed with MD5 or SHA-1 are rejected. A new upload for a certificate that a host uses is loaded into nginx first; if nginx rejects it, nothing is saved (422 `nginx_config_invalid`).

  ```sh
  jq -n --rawfile c fullchain.pem --rawfile k privkey.pem '{name:"My cert",source:"custom",cert_pem:$c,key_pem:$k}' \
    | curl -sk -b cookies.txt -X POST https://<host>:8081/api/v1/certificates -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d @-
  ```

A new ACME certificate starts with status `pending` and is ordered in the background; poll `GET /api/v1/certificates/<id>`. Set `"staging":true` to test against the Let's Encrypt staging CA first (its certificates are not trusted by browsers, but its rate limits are much higher). `NPME_ACME_CA_URL` replaces the CA for all certificates (for tests or a private ACME CA).

Renewal: a background job runs every hour. A certificate is renewed once the last third of its lifetime has started (30 days before expiry for a 90-day certificate). A failed order is retried with a growing wait (1 h, 2 h, 4 h, ... up to 24 h); `last_error` shows why it failed. `POST /api/v1/certificates/<id>/renew` orders at once and resets the wait. With `NPME_NGINX=off` no certificates are ordered or renewed.

A running DNS-01 order cannot be cancelled. If the container stops during an order, the stop can take until the order ends, and a TXT record may be left at your DNS provider. Give the container a stop timeout (for example `docker run --stop-timeout 30`, as the Unraid template does).

HSTS: nginx drops the server's `add_header` lines in a location whose snippet adds its own `add_header`. If you add headers in a location snippet, add `Strict-Transport-Security` there too.

### Admin host

An admin host (`"kind":"admin"`) serves the admin API through nginx under your own domain and certificate, for example `https://npme.example.com`. It needs a certificate and answers 503 until the certificate has been issued. It always uses HTTPS with HTTP/2 and HSTS.

`NPME_ADMIN_ALLOW` does not apply to it: the admin host is protected only by its own network policy (`network`) and access list. Keep it on `local` or `vpn` unless you really want the admin login on the internet. Creating, changing, deleting, enabling or disabling the admin host, and changing the access list, network or certificate it uses, needs the `settings:write` scope. While an admin host exists, creating, changing or enabling a stream host also needs `settings:write`: a stream that relays to the published HTTP or HTTPS port (for example through the Docker host's address) makes the admin host see the relay as the client, which bypasses its network policy. Streams to the HTTP, HTTPS or admin port of this machine are always rejected. The setup wizard of a later version will create it as local-only by default.

nginx reaches the admin server through a unix socket in `NPME_RUN_DIR`. This only works if `npme` does not run as root (as root, the nginx workers run as another user and the admin host answers 502; `npme` logs a warning at start). The image runs as a non-root user by default.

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
| `NPME_HTTPS_PORT` | `8443` | Public HTTPS port of nginx inside the container. Must differ from `NPME_HTTP_PORT` and the admin port. |
| `NPME_ACME_CA_URL` | Let's Encrypt | ACME directory URL (`https://...`) used for all certificates instead of Let's Encrypt, for tests or a private ACME CA. |
| `NPME_NGINX_BIN` | `nginx` | nginx binary. |
| `NPME_NGINX_STREAM_MODULE` | `/usr/lib/nginx/modules/ngx_stream_module.so` if the file exists, otherwise none | Path of the nginx stream module. Without it, stream hosts are not possible. |
| `NPME_RESOLVER` | first `nameserver` in `/etc/resolv.conf` | DNS server nginx uses to look up upstream names. |
| `NPME_RUN_DIR` | `/tmp/npme` | Directory for the nginx pid file, temp files, cache and the admin socket. Keep the path short (a unix socket path is limited to about 100 bytes) and owned by the `npme` user. |
| `NPME_NGINX` | `on` | `off` starts no nginx and only runs the admin API. |

## Development

```sh
make test       # unit tests
make check      # vet, OpenAPI drift check, tests, PostgreSQL tests (needs Docker), govulncheck
make openapi    # regenerate api/openapi.yaml
make test-nginx # all tests with a real nginx in a Debian container (needs Docker)
make pebble-up test-acme pebble-down  # ACME issuer test against a local Pebble CA (needs Docker)
```

## Roadmap

Planned for the next phases: tracking, web UI, MCP server and the NPM importer.

## License

MIT, see [LICENSE](LICENSE).
