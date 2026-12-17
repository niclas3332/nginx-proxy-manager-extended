# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Notifications: channels (e-mail, Pushover, browser push, webhook with JSON, Discord, Slack and custom templates, ntfy, Gotify, Telegram), rules with host filter, repeat interval and quiet hours, send test, and a history of events and deliveries. Events: certificate order failed, certificate expiring, login from a new IP address, new npme release, nginx reload failed.
- Web Push and an installable admin UI (PWA) on the admin domain.
- Daily update check against the GitHub releases of this project. `NPME_UPDATE_CHECK=off` turns it off.
- Notification metrics (`npme_notification_*`) and 17 MCP tools for notifications.
- Uptime monitoring: HTTP, TCP, ping and certificate monitors, default checks for every proxy and TCP stream host, passive checks from the real traffic (upstream error rate), incidents, uptime percentages over 24 hours to 365 days, the events `uptime.monitor_down` and `uptime.monitor_up`, metrics (`npme_uptime_*`) and 19 MCP tools.
- Status pages: the host kind `status` serves a public page with the state, uptime and recent incidents of the monitors you choose, under your own domain.

### Changed

- New scopes `notifications:read` and `notifications:delete`. The `ai-agent` token preset includes `notifications:read`.
- The image honours `TZ` without a system time zone database.
- New scopes `uptime:write` and `uptime:delete` (sensitive). The `ai-agent` token preset includes `uptime:write`.
- After the upgrade, every proxy host and every TCP stream host gets default checks. They only read from the upstream and from your traffic; turn this off in Settings → Uptime (existing checks stay, pause the ones you do not want).
- Notification rules with the event type `*` (all events) also match the new uptime events: within about 2 minutes after the upgrade, such a rule gets `uptime.monitor_down` for every host whose upstream does not answer.
- The Compose files set `net.ipv4.ping_group_range`, which ping monitors need.

## [0.1.0] - 2026-12-17

First release.

### Added

- Hosts: proxy, redirect, stream (TCP/UDP), 404 and admin hosts. npme renders the nginx config, tests it with `nginx -t` before it is activated and shows the config diff (`dry_run`) before every change. Access lists, named networks, network restriction per host (`everyone`, `local`, `vpn`, `custom`), proxy profiles for trusted proxies, and custom nginx snippets.
- Certificates: Let's Encrypt with HTTP-01 or DNS-01 (all DNS providers of lego), uploaded certificates, automatic renewal. DNS credentials and private keys are stored encrypted.
- Admin host: the admin UI and API under your own domain and certificate, through nginx.
- Analytics: every HTTP request is stored in SQLite or PostgreSQL with privacy levels, retention, rollups, GeoIP (DB-IP Lite or MaxMind GeoLite2), a request explorer, a live view and CSV export. Prometheus metrics at `/metrics`.
- MCP server at `/mcp` for AI agents: every tool runs one REST operation with the same permissions, validation and audit log.
- NPM importer: imports proxy, redirect, 404 and stream hosts, access lists, certificates and DNS credentials from Nginx Proxy Manager (archive, folder or database), with a preview that tests the import with nginx.
- Web UI: dashboard, analytics, hosts, access lists, networks, proxy profiles, certificates, DNS credentials, tokens, audit log, settings, account and API docs.
- Setup wizard: two-factor login, admin domain with a DNS check, certificate, admin host and HTTPS check after the first login.
- Passkeys: passwordless sign-in on the admin domain.
- Admin port loopback mode: port 8081 can be limited to this machine once an admin host with a valid certificate exists.
- `npme reset-admin` (run with `docker exec`): prints a new admin password, turns TOTP off, deletes all passkeys and sessions and opens the admin port to the network again; `--admin-port-only` only opens the admin port.
- `NPME_DB_DSN_FILE` and `NPME_MAXMIND_LICENSE_KEY_FILE`: read the database DSN and the MaxMind license key from a file (for example a Docker secret).
- Docker Compose files (SQLite and PostgreSQL) and an Unraid template.
- REST API under `/api/v1` with OpenAPI (attached to every release), API tokens with scopes and resource grants, audit log, SQLite or PostgreSQL as configuration database.
- Container image for `linux/amd64` and `linux/arm64` with OCI labels, SBOM and provenance.

### Changed

- The image tag `:latest` now follows releases. Builds of the `main` branch are published as `:main` and `:<commit sha>`.
- Password login, the claim and the passkey sign-in need `X-NPME-Request: 1` (scripts: use API tokens).

### Upgrade notes

- One-time SQLite analytics rebuild: at the first start of 0.1.0 with SQLite, npme rebuilds the analytics tables in `analytics.db` once. It takes about 10 s per 1.5 million stored requests and needs free disk space of about 2x the size of `analytics.db`. `analytics.db` does not shrink afterwards (freed pages are reused; `VACUUM` is optional and manual). On a read-only root filesystem SQLite sorts in `/tmp`, which is a tmpfs (RAM) in the hardened setup, so a very large analytics database needs a few hundred MB of RAM during the rebuild. nginx starts after the rebuild, so proxied sites are offline during the rebuild. During the rebuild of a very large analytics database Docker may show the container as "unhealthy" until it finishes; do not restart the container. PostgreSQL is not affected.
- The image runs with a read-only root filesystem: `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges` works without extra capabilities. npme writes only to `/data` and `/tmp`. The nginx proxy cache lives in `/tmp` (RAM with a tmpfs); set `NPME_RUN_DIR=/data/run` for a cache on disk.

[Unreleased]: https://github.com/niclas3332/nginx-proxy-manager-extended/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/niclas3332/nginx-proxy-manager-extended/releases/tag/v0.1.0
