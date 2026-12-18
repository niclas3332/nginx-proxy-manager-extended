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
- Error reporting: nginx sends its error log to npme over a second socket, so every 5xx request, every stream error and every failed reload or certificate order gets a cause (upstream timeout, connection refused, DNS failed, TLS error and more). The Errors page shows groups, raw errors (stored without client IP and query for `raw_retention_days`) and error spikes; spike detection compares the error rate of a host with its own last 24 hours and opens an incident. Events `errors.spike` and `errors.spike_ended`, metrics (`npme_error_*`, `npme_errors_*`) and 6 MCP tools.
- Scanner blocker: addresses that cause 5 hits (401, 403 or 404 on known scanner paths such as `/.env` or `/wp-login.php`) within 10 minutes are blocked for 1 day (doubling for repeat offenders). Built-in and custom patterns, optional 404 threshold, never-block rules (loopback, trusted proxies, your own allow list, private addresses), manual block and unblock, and the Blocked IPs page. Blocks are marker files that nginx checks per request (answer 444), so nginx is never reloaded for a block. Aggregated event `scanner.blocked`, metrics (`npme_scanner_*`) and 6 MCP tools.
- Static sites: the host kind `site` serves the uploaded build of a site under your own domain. Sites have versions with an atomic switch of the live version (no reload), rollback and a keep-N limit, a single-page-app mode, clean URLs, `404.html`, long cache headers for hashed assets (`cache_assets`), and never serve dotfiles. Sites are stored in `/data/sites`.
- Deploy by upload: drag and drop of a folder or archive in the web UI, `POST /api/v1/sites/{id}/versions`, the command `npme deploy` (upload, `--list`, `--rollback`, `--activate-version`; https only, `--fingerprint` pins the self-signed certificate) and one-time upload URLs for AI agents. Archives (zip, tar, tar.gz) are checked strictly (no links, no path tricks, 256 MiB, 1 GiB unpacked, 20 000 files).
- GitHub Actions: a host can switch on a deploy endpoint (`POST https://<domain>/api/deploy`, HTTPS only, served by a separate socket) for the push variant; npme can also poll the GitHub releases of a repository (pull variant, token for private repositories stored encrypted, rate limit aware). The site's Deploy tab generates the workflow file.
- Events `site.deployed` and `site.deploy_failed`, metrics `npme_site_deploys_total`, `npme_site_release_checks_total` and `npme_site_storage_bytes`, and 15 MCP tools for sites.
- Apps (off by default): npme runs Node.js and PHP apps in its own container, each app as its own Linux user in a sandbox (Landlock filesystem, port and scoping rules where the kernel has them, a seccomp filter that also blocks hard links, resource limits, no capabilities). Turn them on with `NPME_APPS=on` and the container flags `--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN`; the new Compose override `compose.apps.yaml` sets them. npme switches to the owner of `/data` at start and keeps only these four capabilities.
- Runtimes on demand: Node.js from nodejs.org (checked against `SHASUMS256.txt`) and PHP with php-fpm and Composer from static-php builds (checked against SHA-256 values pinned in npme), installed into `/data/runtimes`, several versions side by side.
- App supervisor: start after nginx, restart policy, backoff from 1 second to 5 minutes, crash loop detection, health checks (nginx sends traffic only to healthy apps), graceful stop. Versions with builds in the sandbox, zero-downtime deploys and rollback, environment variables with encrypted secrets, logs with a live view.
- Memory and CPU of every app, per-app warn and restart limits, and a container memory guard that stops the biggest app before the container runs out of memory (needs a container memory limit). History of 7 days on the app's Resources tab.
- The host kind `app` serves an app on a domain (Node.js through a proxy with WebSockets, PHP through php-fpm with static files).
- Laravel works without extra settings: npme keeps the `storage` folder of a PHP app with `artisan` across deploys.
- Deploy apps by upload in the web UI, `POST /api/v1/apps/{id}/versions`, `npme deploy --app` (waits for the build), one-time upload URLs for AI agents and `POST /api/deploy?app=` (with `wait=true`) from GitHub Actions.
- Events `app.crashed`, `app.crash_loop`, `app.memory_limit`, `app.deployed` and `app.deploy_failed`, metrics `npme_app_*` and `npme_container_memory_*`, and 24 MCP tools for apps and runtimes.
- New environment variable `NPME_APPS` (`on` or `off`, default `off`).
- Git deploys: connect a site or app to a Git repository (public, read-only deploy key or access token; built-in host keys for GitHub, GitLab, Bitbucket and Codeberg, confirmed fingerprints for other SSH servers). npme polls the production branch (every 2 minutes by default) or builds on push through webhooks of GitHub, GitLab, Gitea and Forgejo on hosts with the deploy endpoint. npme reads repositories with its own Git client; there is still no `git` in the image.
- Auto-detection of the build: framework (Vite, Next.js, Astro, SvelteKit, Nuxt, Docusaurus, VitePress, Gatsby, Create React App, Node.js, PHP and Laravel), package manager (npm, pnpm, Yarn, Yarn Berry, Bun, installed without corepack), Node.js version (`.nvmrc`, `.node-version`, `engines`), output folder and start command, with overrides and a project folder for monorepos. Laravel works without settings.
- Builds in the app sandbox (one at a time, nice 10, timeout, disk and cache limits, a build user per site source), live build logs with secret scrubbing, and the **Builds** page. A repository without a build step deploys without apps mode.
- Preview versions of other branches on a wildcard preview host (`<branch>.preview.example.com`), for sites and apps (each app preview runs and builds as its own user; site previews build as a second build user of the source, so a branch never touches what production builds use), deleted with the branch or after 14 days without a commit.
- Event `git.source_failed`, metrics `npme_builds_total`, `npme_build_duration_seconds`, `npme_build_queue_length`, `npme_git_polls_total`, `npme_git_webhooks_total` and `npme_previews`, and 18 MCP tools for git sources, builds and previews.
- Security scanning: npme checks the lockfiles of the live version of every site and app (npm, pnpm, Yarn, Bun, Composer) against OSV.dev once a day, 10 seconds after a deploy and on "Scan now". Only the ecosystem, name and version of registry packages are sent. The new Security page lists findings with severity and the fixed version, sites and apps show a badge, and the dashboard has a card. Event `security.vulnerabilities_found`, metrics `npme_security_*`, 7 MCP tools, settings (minimum severity, development dependencies, packages never checked) and the environment variable `NPME_SECURITY_SCAN` (`on` or `off`, default `on`; `off` never contacts OSV.dev). Versions that a git build deployed before the upgrade show `no_lockfile` (built sites) until their next build: start one build per git source.
- `npme deploy --site <site> --lockfile <file> <folder>` adds a lockfile as `.npme/<name>` to the upload. The folder `.npme/` is never served.
- Signed images: every image is signed with cosign (keyless, GitHub identity), the SBOM of each release is attached to its GitHub release, and CI scans the image with Trivy (a CRITICAL vulnerability with a fix stops the release). How to verify: README, Releases.

- Backups: encrypted backups (age with your master key) of the whole configuration, users, tokens, secrets and site files, optionally the analytics. Schedule (default daily at 03:30, keep 7), retention, upload and download, and restore from the web UI (npme restarts in place) or the command line. New commands `npme backup` and `npme restore` and the environment variable `NPME_BACKUP_DIR` (default `/data/backups`). A backup can only be opened with the master key it was made with: keep the master key outside the backup folder. App files, app data and runtimes are not in backups; a restore moves the folders of apps that are not in the backup to `/data/restore/orphaned-apps-<time>` instead of deleting them. Backups move between SQLite and PostgreSQL and between npme versions.
- Config export and import as YAML (`GET /api/v1/config/export`, `POST /api/v1/config/import`, dry run with nginx diff): proxy, redirect, 404 and stream hosts with their networks, proxy profiles, access lists, DNS credentials and certificates; secrets only on request.
- NPM import from the API of a running Nginx Proxy Manager 2 (URL and login), next to archive, folder and database. The API does not return keys of uploaded certificates, DNS credentials and access list passwords.
- Import of request history from an accesslog-collector into the analytics (days before npme's own data, day by day, resumable).
- Event `backup.failed`, metrics `npme_backup_*` and `npme_backups_bytes`, and 8 MCP tools for backups and config (166 tools in total). The web UI has the pages **Backups** and **Export / import** (Administration); the page **Import from NPM** is now called **Import**.
- OIDC login: the admin can sign in with an OpenID Connect provider (Authelia, Authentik, Keycloak, Google and others). Link the account on the Account page first; npme binds it to the issuer and subject, never to an e-mail address. It works only through the admin domain, keeps the two-factor code and leaves the password and passkeys valid. New Settings card "Single sign-on (OIDC)".
- OAuth 2.1 for the MCP endpoint: clients such as Claude Code or a claude.ai connector discover npme (protected resource and authorization server metadata), identify themselves with a client ID metadata document or register themselves, and connect through a sign-in and a consent page with scopes and lifetime. Access tokens last 1 hour, refresh tokens are rotated, grants last at most 365 days (100 at most), appear on the Tokens page and can be revoked there. New Settings card "MCP clients (OAuth)" and the event `oauth.client_authorized`.
- CrowdSec bouncer: npme takes ban decisions (IP addresses and ranges from /24 or /120) from the CrowdSec Local API and closes the connection of those addresses like the scanner blocker (answer 444, no reload). Never-block rules apply, an unreachable Local API keeps the current blocks and sends the event `crowdsec.lapi_unreachable`. New Settings card "CrowdSec". npme does not send anything to CrowdSec.
- Metrics `npme_oauth_tokens_issued_total` and `npme_crowdsec_*`, and 13 MCP tools for single sign-on, OAuth clients and CrowdSec (179 tools in total).

### Changed

- Requests to `/mcp` with a wrong or expired token are rate-limited per address (429 with `Retry-After`). A valid token is never slowed down.
- `npme reset-admin` also deletes the OIDC links.
- The Tokens page also lists the grants of OAuth clients (marked "OAuth"). No new scopes and no new environment variables; the Compose files and the Unraid template stay as they are.
- Notification rules with the event type `*` (all events) also match `oauth.client_authorized` and `crowdsec.lapi_unreachable`.
- The scopes `config:export` and `config:export-secrets` are used now (they existed before without an operation): `config:export` lists and creates backups and exports YAML without secrets, `config:export-secrets` downloads backups and exports YAML with secrets. `config:export` is in the `ai-agent` preset.
- Notification rules with the event type `*` (all events) also match `security.vulnerabilities_found`.
- The GitHub Actions workflow that npme generates for a site copies the lockfiles into `.npme/` of the output folder (served as 404), so the security scan sees them. Regenerate the workflow in the site's Deploy tab.
- New scopes `notifications:read` and `notifications:delete`. The `ai-agent` token preset includes `notifications:read`.
- The image honours `TZ` without a system time zone database.
- New scopes `uptime:write` and `uptime:delete` (sensitive). The `ai-agent` token preset includes `uptime:write`.
- After the upgrade, every proxy host and every TCP stream host gets default checks. They only read from the upstream and from your traffic; turn this off in Settings → Uptime (existing checks stay, pause the ones you do not want).
- Notification rules with the event type `*` (all events) also match the new uptime events: within about 2 minutes after the upgrade, such a rule gets `uptime.monitor_down` for every host whose upstream does not answer.
- The Compose files set `net.ipv4.ping_group_range`, which ping monitors need.
- New scope `scanner:write` (block and unblock addresses). The `ai-agent` token preset includes it. The scope `logs:read` is now used: it reads errors, incidents and the scanner state.
- Request errors of nginx (upstream timeouts, refused connections and so on) go to the error reporting and no longer appear in `docker logs`. Errors of nginx itself (`[emerg]`, `[alert]`, worker crashes) stay there.
- Every HTTP server block except the admin host, and the default server, checks the block directory first. The access log lines carry the nginx worker `pid` and the `connection` number.
- Notification rules with the event type `*` (all events) also match `errors.spike`, `errors.spike_ended` and `scanner.blocked`. `nginx.reload_failed` has a new field `stage` (`config_test` or `reload`).
- New error code `ip_not_blockable` (422).
- New scope `sites:write` (create sites, change sites and their release source). The `ai-agent` token preset includes it. The scopes `sites:read`, `sites:deploy` and `sites:delete` are now used.
- The token preset "Deploy site" is now "Deploy one site" and works: it grants deploy, read and analytics on one site.
- nginx knows more MIME types: `wasm`, `webmanifest`, `avif`, `pdf`, `mp4`, `webm`, `mp3`, `csv`, `zip`, `md`, `xml`, `ttf` and `otf`.
- New scope `apps:deploy` (upload, build, activate and roll back app versions). The `ai-agent` token preset includes it, together with `apps:read` and `apps:write`, which are now used.
- `npme reset-admin` started as root (`docker exec` in apps mode) switches to the owner of `/data` before it opens the database.
- The upload paths without the 1 MiB body limit also cover app uploads (`/api/v1/apps/{id}/versions`, `/api/v1/app-uploads`). The deploy endpoint `/api/deploy` accepts `app=` and works on hosts of kind `app` too.
- Notification rules with the event type `*` (all events) also match `site.deployed` and `site.deploy_failed`: a site that deploys on every commit sends one message per deploy.
- The admin host's upload location (large body, no buffering) also covers site uploads, not only the NPM import.
- Notification rules with the event type `*` (all events) also match the five app events (only sent while apps are on).
- Upload builds of apps and git builds share one build slot: one build runs at a time in the whole instance.
- Keeping `keep_versions` versions ignores preview versions: only production versions count and are deleted.
- The memory guard cancels a running site build before it stops an app.
- The deploy endpoint switch of a host also serves the git webhook `/api/hooks/git/<id>`.
- `site.deploy_failed` and `app.deploy_failed` also report failed git builds (new stage values and the fields `build_id`, `build_number`, `branch`, `commit`). Notification rules with the event type `*` also match `git.source_failed`.
- The apps flags use a stop timeout of 90 seconds (was 75): a running build stops before the apps.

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
