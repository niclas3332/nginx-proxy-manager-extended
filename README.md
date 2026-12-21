# nginx-proxy-manager-extended

[![ci](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml/badge.svg)](https://github.com/niclas3332/nginx-proxy-manager-extended/actions/workflows/ci.yml)

`npme` is a reverse proxy manager with an admin server, an HTTP API and an encrypted configuration database (SQLite or PostgreSQL). It runs as one small container for `linux/amd64` and `linux/arm64`.

Independent project, not affiliated with Nginx Proxy Manager; it can import an NPM configuration (see [Import](#import-from-nginx-proxy-manager)).

Like npme? You can support it with [GitHub Sponsors](https://github.com/sponsors/niclas3332) or [PayPal](https://www.paypal.com/paypalme/niclas3332).

## Quick start

New to reverse proxies? The [setup guide](docs/setup.md) explains every step in plain words, with screenshots: install on Unraid or with Docker Compose, the setup code, the setup wizard and what to do when something fails.

Ready-made setups:

- Docker Compose with SQLite: [`compose.yaml`](compose.yaml)
- Docker Compose with PostgreSQL: [`compose.postgres.yaml`](compose.postgres.yaml)
- Unraid: [template](https://github.com/niclas3332/unraid-templates/blob/main/templates/nginx-proxy-manager-extended.xml) in the template repository `https://github.com/niclas3332/unraid-templates` (see the [setup guide](docs/setup.md#unraid))

With `docker run`:

```sh
docker run -d --name npme \
  -p 80:8080 \
  -p 443:8443 \
  -p 443:8443/udp \
  -p 8081:8081 \
  -v npme-data:/data \
  -e NPME_MASTER_KEY=<your key> \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  --sysctl net.unix.max_dgram_qlen=512 \
  --stop-timeout 30 \
  ghcr.io/niclas3332/nginx-proxy-manager-extended:latest
```

`-p 443:8443/udp` is for HTTP/3 and optional (see [Certificates and HTTPS](#certificates-and-https)). `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges` runs npme with a read-only root filesystem and without any Linux capabilities (see [Security](#security)). `--sysctl net.unix.max_dgram_qlen=512` keeps request bursts in the analytics and metrics, and `--stop-timeout 30` gives `npme` time to store the last requests when the container stops (see [Tracking and analytics](#tracking-and-analytics)).

`NPME_MASTER_KEY` is just random text of at least 32 characters — nothing special, any password generator works (or run `npme genkey`). Keep a copy: without it, stored passwords and API keys can't be decrypted.

Values passed with `-e` are visible in `docker inspect`. To avoid this, put the key in a file (a Docker secret or a mounted file) and set `NPME_MASTER_KEY_FILE` to its path instead, for example `-e NPME_MASTER_KEY_FILE=/run/secrets/npme_master_key`.

The container runs as uid 10001. If you use a bind mount instead of a named volume, the directory must be writable for this user: `chown -R 10001:10001 <dir>`. (The Unraid template starts the container with `--user 0:0` and `NPME_PUID=99`/`NPME_PGID=100`, so npme takes over a new appdata folder `/mnt/user/appdata/nginx-proxy-manager-extended` itself, see [below](#start-as-root-with-npme_puid-and-npme_pgid).) A new named volume gets the owner of the image's `/data` (10001): with `--user 99:100` (or another user) on a new named volume npme cannot write to it, so use a bind mount or `chown` the volume first.

On first start, `npme` prints a one-time setup code. Read it with:

```sh
docker logs npme
```

Open `https://<host>:8081/` and claim the instance with the setup code. This creates the admin user (password: at least 12 characters) and logs you in. Then the setup wizard guides you through two-factor login, your admin domain, its certificate and the admin host (see [Web UI](#web-ui) and the [setup guide](docs/setup.md)).

To claim from a script instead, send the code to the API:

```sh
curl -k -X POST https://<host>:8081/api/v1/setup/claim -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' -d '{"code":"XXXX-XXXX-XXXX","username":"admin","password":"..."}'
```

You can also send this request from the API docs at `https://<host>:8081/api/docs`.

The admin UI uses a self-signed certificate on port 8081. A browser warning is expected. The certificate's SHA-256 fingerprint is in the log, so you can compare it.

By default only loopback, private and link-local addresses can reach the admin port. Change this with `NPME_ADMIN_ALLOW`. Once the admin domain works, you can limit the admin port to the container itself (see [Security](#security)).

`npme healthcheck` probes `https://127.0.0.1:<port>/healthz`. The image uses it as its Docker `HEALTHCHECK`.

### Start as root with NPME_PUID and NPME_PGID

Docker creates a missing bind-mount folder as `root:root`, and npme as 99:100 then stops with "permission denied". To skip the `chown`, start the container as root with three capabilities and name the user:

```
--user 0:0 --cap-add CHOWN --cap-add SETUID --cap-add SETGID -e NPME_PUID=99 -e NPME_PGID=100
```

Before it reads any file, npme checks `/data`: when it belongs to root, npme gives `/data` itself and the root-owned entries directly in it to `NPME_PUID:NPME_PGID` (never recursive; on a new folder there are none). An existing install that ran as root has root-owned folders deeper inside (for example `certs/<id>` and `tls`): give the whole folder to the user once, with npme stopped (`chown -R 99:100 /path/to/data`, with your `NPME_PUID:NPME_PGID`). Then it switches to the owner of `/data` and drops every capability, so npme and nginx run as that user without capabilities, like with `--user 99:100`. With apps on (`NPME_APPS=on`) add `--cap-add KILL`: npme then keeps the four capabilities apps need (see [Apps](#apps-nodejs-and-php)). The first log line names the path: `gave the root-owned data folder ... to NPME_PUID:NPME_PGID` or `switched to the owner of the data folder`. When `/data` already belongs to another user, npme runs as that owner and logs a warning. `npme reset-admin`, `npme backup` and `npme restore` through `docker exec` (which runs as root) switch the same way, so no file gets a root owner.

Rules: set both or neither; numbers from 1 to 2147483647, not 0 and not 199000 to 219999 (reserved for nginx and the apps). Without `--user 0:0` the two variables are ignored (logged). `--user 99:100` without the variables keeps working as before.

## Web UI

The web UI is part of the admin server: open `https://<host>:8081/` (or your [admin host](#admin-host)). On the first visit it asks for the setup code from the log (`docker logs npme`), creates the admin account and starts the setup wizard; after that it shows the login. Pages:

- **Setup wizard**: after the first login, six steps to your own admin domain with HTTPS: two-factor login, domain (with a DNS and port 80 check), Let's Encrypt certificate, admin host, switch to HTTPS, admin port. Each step says why it matters. Skip it at any time; Settings starts it again.
- **Dashboard**: requests of the last 24 hours, things that need attention (certificates, nginx, domains whose registration expires, [broken endpoints](#broken-endpoints)), the cards of pinned [saved filters](#saved-filters-segments), hosts and top domains, and the state of the apps when apps are on.
- **Analytics**: totals, time series, world map and top lists for any range, with filters in the URL. **+ Filter** adds a condition (field, condition, values, with suggestions from the stored requests); a click on a value of a top list filters on it, the second action excludes it; **Saved** applies, saves and pins [saved filters](#saved-filters-segments). A line "Own traffic hidden — Show" appears when the [hide setting](#tracking-and-analytics) left requests out. **Requests** lists single stored requests with all details, block badges ("Refused", "Blocked", "Was blocked", "Blocked UA") and a CSV export, **Live** shows new requests as nginx answers them (All / Remote only / Local only and the same filters, applied on the server).
- **Hosts**: proxy, redirect, stream, 404, static site, app, admin and status page hosts. Every change shows the nginx config diff before it is saved. The hosts list shows the enabled hosts by default (filters Enabled, All, Disabled) and can group the hosts by domain or parent domain.
- **Sites**: static websites with versions, drag and drop upload, rollback, deploy setup for `npme deploy` and GitHub Actions (see [Static sites](#static-sites)).
- **Apps**: Node.js and PHP apps with their state, logs, versions, environment and memory, the runtimes and the sandbox protections (see [Apps](#apps-nodejs-and-php); off by default).
- **Builds**: git builds of sites and apps with their status and live logs; the **Git** tab of a site or app connects a repository (see [Deploying from Git](#deploying-from-git)).
- **Security**: vulnerabilities of sites and apps, with a badge per site and app and a card on the dashboard (see [Security scanning](#security-scanning)).
- **Access lists**, **Networks**, **Proxy profiles**: logins and IP rules, named CIDR lists, and trusted proxies that send the real client IP.
- **Certificates**, **DNS credentials**: Let's Encrypt (HTTP-01 or DNS-01) and uploaded certificates, and the DNS provider keys for DNS-01.
- **Notifications**: channels, rules and the history of sent notifications (see [Notifications](#notifications)).
- **Uptime**: monitors, incidents and status pages (see [Uptime monitoring](#uptime-monitoring)). The hosts list shows a status dot per host and the dashboard an uptime card. The monitor list shows the active monitors (all but the paused ones) by default and can group them by the domain or parent domain of their host or target.
- **Errors**: groups, raw errors and spike incidents (see [Error reporting](#error-reporting)).
- **Security** group of the menu: **CrowdSec** (bans over time, top countries, scenarios, networks and hosts, the decision history; the menu item shows only while CrowdSec is on, see [CrowdSec analytics](#crowdsec-analytics)), **Threats** (what npme refused and why, detection and the block funnel, see [Threats](#threats-and-block-checks)), **Rules** (the [blocking rules](#blocking-rules) with their counters, the DoS limits and the AppSec hosts), **Blocked IPs** and **Security** (vulnerabilities, below).
- **Blocked IPs**: blocked addresses and ranges (with fleet blocks), manual block and unblock, a check field for one address, the **Allow list** tab (addresses, ranges, host names and the automatic fleet addresses) and the CrowdSec decisions on the **CrowdSec** tab (see [Scanner blocker](#scanner-blocker) and [CrowdSec](#crowdsec)).
- **Fleet**: npme instances that watch each other and share notification channels and rules, certificates, DNS credentials, access lists, the allow list, the blocking rules and blocks, with the public addresses of every instance (preview, see [Fleet](#fleet-multiple-instances)).
- **System**: CPU, memory, disk, nginx and npme's queues of this instance with charts of the last hour, day or week; under **All** one row per instance (see [System page](#system-page)).
- **Tokens**: API tokens with scopes and resource grants, and the grants of MCP clients that connected with OAuth (marked "OAuth"; revoke them here, see [Connect with OAuth](#connect-with-oauth)).
- **Audit log**: who changed what and when.
- **Settings**: analytics privacy and retention, notification settings (history, certificate expiry warning, update check, browser push contact), uptime settings (default checks, result retention, ping state), error reporting (spike detection, broken endpoints) and scanner blocker settings (the blocking rules themselves are on the **Rules** page), hide own traffic, domain registration expiry, security scanning, single sign-on (OIDC), MCP clients (OAuth), CrowdSec, apps (memory guard, build timeout), git builds (timeout, disk and cache limits), the admin port, nginx status and the active nginx config, the setup wizard, version and update status.
- **Account**: change the password, turn two-factor login (TOTP) on or off, passkeys and linked single sign-on accounts (on the admin domain).
- **API docs**: the OpenAPI reference, where you can also send requests.

Light and dark mode follow the system; switch between system, light and dark in the account menu (or on the login page). The browser stores only this choice; the login is an HttpOnly session cookie.

The UI is served with a strict Content Security Policy: scripts and styles only from `npme` itself (with a new nonce for every page load), no external fonts or CDNs, no framing. The API docs page loads Swagger UI from unpkg.com with Subresource Integrity hashes.

## Proxy hosts

The image contains nginx. `npme` writes the nginx config, checks it with `nginx -t` and reloads nginx. A broken config is never activated; the previous one stays active.

Ports in the container:

- `8080`: public HTTP, served by nginx for your hosts (`NPME_HTTP_PORT`).
- `8443`: public HTTPS, served by nginx for hosts with a certificate (`NPME_HTTPS_PORT`).
- `8443/udp`: HTTP/3 (QUIC) of your sites, the UDP side of the HTTPS port. Optional: without it browsers use HTTP/2. Publish it with the same number as the TCP port (`-p 443:8443/udp`).
- `8081`: admin server and API (HTTPS, self-signed).

How to reach your containers depends on the network mode:

- Bridge network (default): publish the port, for example `-p 80:8080`. To reach other containers by name, put `npme` and those containers in the same user-defined bridge network (`docker network create mynet`, then `--network mynet`).
- Own IP (macvlan): set `NPME_HTTP_PORT=80` and `NPME_HTTPS_PORT=443`. Docker 20.10+ lets the non-root `npme` user bind ports below 1024 inside the container's own network (bridge, macvlan). With your own IP (for example Unraid **Custom: br0** with `NPME_HTTPS_PORT=443`) nginx listens on UDP 443 for HTTP/3 directly; there is nothing extra to map. With `--network host` keep ports 8080 and 8443. If nginx cannot bind, the container log shows `bind() ... Permission denied`. To reach containers by name, also join a second bridge network (`docker network connect mynet npme`).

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
- **Untrusted proxy hint**: when one address sends at least 50 requests in 24 hours with `CF-Connecting-IP` or `X-Forwarded-For` while no enabled profile trusts it (for example cloudflared on a LAN address), npme logs that address instead of your visitors. The Proxy profiles page and the dashboard then show: "Requests from `<address>` carry a Cloudflare header (CF-Connecting-IP), but no proxy profile trusts this address ... Is this your cloudflared / proxy?". **Trust this proxy** creates an enabled profile for exactly this address (`/32` or `/128`; kind `cloudflare_tunnel` with `CF-Connecting-IP`, or `generic` with `X-Forwarded-For`). The button exists only for private, loopback, link-local and CGNAT addresses (where cloudflared and local reverse proxies live). A public address gets a warning instead and the API entry has `public: true` and no `profile`: anyone on the internet can send these headers, and a trusted proxy can set any visitor address, so add a profile for it by hand only when it is your own proxy. npme never trusts an address by itself. The counts live in memory (at most 1000 addresses) and start again after a restart. REST `GET /api/v1/proxy-profiles/suggestions` (`hosts:read`), MCP `list_proxy_profile_suggestions`.
- **Stored requests are corrected**: a request from a proxy no profile trusts is stored with the proxy's address, plus the client address that proxy named (the value of `CF-Connecting-IP`, else the right-most `X-Forwarded-For` entry; kept only when it is an IP address, with the same privacy treatment as the client IP and never shown in the API). When a profile is created, changed or enabled (web UI, **Trust this proxy**, REST, MCP or a YAML import), npme corrects these requests in the background about one minute later: the client IP, country, region, city and ASN, the visitor hash (only for today's requests, the salt of past days is deleted), the rollups and the visitors and top lists of closed days. It corrects only the requests of whole UTC days within `raw_retention_days` whose host now trusts the proxy with the header the request carried (`X-Real-IP` profiles: none). A request whose IP is already truncated (privacy level `anonymous`, or after `anonymize_days`) is corrected only when the profile covers its whole /24 or /48. Requests stored before npme 1.2 cannot be corrected: older versions did not record the forwarded address. The log has one line with the number of corrected requests.
- Custom nginx snippets (scope `hosts:snippets`) are full trust: outside apps mode nginx runs as the same user as npme, so a snippet can read every file the `npme` user can read, including the database and the master key file. In apps mode nginx runs as its own user and cannot read them, but a snippet can still reach npme's sockets. Treat `hosts:snippets` like full admin (see [Known limits](#known-limits-1)).
- The image runs `tini` as PID 1: it forwards stop signals to `npme` and cleans up leftover processes.

### Where a domain must point (DNS check)

The host form shows **Point your domain to** with the public addresses of the instance the host is saved on, and next to each domain what DNS answers for it: **points here**, **points to … — set an A record to …**, **behind a proxy like Cloudflare (fine if its origin is …)** or **no record yet**. The check runs on that instance with its own resolver (also for an instance you edit through the fleet controller), at most 3 seconds per lookup, while you type; it never blocks saving.

- npme knows its public addresses only from the fleet: a controller uses the address its instances see it connect from, a managed instance the address of its fleet URL, and on the controller the form adds the fleet's view of the instance (`list-fleet-instances` `addresses`). npme never asks an outside "what is my IP" service. An instance outside a fleet, or one whose known addresses are all private (LAN, loopback, CGNAT), says "This instance is only reachable in your network" and gives no hint.
- A record in Cloudflare's published ranges (embedded in npme) is "proxied": DNS does not show the origin. When the domain's nameservers are Cloudflare's (`*.ns.cloudflare.com`), the form offers to **link a Cloudflare credential** (an existing DNS credential with provider `cloudflare`, or a new one). With a linked credential the check reads the zone's records through the Cloudflare API (read-only: `GET /zones?name=`, `GET /zones/{id}/dns_records?name=`, 10 s, no redirects; at most 40 Cloudflare calls per check and 600 per 5 minutes for all checks of the instance (half of Cloudflare's 1,200; DNS management and certificates are not counted): when they are used up, the check answers from DNS with the note `cloudflare_budget` and the form says "Cloudflare check paused for a few minutes"; zone lookups cached 10 minutes per credential, misses 1 minute) and judges a proxied record by its origin address. Only callers with `certs:read` on all resources get the Cloudflare part (origin addresses are what the proxy hides); others get the DNS answer. Privacy: npme then asks Cloudflare for the records of the zones you check; the credential's values never leave the instance and are never returned. The link is explicit and removable (`PUT /api/v1/settings/dns-check {"cloudflare_credential_ids": []}` removes it).
- **Hosts only for your network.** A host only private networks may reach (network **Local network only** or **VPN**, or custom networks whose ranges are all private, ULA, CGNAT, loopback or link-local) must point to the instance's **LAN address**, not its public one. The form then shows **Point your domain to** with the LAN address and judges each domain against it: **points to this npme in your network** (a LAN address of the instance), a warning for another private address ("npme cannot confirm it is this server"), red for a public address (also a Cloudflare-proxied record: Cloudflare cannot reach a LAN address), and a hint to set the LAN address when npme knows none. LAN addresses = the instance setting `lan_addresses` when it is set (at most 10, DNS page → LAN addresses, one input per instance under All; the set addresses replace the detection, so a wrongly detected address can be fixed; empty = automatic, the card shows what automatic would use), else the private addresses npme detects on its own network interfaces (Docker's `docker*`/`br-*`/`veth*` interfaces left out; inside a container 172.16.0.0/12 too, because a container on a Docker bridge network only sees Docker's address; macvlan/ipvlan or host networking show the real LAN address). Managed instances report them to the controller in their health report (`lan_addrs`). DNS management: such a host's records point to the first LAN address (IPv4 first) unless `dns.address` is sent (without a known LAN address `dns.manage` needs `dns.address`, 422 `invalid_input` before the save), they are never proxied by Cloudflare (change note `proxy_off_private`; the same for every record that points to a private address), and a record npme did not create that already points to that LAN address (also a wildcard one level up, unproxied) is left as it is (`unchanged`, reason `points_already`).
- REST for LAN addresses: `GET`/`PUT /api/v1/settings/lan-addresses` (`get-lan-address-settings` with `hosts:write` on all hosts or `settings:write`; `update-lan-address-settings` with `settings:write`, `dry_run`, audit `settings.lan_addresses_updated`; kv `hosts.lan_addresses`) answer `lan_addresses` (stored; when set the only ones used) and `interface_addresses` (detected; used while `lan_addresses` is empty). The setting belongs to the machine: backups never carry it, a restore keeps the live value, and the YAML export leaves it out (an import with `settings.lan_addresses` is blocked, `unknown_setting`). `get-public-addresses` has `lan_addresses` (`addr`, `source` `setting|interface`; only for callers with `hosts:write` on all hosts) and `lan_known`; `check-host-dns` takes `network` (`everyone|local|vpn|custom`) with `network_ids` and `cidrs` for an unsaved host (omitted: the saved host with the domain decides) and answers per domain `expect` (`public|lan`), the verdicts `lan_other` and `not_local` for `expect` `lan`, plus `lan_addresses`/`lan_known`. MCP: `get_lan_address_settings`, `update_lan_address_settings` (with `instance`).
- REST: `GET /api/v1/hosts/dns-check?domains=shop.example.com,www.example.com&addresses=192.0.2.10` (`check-host-dns`, `hosts:read`, read-only, `addresses` optional, at most 20 domains and 30 checks per minute per user or token, 429 `rate_limited`; with `hosts:write` on all hosts any domain, else only the domains of hosts the caller can read (verdict `not_allowed` for the rest); private answers (LAN, loopback, CGNAT) only with `hosts:write` on all hosts, else verdict `private` without the addresses) answers per domain `verdict` (`points_here`, `proxied`, `elsewhere`, `resolves` (no public address known), `none`, `error`, `invalid`, `private`, `not_allowed`), `records`, `other` (records that do not point here next to one that does), `nameservers`, `source` (`dns` or `cloudflare_api`) and `cloudflare_proxied`; `GET /api/v1/system/public-addresses` (`get-public-addresses`, `hosts:read`) answers the public addresses and `private_only`; `GET`/`PUT /api/v1/settings/dns-check` (`get-dns-check-settings` with `certs:read` on all resources, `update-dns-check-settings` with `settings:write` and, to link a credential, `certs:write`; a newly linked credential must list its zones, audit `settings.dns_check_updated` with the credential names) hold the linked Cloudflare credentials (kv `hosts.dns_check`). MCP: `check_host_dns`, `get_public_addresses`, `get_dns_check_settings`, `update_dns_check_settings` (with `instance` for another instance of the fleet).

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

**DNS credential status:** npme tests a DNS credential by creating and removing one TXT record (`_acme-challenge.<domain>`) at the provider, the same way an order does. List and get answer with `check`: `state` (`ok`, `invalid` or `untested`), `checked_at`, `error` and the tested `domain`. The test runs in the background after a credential is created or gets new values (also after a config or NPM import), with every DNS-01 order (a success sets `ok`; a failure of the DNS provider sets `invalid`, a failure at Let's Encrypt changes nothing) and once a day for credentials that auto-renewing certificates use. `POST /api/v1/dns-credentials/{id}/test` (`certs:write`, body `{"domain":"example.com"}` optional; MCP `test_dns_credential`) tests at once and waits up to 60 seconds for the result. Without a domain npme uses the first domain of a certificate that uses the credential (a wildcard without `*.`); a credential no certificate uses stays `untested` until you give a domain. At most 10 tests per minute (429 `rate_limited`); while an order runs, a test waits up to 20 seconds and then answers 503 `issuance_busy`. When a test turns a credential invalid, npme sends the event `dns_credential.invalid` with the certificates that will fail to renew; it is resolved when the credential works again. The web UI shows the status per credential, a **Test** button, and a warning on a certificate whose credential is invalid.

**Certificate does not cover a domain:** a host whose certificate does not cover all its domains is still saved, but the answer of create and update has `warnings: [{"code":"certificate_mismatch","message":"..."}]`, and the host form shows the same before you save. A wildcard `*.example.com` covers exactly one label (`app.example.com`, not `example.com` or `a.b.example.com`).

A new ACME certificate starts with status `pending` and is ordered in the background; poll `GET /api/v1/certificates/<id>`. Set `"staging":true` to test against the Let's Encrypt staging CA first (its certificates are not trusted by browsers, but its rate limits are much higher). `NPME_ACME_CA_URL` replaces the CA for all certificates (for tests or a private ACME CA).

Renewal: a background job runs every hour. A certificate is renewed once the last third of its lifetime has started (30 days before expiry for a 90-day certificate). A failed order is retried with a growing wait (1 h, 2 h, 4 h, ... up to 24 h); `last_error` shows why it failed. `POST /api/v1/certificates/<id>/renew` orders at once and resets the wait. With `NPME_NGINX=off` no certificates are ordered or renewed.

A running DNS-01 order cannot be cancelled. If the container stops during an order, the stop can take until the order ends, and a TXT record may be left at your DNS provider. Give the container a stop timeout (for example `docker run --stop-timeout 30`, as the Unraid template does).

**HTTP/3:** when nginx has the HTTP/3 module (the nginx of the image is built with it), every HTTPS host with the option **HTTP/2 and HTTP/3** (`http2`) on, except the admin host, also answers HTTP/3 over QUIC on the UDP side of the HTTPS port. Browsers learn about it from the `Alt-Svc` header, which names the port the client connected to. Publish the UDP port with the same number as the TCP port (`443:8443/udp`; on Unraid UDP 18443) and forward UDP 443 of your router too. Without the UDP port everything keeps working over HTTP/2. A UDP stream host cannot use the HTTPS port (422 `port_unavailable`). When nginx has no HTTP/3 module, npme logs `nginx has no HTTP/3 module; HTTP/3 is off` at start.

**Security headers** (`security_headers`, proxy, static site and app hosts; in the UI under the HTTPS options): nginx adds a fixed set of headers to every answer and removes the same headers from the upstream's answer, so none is sent twice.

| Preset | Headers |
|---|---|
| `none` (default) | none |
| `basic` | `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin` |
| `strict` | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`, `Cross-Origin-Opener-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none` |

There is no `Content-Security-Policy` preset, because a CSP depends on the app: add one with a snippet. An update through REST or MCP without `security_headers` sets it to `none`.

Headers and snippets: nginx drops the server's `add_header` lines (HSTS, `Alt-Svc`, the security headers) in a location whose snippet adds its own `add_header`. If you add headers in a location snippet, add the ones you need there too.

### Admin host

An admin host (`"kind":"admin"`) serves the admin API through nginx under your own domain and certificate, for example `https://npme.example.com`. It needs a certificate and answers 503 until the certificate has been issued. It always uses HTTPS with HTTP/2 and HSTS. It does not use HTTP/3: nginx gives an HTTP/3 request no `Host` header with the port, which the admin server needs for passkeys, single sign-on and OAuth on a port other than 443.

`NPME_ADMIN_ALLOW` does not apply to it: the admin host is protected only by its own network policy (`network`) and access list. Keep it on `local` or `vpn` unless you really want the admin login on the internet. Creating, changing, deleting, enabling or disabling the admin host, and changing the access list, network or certificate it uses, needs the `settings:write` scope. While an admin host exists, creating, changing or enabling a stream host also needs `settings:write`: a stream that relays to the published HTTP or HTTPS port (for example through the Docker host's address) makes the admin host see the relay as the client, which bypasses its network policy. Streams to the HTTP, HTTPS or admin port of this machine are always rejected. The setup wizard creates it local-only.

nginx reaches the admin server through a unix socket in `NPME_RUN_DIR`. This only works if `npme` does not run as root (as root, the nginx workers run as another user and the admin host answers 502; `npme` logs a warning at start). The image runs as a non-root user by default.

## DNS management

npme can keep the DNS records of your domains at Cloudflare: the **DNS** page (Routing → DNS) lists the zones and records, and the host form creates the record of a new host on Save. Other DNS providers may follow; until then only DNS credentials with provider `cloudflare` work.

**Turn it on per DNS credential.** npme never uses a DNS credential for DNS management by itself: switch on **DNS management** for the credential (DNS credentials page, DNS page, or **Link** in the DNS check of the host form; it is one link per credential, used for both the DNS check and DNS management). The token needs the permissions Zone → Zone → Read and Zone → DNS → Edit; npme lists the zones once to check it. With the fleet, the switch is per instance (also on a copy the controller shares).

**DNS page.** One table of every record of every zone (A, AAAA, CNAME, TXT, MX and all other types; npme edits A, AAAA, CNAME and TXT): search, filter by type, proxied, created by npme and Cloudflare Tunnel, sort, group by zone. Add, edit and delete records, and switch Cloudflare's proxy (the orange cloud) on and off right in the row. Under **All** the page shows the zones of every instance; a zone that several instances reach through a shared credential is shown once.

**Records npme created and other records.** npme writes its marker into the record's comment: exactly `npme` for records added on the DNS page, `npme:<installation id>:<host id>` for the record of a host (a note that only starts with `npme:` is not npme's). The installation ID is a random ID npme makes once per installation (kv `installation.id`); backups never carry it and a restore keeps the live one, so two npme installations that share a zone (a fleet instance and its controller, two separate installs, or a backup restored on a second machine) never take or prune each other's records. npme changes and deletes the records of its own installation without asking; for any other record, also another installation's host record, the UI asks first (REST and MCP: `confirm=true`, else 409 `dns_record_protected`) and a host save only takes it with **Update record** (`replace`). Records from earlier builds carry `npme:local:<host id>`: npme treats such a record as its own when the host is one of its hosts and rewrites the comment to its installation ID on the next save or sync of that host (only the comment changes); a `npme:local:` record of a host it does not have is left alone. A backup names its installation ID in its manifest; restoring it on another installation (for example new hardware after a failure) keeps that installation's ID and remembers the backup's ID (kv `installation.previous_ids`, up to 20), so the old records of its hosts are taken over the same way on the next save or sync, without any step from you. Rewriting only the comment does not count against the 50 record changes of a sync.

**Cloudflare Tunnel.** A CNAME record that points to `*.cfargotunnel.com` belongs to a Cloudflare Tunnel. npme shows it with a **Cloudflare Tunnel** badge and never changes or deletes it (409 `dns_record_protected`, also with `confirm`), never creates one and never uses its name for a host record (also not a name below a wildcard tunnel record such as `*.example.com`, unless you tick **Update record**).

**Hosts.** In the host form every domain in a managed zone gets a DNS line: **Create record → <address>** when the name has no record, **Update record to <address>** when another record is in the way (only when you tick it), nothing to do when the record already points there, and a switch for Cloudflare's proxy. **Manage DNS records for this host** (on by default when a zone is managed) applies it on Save; removed domains lose their npme record. The address is the public address of the instance that serves the host; the form shows it in a field you confirm or edit; the records are kept with the DNS credentials of that instance; when only the controller manages the zone, Save shares the controller's credential with the host's instance and links its copy first. When you delete a host, npme offers to delete the records it created for it (on by default); other records stay.

**Host saves over REST and MCP.** `create-host` and `update-host` take an optional `dns` field: `{"manage": true, "proxied": false, "address": "192.0.2.10", "domains": [{"domain": "shop.example.com", "replace": true, "proxied": true}]}` runs the same sync as the host form after a successful save (needs `certs:write` on all resources; `replace` and deleting the records of removed domains need `certs:delete` on all resources too, else those records stay: action `keep`, warning `dns_records_kept`); `proxied` left out keeps the record's setting. `address` left out: a managed instance uses the public address of its fleet URL; a controller uses the address that at least two instances and more than half of the reporting instances see it connect from (a single report never decides where the controller's domains point); otherwise 422 `invalid_input`: send `address`. The answer lists the record changes in `dns` (with `dry_run` the planned ones, nothing written); a DNS failure does not undo the save and comes back as warning `dns_failed`. `delete-host?delete_dns_records=true` (needs `certs:delete`) deletes the host's npme records; without it, a caller with `certs:read` gets the warning `dns_records_left` when records stay. When no DNS credential used for DNS management on the host's instance reaches a domain's zone, the answer has the warning `dns_zone_unmanaged` with the fix: on the controller, `use-dns-credential-on-instance` (`POST /api/v1/fleet/dns-credentials/{id}/use-on/{instance}`, `settings:write` + `certs:write`, `dry_run`; MCP `use_dns_credential_on_instance`) shares the Cloudflare credential with the instance, waits for its copy (up to 30 s; 409 `fleet_share_failed`, 504 `fleet_share_timeout`) and turns DNS management on for the copy, in one call. The host form does the same inside Save when the zone is managed on the controller (progress under the Save button); without the right to share, the DNS line says why and the host is saved without records. Without these fields nothing in DNS changes, so existing clients behave as before. The web form uses exactly these fields.

**REST and MCP.** `GET /api/v1/dns/zones`, `GET /api/v1/dns/records?zone=`, `POST /api/v1/dns/zones/{zone}/records`, `PUT|DELETE /api/v1/dns/zones/{zone}/records/{id}` (`confirm`), `PUT /api/v1/dns/zones/{zone}/records/{id}/proxied`, `POST /api/v1/dns/host-sync` (body `host_id`, `records[{domain, content, proxied, replace}]` (`proxied` left out keeps the record's setting), `prune`; `dry_run` plans; host saves with `dns` use the same sync), `GET|DELETE /api/v1/dns/hosts/{host_id}/records`, `PUT /api/v1/dns-credentials/{id}/dns-management`. Reads need `certs:read`, changes `certs:write`, deletes `certs:delete` (on all resources). `sync-host-dns` also needs `hosts:write` on the host (an existing host of the instance, else 404 `host_not_found`; without `host_id`, `hosts:write` on all hosts; `host_instance` is deprecated and takes only `local` or the installation's own ID); `prune` and `replace` need `certs:delete`. Every change takes `dry_run`. At most 20 DNS operations per minute per user or token and 30 per instance (429 `rate_limited`); a host sync (also a host save with `dns`) or a host's record delete counts as one operation. One host sync changes at most 50 records (422 `invalid_input`; a host save with `dns` takes at most 50 domains). A zone with more than 2000 records (or a credential with more than 1000 zones) is reported as an error, never read in part. Errors: `dns_zone_not_found` (404), `dns_record_not_found` (404), `dns_record_protected` (409), `dns_provider_error` (502, the provider's message without credential values). Audit: `dns_record.created|updated|deleted|proxied_changed` with `zone`, `name` and `type`, `dns_credential.dns_management_updated`. Through the fleet, run the operations on the instance whose credential reaches the zone (MCP `instance`).

## Static sites

npme can serve a static website, for example the build folder of a React, Vite, Astro or Next.js export project, without another web server. Open **Sites** in the web UI (needs `sites:read`; creating sites and changing their settings needs `sites:write`, uploading, activating and rolling back needs `sites:deploy`, deleting needs `sites:delete`). All four scopes can be limited to single sites, except creating a site, which needs `sites:write` on all sites.

A **site** holds the uploaded versions of one website. A **host** of kind `site` makes it reachable under a domain and certificate. They are separate objects: a site can exist before it has a host (deploy first, add the domain later), it survives deleting its host, and one site can be served by several hosts. A site that a host still uses cannot be deleted (409 `in_use`).

Create a site with a name (lowercase letters, digits and `-`, at most 63 characters; the name is what the CLI and the API accept instead of the ID), then create the host:

```sh
curl -sk -X POST https://<host>:8081/api/v1/sites -H 'Authorization: Bearer npme_...' -H 'Content-Type: application/json' -d '{"name":"shop","keep_versions":10}'

curl -sk -X POST https://<host>:8081/api/v1/hosts -H 'Authorization: Bearer npme_...' -H 'Content-Type: application/json' -d '{"name":"Shop","kind":"site","domains":["shop.example.com"],"site":{"site_id":"<site id>","spa":true,"cache_assets":true},"certificate_id":"<certificate id>","network":{"mode":"everyone"}}'
```

### Versions, activation and rollback

Every upload creates a new **version** with a number (1, 2, 3, ...), an optional label (the CLI and the generated GitHub workflow use the commit hash), the number of files, the size and the source (`upload`, `upload_url`, `push`, `release` or `git`, see [Deploying from Git](#deploying-from-git)). Versions are stored in `/data/sites/<site id>/versions/<version id>` and are never changed afterwards.

At most one version is **live** (the `current` version). A new upload becomes live at once, unless you turn off "Make live after upload" (`activate=false`, `--no-activate`); then you can check it and activate it later. Activating switches a link on disk in one step: nginx serves the new version with the next request, without a reload and without a moment where files are missing. **Roll back** makes the previous live version live again (409 `no_previous_version` when there is none). A site without a live version answers 404.

`keep_versions` (1 to 100, default 10) is the number of versions npme stores. After each upload, the oldest versions beyond this number are deleted. The live version and the previous live version are never deleted, so with `keep_versions` 1 up to three versions can exist. You can delete a version yourself, except the live one (409 `version_active`). A version reference in paths and the CLI is the version ID or its number.

**Sites quota**: `sites_quota_mb` (**Change quota** on the **Sites** page or `PUT /api/v1/settings/sites`, needs `settings:write`; 0 = no limit, the default) limits the extracted size of all stored site versions together, previews included. A deploy that would make them larger fails with 507 `storage_full`, and the detail names the size of the new version, the quota and the use; what the deploy's cleanup by `keep_versions` frees counts. A lower quota deletes nothing. The Sites page shows the use (`GET /api/v1/settings/sites`, needs `sites:read` on all sites). Apps and builds do not count.

### What is served

- `index.html` is the start page. Clean URLs work: `/about` serves `about.html` or `about/index.html`.
- **404 page:** a site that is not a single-page app answers unknown paths with `404.html` if the site has one (the status stays 404).
- **Single-page app (SPA) mode** (`site.spa`): unknown paths answer with `index.html` (status 200), so the app's own router can handle them. With `cache_assets` on, a missing file under `/_next/static/` or `/_app/immutable/` answers 404, never HTML. A missing file under `/assets/`, `/static/` or `/_astro/` answers 404 only when its name looks hashed (see Cache headers); a missing unhashed name such as `/assets/app.js` also gets `index.html`.
- **Cache headers:** with `site.cache_assets` on (default), files with a content hash in the name get `Cache-Control: public, max-age=31536000, immutable`. These are everything under `/_next/static/` and `/_app/immutable/`, and files under `/assets/`, `/static/` and `/_astro/` whose name has a part of 8 or more letters, digits, `_` or `-` after a `.` or `-` that contains a digit or an upper-case letter (for example `index-BXk2a9Zq.js`, `main.8a3f2b1c.js`; not `logo-original.png`). Everything else, including `index.html`, gets `Cache-Control: no-cache`, so browsers check for a new version every time (with an ETag, a cheap check). With `cache_assets` off, everything is `no-cache`. The cache header is set once on the server block, so headers from a custom nginx snippet (CSP, other security headers) keep working.
- **Dotfiles are never served:** every path with a segment that starts with a dot answers 404, except `/.well-known/`. A symlink inside a version is never followed.
- Types such as `wasm`, `webmanifest`, `avif`, `pdf`, `mp4` and `woff2` have the right MIME type; text types are gzip compressed.
- The host's network policy, access list, HSTS, force-HTTPS and custom snippet work as for other hosts. Requests show up in the analytics like other hosts' requests.

### Archives

An upload is a `.zip`, `.tar.gz` (`.tgz`) or plain `.tar` archive. npme detects the format by its content, not by the name. `index.html` must be at the top, or inside the only top-level folder (so `zip -r site.zip dist` works). Rules, checked before anything goes live; one violation rejects the whole archive (422 `site_archive_invalid`, with the reason and the file name):

- At most 256 MiB for the upload (413 `body_too_large`), 1 GiB unpacked and 20 000 files.
- No symbolic links, hard links, devices or other special files; no absolute paths, `..` or backslashes in names; names are valid UTF-8, a name part has at most 255 bytes, a whole path 1024 bytes and 32 folders; no duplicates; no encrypted zip entries. macOS metadata (`__MACOSX/`, `.DS_Store` and `._*` files) is ignored.
- Add `dry_run=true` to check an archive without storing it.

One deploy per site runs at a time (409 `deploy_in_progress`) and two in the whole instance (503 `deploy_busy`, retry after 30 seconds). A full data volume answers 507 `storage_full`.

Sites live in `/data/sites` of the data volume; `/data/sites/.tmp` holds unfinished uploads and is cleaned at start. The database is the source of truth: at start npme makes the links on disk match it, removes unfinished uploads and files without a database row. Back up `/data` as a whole.

A site host gets no default uptime check, because nginx serves it and there is no upstream to ask. Add an HTTP monitor with the public URL on **Uptime** if you want one.

## Deploying sites

There are six ways to get a build into a site. All of them end in the same version list, and every upload is in the audit log. npme can also build the site itself from a Git repository: see [Deploying from Git](#deploying-from-git).

### From the web UI

Open **Sites**, the site, the **Versions** tab. Drop the build folder (for example `dist`) or an archive on the upload area, or use **Choose folder** and **Choose archive**. A folder is packed in your browser to a `.tar.gz` (a browser without `CompressionStream` sends the plain `.tar`) and shows the upload progress. "Make live after upload" is on by default; an optional label names the version. The same tab lists the versions with **Activate**, **Delete** and **Roll back**.

### REST

Send the archive as the body. Needs a session or a token with `sites:deploy` on the site; `activate` (default `true`), `label`, `dry_run` and `source` (`upload` default, or `push`: the version shows the source of a deploy through a deploy endpoint; a fleet controller sets it for `npme deploy --instance`) are query parameters. `{site}` is the site ID or name.

```sh
zip -r site.zip dist   # or: tar -czf site.tar.gz -C dist .
curl --fail-with-body -X POST "https://<host>:8081/api/v1/sites/shop/versions?label=v1.4.0" \
  -H 'Authorization: Bearer npme_...' -H 'Content-Type: application/octet-stream' --data-binary @site.zip
```

The answer has the new version, whether it is live and the public addresses of the hosts that serve the site. More operations: `GET /sites/{site}/versions`, `POST /sites/{site}/versions/{version}/activate`, `POST /sites/{site}/rollback`, `DELETE /sites/{site}/versions/{version}`. Changes accept `?dry_run=true`. Self-signed port 8081 needs `-k`, or copy the certificate out of the container and pin it: `docker cp npme:/data/tls/admin.crt .` and `curl --cacert admin.crt` (the certificate names `localhost`, `127.0.0.1` and the names in `NPME_ADMIN_HOSTNAMES`; the file in the volume is readable only by the npme user).

### `npme deploy`

The image's entry point is `npme`, so any machine with Docker can deploy a folder without installing anything. Create a token with the preset **Deploy one site** first (Tokens page, see below) and export it:

```sh
export NPME_TOKEN=npme_...
docker run --rm -e NPME_TOKEN -v "$PWD/dist:/dist:ro" ghcr.io/niclas3332/nginx-proxy-manager-extended \
  deploy --url https://npme.example.com --site shop /dist
```

Output: `Version 12 (143 files, 2203648 bytes): live` and the addresses that serve the site. The same command works with the `npme` binary.

```
npme deploy --site <name|id> [options] <folder|archive>
npme deploy --site <name|id> --list | --rollback | --activate-version <version>
```

| Flag | Meaning |
|---|---|
| `--site` | Site name or ID (required). |
| `--url` | Address of the admin UI, for example `https://npme.example.com` (or `NPME_URL`). |
| `--deploy-url` | `https://<domain>/api/deploy` of a host with the [deploy endpoint](#github-actions-push) instead of `--url` (upload only). |
| `--instance` | Name or ID of a fleet instance: deploy to it through the controller that `--url` or `--deploy-url` points at (see [Deploy to instances](#deploy-to-instances)). |
| `--token-file` | Read the token from this file. Otherwise the token comes from `NPME_TOKEN`. There is no `--token` flag, so the token does not land in process lists or shell history. |
| `--label` | Label of the version. |
| `--no-activate` | Store the version but do not make it live. |
| `--dry-run` | Check the archive (or the activation) without changing anything. |
| `--list` | List the versions (number, ID, label, files, size, live or previous). |
| `--rollback` | Make the previous version live. |
| `--activate-version` | Make this version (number or ID) live. |
| `--insecure` | Do not check the server certificate. |
| `--fingerprint` | Trust only the certificate with this SHA-256 fingerprint (colons and case do not matter). |
| `--allow-http` | Accept a plain `http://` address. |
| `--lockfile` | With a folder only: add a lockfile (or `package.json`) as `.npme/<name>` for the [security scan](#security-scanning). Repeatable, at most 5. |

- The address must be `https://`. `http://` is only accepted for `localhost` or a loopback address, or with `--allow-http` (the token travels in clear text then). Redirects are never followed, so the token cannot be sent somewhere else.
- A folder is sent as a `.tar.gz` while it is read. `.git`, `.DS_Store` and `__MACOSX` are skipped; a symbolic link or other non-regular file is an error that names the file. An existing `.zip`, `.tar.gz`, `.tgz` or `.tar` is sent as it is.
- On the admin port 8081 the certificate is self-signed. Instead of `--insecure`, pin it with `--fingerprint`: npme logs the value at start (`docker logs npme`, the line `admin TLS certificate ready` has `sha256_fingerprint=AA:BB:...`). Through an admin host with a Let's Encrypt certificate you need neither.

### MCP upload URL

AI agents do not send files through MCP. The tool `create_site_upload_url` returns a **one-time URL** and a `curl` command that the agent runs in its own shell. The URL is valid for 15 minutes and works once (a failed upload needs a new URL; add `&dry_run=true` to check an archive without using the URL up). At most 100 URLs can be open (429 `rate_limited`), at most 20 per token or user (503 `deploy_busy`); they are kept in memory and lost at a restart. The secret is in the `token` query parameter, which the analytics never store. The upload runs with the rights of the token or user that created the URL; if that token is revoked or expires, the login session ends, or OAuth is turned off for an OAuth client, the URL stops working (410 `upload_url_invalid`, the same answer as for unknown, used or expired URLs). The URL starts with the address the agent reached npme on. When npme cannot know it, the answer contains only the path and a note to prefix it with the admin UI address. Through a fleet controller the instance cannot know the controller's address, so it also returns only the path, and an upload to the controller's proxy path needs a controller login or token, not the one-time secret alone.

### GitHub Actions: push

A host with the **deploy endpoint** switched on accepts deploys from a GitHub Actions workflow at `https://<domain>/api/deploy`. Use this when your admin UI is internal and GitHub cannot reach it. Switch **Deploy endpoint** on in the host form (`"deploy_endpoint": true`; possible on proxy, static site, app and 404 hosts). It needs a certificate: only HTTPS is accepted (plain HTTP answers 403), because the deploy token must not travel in clear text.

- Only `POST /api/deploy` (and the [git webhook](#polling-and-webhooks) `POST /api/hooks/git/<id>`) is public. Such a proxy host no longer forwards these paths to its upstream. nginx forwards them to a separate unix socket that serves nothing else, so the admin UI and the API stay internal. The host's network policy and access list still apply (a host limited to `local` cannot receive GitHub deploys); its Basic auth does not, because the `Authorization` header carries the deploy token.
- Behind Cloudflare's proxy use the SSL mode **Full (strict)**. With **Flexible**, Cloudflare connects to npme over plain HTTP; with a Cloudflare [proxy profile](#proxy-hosts) npme trusts Cloudflare's `X-Forwarded-Proto: https` and accepts the deploy, so the token crosses the hop from Cloudflare to npme in clear text.
- The token needs `sites:deploy` on the site (for apps `apps:deploy` on the app, see [Deploy an app](#deploy-an-app)). A valid token for another site answers 404 `site_not_found` (so the endpoint does not reveal which sites exist); a missing or invalid token answers 401. Cookies are ignored. Wrong tokens count as failed logins per client address (429 `too_many_attempts`), separately from the admin login.
- Send the archive as `application/octet-stream` (`.tar.gz` is what the generated workflow sends; the format is detected): `POST https://<domain>/api/deploy?site=<site ID or name>&label=<text>&activate=true`.
- On the site's **Deploy** tab, **GitHub Actions** → **Push**, you choose the host, branch, package manager and build command and get the workflow file (`.github/workflows/npme-deploy-<site>.yml`). It builds, packs the output folder and uploads it. **Create deploy token** creates a token with the preset "Deploy one site" for this site that expires after 365 days and shows it once. Add it in the GitHub repository under Settings → Secrets and variables → Actions as **`NPME_DEPLOY_TOKEN`**. The workflow uses only `actions/checkout`, `actions/setup-node` and (for pnpm) `pnpm/action-setup`, never other third-party actions, and has `permissions: contents: read`.
- **Warning:** do not point a workflow at a host that does not have the deploy endpoint switched on. Without the flag, `/api/deploy` on a proxy host goes to that host's upstream, together with your deploy token. The generated workflow only offers hosts that have the flag, and a proxy host that has its own location `/api/deploy` cannot switch the flag on.
- The workflow assumes the project is at the repository root. For a monorepo, add a `working-directory` by hand.

### GitHub Actions: pull

npme polls the GitHub releases of a repository and deploys the newest one. No inbound connection is needed, so this works for an npme that GitHub cannot reach. In the **Deploy** tab choose **GitHub Actions** → **Pull**, fill in the release source (or `PUT /api/v1/sites/{site}/release-source`):

- `repo` (`owner/name`), `asset_name` (default `site.zip`; the release asset that holds the build, a `.zip`, `.tar.gz`, `.tgz` or `.tar` file; the generated workflow creates a `.zip`), `auto_activate` (default on; otherwise the version is stored, not live).
- A **token** is only needed for private repositories (a fine-grained token with read-only "Contents" permission). It is stored encrypted, never returned and can only be replaced or removed.
- `interval_minutes`: default 5 minutes with a token and 10 without. Minimum 2 with a token and 10 without. GitHub allows 60 requests per hour and address without a token; npme uses at most 40 of them for all sites together and shows the status `rate_limited` when waiting. A repeated check costs almost nothing when nothing changed (`ETag`).
- The workflow of the **Pull** variant (`permissions: contents: write`, no secret) builds the project and creates a release with the archive for every push. These releases accumulate in your repository; delete old ones yourself.
- npme verifies the `digest` GitHub reports for the asset. A release that fails 3 times is skipped until a new release appears or you press **Check now** (`POST /sites/{site}/release-source/check`, 10 per minute). A release asset that GitHub still shows as uploading counts as a failure.
- **Check now** runs in the background, so a large asset is downloaded and deployed to the end. `POST /sites/{site}/release-source/check?async=true` answers 202 with `check_id` at once; without `async` the request waits for the outcome. A request with a deadline (an MCP call ends after 55 seconds) answers 202 with `check_id` 5 seconds before it. `GET /sites/{site}/release-source/checks/{check_id}` (`get_site_release_check`) answers 202 while the check runs and 200 with the outcome afterwards; checks are kept 15 minutes after they ended. The web UI shows the running check and its outcome. A check stops when npme stops.
- The poller only reads from `api.github.com` (and the https download address GitHub redirects to) and sends the token only to `api.github.com`.

### Deploy tokens

On the **Tokens** page choose the preset **Deploy one site**, then the site. The token gets `sites:deploy`, `sites:read` and `analytics:read` on that site only (it can read the analytics of the hosts that serve it). Use it for GitHub, `npme deploy` and CI. Give it an expiry date. `sites:write` (create sites, change a site and its release source) is a normal scope and part of the **AI agent** preset; `sites:delete` is sensitive.

Events: `site.deployed` and `site.deploy_failed` (see [Notifications](#rules)). Metrics: see [Metrics](#metrics).

## Apps (Node.js and PHP)

npme can run Node.js apps (for example Express, Next.js or Nuxt servers) and PHP apps (for example Laravel or WordPress) inside its own container. Every app runs as its own Linux user in a sandbox. A host of kind `app` puts an app on a domain. Open **Apps** in the web UI.

### Off by default

Apps are off by default. Without `NPME_APPS=on`, npme works exactly as without this feature: it runs as uid 10001 (Unraid: 99:100) without any Linux capability, starts no other programs and creates no `apps` or `runtimes` folder. Every change answers 409 `apps_disabled`; stored apps can still be read.

Why: to start a program as another user, a process needs the capabilities `SETUID` and `SETGID`. With `--cap-drop ALL` and `no-new-privileges`, a non-root process can never get them. So apps mode starts the container as root with four capabilities, and npme gives up root at once (see [Security model](#security-model)). Turn apps on only if you want to run apps.

### Turn apps on

**Docker Compose**: add the apps override [`compose.apps.yaml`](compose.apps.yaml) and start again:

```yaml
# compose.apps.yaml
services:
  npme:
    user: "0:0"
    cap_add: [SETUID, SETGID, KILL, CHOWN]
    environment:
      NPME_APPS: "on"
    stop_grace_period: 90s
```

```sh
curl -fsSLO https://raw.githubusercontent.com/niclas3332/nginx-proxy-manager-extended/main/compose.apps.yaml
sudo chown 10001:10001 secrets/master_key && sudo chmod 400 secrets/master_key
docker compose -f compose.yaml -f compose.apps.yaml up -d
```

With PostgreSQL use `-f compose.postgres.yaml -f compose.apps.yaml` and run the same `chown` and `chmod` for `secrets/db_dsn`. Name both files in every later `docker compose` command, or put `COMPOSE_FILE=compose.yaml:compose.apps.yaml` into a `.env` file next to them.

**docker run**: add these flags (and keep the others). `--stop-timeout 90` replaces `--stop-timeout 30`.

```
--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --stop-timeout 90 -e NPME_APPS=on
```

**Unraid**: edit the container in advanced view. In Extra Parameters replace the whole line (`--user 0:0 --cap-add CHOWN --cap-add SETUID --cap-add SETGID --stop-timeout=30` in the current template, `--user 99:100 --stop-timeout=30` in older ones) with the line below; it adds `--cap-add KILL` and the longer stop timeout. Then set the variable `NPME_APPS` to `on` and apply. Keep `NPME_PUID` 99 and `NPME_PGID` 100 if the container has them. If your container has no `NPME_APPS` variable (installed from an older template), add it with **Add another Path, Port, Variable, Label or Device** (type Variable, key `NPME_APPS`, value `on`).

```
--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --stop-timeout=90
```

What the flags do:

- `--user 0:0`: the container starts as root. Before it reads any file, `npme serve` switches to the owner of `/data` (10001:10001 with the volume of the image, 99:100 on Unraid) and keeps only the four capabilities below. npme then runs as that user, like without apps. nginx and every app process have no capabilities at all.
- `SETUID` and `SETGID` start each app as its own user, `KILL` stops app processes, `CHOWN` gives new, empty app folders to the app's user (never recursive over app content).
- `--read-only`, `--tmpfs /tmp`, `--cap-drop ALL` and `no-new-privileges` stay. Nothing in apps mode needs set-user-ID programs or file capabilities.
- The stop timeout of 90 seconds lets a running git build end first and then gives every app up to 60 seconds (`stop_timeout_seconds`) to stop when the container stops.
- Optional: a memory limit on the container (`docker run --memory 4g`, Compose `mem_limit: 4g`, Unraid `--memory=4g` in Extra Parameters) turns on the [memory guard](#memory).

npme refuses to start when the container runs as root without `SETUID` and `SETGID` (it never keeps running as root), and when `/data` belongs to root and `NPME_PUID`/`NPME_PGID` are not set (`chown` it to 10001:10001, on Unraid 99:100, or set the two variables, see [Start as root with NPME_PUID and NPME_PGID](#start-as-root-with-npme_puid-and-npme_pgid); in apps mode the flags are the four above). Do not start the container as root with `NPME_APPS` off and without `NPME_PUID`/`NPME_PGID`: npme then runs as root, logs a warning, and the admin host answers 502.

npme checks more at start. If one check fails, npme runs without apps and shows the reason on the **Apps** page, in `GET /api/v1/system/apps` and in the log line `apps ready` (`available=false`):

- npme was not started as root, or a capability is missing: the reason names the missing flags.
- A secret file (`NPME_MASTER_KEY_FILE`, `NPME_DB_DSN_FILE`, `NPME_MAXMIND_LICENSE_KEY_FILE`) can be read by every user, so apps could read it too: `chmod 400` the file and `chown` it to the npme user.
- The container lacks `--security-opt no-new-privileges`: the sandbox launcher needs it, so every app start would fail.
- `/proc` is mounted with `hidepid`: npme could not see, measure or stop the processes of apps. Start the container without `hidepid` on `/proc`.

At every start in apps mode npme also limits the data folder: `/data` gets mode 0711 (others may only pass through), `sites` and `runtimes` 0755, `apps` 0711, and every other entry directly in `/data` loses the permissions for other users (not recursive).

Docker Desktop (macOS, Windows): keep `/data` a named volume. Landlock denies every access to Docker Desktop's bind mounts of host folders, so apps fail with a bind-mounted `/data`. Bind mounts on a Linux host work.

Unraid: apps work as they are, also with `/data` on `/mnt/user` (the Unraid share file system). The Unraid kernel has no Landlock (the Protections panel shows ABI 0). Apps then run with their own users, the seccomp filter (also no hard links), `no_new_privs` and the resource limits, but without Landlock file and port rules: an app can read every world-readable file in the container and bind or connect to every port its user may use. npme's data and the folders of other apps stay closed by file permissions.

### Security model

- **Own user per app**: each app gets uid = gid 200001 or higher (200000 plus a slot from 1 to 9999; at most 200 apps). The number stays the same while the app exists. Another app's user cannot read its files.
- **Launcher**: npme starts every app process, build and archive extraction with `npme sandbox-exec` (the same binary) as the app's user. The launcher checks that it has no capabilities and that `no_new_privs` is set, then sets the resource limits, Landlock and the seccomp filter, and finally runs the program. npme never runs an uploaded file, a runtime binary or a build command as its own user. Environment values and the master key never appear in command lines.
- **Landlock filesystem rules** (what an app process may touch; everything else is denied):
  - read and run programs: the runtime folder of the app, the live version's app folder, `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/proc`, `/sys/fs/cgroup`, `/etc/ssl`, `/etc/ca-certificates`;
  - read: `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group`, `/etc/localtime`, `/etc/host.conf`, `/etc/gai.conf`, `/etc/mime.types`;
  - read and write: `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, and the app's own folders `data`, `home` and `tmp`;
  - a build writes the version's app folder, `home` and `tmp` (not `data`); an extraction writes only the new version's folder.
  - The container's `/tmp` is never allowed (it holds npme's sockets); `TMPDIR` points to the app's own `tmp`.
- **Landlock network rules**: an app may listen only on its own TCP port and connect only to TCP port 53 (DNS) and the ports in `connect_ports` (default 80 and 443; the admin port is refused). UDP is limited to DNS (port 53) on kernels with Landlock ABI 10.
- **Landlock scoping**: an app cannot send signals to processes outside its sandbox or connect to their abstract unix sockets.
- **Seccomp filter** (on top of Docker's own filter): `link`, `linkat` (no hard links), `ptrace`, `process_vm_readv`/`process_vm_writev`, `mount` and the new mount system calls, `umount2`, `pivot_root`, `chroot`, `swapon`/`swapoff`, `reboot`, `kexec_load`/`kexec_file_load`, loading kernel modules, `acct`, `quotactl`, `setns`, `unshare`, the kernel keyring (`keyctl`, `add_key`, `request_key`), `bpf`, `perf_event_open`, `userfaultfd`, `io_uring`, `open_by_handle_at`, `name_to_handle_at`, `syslog` and `vhangup` fail with `EPERM`. `clone` with namespace flags fails with `EPERM`, `clone3` with `ENOSYS` (programs then use `clone`). `socket` and `socketpair` allow only the families `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` with protocol `NETLINK_ROUTE` (programs read the network interfaces through it); every other family (packet, Bluetooth, VSOCK, ALG, other netlink protocols and so on) and MPTCP and SCTP sockets (Landlock does not cover them) fail with `EPERM`. A system call of another architecture (also x32 on amd64) ends the process.
- **Resource limits** per app (config `limits`): processes 256 (counted per app user), open files 4096 per process, largest file 1024 MiB, no core dumps. Builds have the same limits and run with nice 10.
- **Out of memory**: apps have `oom_score_adj` 800, builds and extractions 1000, npme and nginx 0, so the kernel ends apps first when the container runs out of memory.
- **nginx routes only to healthy apps**: a marker file per app (`<NPME_RUN_DIR>/apps/<app id>.up`) exists while the app is healthy. Without it, nginx answers 503 (no reload needed). For PHP apps only `.php` requests are gated; static files are still served.
- **nginx under its own user**: in apps mode nginx (master and workers) runs as uid and gid 199000 (no passwd entry, no capabilities). Its group may read the rendered config (`/data/nginx`), the certificate files (`/data/certs`, folders 0750, files 0640), the ACME webroot, the app version folders (group 199000, so nginx serves the static files of PHP apps; the code of Node.js apps is readable to it too) and the `data` folders of apps (pass through only); static sites are readable for everyone as before, may connect to npme's sockets (0660) and may check the marker files of blocks and healthy apps (folders 0710, files 0640: on site and PHP hosts `disable_symlinks` makes nginx open a marker instead of a stat). It cannot read the database, the master key, backups, sealed data or the files of the apps' `home` and `tmp`. npme keeps 199000 as a supplementary group to read the version folders (lockfile scans). A start in apps mode gives existing version folders the group 199000 (only the group changes). nginx binds 80 and 443 inside the container without a capability because Docker sets `net.ipv4.ip_unprivileged_port_start=0`; if a bind fails with "Permission denied", npme logs which ports or sysctl to use. Outside apps mode nginx runs as npme's user, as before.
- **No symlink tricks**: a PHP host serves files with `disable_symlinks if_not_owner from=/data/apps`. Below the apps folder, nginx follows a symbolic link only when the link and its target have the same owner. So an app cannot make nginx serve npme's database or keys through a link. Hard links: the seccomp filter denies `link` and `linkat` for every app process, so an app cannot hard-link npme's files or another app's files into its folder (also without Landlock).
- **PHP**: one php-fpm per app instance, running as the app's user, with `open_basedir` set to the version's app folder, `data` and `tmp`.
- npme itself is not dumpable in apps mode (no core dumps, other users cannot read its `/proc` entries).

### Protections and kernel versions

**Apps → Protections** (and `GET /api/v1/system/apps`) shows which protections the kernel and the container offer, checked once at start. Missing Landlock parts are skipped; apps still run with the rest.

| Kernel | Adds |
|---|---|
| Linux 5.13 (Landlock ABI 1) | Landlock filesystem rules. From 5.19 (ABI 2) they also cover the extraction of uploads; on 5.13 to 5.18 an extraction runs without them (the app user still separates it). |
| Linux 6.7 (ABI 4) | TCP port rules: listen only on the own port, connect only to `connect_ports`. |
| Linux 6.10 (ABI 5) | Device ioctl rules. |
| Linux 6.12 (ABI 6) | Scoping: no signals to and no abstract unix sockets of processes outside the sandbox. |
| Landlock ABI 10 | UDP port rules. |

The panel also shows the seccomp filter and its hard link block, `no_new_privs`, the resource limits, the [memory guard](#memory) (needs cgroup v2 and a container memory limit) and the AppArmor profile of the container.

### Known limits

- There is no hard per-app memory or CPU limit: Docker does not delegate cgroups to the container. npme restarts an app above its memory limit and the container guard stops the biggest app.
- Landlock restricts ports, not addresses: an app allowed to connect to port 443 reaches every host on 443, also in your LAN. An app can listen on all interfaces on its own port, which bypasses nginx on networks where the container has its own IP address (macvlan, Unraid `br0`).
- The processes of all apps are visible in `/proc` (command lines, not their memory or environment).
- On kernels below 6.7 an app can connect to any local port, also the admin port (a login is still needed), and listen on any free port, also one of the app port range: if it holds the new port of another app during a deploy, that app's health check passes against it and nginx switches that app's domain to it.
- Through an allowed connect port (80 or 443) an app reaches npme's own nginx as a client on 127.0.0.1, so hosts limited to the network `local` let it in.
- There is no per-app disk quota, only the largest file per app (`limits.file_size_mb`): an app can fill `/data`, and then certificate renewals and database writes fail.
- Without Landlock filesystem rules (for example on Unraid) an app can read every world-readable file in the container; npme's data and the folders of other apps stay closed by file permissions.
- Hard links are blocked for apps. Node.js and npm do not need them; pnpm falls back to copying.
- Apps can send UDP to any port until the kernel offers Landlock ABI 10, which limits app UDP to DNS (port 53). Kernel 7.0 (Docker Desktop, GitHub runners) has ABI 8. Seccomp cannot check the UDP destination without also blocking DNS.
- Without Landlock filesystem rules apps and builds can write to the container's `/tmp`. With `--tmpfs /tmp` that is RAM: an app can fill it, and npme's run folder (`/tmp/npme` by default) lives there too, until the container restarts.
- npme keeps the open app problems (crash, crash loop, memory) for its events in memory: after a restart of npme one message can come twice, or the message that a problem ended can be missing.
- `npme_app_guard_stops_total` counts every action of the memory guard: stopped apps and cancelled builds or extractions.
- When you promote a Laravel (PHP) preview before production has its kept `storage` folder (no production version with `storage` yet), the promoted version keeps its own `storage` folder, which is not kept across deploys. Deploy to production once first.
- The PHP versions follow the builds of static-php-cli, which can be some patch releases behind php.net.
- Git over SSH in a build command (for example a `git+ssh://` dependency) needs a key and a `known_hosts` file that you provide yourself; https with a token is simpler (see [Dependencies fetched with Git](#dependencies-fetched-with-git)).
- An app that writes its secrets to stdout or stderr puts them into its log, which every token with `apps:read` on the app can read.
- Memory is the sum of `VmRSS` of the app's processes: memory that processes share (for example after a fork) is counted more than once. Exact numbers (PSS) would need ptrace.
- The memory of an app includes its running builds and extractions. When the guard picks such an app, it cancels the build or extraction first.
- A restart at the hard memory limit has no backoff: an app that is over its limit right after the start is restarted every `memory_limit_seconds`.
- The memory guard needs cgroup v2 with a private cgroup namespace (the Docker default on cgroup v2 hosts) and a memory limit on the container.

### Runtimes

Runtimes are not part of the image. Open **Apps → Runtimes** and install the versions you need; they are downloaded into `/data/runtimes/<node|php>/<version>`, and several versions can stay side by side. An install runs in the background (one install or delete at a time, 409 `runtime_busy`); a file may be at most 256 MiB and the download may take 10 minutes. Only `https` redirects are followed (at most 3), `HTTPS_PROXY` is used, and a failed download leaves nothing behind. npme never runs a runtime binary itself.

- **Node.js**: the versions come from `https://nodejs.org/dist/index.json` (releases 20 and newer that have a Linux build for the container's architecture; the list is cached for 24 hours). npme downloads the official `node-v<version>-linux-<x64|arm64>.tar.gz` and checks it against the line in `SHASUMS256.txt` of the same release. That file must carry a valid signature (`SHASUMS256.txt.sig`) of a Node.js release key; the keys are built into npme (all keys of `github.com/nodejs/release-keys`, renewed with npme releases). A release signed by a key that npme does not know yet fails with "Update npme to get new release keys". A key that expired later still verifies the releases it signed.
- **PHP**: static builds of the [static-php-cli](https://github.com/crazywhalecc/static-php-cli) project from `dl.static-php.dev` (the cli and fpm archives, they need no system libraries). The site publishes no checksums, so npme pins the SHA-256 of every file in its own catalog (`internal/runtimes/php_catalog.json`, renewed with `make phpcatalog` and reviewed before a release). The catalog has PHP 8.3.32, 8.4.23 and 8.5.8, and Composer 2.11.4 from getcomposer.org (also pinned). A newer PHP version needs a newer npme, and npme can only offer the versions static-php-cli has built (php.net may already have newer patch releases). A PHP runtime has `php`, `php-fpm` and `composer` in `bin`. Extensions: bcmath, bz2, calendar, ctype, curl, dom, exif, fileinfo, filter, ftp, gd, gmp, iconv, xml, mbstring, mbregex, mysqlnd, openssl, pcntl, pdo, pdo_mysql, pdo_sqlite, pdo_pgsql, pgsql, phar, posix, redis, session, simplexml, soap, sockets, sqlite3, tokenizer, xmlwriter, xmlreader, zlib, zip.
- A runtime that an app uses cannot be deleted (409 `in_use`, the answer names the apps). A data volume moved to a machine with another architecture shows its runtimes as `wrong_arch`: install them again.
- REST: `GET /api/v1/runtimes` (installed and available versions, `?refresh=true` loads the Node.js list again), `POST /api/v1/runtimes` with `{"kind":"node","version":"24.11.0"}` (202), `DELETE /api/v1/runtimes/{kind}/{version}`.

### Create an app

Create an app on **Apps → New app** with a name (lowercase letters, digits and `-`, at most 63 characters; the CLI and deploys accept it instead of the ID) and an installed runtime, or with the API:

```sh
curl -sk -X POST https://<host>:8081/api/v1/apps -H 'Authorization: Bearer npme_...' -H 'Content-Type: application/json' \
  -d '{"name":"shop","runtime":{"kind":"node","version":"24.11.0"},"config":{"start_command":"node server.js","build_command":"npm ci && npm run build","health_path":"/healthz"}}'
```

A Node.js app must listen on the port in the environment variable `PORT` (npme also sets `HOST` and `HOSTNAME` to `127.0.0.1`). The app starts with its first live version. Then create a host of kind `app` (in the UI: **Create host for this app** on the app page, or **Hosts → Add host → App**):

```sh
curl -sk -X POST https://<host>:8081/api/v1/hosts -H 'Authorization: Bearer npme_...' -H 'Content-Type: application/json' \
  -d '{"name":"Shop","kind":"app","domains":["shop.example.com"],"app":{"app_id":"<app id>","websockets":true},"certificate_id":"<certificate id>","network":{"mode":"everyone"}}'
```

One app can be served by several hosts. An app that a host still uses cannot be deleted (409 `in_use`). An app host gets no default uptime check (the supervisor checks the app itself); add an HTTP monitor with the public URL if you want one. Network policy, access lists, HSTS, force-HTTPS, the scanner blocker, the deploy endpoint and a custom snippet work as for other hosts. Node.js hosts forward WebSockets when `websockets` is on (default).

App settings (`config`; omitted fields get their defaults, `PUT /api/v1/apps/{app}` replaces all of them):

| Field | Default | Meaning |
|---|---|---|
| `start_command` | `npm start` | Node.js: shell command that starts the app in its folder. PHP apps run php-fpm instead. |
| `build_command` | none | Shell command that runs after every upload, for example `npm ci && npm run build` or `composer install --no-dev`. |
| `health_path` | `/` | Node.js: path of the health check. Any status below 500 counts as healthy. |
| `restart_policy` | `always` | `always`, or `on-failure`: an exit with code 0 stops the app (desired state `stopped`). |
| `start_timeout_seconds` | 60 | Time to get healthy after a start, 5 to 600. |
| `stop_timeout_seconds` | 10 | Time between `SIGTERM` and `SIGKILL`, 1 to 60. |
| `connect_ports` | `[80, 443]` | TCP ports the app may connect to (DNS on 53 always works), at most 32; `[]` = none. Never the admin port. |
| `limits.processes` | 256 | Processes and threads of the app user, 16 to 4096. |
| `limits.open_files` | 4096 | Open files per process, 256 to 65536. |
| `limits.file_size_mb` | 1024 | Largest file the app may write, 1 to 102400 MiB. |
| `memory_warn_mb` | 0 (off) | Notify above this memory use, 1 to 65536 MiB. |
| `memory_limit_mb` | 0 (off) | Restart the app when it stays above this memory use, 32 to 65536 MiB. Node.js gets `--max-old-space-size` of 75 % (unless `NODE_OPTIONS` already sets it). |
| `memory_limit_seconds` | 30 | How long the app may stay above `memory_limit_mb`, 5 to 600. |
| `keep_versions` | 5 | Versions kept, 1 to 20. |
| `max_body_mb` | 1 | Node.js: largest request body that nginx passes to the app, 1 to 10240 MiB (`client_max_body_size`). PHP apps use `php.upload_max_mb`. |
| `preview_memory_mb` | 0 | Memory limit of every preview instance (git branch previews, see [Deploying from Git](#deploying-from-git)), 32 to 65536 MiB; 0 = `memory_limit_mb` of the app. A preview above it is restarted after `memory_limit_seconds` (no event). |
| `preview_connect_ports` | none | TCP ports previews and preview builds may connect to, like `connect_ports` (at most 32, never the admin port); empty = the app's `connect_ports`. |
| `php.document_root` | `public` | Folder that nginx serves, relative to the app folder (`""` = the whole app folder). |
| `php.max_children` | 5 | php-fpm workers, 1 to 50 (started on demand). |
| `php.memory_limit_mb` | 256 | PHP `memory_limit`, 16 to 4096 MiB. |
| `php.upload_max_mb` | 32 | Largest request body and upload, 1 to 1024 MiB (also nginx `client_max_body_size`). |
| `php.max_execution_seconds` | 60 | PHP `max_execution_time`, 1 to 3600. |

**Laravel**: upload the project as a PHP app, with `vendor`, or let the build command run `composer install --no-dev --optimize-autoloader && php artisan storage:link`. `php.document_root` stays `public`. Set the values of `.env` as environment variables of the app. npme keeps the `storage` folder across deploys in `/data/apps/<app id>/data/storage`: the first version with `artisan` and `storage` at the top moves its folder there, later versions use it (their own `storage` folder is dropped, never copied over it).

Health check, timeouts and restart policy apply at once. A changed start command, `connect_ports` or limit applies with the next restart; the answer then has `restart_required: true` (**Restart** applies it without downtime). The runtime changes only while the app is stopped (409 `app_busy` while an instance runs or starts).

### Environment and secrets

**Environment** tab or `PUT /api/v1/apps/{app}/env` with `{"vars":[{"name":"DATABASE_URL","value":"...","secret":true}]}`. The request replaces all variables. At most 100 variables, a value up to 32 KiB, all together 256 KiB. Names: letters, digits and `_`, not starting with a digit. `PORT`, `HOST`, `HOSTNAME`, `HOME`, `TMPDIR`, `PATH` and names starting with `NPME_` are set by npme (422). For PHP apps a value must not contain `"`, a line break, `${`, `\\` or `\$`, and must not end with `\` (the values go into the php-fpm config).

- The whole list is stored encrypted. The API returns names and the values of variables that are not secret; secret values are never returned. To keep a stored secret, send it without `value`.
- The audit log lists only names.
- npme builds the environment of the app from scratch: `PATH` (the runtime's `bin` first), `HOME`, `TMPDIR`, `PORT` (the port to listen on), `HOST=127.0.0.1`, `HOSTNAME=127.0.0.1` (Next.js standalone listens on `HOSTNAME`), `LANG=C.UTF-8`, `TZ` of the container and, for Node.js, `NODE_ENV=production` (you can set `LANG`, `TZ` and `NODE_ENV` yourself). Then come your variables.
- The app gets a changed environment with its next restart (`restart_required`).
- Builds get your variables too, with `CI=true`.

### Versions and builds

Every upload is a new **version** with a number, an optional label, the source (`upload`, `upload_url`, `push` or `git`, see [Deploying from Git](#deploying-from-git)) and a status: `extracting`, then `building` (only with a build command), then `ready` or `failed` (with the stage `extract` or `build` and the error). Only a `ready` version can go live.

- An upload is a `.zip`, `.tar.gz` (`.tgz`) or `.tar` of the app folder, at most 256 MiB (413 `body_too_large`), 2 GiB unpacked and 200 000 files. Leave `node_modules` and build output out: the build command creates them. A Node.js app needs `package.json` at the top or in the only top-level folder. A PHP archive that has only one top-level folder is unpacked from inside that folder, unless the folder is the document root (an archive with only `public/` keeps it). Symbolic links must point inside the archive; executable bits are kept. Hard links, devices, absolute paths and `..` reject the archive (422 `app_archive_invalid`). `dry_run=true` checks an archive without storing it.
- The archive is unpacked by the app's user inside the sandbox, into `/data/apps/<app id>/versions/<version id>/app`.
- Builds run one at a time in the whole instance, in the order they come (at most 20 waiting or running, else 503 `build_busy` with `Retry-After: 60`). A build runs `/bin/sh -c <build_command>` in the version's app folder, in the sandbox, with nice 10 and the app's `connect_ports` (npm and Composer need 443). It fails after `build_timeout_minutes` (Settings → Apps, default 30, 1 to 240). Its output is the build log (at most 5 MiB), shown on the **Versions** tab and in `GET /api/v1/apps/{app}/versions/{version}/build-log`. **Build again** (`POST .../versions/{version}/build`) runs it again for a version that is not live.
- One operation per app runs at a time: upload, build, activation, restart or delete (409 `app_busy`).
- While npme stops, apps operations answer 503 `shutting_down` with `Retry-After: 5`.
- npme keeps `keep_versions` versions. The live version, the previous one and a version that is being extracted or built are never deleted. Deleting a version yourself needs `apps:delete` (not for the live version: 409 `version_active`).

### Deploy an app

All deploys end in the same version list, and every upload is in the audit log.

- **Web UI**: the app's **Versions** tab. Drop the app folder (packed in your browser) or an archive. "Make live when ready" is on by default.
- **REST**: `POST /api/v1/apps/{app}/versions` with the archive as body (`activate` default `true`, `label`, `dry_run`, `source` `upload|push` as for sites, `wait`):

  ```sh
  tar -czf /tmp/app.tar.gz --exclude=node_modules --exclude=.git .
  curl --fail-with-body -X POST "https://<host>:8081/api/v1/apps/shop/versions?label=v1.4.0" \
    -H 'Authorization: Bearer npme_...' -H 'Content-Type: application/octet-stream' --data-binary @/tmp/app.tar.gz
  ```

  The answer comes after the upload (201, status `building` or `ready`, and `deploy` with the deploy of the new version, null in a dry run); the build and the switch continue in the background. `deploy` in `GET /api/v1/apps/{app}` shows the progress: `stage` is `queued`, `building`, `starting`, `health`, `switching`, `done` or `failed`. With `wait=true` the answer comes like on the deploy endpoint: 201 when the deploy is done, 422 problem+json `app_deploy_failed` (with `version` and `deploy`) when it failed, 202 after 540 seconds while it still runs.
- **`npme deploy --app`**: uploads a folder or archive, waits for the build and the switch and prints `Deployed version 7 ("v1.4.0") of app shop: built in 42s, live on port 20003.` A failed build prints the last lines of the build log and exits with an error. When the app was stopped while the new version started, it prints `active, but stopped` instead of the port. When a newer deploy replaced the version before the CLI saw the end, it reports the real result of that version's deploy (`deploy` in `GET /api/v1/apps/{app}/versions`).

  ```
  npme deploy --app <name|id> [--label <text>] [--no-activate] [--dry-run] [--no-wait] [--timeout 15m] <folder|archive>
  ```

  `--url`, `--deploy-url`, `--token-file`, `--fingerprint`, `--insecure` and `--allow-http` work as for sites (see [`npme deploy`](#npme-deploy)). With `--url` the CLI asks every 2 seconds for the state (the token needs `apps:read` on the app too); with `--deploy-url` the server waits for it. `--no-wait` returns after the upload, `--timeout` (default 15 minutes) ends the wait (the deploy goes on). `--list`, `--rollback` and `--activate-version` are for sites only: for apps use the UI, REST or MCP.
- **MCP upload URL**: `create_app_upload_url` returns a one-time URL and a `curl` command, like [`create_site_upload_url`](#mcp-upload-url) (redeemed at `POST /api/v1/app-uploads?token=...`). A site URL does not work for an app and the other way round (410 `upload_url_invalid`).
- **GitHub Actions**: switch on the [deploy endpoint](#github-actions-push) of a host (proxy, static site, app or 404 host, with a certificate) and send `POST https://<domain>/api/deploy?app=<app ID or name>&label=<text>&activate=true&wait=true` with a token that has `apps:deploy` on the app. A valid token for another app answers 404 `app_not_found`. With `wait=true` the answer comes when the deploy is done (201) or failed (422 problem+json `app_deploy_failed`; the body still has `version` and `deploy`), or after 540 seconds while it still runs (202, check `deploy.stage`). Behind Cloudflare's proxy a request ends after 100 seconds with 524: use `npme deploy --app --url` (polls) or drop `wait=true` and poll `GET /api/v1/apps/<app>`.

  The app's **Versions** tab has the card **Deploy with GitHub Actions** (`GET /api/v1/apps/{app}/workflow?host_id=<host>&branch=main&app_dir=.`, MCP `get_app_workflow`): choose the host with the deploy endpoint, the branch and the folder in the repository, and you get `.github/workflows/npme-deploy-<app>.yml`. It checks out the code, packs the folder without `.git` and `node_modules`, uploads it with `wait=true` and fails when the deploy fails; npme installs the dependencies and builds in the sandbox, so the workflow sets up no Node.js. **Create deploy token** creates a token with the preset "Deploy one app" (expires after 365 days); add it as the repository secret `NPME_DEPLOY_TOKEN`. A hand-written step looks like this:

  ```yaml
  - name: Deploy to npme
    env:
      NPME_DEPLOY_TOKEN: ${{ secrets.NPME_DEPLOY_TOKEN }}
    run: |
      tar -czf "$RUNNER_TEMP/app.tar.gz" --exclude=node_modules --exclude=.git .
      curl --fail-with-body -sS -o "$RUNNER_TEMP/deploy.json" -X POST \
        "https://shop.example.com/api/deploy?app=shop&label=${GITHUB_SHA}&wait=true" \
        -H "Authorization: Bearer ${NPME_DEPLOY_TOKEN}" \
        -H 'Content-Type: application/octet-stream' \
        --data-binary @"$RUNNER_TEMP/app.tar.gz"
      cat "$RUNNER_TEMP/deploy.json"
      jq -e '.deploy.stage == "done"' "$RUNNER_TEMP/deploy.json" > /dev/null
  ```

**Deploy tokens**: on the **Tokens** page choose the preset **Deploy one app**, then the app. The token gets `apps:deploy`, `apps:read` and `analytics:read` on that app only. Use it for GitHub, `npme deploy --app` and CI. Give it an expiry date.

### Zero-downtime deploys and rollback

When a `ready` version is activated while the app runs, npme starts a second instance of the app on a new port, waits until it is healthy, switches nginx to it (one reload), waits 10 seconds for open requests and then stops the old instance. If the new instance does not start or get healthy, npme stops it, the old version stays live, the version stays `ready`, and the event `app.deploy_failed` is sent (stage `start` or `health`). An app that is stopped only gets the new active version; it does not start.

**Roll back** (`POST /api/v1/apps/{app}/rollback`) makes the previous version live the same way (409 `no_previous_version` without one). **Activate** (`POST /api/v1/apps/{app}/versions/{version}/activate`) makes any `ready` version live (409 `version_not_ready` otherwise). **Restart** uses the same steps with the live version, so a changed environment or start command applies without downtime. All of them answer 202 at once; `deploy` in the app shows the progress.

### Supervisor

npme supervises every app:

- **Start**: after npme starts and nginx runs, every app whose desired state is `running` and that has a live version starts again, on its stored port when that port is free. **Start** and **Stop** set the desired state.
- **Health**: Node.js apps get `GET http://127.0.0.1:<port><health_path>` with `User-Agent: npme-health`; any status below 500 counts as healthy. PHP apps get a FastCGI ping that php-fpm answers with `pong`. During a start npme checks every second until the app is healthy or `start_timeout_seconds` passed; then every 10 seconds (5 seconds timeout). 3 failed checks in a row → `unhealthy` (nginx answers 503); 1 good check → `running`. An app that stays unhealthy for 5 minutes is restarted.
- **Restarts**: with `always`, every exit is restarted; with `on-failure`, an exit with code 0 stops the app. A crash (an unexpected exit, a start timeout or a restart because of health) restarts the app after a delay that starts at 1 second and doubles up to 5 minutes; 10 minutes healthy reset it. 5 crashes within 10 minutes → state `crashed`, no more restarts until you start, restart or deploy the app, and the event `app.crash_loop`.
- **Stop**: `SIGTERM` to the instance's process group, after `stop_timeout_seconds` `SIGKILL` to the group and every process that came from it. When a whole app stops, npme also ends every other process of the app's user (also programs that detached themselves).
- States: `stopped`, `starting`, `running`, `unhealthy`, `backoff`, `crashed`, `stopping`.

### Logs

The **Logs** tab shows stdout and stderr of the app's instances and npme's own notes about the app, live. npme keeps the last 2000 lines in memory and writes everything to `/data/apps/<app id>/logs/app.log` (rotated at 10 MiB, 3 files). A line is cut at 16 KiB; more than 2000 lines per second of one app are dropped and counted. REST: `GET /api/v1/apps/{app}/logs` (`lines` up to 2000, `stream`, `since`) and the live stream `GET /api/v1/apps/{app}/logs/stream` (server-sent events; at most 8 streams, 3 per user or root token: tokens created by a token share the 3 streams of the token at the top of their chain).

### Memory

npme measures every app every 5 seconds from `/proc`: the memory (`VmRSS`), CPU and number of all processes of the app's user. The **Resources** tab shows the last hour, 24 hours or 7 days (one stored point per minute, kept 7 days), together with the memory of the container (cgroup v2 `memory.current` without reclaimable file cache, and `memory.max`).

- `memory_warn_mb`: above it, npme sends `app.memory_limit` (level `warn`); the event stops when the app is 10 % below the value.
- `memory_limit_mb`: when the app stays above it for `memory_limit_seconds`, npme stops it and starts it again (level `limit`, restart reason `memory`). Node.js gets `--max-old-space-size` of 75 % of the value.
- **Previews**: every preview of the app (its own user) is measured on its own too and listed on the **Resources** tab (`previews` in `GET /api/v1/apps/{app}/resources`); the app's memory includes its previews. `preview_memory_mb` (0 = `memory_limit_mb`) restarts a preview that stays above it for `memory_limit_seconds` (no event, a line in the app log; not while a preview build runs).
- **Container memory guard** (Settings → Apps; on by default at 90 %, 50 to 99): when the container's memory reaches this share of its memory limit, npme stops the app that uses the most memory (level `container`, stop reason `memory_guard`), at most once per 30 seconds. The app stays stopped until you start, restart or deploy it. If that app has a build, preview build or extraction running, the guard cancels that first; then it stops the app's previews before the app itself. The guard needs a memory limit on the container (`--memory`, `mem_limit`) and cgroup v2; without them it does nothing, and the Protections tab says so.

### Files, users and ports

- `/data/apps/<app id>/versions/<version id>/app`: the unpacked versions. `/data/apps/<app id>/data`: the app's own data, kept across versions (PHP sessions in `data/sessions`). `home`: `HOME` with the npm and Composer cache. `tmp`: emptied when the app starts and no other instance or build of it runs. `logs`: the app log and the build logs. `/data/apps/.tmp`: unfinished uploads. `/data/runtimes`: the runtimes.
- On the Docker host, files of apps belong to uid 200001 and higher, shown as numbers (no user has these names). Do not run a permission fixer (for example Unraid's **New Permissions** tool) or `chown -R` on the `apps` folder of the app data (`/mnt/user/appdata/nginx-proxy-manager-extended/apps` on Unraid): the apps would then fail.
- App instances listen on `127.0.0.1`, ports 20000 to 20999. npme skips ports of stream hosts and ports in use.
- Back up `/data` as a whole.

### Scopes and events

- `apps:read`: apps, versions, logs, build logs, resources, environment (names and values that are not secret), runtimes, protections and settings.
- `apps:write`: create apps (needs all apps), change settings and the environment, start, stop and restart, install runtimes (all apps).
- `apps:deploy`: upload, build, activate and roll back versions, create one-time upload URLs.
- `apps:delete` (sensitive): delete apps, versions and runtimes (runtimes: all apps).
- `analytics:read` on an app reads the analytics of the hosts that serve it. Changing the apps settings needs `settings:write`.
- The scopes can be limited to single apps (**Only some apps**), except for creating apps, the runtimes, the protections and the apps settings, which need the scope on all apps. `apps:read`, `apps:write` and `apps:deploy` are normal scopes and part of the **AI agent** preset: such a token can run code inside the sandbox. That is what apps are for, and every change is in the audit log.

Events: `app.crashed`, `app.crash_loop`, `app.memory_limit`, `app.deployed` and `app.deploy_failed` (see [Notifications](#rules)). Metrics: see [Metrics](#metrics).

## Deploying from Git

npme can deploy a static site or an app straight from a Git repository: connect the repository once, and every new commit on the production branch is fetched, built in the sandbox and deployed like an upload. Open the site or app, tab **Git**, and follow **Connect a repository** (repository, access, test, build, triggers, previews). **Builds** in the menu lists all builds with their live logs.

- npme reads repositories with its own Git client (go-git). The image has a `git` program only for build commands (see [Dependencies fetched with Git](#dependencies-fetched-with-git)); npme never checks out a work tree and never runs anything from the repository as its own user. It fetches only the newest commit of the branch (a shallow fetch) into `/data/builds/.tmp` and unpacks the files with the same checks as an upload.
- A repository that needs no install and no build step (for example an `index.html` at the top and no `package.json`) is deployed as it is. This works without apps mode.
- Everything else (installing packages, running a build) runs repository code and needs the app sandbox, so it needs [apps mode](#turn-apps-on). Without it, such a build fails with 409 `apps_disabled`.
- Sites get every commit of the production branch as a new version (source `git`, with a label such as `main@1a2b3c4: Fix the menu`); apps get a new version that goes live with a zero-downtime switch.

### Access: public, deploy key or token

- **Public repository**: the URL is enough (`https://github.com/octo-org/octo-site`).
- **Deploy key** (SSH URLs such as `git@github.com:octo-org/octo-site.git` or `ssh://git@git.example.com:2222/octo-org/octo-site.git`): npme creates an Ed25519 key for the source and shows its public key. Add it to the repository as a read-only deploy key: GitHub **Settings → Deploy keys → Add deploy key** (leave "Allow write access" off), GitLab **Settings → Repository → Deploy keys**, Gitea and Forgejo **Settings → Deploy Keys**. **Rotate key** creates a new key; replace the old one in the repository.
- **Access token** (https URLs): GitHub: a fine-grained personal access token for only this repository with **Contents: Read-only** (user name `x-access-token`). GitLab: a project access token or a deploy token with `read_repository` (a deploy token needs its user name). Gitea and Forgejo: a token with `read:repository` (your user name). Bitbucket Cloud: a repository access token with **Repositories: Read** (user name `x-token-auth`).
- Keys and tokens are stored encrypted and never shown again (only the public key). A URL must not contain a user name or password.

### SSH host keys

The host keys of `github.com`, `gitlab.com`, `bitbucket.org` and `codeberg.org` are built into npme. For another SSH server, the test step shows the server's key fingerprint: compare it with the output of `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server (or the fingerprint your provider publishes) and click **Trust this key**. Only a logged-in user can trust a key, not an API token (on a fleet controller also for a source of another instance, through the controller). When the server later presents another key, fetching stops with 409 `host_key_mismatch` until you trust the new key; the built-in keys cannot be changed.

### Polling and webhooks

- **Polling** (default): npme asks the server every 120 seconds for the newest commit of each branch (like `git ls-remote`) and builds a new one. Set 30 to 86400 seconds, or 0 for no polling. Polling needs no public address, so it also works for a server in your LAN.
- **Webhook** ("Build on push"): the build starts at once when you push. The webhook URL is `https://<domain>/api/hooks/git/<id>` on every host that has the **Deploy endpoint** switch on (a proxy, static site, app or 404 host with a certificate). npme shows the URL and the secret once after saving; **Rotate webhook secret** makes a new one. Add it at your provider:
  - GitHub: repository **Settings → Webhooks → Add webhook**, Payload URL, content type `application/json`, the secret, "Just the push event".
  - GitLab: project **Settings → Webhooks → Add new webhook**, URL, the secret as **Secret token**, trigger "Push events". GitLab sends the token as it is (header `X-Gitlab-Token`), so keep the URL on HTTPS.
  - GitLab with a signing token (the body is signed, safer than the plain token): leave **Secret token** empty, click **Generate signing token**, copy the `whsec_…` token and paste it on the Git tab under **Use a secret from your git provider** (REST: `webhook_secret` of `update-git-source`). npme checks the signature and that the delivery is at most 5 minutes old.
  - Gitea and Forgejo: **Settings → Webhooks → Add Webhook**, target URL, method POST, content type `application/json`, the secret, trigger "Push events".
  - Bitbucket Cloud: repository **Repository settings → Webhooks → Add webhook**, URL, the secret as **Secret**, trigger **Repository push**.
- npme checks `X-Hub-Signature-256` (GitHub), `X-Hub-Signature` with `sha256=` (Bitbucket Cloud), `X-Gitea-Signature` and `X-Forgejo-Signature` (HMAC-SHA256), `webhook-signature` (Standard Webhooks, GitLab signing tokens; `webhook-timestamp` within 5 minutes) or `X-Gitlab-Token`, the first one present (an `X-Hub-Signature` with `sha1=` is ignored, so older Gitea and Gogs senders that add it are checked by `X-Gitea-Signature`); a wrong or missing signature answers 401 `webhook_signature_invalid`. `webhook_secret` sets your own secret (16 to 200 characters; a `whsec_` secret is base64 after the prefix) instead of the one npme generates. A webhook is only a trigger: npme never builds the commit named in the payload, it fetches the branch head itself. At most 30 deliveries per source and minute are accepted (429 `rate_limited`), a body may have 5 MiB.
- **Build now** on the Git tab (`POST /api/v1/git-sources/{id}/builds`) builds the current head at once.

### Submodules and Git LFS

- **Submodules** (on by default, "Fetch submodules" on the Git tab, `submodules` in the API): every submodule that `.gitmodules` lists is fetched at the commit the repository points to and placed into its folder, also submodules of submodules up to 3 levels, at most 50 in total. A relative URL (`../lib.git`) is resolved against the repository URL like git does; other URLs must be `https://`, `ssh://` or `user@host:path`. The source's token or deploy key is used only for a submodule on the same host and owner (the first part of the path, for example `octo-org`); other submodules are fetched without credentials, so they must be public (or use a relative URL). SSH submodules follow the same host key rules as the source. npme asks the server for the exact commit; a server that does not allow that gets one more try with its default branch, which must have that commit as its newest one, else the build fails and names the submodule. Gitlinks that `.gitmodules` does not list are skipped (the log says so). Submodules count against `repo_max_mb` and the file limits of the commit. Off: submodules are left out, as before.
- **Git LFS** (on by default, "Fetch Git LFS files", `lfs`): when a `.gitattributes` file marks files with `filter=lfs`, npme replaces each pointer file by its file from the LFS server (batch API, https only; SSH sources get the address with `git-lfs-authenticate` over SSH). Every file is checked against its SHA-256 and size and counts against `repo_max_mb` and the file limits. A file the server does not have fails the build with its path. Off: the pointer files are deployed. Detection (the build step of the wizard) never downloads LFS files.

### What npme detects

npme looks at the commit and makes a build plan; the build step of the wizard shows it before the first build.

| Repository | Framework | Result |
|---|---|---|
| `composer.json` and `artisan` | `laravel` | PHP app (see below) |
| `composer.json` | `php` | PHP app |
| `next` with `output: 'export'` | `next-static` | static site from `out` |
| `next` with `output: 'standalone'` | `next-standalone` | Node.js app (`node server.js` in `.next/standalone`) |
| `next` | `next-server` | Node.js app (`next start`) |
| `astro` (with `@astrojs/node` and `output: 'server'`) | `astro-static` (`astro-node`) | static site from `dist` (Node.js app) |
| `@sveltejs/kit` with `adapter-node`, else | `sveltekit-node`, `sveltekit-static` | Node.js app, static site from `build` |
| `nuxt` (with `nuxt generate` in the build script) | `nuxt-server` (`nuxt-static`) | Node.js app (static site from `.output/public`) |
| `@docusaurus/core`, `vitepress`, `gatsby`, `react-scripts` | `docusaurus`, `vitepress`, `gatsby`, `cra` | static site from `build`, `docs/.vitepress/dist`, `public`, `build` |
| `vite` | `vite` | static site from `dist` (or `outDir` of the Vite config) |
| another `package.json` | `node` (apps with a `start` script) or `static` | Node.js app, or a static site from `dist` |
| only `index.html` | `static` | static site, deployed without a build |

A project that needs a server cannot be a static site: connect it to an app instead.

- **Package manager**: the `packageManager` field of `package.json` (`npm`, `pnpm`, `yarn`, `bun`; Yarn 2 and newer is Yarn Berry), else the first lockfile from the project folder up (`pnpm-lock.yaml`, `bun.lock`/`bun.lockb`, `yarn.lock`, `package-lock.json`/`npm-shrinkwrap.json`), else npm. With a lockfile the install is frozen (`npm ci`, `pnpm install --frozen-lockfile`, `yarn install --frozen-lockfile` or `--immutable`, `bun install --frozen-lockfile`). The build runs the `build` script.
- **pnpm, Yarn and Bun** are not part of Node.js. npme does not use corepack: it installs the wanted version with npm into the build cache (`$HOME/.npme/pm`) once and reuses it. The version comes from `packageManager` or a default (pnpm 10, or 8 and 7 for older lockfiles; Yarn 1.22.22; Yarn Berry 4; Bun 1). A hash in `packageManager` is ignored (npm checks the registry's integrity).
- **Node.js version**: `.nvmrc` or `.node-version` (in the project folder or above), else `engines.node` in `package.json`, else the newest LTS. The version may be exact (`22.11.0`), partial (`22`, `22.11`, `22.x`), a range (`^22.11`, `~22.11`, `>=20`, `>=20 <24`, `20 - 22`, alternatives with `||`), `lts/*`, `lts/<codename>` or `node`/`latest`/`current`. npme takes the newest installed runtime that matches; when none matches and "Install the Node.js version the repository asks for" is on (default), it installs the newest matching release first. Node.js apps build with the app's runtime.
- **Composer and Laravel**: a PHP project builds with the Composer of the app's PHP runtime: `composer install --no-dev --optimize-autoloader`. A Laravel project (with `artisan`) needs no settings: npme also installs and runs the Node.js build (Vite) when `package.json` has a `build` script, then runs `php artisan storage:link`. `storage` is kept across deploys (like uploads, see [Apps](#apps-nodejs-and-php)), so the link points to the kept folder.
- **Overrides**: the build step of the wizard and **Edit** on the Git tab can set the project folder, framework, package manager and its version, Node.js version, install command (empty = no install), build command, output folder and, for apps, the start command ("Use the start command for the app" writes it into the app). Every field left empty is detected again for every commit.
- **Monorepos**: set the project folder (`root_dir`, for example `apps/web`). Lockfile, `.nvmrc` and `packageManager` are searched from there up to the repository root, and the install runs in the folder of the lockfile.

### Builds

- **Sandbox**: builds run through the same launcher as apps (see [Security model](#security-model)): own user, seccomp filter, resource limits, Landlock where the kernel has it. A site build runs as the source's own build user, uid 210001 to 214999 (one per source; shown as numbers on the host). An app build runs as the app's user. The workspace is `/data/builds/<source id>` with `src` (the files), `home` (`HOME` with the package caches, kept) and `tmp`.
- **Preview builds never share anything with production builds**: the preview builds of a site run as a second build user of the source (its production uid plus 5000) in `/data/builds/<source id>/preview`; the build of an app preview runs as that preview's own user in the preview's folder (`/data/apps/<app id>/previews/<slug>/build`, removed with the preview). A branch can therefore not change the package cache or files that a production build uses.
- **Unraid**: builds work without Landlock: the build user, the seccomp filter (also no hard links) and the limits keep a build away from npme's data and other sources. pnpm and Bun copy files instead of hard-linking them, because hard links are blocked.
- **One build at a time** in the whole instance, shared with app upload builds. Production builds run before preview builds; at most 50 git builds wait (503 `build_busy`). Builds run with nice 10 and are the first processes the kernel ends when memory runs out. The [memory guard](#memory) cancels a running site build before it stops an app.
- **Network**: site builds may connect to ports 80, 443 and 53 (registries and DNS), app builds to the app's `connect_ports`; all builds may also connect to port 22 (git over SSH).
- **Environment**: `CI=true`, `NPME_BUILD=1`, `NPME_GIT_SHA`, `NPME_GIT_BRANCH`, `NPME_PREVIEW` (`1` in preview builds), `HOME`, `TMPDIR` and `PATH` with the runtime. Sites get their own build variables on the Git tab (**Build environment**, secret values are write-only); apps build with the app's environment.
- **Limits** (Settings → Git builds): `timeout_minutes` 30 (1 to 180), `workspace_max_mb` 4096 (512 to 65536), `cache_max_mb` 2048 (0 to 65536; `home` is emptied after a build above it, or when a folder in it cannot be measured; **Clear cache** on the Git tab empties it at once; a running build is stopped when its files, `tmp` and `home` together use more than `workspace_max_mb` + `cache_max_mb`), `repo_max_mb` 1024 (64 to 16384; the fetched commit). A single file in the repository may have at most 256 MiB, a commit at most 200 000 files, 200 000 folders, 2 GiB and 64 folder levels. A repository may list at most 50 000 branches (32 MiB). With less than 1 GiB free on the data volume a build fails at `fetch`.
- After every build npme stops leftover processes of a site build or a preview build and empties `src` and `tmp`. The last 100 builds of each source are kept.
- **Restarts**: a build that npme's restart interrupted is built again once. When the same commit is interrupted a second time (it may crash npme), it stays failed with `site.deploy_failed` or `app.deploy_failed` until a new commit arrives or you start a build by hand.

### Dependencies fetched with Git

Build commands can use `git` (and `ssh`) from the image, so `git+https://…` and `git+ssh://…` dependencies in `package.json` and Composer `vcs` repositories work. Git runs as the build user with `HOME` = the build's home folder, `GIT_TERMINAL_PROMPT=0` (it never waits for a password) and `GIT_CONFIG_NOSYSTEM=1`.

A **private** dependency repository needs a token in the build environment (sites: **Build environment** on the Git tab; apps build with the app's environment, so the app sees the variables too). Git reads extra settings from `GIT_CONFIG_*` variables, so no command has to change. For GitHub (a fine-grained token with **Contents: Read-only** on the dependency repositories):

| Name | Value | Secret |
|---|---|---|
| `GIT_CONFIG_COUNT` | `2` | no |
| `GIT_CONFIG_KEY_0` | `url.https://x-access-token:<token>@github.com/.insteadOf` | yes |
| `GIT_CONFIG_VALUE_0` | `https://github.com/` | no |
| `GIT_CONFIG_KEY_1` | `url.https://x-access-token:<token>@github.com/.insteadOf` | yes |
| `GIT_CONFIG_VALUE_1` | `ssh://git@github.com/` | no |

Git then fetches `https://github.com/…` and `git+ssh://git@github.com/…` dependencies over https with the token. For GitLab use `oauth2:<token>@gitlab.com`. Composer also reads a token from `COMPOSER_AUTH` (for example `{"github-oauth":{"github.com":"<token>"}}`, secret). Git over SSH needs a key and `known_hosts` that you provide yourself (for example with `GIT_SSH_COMMAND`); https with a token is simpler.

### Live logs and secrets

Open a build on **Builds** to follow its log live (server-sent events, at most 8 streams, 3 per user or token) and download it. Every line has its stage: `fetch`, `prepare`, `runtime`, `install`, `build`, `package`, `deploy`, `done`. A log keeps at most 5 MiB, a line at most 16 KiB. REST: `GET /api/v1/builds/{id}/log` and `/log/stream`.

npme replaces secrets in the log and in error texts with `***`: the values of secret build variables (sites) or secret app variables (apps), the access token and the webhook secret, and anything that looks like an npme token, a GitHub or GitLab token, a private key or a password in a URL. Values shorter than 6 characters are not replaced (they would damage normal text), so use longer secrets. A build that prints its secrets in another form (for example encoded) still shows them.

### When a build fails

The live version stays live. A failed production build sends `site.deploy_failed` or `app.deploy_failed` with the stage (`fetch`, `prepare`, `runtime`, `install`, `build`, `package`, `deploy`), the build number, branch and commit; the next successful deploy ends it. When npme cannot read the repository 3 times in a row (network, credentials, host key, a deleted branch), it sends `git.source_failed`; the next successful poll ends it. With "Deploy automatically" off, a successful build stores the version without making it live; activate it on the Versions tab.

### Previews

With "Preview versions of other branches" on, every branch that matches the branch patterns (default `*`; the production branch never) gets its own preview version, built from each new commit. Defaults: at most 10 previews per site (1 to 50) and 2 per app (1 to 5), deleted after 14 days without a commit (1 to 365).

- **Address**: the branch name becomes a slug (lowercase, other characters become `-`, at most 40 characters, a short hash is added when two branches would get the same slug). A host with **Serve previews** on shows the previews instead of the live version: give it one wildcard domain such as `*.preview.example.com`, then `feature-x.preview.example.com` shows the branch `feature-x`. HTTPS needs a wildcard certificate, which Let's Encrypt only issues with DNS-01 (see [Certificates](#certificates-and-https)), and a wildcard DNS record. Preview hosts are limited to the network `local` by default; widen it on the host if others must see them.
- **Cleanup**: a preview is deleted when its branch is deleted in the repository, after the days without a commit, or by hand (**Delete preview** on the Git tab). A deleted preview comes back with the next commit of its branch. **Promote** makes the preview's version the live version.
- **Static-site previews** are plain files and work everywhere.
- **App previews** run as extra instances of the app, each as its own user (taken from the app user range, so apps and previews together are at most 200), with their own `data`, `home` and `tmp` folders. They get only the app variables marked **Previews** on the Environment tab (production secrets stay out unless you mark them), start and stop with the app, and work on Unraid too. Their memory counts towards the app and the container memory guard; the app's own memory limits restart only the production instance.
- Preview builds publish no events.

### Scopes, REST and MCP

Git sources, builds and previews follow the site or app they deploy to: reading needs `sites:read` or `apps:read`, connecting, changing, deleting a source, rotating keys and clearing the cache need `sites:write` or `apps:write`, starting and cancelling builds and deleting or promoting previews need `sites:deploy` or `apps:deploy`. Trusting a host key needs a logged-in user. The build settings need `settings:write`. REST: `/api/v1/git-sources` and `/api/v1/builds` (see the API docs); MCP: the **Git builds** tools in [MCP server](#mcp-server-ai-agents). The audit log records every change (`git_source.*`, `build.triggered`, `build.cancelled`, `build.cache_cleared`, `preview.deleted`, `settings.builds_updated`).

## Security scanning

npme checks the packages of your sites and apps for known vulnerabilities. It reads the lockfile of the live version, sends the ecosystem, name and version of each registry package to [OSV.dev](https://osv.dev) and lists the findings on the **Security** page (nav item "Security").

- **What is checked:** the live version of every site and app, and the version of every [preview](#previews). Versions that are not live are not scanned. A version that you activate or roll back to is checked again. Findings of previews send no event and are not counted in the totals, the metrics or the badges; the Security page shows them with **Include previews** (API: field `preview`, `GET /api/v1/security/findings?previews=true`, packages of a preview with `?preview=<slug>`).
- **Lockfiles:** `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml` (lockfile versions 5.3, 5.4 also with `inlineSpecifiers`, 6 and 9), `yarn.lock` (Classic and Berry), `bun.lock` and `composer.lock` (npm and Packagist packages). `bun.lockb` is binary and cannot be read: run `bun install --save-text-lockfile --frozen-lockfile --lockfile-only` (Bun 1.2 or newer) and commit `bun.lock`. npme only parses these files; it never runs code from them. Limits per lockfile: 32 MiB, 50 000 packages (8 files and 64 MiB per version). `pnpm-lock.yaml` and the `yarn.lock` of Yarn Berry are YAML, which costs much more memory to read: npme refuses such a file above a size bound that a lockfile reaches at about 13 000 to 17 000 packages.
- **Where npme finds them:**
  - Sites and apps from an upload: in the version root and in the folder `.npme/` of the version.
  - Git builds of a site or app: in the commit, in two folders: the root folder of the build (the repository root unless the source sets another root folder) and the install folder (the nearest folder at or above the root folder that has a lockfile, for example the workspace root of a monorepo). The folder `.npme/` of the commit is not read. A site that is built from Git needs nothing extra. An app git build without a lockfile in these folders is scanned from its own files instead.
  - Apps also: `node_modules/.package-lock.json`, which `npm install` writes, when the root has no npm lockfile.
- **Give a site its lockfile:** a static site serves its files, so a lockfile in the web root would be public. Put it into `.npme/`; npme never serves this folder (it answers 404, like every dotfile). The generated GitHub Actions workflow copies the lockfiles into `.npme/` for you (regenerate the workflow in the site's Deploy tab); `npme deploy --lockfile` does the same from the command line; or put `.npme/<lockfile>` into your archive. A lockfile that sits outside `.npme/` of an uploaded site is still read, and the lockfile list shows the note "This lockfile is served publicly by the site. Move it to .npme/." Lockfiles that a git build read from the repository never get this note, because the deployed version does not contain them.
- **Schedule:** once a day (at a random time), 10 seconds after a deploy or an activation, and when you press **Scan now** (`POST /api/v1/security/scan`, 5 per minute per token or user and 10 per minute in total, needs `sites:deploy` or `apps:deploy` on the targets). If OSV.dev cannot be reached, a target that sent queries shows the state failed with the error; its earlier findings stay. A target that has never succeeded shows failed, one with an earlier success shows its results as stale. The page shows a banner when the last successful scan is older than 3 days.
- **Severity:** the severity of the GitHub advisory, else the highest CVSS 3 score, else the highest CVSS 4 score; the labels are critical, high, medium and low, and `unknown` when OSV has neither (it counts like medium for notifications). Malicious packages (OSV `MAL-` records) are critical. A finding shows the fixed version ("fixed in") when OSV knows one, and whether the package is only a development dependency. Resolved findings are kept for 90 days.
- **Dev dependencies:** findings in packages that are only used for building are listed but create an event only with "Also notify about development dependencies" (`event_dev`). npm, pnpm and Composer lockfiles mark them. For `yarn.lock` npme follows the dependencies from the `package.json` next to it (`dependencies` against `devDependencies`), so put `package.json` next to the lockfile (`npme deploy --lockfile package.json` adds it to `.npme/`); `bun.lock` has the roots itself. In Yarn workspaces (Yarn Classic) and without a readable `package.json` the lockfile list says that dev dependencies were not detected, and all packages count as production.
- **Import check:** each finding of an app or of a site built from Git shows whether your own code uses the package: "Your code imports this package" (`usage: imported`), "Only used by other packages" (`not_imported`: no own source file imports it, so another package pulls it in, or it is unused) or nothing (`unknown`). npme reads your own source files, never `node_modules`, `vendor`, folders whose name starts with a dot or the build output folder of a git source: JavaScript and TypeScript files (`.js .mjs .cjs .jsx .ts .tsx .vue .svelte .astro`) for `import … from '<package>'`, `import('<package>')`, `require('<package>')` and `export … from '<package>'` (a subpath such as `<package>/x` counts), and PHP files for `use` statements and fully qualified names (`\Vendor\Class`) that start with a namespace of the package's Composer autoload (`psr-4`/`psr-0` in `vendor/composer/installed.json`, or in `composer.lock` when the sources have no `vendor` folder, as in a Git repository). Git builds check the commit (the install folder), apps from an upload their version folder. The usage is `unknown` for sites from an upload (they hold built files only), for versions scanned before npme 1.1, for a Composer package without `psr-4`/`psr-0` autoload, and for the whole version when the sources hit a limit (20 000 source files, 64 MiB, 1 MiB per file) or a file cannot be read. This is a hint, not proof: it never hides a finding, a package that your code loads another way (a framework that loads it by configuration, a CLI tool, a bundled copy) shows as "Only used by other packages", and an import in a comment counts as an import. Filter with `GET /api/v1/security/findings?usage=imported|not_imported|unknown` or the **Usage** filter on the Security page.
- **Event:** `security.vulnerabilities_found` (see [Notifications](#rules)) is sent once per scan and target when new or reopened findings reach the minimum severity ("Notify from severity", default high). Its severity is critical if one finding is critical, warning if one is high, else info. It carries the target, the number of findings, the highest severity, the vulnerability IDs and the number of fixable findings.
- **Settings:** Settings → **Security scanning** (`GET`/`PUT /api/v1/settings/security`, the PUT needs `settings:write`): scanning on or off (default on), notify from severity, notify about development dependencies, and **Never check these packages** (up to 50 patterns such as `@octo-org/*`, matched against the package name; these packages are never sent and never reported). Audit actions: `security.scan_requested`, `settings.security_updated`. If the stored settings are unreadable, scanning stays off (`stored_invalid` in the API, a banner in the UI) until you save valid settings; npme does not guess, because "on" could send packages you excluded.
- **Privacy:** Only the ecosystem, name and version of each package are sent to `https://api.osv.dev`; no names of your sites, apps or hosts. Local packages (`file:`, `link:`, workspaces, git, composer path repositories) and packages matching *Never check these packages* are never sent. npme sends no cookies or tokens and follows no redirects; it honours `HTTPS_PROXY` for this connection. `NPME_SECURITY_SCAN=off` stops all requests to OSV.dev and wins over the setting in the UI; the page then shows the last results with their date.
- **Offline:** without internet access scanning fails with an error text per target, nothing else is affected. Use `NPME_SECURITY_SCAN=off` on an instance that must not contact OSV.dev.
- **Access:** the overview, findings and package lists follow the grants of the token or user: `sites:read` on a site, `apps:read` on an app. Reading the settings needs `sites:read` or `apps:read` on all sites or apps. REST: `/api/v1/security`, `/api/v1/security/findings`, `/api/v1/security/targets/{kind}/{id}/packages`, `/api/v1/security/scan`; MCP: the **Security** tools. Error codes: `security_scan_disabled` (409), `finding_not_found` (404), `rate_limited` (429).
- **Metrics:** `npme_security_findings{severity}` (open findings of all sites and apps), `npme_security_scans_total{result}` (`ok` or `failed`) and `npme_security_last_success_timestamp_seconds` (newest successful scan, 0 = never). Alert when scanning stopped working:

```yaml
- alert: NpmeSecurityScanStale
  expr: time() - npme_security_last_success_timestamp_seconds > 3 * 86400
  for: 1h
  annotations:
    summary: npme has not completed a vulnerability scan for 3 days
```

Limits:

- npme does not check whether your code calls the vulnerable function; the import check only tells whether your own files import the package. A finding means "a package with a known vulnerability is part of your lockfile", not "you are affected".
- Lockfiles that npme refuses show an error in the lockfile list: a `pnpm-lock.yaml` or `yarn.lock` that uses YAML aliases, `bun.lockb`, a symbolic link, or a file over the limits. The other lockfiles of the version are still read.
- Versions that a git build deployed before this release have no lockfile list: a built site shows `no_lockfile` until its next build, so start one build per git source after the upgrade.
- Packages from private registries are sent by name like any other package, unless you list them under *Never check these packages*.

## Import from Nginx Proxy Manager

npme can import your Nginx Proxy Manager (NPM) setup. Open the **Import** page (Administration) in the web UI. NPM itself is never changed.

The import needs the scopes `settings:write`, `hosts:write`, `hosts:snippets` and `certs:write` (a user with full admin has them). It is not available through MCP.

### What is imported

| NPM | npme | Notes |
|---|---|---|
| Proxy hosts | Proxy hosts | Locations with a plain path prefix are kept. A location `/` replaces the host target. |
| Redirection hosts | Redirection hosts | Only the codes 301, 302, 307 and 308. A redirect target with a path is not imported. |
| 404 hosts (dead hosts) | 404 hosts | |
| Streams | Stream hosts | TCP and UDP. Streams with TLS are not imported. |
| Access lists | Access lists | Users and IP rules. |
| Let's Encrypt certificates | ACME certificates | Existing chain and key are kept. npme renews them. |
| Custom certificates | Custom certificates | Never renewed by npme. |
| DNS credentials of certificates | DNS credentials | One credential per distinct set of values, named `<provider> (NPM)`. |

Disabled objects stay disabled. Hosts get their first domain as name, streams are named `Stream <port>`. Certificates of the same type with the same domains are merged into one.

### Get your data into npme

Choose one of four sources.

1. **Archive.** Stop NPM, create the archive, then start NPM again. Run this in NPM's appdata folder (the folder that holds `data` and `letsencrypt`):

   ```sh
   tar czf npm-export.tar.gz --exclude=data/logs data letsencrypt
   ```

   Upload the file on the Import page (`.tar.gz`, `.tgz`, `.tar` or `.zip`, up to 256 MiB). Nothing is written to disk for good: npme reads the archive and keeps the result in memory for one hour.
2. **Server folder.** Mount NPM's folder read-only into the npme container and choose "Server folder" on the Import page:

   ```sh
   -v /path/to/npm:/import:ro
   ```

   `/import` is the default; change it with `NPME_IMPORT_PATH`.
3. **Database.** If NPM uses MySQL, MariaDB or PostgreSQL, enter host, port, user, password and database name. The password is used once and not stored. Choose the TLS mode of the connection (`tls` in the API):

   | Mode | What it does |
   |---|---|
   | Automatic (field left out) | `off` when the host is a private, loopback, link-local or CGNAT address, a name without a dot (a container name) or a name that resolves only to such addresses; `verify` otherwise. |
   | `off` | MySQL/MariaDB without TLS; PostgreSQL uses TLS without certificate checks when the server offers it, else plain text (the behaviour before 1.1). |
   | `verify` | TLS is required; the server certificate must be trusted by the system CAs of the image and match the host name. |
   | `ca` | TLS is required; the server certificate must be signed by the CA you paste (`ca_pem`, PEM, at most 64 KiB) and match the host name. |
   | `skip_verify` | TLS is required but the certificate is not checked. Insecure: anyone on the network path can pretend to be the database. |

   Use `off` only inside a trusted network (for example NPM's Docker network). Certificate files still come from an archive or the folder.

4. **NPM API.** npme logs in to the admin interface of a running NPM 2 and reads its configuration. Enter the URL (the address of NPM's admin interface, usually `http://<host>:81`, optionally with a path prefix), the e-mail and the password of an NPM admin, and the 2FA code when NPM asks for it. The login is used for this one request only and not stored. NPM's API has no way to end a token or to ask for a shorter one, so the token npme gets stays valid at NPM for NPM's default of one day; npme forgets it when the request ends. NPM does not need to be stopped. npme follows no redirects (use the direct address of NPM, not an address behind another proxy), checks TLS certificates normally, and refuses an address that does not answer like NPM 2. The limits of NPM's API:
   - **Uploaded (custom) certificates are blocked:** the API does not return their private key. Upload the certificate in npme after the import, or use the database or folder source.
   - **Let's Encrypt certificates** come with their chain and key. If the download fails for one with HTTP validation, npme orders it again like a certificate without files. A DNS-challenge certificate without files is blocked (`certificate_unavailable`), because the API does not return its DNS credentials: create a DNS credential and order the certificate in npme after the import.
   - **DNS-challenge certificates** are imported as uploaded certificates (warning `dns_credentials_not_exported`): the API does not return the DNS credentials. Create a DNS credential in npme and switch the certificate to DNS validation before it expires.
   - **Access list passwords** are not returned: the users are skipped with a warning (`user_skipped`); set their passwords in npme.

For the first three sources, stop NPM before you copy its folder or database, or use an archive made while NPM is stopped. A copy of a running database may miss the last changes.

If the Import page shows that files could not be read, give npme read access to NPM's `letsencrypt` folder (it is root-only by default), or upload an archive.

### Preview and run

The preview lists every item as new, existing, merged or blocked, with warnings. npme tests the import with nginx before you start it, and marks items that nginx rejects as blocked. Select what you want and run it. The import is one change: if it fails, nothing is imported. Access lists, certificates and DNS credentials that a selected host needs are added automatically.

You can run the import again. Objects that already exist (same domains, same stream port, same name) are shown as existing and are not created twice. Partly overlapping domains or ports are blocked.

### Certificates

- Let's Encrypt certificates with files are kept and renewed by npme. HTTP-01 renewals need traffic on npme (port 80 forwarded to npme).
- Certificates without usable files are ordered again by npme. With HTTP-01 this works only after traffic reaches npme.
- If NPM used a DNS plugin that npme cannot map, the certificate becomes an uploaded certificate without renewal. These plugins are not mapped: `acmedns`, `cdmon`, `firstdomains`, `freedns`, `he`, `he-ddns`, `hover`, `hosterby`, `ip-projects`, `isset`, `lws`, `mchost24`, `neostrada`, `oci`, `rockenstein`, `strato` and `transip`. Replace such a certificate with an ACME certificate and a DNS credential when you can.
- Hetzner: old DNS Console tokens do not work any more. After the import, replace the token of the DNS credential with a Hetzner Console API token.
- Selectel and cPanel need extra values (project ID, API token). The preview tells you.
- Expired certificates are imported with a warning.

### Access lists

NPM stores access-list passwords in plain text. npme stores bcrypt hashes. A user with an invalid name, or a password that npme cannot hash (empty or longer than 72 bytes), is skipped with a warning. NPM ends the rules of an access list with an implicit `deny all`; the import keeps this. An access list is blocked when none of its users can be imported, or when an IP rule is invalid, so nothing becomes open by accident. Exception: a list with "satisfy any" and an allow rule is imported with its IP rules only (this is stricter than in NPM). An access list is also blocked when npme already has one with the same name but other rules or users; rename one of them.

### What is not imported

- NPM users, settings, the default site and logs.
- Locations with a modifier or regular expression, or with a forward path (skipped with a warning).
- Locations with their own access list (the host is blocked).
- Streams with TLS, and streams without TCP and UDP.
- "Block common exploits" on redirection hosts (dropped with a warning) and "trust forwarded proto" (npme uses proxy profiles).

Custom nginx snippets are imported as they are. NPM paths and variables that npme does not have are reported as warnings.

### Move your traffic

1. Run the import. NPM keeps running and is not changed.
2. Test npme on its own IP address or on other ports. Streams on ports that NPM still holds are blocked.
3. Switch traffic: stop NPM and forward ports 80 and 443 to npme (or change the router). After NPM is stopped, open the source on the Import page again to import the blocked streams.
4. To go back, switch the traffic back to NPM.

## Backups and restore

npme backs itself up. A backup is one file (`npme-<date>T<time>Z-<kind>.npmebak`) in the backup folder (`/data/backups`, or `NPME_BACKUP_DIR`). Open **Backups** (Administration) in the web UI to create, download, upload, delete and restore backups and to set the schedule.

**A backup can only be read with the master key it was made with.** Keep the master key (or its file) somewhere other than the backup folder, for example in your password manager. If you lose the master key, every backup is useless: nobody can open it, not even you.

### What is in a backup

In the backup:

- The whole configuration: hosts, certificates with their keys, DNS credentials, access lists, networks, proxy profiles, users, passkeys, API tokens, settings, notification channels and rules, uptime monitors and status pages, sites, apps (their settings, not their files), git sources, builds, the audit log and the security findings. Secrets stay encrypted inside the file, like in the database.
- The files of your static sites (all versions).
- Optional: the analytics data (requests, rollups, errors). It can be large, so it is off by default. The daily salts of the visitor counts are never included.
- Optional, with [apps](#apps-nodejs-and-php) on: the app files. For every app the active and the previous version and its `data` folder (the schedule option **Scheduled backups include the app files**, the checkbox **Include the app files** on the Backups page, `npme backup --apps`). npme reads them as the app users through the sandbox, so links that leave the app folder, sockets and other special files are left out (the backup lists them as notes). With apps mode off the option is ignored and the backup notes it.

Not in a backup:

- Runtimes (Node.js, PHP). After a restore npme installs every runtime an app uses again (download and checks as from the Runtimes page) and starts the app once its runtime is ready; until then the app waits. A failed install is logged and written to the app's log; install it on the Runtimes page then.
- Without the app files option: the app files and app data. A backup keeps the app records, but not what lies in `/data/apps`. After a restore on a new instance, apps whose files are missing are stopped and their versions are marked failed: deploy them again (git sources build again with one click).
- Older app versions, preview deployments and the app logs.
- The [fleet](#fleet-multiple-instances) state (roles, pairings, instances, shared copies links); a restore keeps the instance's current fleet state.
- Sessions (everybody logs in again), the raw uptime check results (the hourly values and incidents are kept), the notification history and send queue (a restored queue would send old messages again), certificate files on disk (npme writes them again from the database), downloaded GeoIP files, build caches and the backup folder itself.

### Encryption

Every backup is encrypted with [age](https://age-encryption.org) (passphrase mode); the passphrase is your master key. Nothing in the file is readable without it, and the file name says nothing about the content. To look inside a backup without npme, install `age` and run

```sh
age -d npme-20261218T033000Z-scheduled.npmebak | tar -tz
```

Enter the master key when `age` asks for the passphrase. The archive holds `config/<table>.jsonl`, `analytics/<table>.jsonl`, `files/sites/...`, `files/apps/<app id>/{data,versions/<version id>/app}/...` and `manifest.json` (the last entry; a file without it was cut off and is refused).

### Schedule and retention

Default: a backup every night at 03:30 (server time zone), the newest 7 scheduled backups are kept, analytics not included. Change it on the Backups page (Schedule: off, daily or weekly; time; weekday; keep 1 to 365; include analytics) or with `PUT /api/v1/settings/backups`. After a scheduled backup succeeded, npme deletes the scheduled backups beyond the keep count. Manual backups, backups made before a restore and uploaded backups are never deleted by npme: delete them yourself. If npme was down at the planned time and the last scheduled backup is older than the period plus one hour, it makes a backup 5 minutes after the start.

Disk space: before a backup npme estimates its size (database files plus site files, a bit more than the compressed result) and needs that much plus 256 MiB free in the backup folder; otherwise the backup is refused (507 `storage_full`) and the event `backup.failed` is sent. The backups page shows the used and free space. Only one backup or restore preparation runs at a time (409 `backup_busy`).

### Backup folder (`NPME_BACKUP_DIR`)

By default backups are in `/data/backups`, on the same disk as the data: a broken disk takes both. Put them on another disk with `NPME_BACKUP_DIR`: an absolute path inside the container, outside `NPME_DATA_DIR` and `NPME_RUN_DIR`, writable for the npme user (uid 10001 in the Compose files). npme sets mode 0700 only on a backup folder it creates itself; an existing folder keeps its mode. Compose example with a second volume:

```yaml
services:
  npme:
    volumes:
      - npme-data:/data
      - /srv/npme-backups:/backups   # the folder must be writable for uid 10001
    environment:
      NPME_BACKUP_DIR: /backups
```

On Unraid, add a Path (container path `/backups`, for example to a share on the array) and set the variable `NPME_BACKUP_DIR` to `/backups`.

Download the backups you care about and keep them off the server too. Download needs the scope `config:export-secrets` (the file holds every secret, encrypted with the master key).

### Remote copy (S3, SFTP)

npme can copy every backup off the server: Backups → **Remote copy**. After every successful manual or scheduled backup it uploads the file (and its small listing file) to the target. Backups made before a restore and uploaded backups are not copied. Scheduled backups follow the keep count on the target too; manual backups there are never deleted by npme. Give every npme instance its own prefix (S3) or folder (SFTP): the keep count counts every scheduled backup in that place, so two instances that share one would delete each other's backups. The files are encrypted with the master key, so the target never sees your data.

- **S3** (AWS, Backblaze B2, Cloudflare R2, MinIO, Garage, ...): endpoint (host and optional port, without `https://`), region (empty = the endpoint's default), bucket (must exist), prefix (folder in the bucket), access key ID and secret access key. Tick **path-style URLs** for MinIO and most self-hosted servers, and **plain HTTP** only for a server in your own network.
- **SFTP**: host, port (default 22), user, folder (created when missing) and a password or an unencrypted private key. npme checks the server's host key: press **Test connection**, compare the shown fingerprint (`SHA256:...`) with the server (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` there), press **Trust this key** and save. A target without the trusted key cannot be saved; a server that presents another key later is refused (`host_key_mismatch`).

The secrets (secret access key, password, private key) are stored encrypted, never shown again and never written to the log or the audit log. An empty field keeps the stored secret; changing the server (S3 endpoint or access key ID, SFTP host or user) or the type drops the stored secrets, so enter them again. **Test connection** logs in and lists the folder without saving anything (at most 10 tests per minute). The connection to the target honours `HTTPS_PROXY` (S3).

A failed upload keeps the local backup: the list marks it "Upload failed", the settings show the error, and npme sends `backup.failed` with the field `stage` = `upload` (key `backup:upload`); the next successful upload ends it. The list shows **Uploaded** for every backup that is on the target. Below the settings, the card lists the backups on the target: **Download to restore** copies one into the local backup folder (npme checks it with the master key), then restore it from the list like any other backup.

### Command line

```sh
docker exec npme npme backup              # manual backup of the running instance, prints the file name
docker exec npme npme backup --analytics  # with analytics
docker exec npme npme backup --apps       # with the app files (apps mode only)
```

`npme backup` writes the backup only to the backup folder; the remote copy is made by the running npme for its own backups.

### Restore

A restore replaces the whole configuration of the instance, including users, API tokens and passkeys, with the content of the backup. Before it starts, npme makes a backup of the current state (kind "Before restore"). Port 8081 goes back to `NPME_ADMIN_ALLOW` (so you cannot lock yourself out), and everybody logs in again.

**From the web UI.** Backups → **Restore** next to the file. npme checks the backup (it needs the master key of this instance and must not come from a newer npme), shows what it contains, and asks you to type `restore`. Then it makes the safety backup, stops its own server and starts again in the same container (no restart policy needed). The page waits and sends you to the login page; if the restore failed, your old session still works and the page says so. The Backups page shows the result of the last restore. A restore needs a login session with `settings:write`: API tokens and MCP cannot restore, because a restore replaces the tokens.

If nginx rejects the restored configuration at the first start (for example a snippet that a newer nginx refuses), the restore is still applied, but nginx keeps running with its last working configuration. That configuration can point at certificates that were created after the backup; npme removes their files with the restore, so nginx may not start again after the next restart. The Backups page shows a warning with nginx's output: fix the hosts, or restore the backup of the state before the restore.

**Apps that are not in the backup.** Apps created after the backup have no record in it, and npme would delete their folders (with the app's `data`) at the next start. The restore moves these folders to `/data/restore/orphaned-apps-<date>T<time>Z/<app id>` instead. The restore dialog and `npme restore` list these apps before you confirm; the Backups page and the command output show where their folders went afterwards. To get such an app back, stop npme, move the folder back to `/data/apps/<app id>` and then restore the backup made before the restore (kind "Before restore") with `npme restore` (below). When you do not need the data, delete the folder on the Backups page: **Moved app folders** lists every such folder with its apps and size, and **Delete** removes it (npme removes the app files as the app users, so this needs apps mode on). To move a folder back, do it as root from outside npme, for example `docker run --rm --volumes-from npme --user 0 --entrypoint mv ghcr.io/niclas3332/nginx-proxy-manager-extended:latest <folder> /data/apps/<app id>`. On Unraid the container is called `nginx-proxy-manager-extended`: use that name after `--volumes-from`.

**App files.** When the backup has app files, the restore hands them to the apps service: at the start after the restore npme unpacks each app's data folder and its versions as the app user (a version whose files are still there is kept), then installs the missing runtimes and starts the apps. A version that cannot be unpacked is marked failed. With apps mode off the files wait in `/data/restore/apps-pending` until apps mode is on.

**From the command line** (npme stopped, for example when the web UI does not start). Stop the container and run the image once with the volumes of the container. The image starts `npme`, so the argument is `restore`:

```sh
docker stop npme
docker run --rm --volumes-from npme --user 10001 \
  -v "$PWD/secrets/master_key:/run/secrets/npme_master_key:ro" \
  -e NPME_MASTER_KEY_FILE=/run/secrets/npme_master_key \
  ghcr.io/niclas3332/nginx-proxy-manager-extended:latest \
  restore npme-20261218T033000Z-scheduled.npmebak --yes
docker start npme
```

- `--user` must be the owner of `/data`: 10001 with the Compose files, `99:100` on Unraid (container `nginx-proxy-manager-extended`). Give the file name from the backup folder, or a path inside the container.
- On Unraid the template passes the master key as the variable `NPME_MASTER_KEY`, not as a file: replace the `-v …master_key…` and `-e NPME_MASTER_KEY_FILE=…` lines with `-e NPME_MASTER_KEY='<the value of Master key in the template>'`.
- Without `--yes` the command asks `Type "restore" to continue:` and needs a terminal (`-it`). With `--yes` it does not ask.
- With `NPME_BACKUP_DIR`, add `-e NPME_BACKUP_DIR=/backups`. `--volumes-from` also mounts the backup volume.
- With PostgreSQL, also set the database like the container does: `-e NPME_DB_DRIVER=postgres`, the DSN file (`-v "$PWD/secrets/db_dsn:/run/secrets/npme_db_dsn:ro" -e NPME_DB_DSN_FILE=/run/secrets/npme_db_dsn`) and the Compose network of the database (`--network <project>_default`).
- Add `--analytics` to restore the analytics data too (the backup must contain it).
- The command takes the lock `/data/npme.lock`. While npme runs, it refuses and says so.

A restore that was confirmed in the web UI but did not finish (npme was stopped) is finished first, at the next start of npme or by `npme restore`.

**On a new instance.** Start the new instance with the same master key as the old one. On the setup page choose **Restore a backup instead**, enter the setup code from the log, pick the backup file and press **Restore backup**: npme checks the file with its master key (422 `backup_key_mismatch` with another key), restores it and restarts; then log in with the admin of the backup (the setup code is gone). From a script: `curl -k -X POST https://<host>:8081/api/v1/setup/restore -H 'X-NPME-Request: 1' -H 'X-NPME-Setup-Code: XXXX-XXXX-XXXX' -H 'Content-Type: application/octet-stream' --data-binary @npme-….npmebak` (add `?include_analytics=true` for the analytics) and poll `GET /api/v1/setup/restore`. This works only while the instance has no admin, needs the setup code (wrong codes count like failed logins) and goes through port 8081 (an instance without admin has no admin host). You can also claim the instance first, upload the backup on the Backups page and restore it (or copy the file into the backup folder and run the command above); the users, tokens and passkeys of the backup then replace the account you just created.

**PostgreSQL:** give npme its own database (or its own schema): npme's tables have common names such as `hosts`, `users` and `sessions`, and a restore replaces their content.

**Other versions and databases.** A backup of an older npme is migrated while it is restored. A backup from a newer npme is refused (`backup_version_unsupported`): update npme first. Backups also move between SQLite and PostgreSQL in both directions: restore a SQLite backup into an instance that uses PostgreSQL and the other way round.

### REST, scopes, errors

| Operation | Needs |
| --- | --- |
| List and show backups, read the schedule, create a backup, list the remote backups and the moved app folders | `config:export` |
| Download a backup | `config:export-secrets` |
| Upload (up to 8 GiB) and delete a backup, change the settings, test the remote target, download a remote backup, delete a moved app folder | `settings:write` |
| Prepare, confirm, cancel and show a restore | `settings:write` and a login session (no tokens) |
| Restore before the claim | no login: the setup code, only while the instance has no admin |

Paths: `GET`/`POST /api/v1/backups`, `GET`/`DELETE /api/v1/backups/{name}`, `GET /api/v1/backups/{name}/download`, `POST /api/v1/backups/upload`, `GET`/`PUT /api/v1/settings/backups`, `POST /api/v1/settings/backups/remote-test`, `GET /api/v1/backups/remote`, `POST /api/v1/backups/remote/{name}/fetch`, `GET /api/v1/backups/orphaned-apps`, `DELETE /api/v1/backups/orphaned-apps/{name}`, `POST /api/v1/backups/{name}/restore-preparation`, `GET`/`DELETE /api/v1/backups/restore`, `POST /api/v1/backups/restore/confirm`, `GET`/`POST /api/v1/setup/restore`. In `PUT /api/v1/settings/backups`, `include_apps` and `remote` may be left out (the stored values stay); the remote secrets `secret_key`, `password` and `private_key` are write-only (left out = keep, `""` = remove). Error codes: `backup_not_found` (404), `backup_busy` (409), `backup_exists` (409, a remote backup with the name of a local one), `backup_invalid` (422, damaged or cut-off file), `backup_key_mismatch` (422, wrong master key), `backup_version_unsupported` (422), `backup_remote_off` (409, no remote target), `backup_remote_failed` (502), `host_key_mismatch` (409, SFTP), `restore_not_prepared` (409), `storage_full` (507), `analytics_unavailable` (503), `apps_disabled` (409, a moved app folder while apps mode is off), `rate_limited` (429, connection tests), `invalid_setup_code` (401) and `already_claimed` (409) for the restore before the claim. Audit actions: `backup.created`, `backup.deleted`, `backup.downloaded`, `backup.downloaded_remote`, `backup.uploaded`, `backup.restore_requested`, `backup.restored`, `backup.orphaned_apps_deleted`, `settings.backups_updated`. If a scheduled or manual backup fails, npme sends the event `backup.failed` (see [Notifications](#rules)); the next successful backup ends it. Metrics: `npme_backup_last_success_timestamp_seconds` (0 = never), `npme_backup_last_size_bytes`, `npme_backup_runs_total{kind,result}` (kind `manual`, `scheduled` or `pre_restore`, result `success` or `failed`) and `npme_backups_bytes` (total size of the backup folder). Alert when no backup succeeded for two days:

```yaml
- alert: NpmeBackupOld
  expr: time() - npme_backup_last_success_timestamp_seconds > 2 * 86400
```

The tools `list_backups`, `get_backup`, `create_backup`, `delete_backup`, `get_backup_settings` and `update_backup_settings` are in the [MCP server](#mcp-server-ai-agents); download, upload and restore are not.

## Config export and import (YAML)

For a readable copy of your configuration (to keep in version control, to compare, or to move it to another instance) npme exports and imports one YAML file. It is not a backup: it has no users, tokens, passkeys, audit log, site or app files and no secrets of the newer sections. Use backups for a full copy. In the web UI: **Export / import** (Administration).

What the file contains (`apiVersion: npme/v2`, `kind: Config`; documents of npme 0.1 with `npme/v1` still import):

- networks, proxy profiles, access lists, DNS credentials, certificates and hosts of the kinds `proxy`, `redirect`, `dead` (404), `stream`, `site`, `app` and `status` (a site or app host names its site or app);
- `sites` (settings and the GitHub release source; `token_set` says whether it has a token), `apps` (settings and environment; secret values are never exported) and `git_sources` (each names its `target`: kind `site` or `app` and the name). Files and versions of sites and apps are not in the document: backups move them. Importing apps needs apps mode (`apps_disabled` otherwise);
- `notifications` (channels and rules; rules name their channels and hosts, no hosts = no host filter) and `uptime` (monitors and status pages; a status page names its host and monitors). Default checks appear as `managed` with their `host` (on a status page as `host` + `managed`, never by name): the import changes only their settings and never creates them (`managed_monitor_later`: import again after npme created the host's checks; a status page entry for such a check is left off until then, the rest of the page is imported). When more than one host has the same name, the export adds `host_key` next to `host` (for a monitor, a status page and a status page entry): `<kind>/<domains, sorted, comma-separated>` or `stream/<port>/<protocol>`, and the import picks the host with that key. Without a matching `host_key` such a name gives `managed_monitor_ambiguous` for a default check (the entry is skipped) and `reference_missing` elsewhere. `duplicate_name` blocks only two objects of the same kind with the same name; objects of different kinds may share a name. A reference field that is left out (a rule's `channels` or `hosts`, a monitor's or status page's `host`, a status page's `monitors`) keeps the stored value; `[]` or `""` clears it. `enabled` pauses or resumes a monitor;
- `segments`: the saved analytics filters of this instance (the host by name; fleet saved filters are not part of the document);
- `settings`: analytics, notifications, uptime, errors, scanner, security, backups, apps, builds, crowdsec, oauth and oidc. A field left out keeps its stored value; an unknown key is blocked (`unknown_setting`).

Never in the document: the admin host and the admin port access (an import could lock you out). A section is exported only when you have its read scope on all resources (`sites:read`, `apps:read`, both for git sources, `notifications:read`, `uptime:read`, `analytics:read` for `segments`); a section or setting you cannot read is a line under `skipped`. A single-host export (`?host_id=`) has only that host and what it uses (for a site or app host also its site or app), without the notification, uptime and settings sections.

```yaml
apiVersion: npme/v2
kind: Config
exported_at: 2026-12-18T09:30:00Z
npme_version: 1.0.0
secrets: false
access_lists:
  - name: office
    satisfy: any
    users:
      - username: alice
    rules:
      - action: allow
        cidr: 192.0.2.0/24
dns_credentials:
  - name: cloudflare-main
    provider: cloudflare
    values_omitted: true
certificates:
  - name: example-wildcard
    source: acme
    domains: ["*.example.test", "example.test"]
    challenge: dns
    dns_credential: cloudflare-main
    pem_omitted: true
hosts:
  - name: app
    kind: proxy
    domains: ["app.example.test"]
    proxy:
      scheme: http
      forward_host: 192.0.2.10
      forward_port: 3000
      websockets: true
    access_list: office
    certificate: example-wildcard
    network:
      mode: everyone
    tls:
      force_https: true
      http2: true
    snippet_omitted: true
```

Field names are the names of the REST API. Objects refer to each other by **name**, never by ID (`access_list: office`). A host with `proxy_profiles` absent uses all enabled profiles, `proxy_profiles: []` none.

### Secrets

The default export holds no secret: DNS credentials have `values_omitted: true`, certificates `pem_omitted: true` (only `not_after` stays), access-list users have no password hash and snippets are left out (`snippet_omitted: true`). With `secrets=true` the file contains DNS values, certificate PEM and private keys, bcrypt password hashes and snippets **in plain text**; this needs `config:export-secrets`, and you must treat the file like the master key. The export of any kind is written to the audit log (`config.exported`), never the content.

Secrets of sites (release token), apps (secret environment values), git sources (deploy keys, tokens, webhook secrets), notification channels and settings (CrowdSec key, machine password and captcha secret, OIDC client secret) are never exported, also not with `secrets=true`. On import:

- Secrets that you type into the document are used. Without them a stored secret stays as long as the object keeps its type and server (a notification channel); otherwise the item is blocked (`invalid_input`). A new channel needs its required secrets. CrowdSec turned on without a stored or given key is blocked (`secret_missing`), and so are a CrowdSec `machine_id` without a machine password and a captcha provider without a captcha secret. A backup remote target (S3 or SFTP) without a secret in the document and without a stored one for the same server is saved with the warning `secret_missing` (every upload would fail until you set the secret).
- Browser push subscriptions and the push key are not in the document: a new browser push channel needs its browsers to subscribe again (`push_resubscribe`).
- A new git source with a deploy key gets a new key (`deploy_key_new`: the import result and the Git tab show the public key; add it to the repository). A new webhook gets no secret (`webhook_secret_new`: rotate the secret on the Git tab and set it in the repository).

### Import rules

The import only merges: it never deletes anything. Each object of the file is matched to an existing one:

| Object | Matched by |
| --- | --- |
| Networks, proxy profiles, access lists, DNS credentials | name |
| Certificates | name; else source and domains |
| Proxy, redirect and 404 hosts | kind and domains |
| Streams | listen port and protocol |
| Sites, apps, notification channels and rules, status pages | name |
| Git sources | target (one source per site or app) |
| Uptime monitors | name and type |
| Settings | key |

Every item gets a status: `new`, `update` (the object is replaced as a whole, like a `PUT`), `unchanged` or `blocked`. Snippets that the file leaves out (`snippet_omitted`), access-list users without a password and a host without `security_headers` or `crowdsec_appsec` keep what npme has stored (the export writes `crowdsec_appsec: true` only for hosts that have it on). Certificates are only created, never changed: a difference is a warning (`certificate_differs`). A DNS credential changes only when the document has its values (else `dns_credential_differs` when it differs). A new ACME certificate without PEM is ordered after the import (`cert_reissue`). A new enabled proxy profile while the admin host uses all enabled profiles is a warning (`admin_host_profile_added`), and a new OIDC issuer deletes the identities linked at the old one (`oidc_issuer_change`).

Blocking items (the whole import then answers 422 `config_import_blocked` and nothing is saved): `domain_conflict` (the domains overlap another host), `reference_missing` (a name that is neither in the file nor in npme), `access_list_password_missing` (a new user without password), `dns_credential_values_missing` (a new credential without values), `certificate_unavailable` (a new uploaded certificate without PEM), `admin_host_dependency` (the change touches the network, access list or certificate that the admin host uses), `kind_not_supported` (the admin host), `duplicate_name`, `port_conflict`, `reference_blocked`, `unknown_setting`, `secret_missing`, `apps_disabled` and `invalid_input` (a section's REST operation refused the item; the message says why).

The import runs in stages: 1 sites and apps, 2 networks to hosts (one change with one nginx test and one reload; if the nginx test fails, nothing of this stage is saved), 3 git sources, 4 uptime monitors and status pages, 5 notifications, 6 settings. Before it writes anything, npme checks every operation with a dry run. If an operation of stages 3–6 fails before anything was saved, the answer is that operation's problem with the item named in the detail (nothing saved). If a later stage still fails, the earlier stages stay saved and the import answers 409 `config_import_partial`: the detail names what was saved and what failed ("(nginx did not load it)" when the nginx reload of stage 2 failed). Fix the document and import it again; the saved objects then show as `unchanged`. The result of `dry_run=true` lists every item and shows the nginx config diff. A document is at most 4 MiB, must be one YAML document and may not use anchors or aliases. Only one import (also a dry run) runs at a time; a second one gets 409 `import_busy`.

Needs `settings:write`; for the networks-to-hosts part also `hosts:write`, `hosts:snippets` and `certs:write`; and per section its write scope (`sites:write`, `apps:write`, `notifications:write`, `uptime:write`), all on all resources. Sections and settings run through their REST operations as you, so each change is in the audit log on its own; the import adds `config.imported`.

```sh
# export (the YAML is in the field "yaml" of the JSON answer)
curl -sS -H "Authorization: Bearer $NPME_TOKEN" \
  "https://npme.example.test/api/v1/config/export" | jq -r .yaml > npme-config.yaml
# a single host: ?host_id=<id>; with secrets: ?secrets=true (needs config:export-secrets)

# check an import without saving anything
jq -Rs '{yaml: .}' npme-config.yaml | curl -sS -X POST -H "Authorization: Bearer $NPME_TOKEN" \
  -H "Content-Type: application/json" --data @- \
  "https://npme.example.test/api/v1/config/import?dry_run=true"

# apply it: the same call without dry_run
```

The MCP tools `export_config` and `import_config` do the same (see [MCP server](#mcp-server-ai-agents); an MCP request body is at most 1 MiB, so a larger document needs REST); agents should always call `import_config` with `dry_run=true` first.

## Fleet (multiple instances)

**Preview:** Fleet exists only in the image `ghcr.io/niclas3332/nginx-proxy-manager-extended:fleet-test` (built from the branch `fleet-test`), not in a release. Make a backup before you try it. To go back to `:latest`, first turn the fleet off on every instance (see [Turn the fleet off](#turn-the-fleet-off)) or run `npme fleet-reset`. The fleet tables exist only while an instance is a controller or managed; `:latest` cannot restore a backup that contains them. Shared copies stay as normal objects, with two exceptions on `:latest`: a copied Web Push channel cannot be edited or tested and its pushes fail (it holds the controller's Web Push key; delete it and subscribe the browsers again), and a rule that names `fleet.*` event types cannot be saved until you remove them. The revoked fleet token stays on the Tokens page of `:latest` as a normal revoked token.

Several npme instances (for example one at home and one on a rented server) can watch each other, share their notification setup, certificates, DNS credentials and access lists, and be managed from one web UI. One instance is the **Controller**, the others are **Managed instances**. Open **Fleet** (Administration) in the web UI.

- **Controller:** lists its instances with state (Online, Offline, Connecting, Version mismatch), npme version, last contact, round trip and health (nginx running, last reload, free disk space, certificates expiring within 14 days). Per instance: **Rename**, **Move up** / **Move down** (the order is the alert priority, see below), **Reconnect now** and **Remove** (asks the instance to leave when it is online). **Stop being the controller** works only without instances.
- **Managed instance:** shows the controller (name, key fingerprint, paired since, last contact), the rights of the controller, the other instances it sees, and **Remove controller**. Every page shows a thin banner "Managed by <controller>".
- **Settings** (both roles): the name of this instance in the fleet and the offline alert delay (1 to 60 minutes, default 3).

An instance has one controller; a controller is never managed itself. This preview covers watching, shared notifications, [shared objects](#shared-objects) (certificates, DNS credentials, access lists), a [shared scanner allow list](#shared-allow-list), [shared blocking rules and fleet blocks](#shared-blocking-rules-and-fleet-blocks), the [public addresses of every instance](#fleet-addresses), one dashboard for all instances (see [One dashboard](#one-dashboard)), uploads and deploys through the controller (see [Deploy to instances](#deploy-to-instances)), [uptime checks from several instances](#checks-from-several-instances) and [status pages with monitors of other instances](#status-pages-across-instances).

### Pair an instance

1. On the controller: **Fleet → Make this the controller**.
2. On the instance: **Fleet → Create connection text**, choose the **Rights of the controller** (default Full admin) and copy the text. The text is valid for 1 hour, works once, and a new text replaces the open one. It can be created only while the instance has no fleet role ("off").
3. On the controller: **Fleet → Add instance**, paste the text, optionally give a name.

The instance needs an [admin host](#admin-host) with a valid certificate (else 409 `admin_host_required`); the setup wizard creates one. All fleet traffic uses the admin host on the normal HTTPS port: the controller connects to `https://<admin domain>/api/fleet/connect` (a WebSocket that carries SSH), and so do the instances among each other. The connection text always names port 443, so the admin domain must answer on 443 (on Unraid, where the container publishes 18443, forward 443 to it). No extra port, no extra capability.

These two paths (`/api/fleet/pair` and `/api/fleet/connect`) bypass the admin host's network restriction (for example **Local network** from the setup wizard) and its access list, because they log in on their own: pairing with the one-time secret of the connection text, the connection with SSH keys. The instance accepts only the controller's key and the keys of the other instances of its fleet, and it answers them only while it is managed or a connection text is open (else 404 `fleet_not_open`). The controller checks the instance's key against the fingerprint in the connection text. Every other path of the admin host keeps its network restriction. Blocked addresses (scanner, CrowdSec) stay blocked on these paths too. Limits: pairing allows 5 failed attempts per address in 15 minutes (like the login); connections allow 10 refused attempts per address and key and 120 per address in 15 minutes. Over the address limit the socket answers 429; a key over its limit is refused in the SSH handshake (the client sees an authentication error), so a removed instance that keeps dialing from the same address as the controller never locks the controller out. An instance whose key a peer refuses tries again 4 times within about 15 seconds (the peer may not have the new peer list yet), then waits 5 minutes before each further dial to that peer.

An instance that is already managed cannot be paired again (409 `fleet_already_managed`). To move it to another controller, press **Remove controller** on the instance first, then create a new connection text.

Both sides must run the same npme major and minor version. Otherwise the instance shows **Version mismatch**, the controller pushes nothing to it, and the controller UI shows its data read-only (see [One dashboard](#one-dashboard)) until one of them is updated.

### Rights of the controller

Pairing creates a token of the kind `fleet` on the instance with the chosen preset (Full admin, AI agent or Analytics read-only; presets for one site or app are not possible). It is not shown on the Tokens page and cannot log in anywhere else. Change it on the instance with **Save rights**; **Remove controller** revokes it.

The controller uses the connection for the fleet itself (health reports, the peer list, the shared notifications) and for [One dashboard](#one-dashboard): a user or token on the controller acts on an instance with the **intersection** of its own global scopes on the controller (grants on all resources) and the preset on the instance. Grants limited to single resources (for example a `deploy-site` token for one site) give no rights on other instances. The audit log of the instance records these actions with the actor kind `fleet` and the controller's name and user. The controller can never use a fleet operation on the instance through this connection (403): it cannot change its own rights, the instance's role or its pairing. Removing the controller (or `npme fleet-reset`) revokes the fleet token and every token created through it.

### One dashboard

On the controller the web UI shows the data of all instances. A selector in the sidebar under the npme logo (in the header on phones) picks **All**, this instance or one instance. The choice is yours: only the selector and the instance tabs of a list page change it; opening a link or a detail page of another instance never does. It is kept in the URL (`?instance=local` or `?instance=<instance id>`, absent = All), never in the browser storage, so a reload or a shared link opens the same view. A link to data of one instance (a host's analytics, an address's requests, a block's evidence) carries `?on=<instance id>` instead. Under **All** the page then shows only that instance with a filter chip "Instance is <name>" (remove it with ×; it ends when you leave the page and never changes the selection); with another instance selected the page says "This is on <name>." with **Show <name>** and **Show all**. A detail page of another instance (`/i/<id>/…`) names its instance at the top; the selector keeps your choice, and picking another instance there opens the list page of that section. The selector exists only on a controller with at least one instance and only for users with a grant on all resources. Users and tokens whose grants are limited to single resources see no instances and no data of other instances. On a managed instance, on an instance without a fleet role and for such users every page works as before.

- **Merged lists:** Hosts, Certificates, DNS credentials, Access lists, Networks, Proxy profiles, Sites, Apps, Builds, Uptime monitors and status pages, Notification channels and rules, Error incidents, Blocked IPs and the Security overview show the rows of every selected instance with an **Instance** column. The group choice has **Instance** (on Hosts and Uptime monitors also instance + domain). Two instances may hold objects with the same name or ID: they stay separate rows, and a click opens the object on its own instance (`/i/<instance id>/hosts/<id>` and so on). Such a page shows "On <name>" and a link to the instance's own UI. **New …** with All asks on which instance; create dialogs have a **Runs on** field.
- **Cached lists:** the controller keeps the answer of each of these lists per instance (table `fleet_cache`) and answers from it at once, so a slow or offline instance never empties a list or makes the page wait. It fetches every list right after each connect, again every 60 seconds (with `If-None-Match`; an unchanged list costs only a 304), about one second after a change on the instance (the instance sends a change notice with the names of the changed lists, never data) and right after a write through the controller (the answer to the write waits up to 3 seconds for that refresh, so the page shows the change at once). The cache survives a restart of the controller, so an offline instance still shows its last data.
- **Age and state:** a line above the list names every instance whose part is not current: **offline** ("<name> is offline. Data from 5 minutes ago."), **stale** (connected, but the last fetch failed or is older than 150 seconds: "<name>: data from 3 minutes ago."), **version mismatch** (read-only, see below), "<name> does not give this controller the right to read hosts." (the instance's preset lacks the read scope), "could not be fetched (larger than 8 MiB)" and "<name>: no data yet.".
- **Live data:** the Dashboard, Analytics (summary, charts, top lists, requests), the Audit log, Notifications → History, uptime incidents and overview, Errors (groups, raw errors, chart) and security findings ask every selected instance at once and merge the answers, through the controller's live cache (below). An instance that does not answer within 1.5 seconds is named above the data ("<name>: loading…", or with its last answer "<name>: hosts as of 17:05:09, updating."); the others still show, and the page asks again after 2 seconds. The paged ones (audit log, notification history, analytics requests, raw errors, uptime incidents) load more rows on every instance at once, merged by time. The Dashboard starts with an **Instances** card (state and health problems of every instance).
- **More pages under All:** **Tokens** (one list with an Instance column; **Revoke** acts on the row's instance; a new token asks on which instance), **Notifications** (channels and rules of every instance; copies from the controller are read-only rows with the badge "Shared by <controller>"; test, edit and delete act on the row's instance; the browsers of a Web Push channel of another instance can be removed here, a browser subscribes only on the admin domain of the channel's instance), **Blocked IPs** (the counts are summed over the instances, the watch list, the history, the CrowdSec tab, **Check an address** and the **Allow list** tab show every instance, and every action runs on the row's instance; see [Shared allow list](#shared-allow-list)), **Apps** (runtimes of every instance with **Install** on a picked instance, one Protections section and one container memory line per instance), **Sites** (one storage line per instance with its quota; **Change** edits that instance's quota in place), the ping note of **Uptime** (names every instance where ping is not permitted), the untrusted proxy hints on the **Dashboard** and **Proxy profiles** (named by instance; **Trust this proxy** creates the profile on that instance, `settings:write`) and **Backups** (see below).
- **Load more:** Builds, Error incidents and the active Blocked IPs first show the cached newest page per instance (200, 200 and 500 rows) and then load older rows of every instance at once with **Load more**, merged by time.
- **Live cache:** the controller keeps every answer of a live operation (every operation of `get-fleet-live` and `post-fleet-live`, for the web UI and MCP alike) in memory, per instance, operation, path, query (and body) and the rights it was asked with (the caller's scopes on all resources and the instance's preset; a caller with other rights never gets an answer made for someone else). A fresh answer (15 seconds; domain expiry 10 minutes; apps system info, runtimes and the sites, uptime and notification settings 5 minutes; tokens, backups, backup settings, moved app folders, security findings, rules, the allow list, CrowdSec history and analytics, system history and proxy hints 1 minute) is served without asking the instance. Otherwise the controller asks the instance (one request per key at a time) and waits at most 1.5 seconds: an instance that has not answered by then gets its last answer with `stale: true` and `as_of` (unix ms), or `state: pending` without one; its request goes on (5 seconds, analytics 15 seconds) and fills the cache. An offline instance shows its last answer of up to 24 hours (`stale: true`, `as_of`, state `offline`). An answer that refused the request for its rights or login (for example `missing_scope`, 401, 403) drops the last answer of that key for good, and an instance that does not report its preset (an older version) shows no last answer after a failed request. Requests start at most 8 instance requests at once per instance (and for the controller itself); above that a request gets the last answer or `pending` at once. Keys used in the last 5 minutes are refreshed in the background before they expire (at most 2 requests at once per instance), so an open dashboard stays fast. A write through the controller and a change notice of the instance (every successful write on the instance sends one, also settings, tokens and backups) make every cached answer of that instance old at once; answers older than 24 hours, of removed instances or made with an instance preset that changed are dropped; the cache holds at most 64 MiB (least recently used first). The controller's own entry goes through the same cache and budget, keyed by the caller's whole principal (resource grants included), so a slow local query never holds up the other instances (only sessions get background refreshes; tokens and OAuth grants may be revoked meanwhile); a write on the controller or a change of its lists makes its own answers old. Saved filter alerts wait for the instances (no 1.5 s budget). Metrics `npme_fleet_cache_requests_total{result}` (`fresh`, `stale`, `pending`, `miss`) and `npme_fleet_cache_bytes`.
- **Live analytics:** **Live** with All opens one request stream per instance (this instance and every online instance with the same version, at most 10) and merges the rows by time.
- **CSV export:** with All, **Export CSV** downloads one file with the rows of every instance (`GET /api/v1/fleet/analytics/requests.csv`): the same 34 columns as the export of one instance plus a last column `instance` (the instance name), newest first (rows with the same time: this instance first, then the instances in the controller's order), at most 100,000 rows over all instances together. An instance that is offline, does not answer its first page or whose raw retention starts after the start of the range is left out; the answer names it in the header `X-NPME-Fleet-Skipped`, and the button names it next to the link. When an instance fails after the file has started, the download is aborted (an incomplete transfer), never a silently short file.
- **Settings and per-instance pages:** with one other instance selected, Settings shows that instance's feature cards (analytics, notifications, uptime, errors, scanner, CrowdSec, apps, builds, security, nginx) and saves them there; with All it shows this instance. Settings and the YAML export stay one instance at a time: every instance has its own settings and its own configuration, so a merged form or one YAML document for several instances would not say which instance a value belongs to. Pick the instance in the selector.
- **Uploads and imports:** with another instance selected, the upload zone of sites and apps, the **Deploy** tab, **Backups** (list, create, download, upload, delete, settings, remote copy, moved app folders), the config import and **Import** (NPM, history import) work on that instance. With All, **Backups** lists the backups of every instance with an Instance column; create and upload ask on which instance (**Runs on**), download, **Restore** and delete act on the row's instance; **Schedule and remote copy** shows the settings of every instance (a value all instances share once, a differing value per instance, the last backup, next run, last remote copy and last restore of each), **Edit the settings of** opens the forms of one instance below and **Apply to all instances** copies the schedule, keep count and the analytics/app-file choices of one instance to every other online instance (never the remote target or its secrets; the dialog lists saved, failed and skipped instances); the moved app folders of every instance are listed with **Delete** on the row's instance. On Settings with All, the notification settings work the same way. **Import** with All asks on which instance it runs. See [Deploy to instances](#deploy-to-instances).
- **Session operations through the controller:** when you are logged in on the controller with a session (not an API token), these work on another instance too: the restore of a backup (the restart wait follows the instance; your controller session stays), the setup wizard (`/i/<instance id>/wizard`, started from Settings with the instance selected; two-factor login is turned on in the instance's own UI, the HTTPS step tests the instance's admin domain and goes on without switching this browser), the admin port, and on **Account** the password of the instance's user, turning two-factor login off, renaming and deleting passkeys and unlinking single sign-on accounts. With All, Account is this instance's account and says so.
- **Local only:** the Fleet page, the OAuth consent, and the pairing steps of an instance: turning two-factor login on (the instance shows the secret key), adding a passkey (the browser binds it to the instance's admin domain), linking a single sign-on account (the provider returns to the instance's admin domain) and subscribing a browser to Web Push (the subscription belongs to the page's own origin). On another instance these places say so and link to its own UI.

**Proxy and rights.** Every action on another instance goes through the controller: `/api/v1/fleet/instances/{id}/api/v1/…` forwards the request over the fleet connection. The instance runs it with its fleet token cut down to your scopes on all resources on the controller, so your rights there = your global scopes ∩ the instance's preset. The audit log of the instance shows the actor kind `fleet` and "<controller> (<user>)". The controller drops the browser's cookies, `Authorization`, every `X-NPME-*` header (so forged fleet headers never arrive) and the forwarding headers before it forwards. Of the instance's answer it passes only an allow-list of headers (Content-Type for the API's own types, `Content-Disposition: attachment`, Content-Length, ETag, Last-Modified, Retry-After, Allow; any other content type becomes a download) and sets `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, so an instance that was taken over cannot run script on the controller's address. A 401 from an instance never signs you out of the controller; the page says that the instance refused the controller's access and points to the Fleet page. Operations that need a login session: when you are logged in on the controller with a session (not an API token), the controller tells the instance so (`X-NPME-Fleet-Session`, dropped from the browser's request like every `X-NPME-*` header), and the instance accepts it for the operations marked for it: trusting a git host key, the restore (prepare, status, confirm, cancel), the admin port (the controller may set `loopback`, it reaches the instance over the fleet connection, not port 8081), the setup wizard and its checks, changing the password (no cookie is returned), turning two-factor login off and listing, renaming and deleting passkeys. Their scopes still apply. Pairing steps (two-factor enroll and confirm, passkey registration, single sign-on link, OAuth consent, push subscription) and logout always need the instance's own session. A restore keeps the instance's fleet tokens, so the instance stays paired after it.

**Version rule.** Reads work with any version. Writes need the same major and minor version on both sides; otherwise the controller answers 409 `fleet_version_mismatch` with the hint "Update <instance> to <version>." (or "Update this controller to <version>." when the instance is newer), and the UI shows that instance read-only.

**Limits.**

- A cached list holds at most 8 MiB per instance; a larger answer is not stored (the old one stays, the line says "larger than 8 MiB").
- Paged lists in the cache hold only the newest page per instance: Builds 200, active Blocked IPs 500, Error incidents 200. Older rows come from the instances when you press **Load more** (not cached).
- Top lists with All are the sum of each instance's top list, not an exact top list over all instances.
- Unique visitors with All are the sum of each instance's visitors: one person who visits several instances counts once per instance.
- Live streams through the controller (Live analytics, app logs, build logs) count on the instance against its limit of 3 live streams per principal. All users of the controller act through the same fleet token, so they share these 3 streams per instance; a fourth is refused with `too_many_live_streams` (Live analytics names the instance and offers **Try again**).
- Request bodies through the controller are limited to 1 MiB, except the uploads listed in [Deploy to instances](#deploy-to-instances).
- MCP: one MCP connection to the controller controls every instance (argument `instance`, see [MCP server](#mcp-server-ai-agents)).

### Deploy to instances

Sites, apps, backups and imports of an instance can be uploaded on the controller. The controller streams the body through the fleet connection to the instance (npme never holds the whole body; nginx passes archives, backups and deploys without buffering), and the instance stores it with its own upload operation and checks its own limits again.

**Web UI.** Select the instance (or open the site or app from **All**). The **Versions** tab of a site or app has the upload zone, the **Deploy** tab the `npme deploy` command and the GitHub Actions workflows, **Backups** has upload and download, and the config import and **Import** (NPM) take their files. The proxied upload paths and their limits are the same as on the instance itself:

| Upload (on the instance, below `/api/v1/fleet/instances/{id}`) | Body | Time |
|---|---|---|
| `POST /api/v1/sites/{site}/versions`, `/api/v1/site-uploads`, `/api/v1/apps/{app}/versions`, `/api/v1/app-uploads`, `/api/v1/import/npm/upload` | 256 MiB | 10 minutes |
| `POST /api/v1/backups/upload` | 8 GiB | 60 minutes |
| `POST /api/v1/config/import` | 4 MiB YAML document (5 MiB JSON body) | 10 minutes |
| any other request | 1 MiB | |

A larger body is refused with 413 `body_too_large` before anything is sent to the instance. When the instance goes offline during an upload, the upload ends with 502 `fleet_unreachable`; upload it again when the instance is back. The restore of a backup needs a login on the instance itself (see below).

**GitHub Actions.** The workflow generator of a site or app on another instance offers that instance's hosts with the [deploy endpoint](#github-actions-push), and the workflow sends the archive straight to `https://<instance domain>/api/deploy`, never through the controller. **Create deploy token** creates the token on the instance (preset "Deploy one site" or "Deploy one app", expires after 365 days).

**`npme deploy --instance`.** The CLI deploys to an instance through its controller; `--site` / `--app` name the site or app on the instance.

```sh
export NPME_TOKEN=npme_...   # a token of the controller
docker run --rm -e NPME_TOKEN -v "$PWD/dist:/dist:ro" ghcr.io/niclas3332/nginx-proxy-manager-extended \
  deploy --url https://npme.example.com --instance edge --site shop /dist
```

- With `--url` (or `NPME_URL`) the address is the controller's admin UI. The CLI looks up the instance (name or ID) in `GET /api/v1/fleet/instances` and then sends everything through the controller's proxy: the upload, `--list`, `--rollback`, `--activate-version` and the build wait of an app.
- With `--deploy-url https://<controller domain>/api/deploy` (a host of the controller with the deploy endpoint) the CLI sends `POST /api/deploy?instance=<name or ID>&site=…|app=…` (upload only; an app waits on the server with `wait=true`, as on the instance). The controller forwards the archive to the instance's `upload-site-version` / `upload-app-version` with `source=push` and passes the instance's answer on (its JSON carries the instance's `$schema` field, whose host is `fleet`). An empty `instance=` is 422 `invalid_input`, so an empty CI variable never deploys to the controller's own site.
- Errors of this path: 409 `fleet_wrong_role` (not a controller), 403 `missing_scope`, 404 `not_found` (no such instance), 502 `fleet_unreachable` (offline, gone during the upload, or an answer that is not JSON), 409 `fleet_version_mismatch`, 413 `body_too_large`; the instance's own errors (for example 404 `site_not_found`) pass through.

**Tokens.**

- The token for `--instance` is a token of the controller with `sites:deploy` (apps: `apps:deploy`) on **all resources**; add `sites:read` / `apps:read` on all resources for `--list` and the build wait. The presets "Deploy one site" and "Deploy one app" are limited to one site or app and are refused (403 `missing_scope`), like every resource-limited grant on another instance. The instance's own preset for the controller must allow the scope too (Full admin or AI agent; Analytics read-only cannot deploy).
- Tokens created on an instance through the controller (Tokens page or **Create deploy token** with the instance selected) are created by the controller's fleet token, so they must expire. The web UI sets 365 days for the deploy presets and says "Tokens created through the controller must expire.". **Remove controller** on the instance (or `npme fleet-reset`) revokes them together with the fleet token: renew the CI secrets after that.

**Only in the instance's own UI:** the pairing steps (turning two-factor login on, adding a passkey, linking single sign-on, subscribing a browser to Web Push) and the OAuth consent. The restore, the setup wizard, the admin port and the other Account actions work through the controller for a user logged in there with a session (see [Proxy and rights](#fleet-multiple-instances)).

### Alerts

The instances and the controller watch each other, so you hear about an outage even when the affected server can no longer send anything.

| ID | Name | Sent by | Severity | Key |
|---|---|---|---|---|
| `fleet.instance_offline` | Fleet instance offline | controller | critical | instance ID |
| `fleet.instance_unhealthy` | Fleet instance problem | controller | warning | instance ID and check (`nginx_down`, `reload_failed`, `disk_low`) |
| `fleet.controller_offline` | Fleet controller offline | one instance | critical | `controller` |
| `fleet.peer_offline` | Fleet peer offline | one instance, only while the controller is offline | critical | instance ID |

- **Instance offline:** an instance was not connected for longer than the offline alert delay. If all instances drop within one minute of each other, the controller assumes it lost its own connection: it sends no alerts and records `fleet.controller_connection_lost` in the audit log.
- **Instance problem:** from the health report every 30 seconds: nginx is not running, the last reload failed or less than 1 GiB is free on the data disk.
- **Controller offline:** the instances keep a connection to each other (heartbeats every 15 seconds, nothing else: no data and no API access between instances). The controller counts as offline when no instance that this instance can reach has seen it within the delay. Only one instance sends the alert: the one highest in the controller's list among those that see each other; if it drops out, the next one takes over. An instance that lost only its own connection to the controller while another still sees it sends nothing. A network split can give one alert per side.
- **Peer offline:** while the controller is offline, the instance that sent **Controller offline** also reports instances that stopped answering. An instance it never reached (for example one in another network) is not reported offline.
- Every alert ends when the problem is over (the connection is back, the check passes). An alert whose message was not sent before that is dropped.

The instances send their alerts through the shared channels and rules (below), so they need no notification setup of their own.

### Shared notifications

By default the controller copies every notification channel (with its secrets), every rule and every browser push subscription to every instance, together with its Web Push key. A channel can be kept from single instances (see [Shared objects](#shared-objects)). So an instance routes its own events (certificate expiring, monitor down, …) like the controller does, and a browser subscribed on the controller also gets the pushes of the instances. Subscribe browsers on the controller. Changes reach the instances within a few seconds and at every reconnect.

- Copies are read-only on the instance (409 `fleet_managed`, badge **Shared by controller**). Change them on the controller.
- A rule with a host filter keeps only the hosts that exist on the instance (same kind and domains). A rule whose hosts do not exist there is skipped; `GET /api/v1/fleet` on the controller lists it in the field `skipped` of that instance.
- After **Remove controller** the copies stay as normal local objects, so nothing on the instance stops working.

Backups never contain the fleet tables or the `fleet.*` settings, and a restore keeps the instance's current fleet state. So a restored copy of an instance never connects as the original.

The Fleet page of the controller lists, per instance, the shared objects the instance could not take at the last sync (**Shared notifications not taken**), for example a channel whose name the instance already uses for its own channel, or a rule whose hosts do not exist there. Such an instance may send some of its own alerts nowhere until you fix the cause.

### Shared objects

The controller can also share certificates, DNS credentials and access lists. The choice is per object: the card **Share with instances** on the object's page (certificate page, DNS credential dialog, access list page, notification channel dialog) offers **None**, **All instances** or **Selected instances** and shows per instance whether the copy is there (**Copied**, **Waiting for the next sync**, **Skipped** with the reason, **Not shared**, **Offline**) and which hosts there use it. The card shows only on a controller with at least one instance, for users with `settings:write` and the kind's write scope on all resources.

| Kind | Default | What the instance gets |
|---|---|---|
| Notification channel | shared with all instances | the channel with its secrets, its browser push subscriptions; rules keep only the shared channels |
| Certificate | not shared | an uploaded (`custom`) certificate with the same certificate chain and private key |
| DNS credential | not shared | the credential with its values (usable for the instance's own DNS-01 certificates) |
| Access list | not shared | the rules, satisfy mode and users with the controller's password hashes (the same passwords work) |

- **Which certificates:** only uploaded certificates and Let's Encrypt certificates with the DNS challenge (else 422 `invalid_input`). The controller keeps renewing the certificate and the instances only get the result. An HTTP-01 renewal needs the domain to point to the controller; a domain served by another instance points there, so the renewal on the controller would fail.
- **Renewals:** a renewal or a new upload on the controller reaches every instance that has the copy within a few seconds (and at every reconnect and every 10 minutes). The instance stores it through its normal upload path: nginx is tested when a host uses the certificate, then reloaded. The copy keeps its ID, so hosts that use it keep working. The instance never renews a copy itself.
- **Read-only copies:** on the instance a copy shows the badge **Shared by <controller name>**; editing, renewing or deleting it through the web UI, a token, MCP or the REST API is 409 `fleet_managed` ("Shared by the fleet controller.", hint "Change it on the controller."). A YAML config import that would change a copy blocks that item with the code `fleet_managed`. Hosts on the instance may use a copy (choose it like any certificate or access list), and certificates of the instance may use a DNS credential copy.
- **Share while you pick:** on another instance opened through the controller (selector or **Runs on**), the DNS credential picker (certificate form, inline Let's Encrypt order of the host form), the certificate and access list pickers of the host form and the channel list of a notification rule also offer the controller's objects that the instance has no copy of yet, under **From <controller> — shared with <instance> when you save**. Choose one and save: npme first shares it with that instance (it adds the instance to **Selected instances**, or switches **None** to **Selected instances** with it), waits up to 30 seconds for the copy and then saves with the copy. The object stays shared with the instance; the share status (`get-fleet-share`) names the copy's ID as `copy_id`. A preview of a host is shown without the not yet shared certificate or access list. Without `settings:write` and the kind's write scope on the controller the entries are disabled with the reason, like certificates that cannot be shared and objects the instance skipped.
- **Name conflicts:** a local object with the same name is never overwritten. The copy is skipped ("the name is used by a local object") and listed on the Fleet page of the controller (card **Shared objects**, which also counts the copies per instance). Rename one of the two to fix it. When a certificate is renamed on the controller to a name the instance already uses, the copy keeps its old name and still gets every renewal.
- **Excluding a channel:** with **Selected instances** (or **None**) on a notification channel, an instance that is left out loses its copy and the copied push subscriptions of that channel; a rule whose only channels are excluded for that instance is not sent there, so its copy on that instance is deleted (the Fleet page lists no entry for it). The other instances keep it.
- **In use:** narrowing a share (for example **All instances** → **Selected instances**, or → **None**) or deleting a shared certificate or access list on the controller while a host on an affected instance uses the copy is refused with 409 `in_use` and the detail `Used by host "shop.example.com" on instance "edge".` Remove the copy from that host on the instance first, or keep sharing it with that instance. The controller asks each affected online instance at that moment (10 seconds); for an offline instance its last reported state counts, and an instance whose state the controller does not know does not block. If such an instance still uses the copy when the share ends, it keeps the object as a normal local object. A DNS credential copy that a local certificate uses stays local in the same way.
- **Controller removed, role off:** after **Remove controller** on the instance (its role goes back to off), after the controller removed the instance while it was online, and after `npme fleet-reset` every copy stays as a normal local object (editable, deletable), so nothing on the instance stops working. A certificate copy stays an uploaded certificate: renew it there by hand or replace it by an own Let's Encrypt certificate.
- **Secrets:** private keys, DNS credential values and password hashes travel only inside the fleet connection (SSH in the WebSocket). The instance stores them like its own objects of that kind. They never appear in an answer, the audit log (`fleet.share_updated` records kind, name, mode and instance names), the logs or the cached lists.
- **Size:** one sync sends at most 16 MiB. After the first sync only the changed objects are sent. A Let's Encrypt certificate needs about 5 to 10 KiB, so about 1,500 shared certificates fit into the first sync; an uploaded certificate can need up to about 130 KiB (64 KiB chain and 64 KiB key), so about 125 such certificates already fill a sync. Above the limit the sync fails with "the shared objects are too large to send" in the controller log and nothing is sent to that instance; share fewer objects with it.

### Shared allow list

The [scanner allow list](#allow-list-allow-and-forget) has a fleet part. On the controller, **Blocked IPs → Allow list** shows three kinds of entries: **Local** (this instance's own `allow_cidrs`), **Fleet list** (the controller's fleet allow list) and, on a managed instance, **Shared by <controller>** (the copy of the fleet list it got).

- **Fleet list:** up to 100 addresses or CIDRs, kept by the controller next to its own 100 local entries. It always applies to the controller itself and, by default, to every instance. The card **Share with instances** on the Allow list tab picks **All instances**, **Selected instances** or **None** for the instances (share kind `allow_list`). An instance takes the list at the next sync (within a few seconds) and stores it as its copy (up to 100 entries, separate from its own 100 local entries).
- **Effect:** an entry of the fleet list or the copy works like a local entry: the scanner blocker and CrowdSec never block an address in it, and active scanner blocks inside it are released at once. When an address is both a local entry and a fleet entry, removing the fleet entry keeps the local one, so the address stays protected.
- **Read-only copy:** on the instance the shared entries cannot be removed (409 `fleet_managed`, "Change it on the controller."). The instance can still add and remove its own local entries.
- **Allow** next to an active block or a CrowdSec decision (on the controller also under **All**) asks where: **This instance** (the local list of the row's instance) or **All instances** (the fleet list; the dialog names the instances it reaches). It releases the blocks inside the entry and, while CrowdSec is on, deletes the CrowdSec decisions whose value is exactly this address or range at the Local API of the instance that adds the entry (needs the machine login, see [Report scanner blocks to CrowdSec](#report-scanner-blocks-to-crowdsec)). An instance that uses another Local API skips the decision as `protected` instead.
- **Rights:** listing needs `logs:read`, adding and removing need `settings:write`, both on all resources (like editing `allow_cidrs`).
- **Instance rights:** an instance takes a list with entries only while the controller's rights there include `settings:write` on all resources (preset Full admin; not AI agent or Analytics read-only), because the list stops the scanner blocker and CrowdSec there. Otherwise it holds no copy (an empty list is taken with any rights, it changes nothing), and the controller's **Share with instances** card shows the instance as skipped with the reason. A preset change on the instance removes the copy at once; a preset with the right gets the list at the controller's next sync.
- **Fleet ends:** when the instance leaves the fleet (**Remove controller**, the controller removes it, `npme fleet-reset`) or the controller stops being the controller, the shared or fleet entries move into the local allow list, up to 100 entries in total; entries that do not fit are dropped and logged, and the audit entry (`fleet.controller_removed`, `fleet.role_changed` or `fleet.reset`) says how many. `npme fleet-reset` while npme runs writes the merged list to the database; the running npme uses it after the restart the command asks for, so do not change the scanner allow list or settings before that restart.

### Shared blocking rules and fleet blocks

**Blocking rules.** The controller shares its [blocking rules](#blocking-rules) (every rule field of the scanner settings, not the allow list and not **Never block private addresses**) with all or selected instances: card **Share the rules** on the Rules page (share kind `rules`, object `rules`, default all). An instance stores the copy (kv `fleet.rules_copy`) and uses it instead of its own rule fields; its own settings stay stored unchanged and apply again when the copy goes. The Rules page of the instance shows "Shared by <controller>", and a change of a rule field there is 409 `fleet_managed`. Single rules can be turned off on the instance with **Turn off on this instance** (overrides, see [Blocking rules](#blocking-rules)). An instance takes the rules only while the controller's rights there include `settings:write` on all resources; otherwise it keeps its own rules and the controller's share card names the reason.

**Fleet blocks.** A block made on one instance applies on every instance:

- Every automatic block of an instance (any rule, also a honeypot) is reported to the controller, which turns it into a **fleet block** with the same end (at most 30 days; a honeypot `forever` block has no end). The source is the instance's name. The controller's union [host sweep](#host-sweep) adds blocks that no single instance saw.
- **Block** on the controller with **All instances** (`block-ip` with `fleet: true`) makes a fleet block with reason `fleet:manual`.
- The controller keeps the list (fleet table `fleet_blocks`, at most 10 000 active; more → 409 `fleet_blocks_full` and the metric `npme_fleet_blocks_skipped_total{reason="fleet_full"}`) and shares it (share kind `fleet_blocks`, object `fleet_blocks`, card **Share the fleet blocks** on Blocked IPs, default all). Every instance, the controller included, holds a copy as a scanner block with the fleet block's ID and the reason `fleet:<rule>` (`fleet:host_sweep`, `fleet:manual`, `fleet:honeypot:<domain>`, …), marked **Fleet** on Blocked IPs. A copy replaces a local block of the same address. Each copy carries its **origin**, the instance that made the fleet block (`origin {instance_id, instance_name, blocked_at}` on the block rows; `local` = the controller, which is also the origin of a block an admin made); Blocked IPs and the address profile say "Blocked by <origin> for the fleet" and show its traffic and the requests that led to it on that instance (for a block an admin made: on every instance). Each instance applies its own [never-block set](#what-is-never-blocked): a copy of an address it never blocks is not applied. An instance whose 50 000 blocks are full skips the copy (`instance_full`).
- **Unblock** of a fleet block on the controller ends it everywhere (audit `scanner.fleet_block_ended`): the controller at once, the instances at the next sync (a few seconds). On an instance a fleet block copy cannot be unblocked, and an address it covers cannot be blocked again locally (409 `fleet_managed`).
- Only the instance that made the local block reports it to CrowdSec (alert push); copies are never pushed.
- An instance takes fleet blocks only while the controller's rights there include `scanner:write` on all resources (preset Full admin or AI agent); without the right it releases the copies it holds, and its own automatic blocks do not become fleet blocks.
- Audit on the controller: `scanner.fleet_block_created` (target, rule, source, expiry) and `scanner.fleet_block_ended`.

### Fleet addresses

The instances of a fleet never block each other: an uptime check from another instance, the fleet connection or a status page that reads another instance's data could otherwise look like a host sweep. Every address of a fleet member is a never-blocked **automatic fleet address** (Blocked IPs → Allow list, source "Fleet (automatic)", read-only, 409 `fleet_managed` on remove):

- on the controller and, inside the allow-list share, on every instance (only while the controller's rights there include `settings:write` on all resources, like the [shared allow list](#shared-allow-list)): the peer address of each instance's fleet connection (the address the controller reached) and the A/AAAA addresses of each instance's URL (re-resolved, last good answer kept);
- on each instance, whatever its rights: the controller's address as this instance saw it at the last connection (kv `fleet.controller_addr`);
- on each instance, whatever its rights and the allow list's share choice: the addresses of the other instances as this instance sees them on their fleet peer connections, which the instances' fleet keys authenticate (the client address of a peer's incoming connection, which is also the address its other traffic comes from, for example a CrowdSec agent that reports to a Local API on this instance, and the address this instance's own connection to the peer reached; kept in memory while the instance is in the fleet, learned again within seconds after a restart).

Automatic fleet addresses are also own traffic in the analytics (traffic class `own`, hidden by default in the analytics and in Live).

The Fleet page shows them: each instance row has its addresses with a copy button, the controller's header lists **Controller address as seen by the instances** with the number of instances that see each address, and a managed instance shows **Controller address**. REST: `list-fleet-instances` entries have `addresses {peer, url, at}`, `GET /api/v1/fleet` has `controller.controller_addresses[] {addr, instances}` on a controller and `managed.controller_addr` on an instance.

Services outside the fleet that check your hosts (an external uptime service, a monitoring server) are not fleet addresses: add them to the allow list (see [What is never blocked](#what-is-never-blocked)).

### Checks from several instances

An uptime monitor on the controller can run its check from several instances, so an outage of one network does not look like an outage of the service. The monitor form has the section **Locations** (only on a controller with at least one instance, for `http`, `tcp`, `ping` and `cert` monitors, never for default checks):

- **Check from:** **This instance** (default: only the controller checks), **Selected instances** (tick the instances, this one too if you want; 1 to 21 locations) or **All instances** (the controller and every instance of the fleet, also instances added later).
- **Down rule:** **All locations fail** (default: down only when every location fails), **Most locations fail** (down when more than half of the locations fail) or **Any location fails** (down as soon as one location fails). Each location counts as failed after the monitor's failure threshold of failed checks in a row.
- **Ignored locations:** a location without a recent result counts as `unknown` and is ignored by the rule: an instance that is offline or runs another npme version (at once), and a result older than 2 × interval + timeout + 30 seconds. When every location is unknown, the monitor is `unknown`: no up message is sent and an open incident stays open until a location reports again.
- **How it runs:** the controller sends the check to the instances over the fleet connection. Each instance checks the target from its own network (at most 8 checks at once, the first one at a random time within the interval, at most 60 seconds) and sends the results back every second. The instance stores nothing, keeps no incidents and sends no messages for these checks; the controller judges the results by its own clock (the instance sends the age of each result), keeps the state, the incidents, the uptime and the messages. The down message has the field `locations` ("Down from 2 of 3 locations: edge: timeout; …").
- **Check now** asks every location to check at once. The answer shows the controller's own result; the other locations update as their results arrive.
- **Monitor page:** the card **Locations** lists every location with state, response time, last check and last error; the monitor list shows "3 locations". The location states are held in memory: after a restart of the controller they are unknown until the next results arrive (a monitor that was down stays down meanwhile), and pausing or resuming a monitor starts them again from pending.
- **Rights:** an instance runs the checks only when the controller's rights there (the preset chosen at pairing) include `uptime:write` (Full admin and AI agent do; Analytics read-only does not). Otherwise the location shows "Not checked here: the controller's rights on this instance do not include uptime:write." and the controller sends that instance no check at all. When the preset changes, the instance drops or keeps its checks at once; the controller shows the reason, or sends the checks again, at its next sync, at the latest after 10 minutes. An instance with an older npme shows "Not checked here: this instance runs an older npme version."
- **Secrets:** secret header values and the basic auth password travel only inside the fleet connection. The instance holds them in memory only: never stored, logged, audited or returned, also not on its Fleet page.
- **Removed instances:** an instance that leaves the fleet stops checking at once and is no longer a location. A monitor whose selected instances are all gone checks from the controller only.
- **Config export:** `check_from.instances` names the instances; an import resolves the names (an unknown name blocks the monitor with `reference_missing`).
- **Role ends:** on an instance that is not (or no longer) a controller, a stored Check from counts as **This instance**: the monitor answers `check_from.mode` `local` and down rule `all`, a save that sends the old value back stores local (a new value other than local is still 422 `invalid_input`), and a YAML import of such a monitor imports it as local with the warning `check_from_local`.

### Status pages across instances

A [status page](#status-pages) can list monitors of other instances of the fleet, and a monitor of one instance can appear on pages of several instances. On the controller the monitor choice of the status page dialog lists the monitors of every instance, grouped by instance (the page's own instance first); a pick on another instance becomes a **remote entry**. Pages of an instance are edited on the controller with that instance selected (or on the instance itself, by instance and monitor name in the YAML import). A page holds at most 50 monitors, local and remote together.

- **Feed:** the controller resolves every remote entry and copies the public data of the monitor (state, uptime, one bar per day, the incidents of the last 14 days) from the instance that runs the monitor to the instance that serves the page. It runs every 60 seconds and 2 seconds after a change (a monitor changes state, a page is saved, an instance reconnects). It asks each instance once per run and history length (at most 500 monitors per request).
- **Offline:** the serving instance stores the copied data (fleet table `fleet_status_entries`) and builds the page from it, so the page keeps showing remote monitors while the controller or the other instance is offline, also after a restart. When the data is older than 180 seconds, the page shows "data from <time>" after the label (`data_from` in `/status.json`).
- **Public data:** the same as for a local monitor: the label, state, uptime, day bars and incidents. Instance names, monitor names (unless you use the monitor name as the label), IDs and the problem codes below are never public.
- **Names:** an entry is stored with the instance and monitor IDs and names. When the stored monitor no longer exists, the entry follows a monitor with the same name on that instance (so it can switch to another monitor with that name); an instance ID that no longer exists (the instance was removed and paired again) is resolved by the instance name. A page on the controller that lists a controller monitor holds it as a normal local entry.
- **Problems:** the dialog shows each remote entry's state in plain words: "Data from 2 minutes ago", or a problem: `instance_offline` (the instance with the monitor is offline), `instance_outdated` (it runs an npme version without this feature), `instance_not_found`, `missing_scope` (the controller's rights there do not include `uptime:read`), `monitor_not_found`, `ambiguous_name` (several instances or monitors have this name), `same_instance` (the monitor is on the page's own instance: add it again from that instance's list) or `snapshot_failed`. On a problem the last data stays.
- **Rights:** reading the data needs `uptime:read` in the controller's rights on the instance that runs the monitor. Storing it on the serving instance needs no scope: only the controller does that, through the fleet connection, and it writes only these entries.
- **Backups:** a backup does not contain the remote entries, and a restore keeps the ones the instance has. At the next start npme removes entries of pages that the restored data no longer has and entries on a position that a restored local monitor now holds.
- **Fleet ends:** when the serving instance leaves the fleet, its fleet tables are dropped, so its pages lose their remote entries (the local ones stay). Outside a fleet a page with a remote entry cannot be saved (422 `invalid_input`).

### Offline instances, other versions and removal

| | Instance offline | Instance with another npme version | Instance leaves the fleet |
|---|---|---|---|
| Shared allow list | keeps its copy (it still applies, also after a restart); changes arrive at the reconnect | the controller sends nothing; the last copy stays | the entries move into its local allow list (up to 100) |
| Shared blocking rules | keeps the copy and its overrides; changes arrive at the reconnect | the controller sends nothing; the last copy stays | its own rules apply again; the overrides are deleted |
| Fleet blocks | keeps its copies (they end at their own time); new and ended fleet blocks arrive at the reconnect; its own blocks are reported once it is back | the controller sends nothing; the copies stay until they end | the copies stay as normal blocks until they end; **Unblock** works on them again |
| Host sweep | counts only its own hosts | an older instance sends no reports and counts only its own hosts | counts only its own hosts |
| Automatic fleet addresses | stay never blocked | the last copy stays | the addresses are no longer never blocked |
| Checks from several instances | its location is `unknown` at once and ignored by the down rule | its location is `unknown`; an older instance gets no checks | it stops checking at once and is no longer a location |
| Status pages it serves | keep the last data and show "data from <time>" | keep the last data (an older instance gets no new data) | lose their remote entries |
| Its monitors on other pages | `instance_offline`, the last data stays | `instance_outdated`, the last data stays | `instance_not_found`, the last data stays |

While the controller is offline, the instances keep their copies and their status pages keep the last data; they run no checks for the controller (nobody takes the results). Their automatic blocks stay local until the controller is back, and the host sweep counts each instance alone.

### Turn the fleet off

- **Controller:** remove every instance, then **Stop being the controller**.
- **Managed instance:** **Remove controller**. An instance the controller removed while it was offline keeps its membership (and may report the controller as offline): press **Remove controller** on it too.

Back to off, npme revokes the fleet token (and every token created through it), drops every fleet table (`fleet_instances`, `fleet_copies`, `fleet_shares`, `fleet_cache`, `fleet_status_entries`, `fleet_blocks`, `fleet_goose_db_version`) and deletes the `fleet.*` settings (the fleet name, the offline delay, the fleet allow list or its copy too (its entries move into the local allow list first, see [Shared allow list](#shared-allow-list)), the blocking rules copy and the stored controller address). The scanner rule overrides are deleted; fleet block copies stay as normal blocks until they end. Only the instance's SSH key (`fleet.identity`) stays, so its fingerprint does not change.

Without the web UI, run `npme fleet-reset` (it does the same and deletes the SSH key too when npme is stopped):

```bash
docker exec npme npme fleet-reset
docker restart npme
```

While npme runs, the command keeps the SSH key and asks for a restart, so the running npme closes its fleet connections. With npme stopped: `docker run --rm --volumes-from <container> --user <owner of /data> -e NPME_MASTER_KEY_FILE=… <image> fleet-reset`. It prints what it did and records `fleet.reset` in the audit log. The other side still lists the instance: remove it there too.

### Limits

- The controller must reach the instance's admin domain. Two instances that cannot reach each other count as unreachable for each other (each decides about the controller alone), and an instance the controller cannot reach cannot be paired.
- Whoever takes over the controller can act on every instance with the rights of its fleet token and reads the shared secrets (notification channels, certificate keys, DNS credential values, access list password hashes). Protect the controller like the most important instance, and give instances a smaller preset when the controller does not need full admin.
- A status page on a managed instance can show the public state of any monitor of the fleet: whoever has `uptime:write` there can add a remote entry, and the entry errors (`monitor_not_found`, `ambiguous_name`) tell whether a monitor name exists on another instance.
- The controller stores the cached lists of every instance in its database (`fleet_cache`, never in backups). They contain what the lists show (host names, certificate names, blocked addresses, …), never secrets the API does not return.
- See [One dashboard](#one-dashboard) for the limits of the merged lists and live streams.

### REST, scopes, errors

Paths: `GET /api/v1/fleet`, `PUT /api/v1/fleet/settings`, `PUT /api/v1/fleet/role`, `POST /api/v1/fleet/connection-text`, `POST /api/v1/fleet/instances`, `PATCH`/`DELETE /api/v1/fleet/instances/{id}`, `POST /api/v1/fleet/instances/{id}/reconnect`, `PUT`/`DELETE /api/v1/fleet/controller`, and on a controller the share choices `GET /api/v1/fleet/shares` (`list-fleet-shares`: every certificate, DNS credential, access list and notification channel with `mode` `none|all|selected`, `instances` and per instance `status` `copied|pending|skipped|not_shared|offline`, `reason`, `used_by`), `GET`/`PUT /api/v1/fleet/shares/{kind}/{id}` (`get-fleet-share`, `update-fleet-share` with `{mode, instances}` and `dry_run`; kinds `certificate`, `dns_credential`, `access_list`, `notify_channel`, `allow_list` with the object ID `allow_list`, `rules` with the object ID `rules` and `fleet_blocks` with the object ID `fleet_blocks`). All need `settings:write` on all resources; setting the role, creating a connection text and changing or removing the controller also need a login session (not a token). The share operations also need the kind's scope (`certs:read|write`, `hosts:read|write`, `notifications:read|write`, for the allow list and the rules `logs:read` and `settings:write`, for the fleet blocks `logs:read` and `scanner:write`); only uploaded or DNS-01 certificates can be shared (else 422 `invalid_input`). Narrowing a share, or deleting a shared certificate or access list, while a host on an affected instance uses the copy is 409 `in_use` ("Used by host … on instance …."): an online instance is asked at once (10 s), else its last reported state counts, and an instance without a known state does not block.

One dashboard (login session or token; the data follows the scopes of each operation): `GET /api/v1/fleet/instances` (the instance selector: `role`, `local`, `instances` with state, version, `compatible`, `ui_url` and health; empty without a grant on all resources), `GET /api/v1/fleet/lists/{operation}?instance=all|local|<id>` (the cached answer per instance: `instances[]` with `id`, `name`, `state` `online|offline|stale|version_mismatch` (live answers also `pending`), `fetched_at`, `error`, `body` (live answers also `stale` and `as_of`); operations `list-hosts`, `list-certificates`, `list-dns-credentials`, `list-access-lists`, `list-networks`, `list-proxy-profiles`, `list-sites`, `list-apps`, `list-git-sources`, `list-builds`, `list-uptime-monitors`, `list-status-pages`, `list-notification-channels`, `list-notification-rules`, `list-scanner-blocks`, `list-error-incidents`, `get-security-overview`), `GET /api/v1/fleet/live/{operation}?instance=…&cursors=<JSON object instance → cursor>&<the operation's own query>` (asks the instances now; operations `get-analytics-summary`, `get-analytics-timeseries`, `get-analytics-top` and `get-analytics-values` (with `dimension`), `get-analytics-split`, `list-analytics-requests`, `list-audit`, `list-errors`, `list-error-groups`, `get-error-timeseries`, `list-notification-events`, `list-security-findings`, `list-uptime-incidents`, `get-uptime-overview`, `get-scanner-status`, `list-scanner-blocks`, `check-ip-block`, `list-scanner-allow-list`, `get-crowdsec-status`, `list-crowdsec-decisions`, `get-crowdsec-analytics`, `list-crowdsec-history`, `list-tokens`, `list-builds`, `list-error-incidents`, `list-broken-endpoints`, `get-apps-system`, `list-runtimes`, `get-sites-settings`, `get-uptime-settings`, `list-backups`, `list-proxy-profile-suggestions`, `list-domain-expiry`, `get-system-status`, `get-system-history`, `get-threats`, `list-threat-addresses`, `get-threat-address` (with `ip`), `get-honeypot-stats`), `POST /api/v1/fleet/live/{operation}?instance=…` (`post-fleet-live`: the same for a read with a JSON body, operation `check-ip-blocks`; the body (at most 64 KiB) goes to every instance of the same npme version, other versions get `instance_outdated`), `GET /api/v1/fleet/analytics/requests.csv?instance=all|local|<id or name>&<the analytics filters>` (`export-fleet-analytics-requests`, `analytics:read` on all resources; the instances left out are named in `X-NPME-Fleet-Skipped`; `host` other than `_` with `instance=all` is 422 `invalid_input`, because a host ID belongs to one instance) and the proxy `/api/v1/fleet/instances/{id}/api/v1/{path}` (any method). The local entry of a list or live answer is this instance's own answer for the caller. A caller without the operation's read scope on all resources gets entries with `error: missing_scope` and no body. Entry errors: `missing_scope`, `not_fetched`, `instance_missing_scope`, `list_too_large`, `instance_unreachable`, `instance_offline`, `instance_timeout`, `response_too_large`, `invalid_answer`, `instance_outdated` (another npme version and the query has `filter` conditions) or the instance's own problem code. The fleet token of a controller can call none of these on an instance (403 `session_required`), and the proxy refuses the instance's own fleet operations (403 `fleet_chain_refused`). There are no MCP tools for the fleet; the scanner allow-list tools take `fleet` like the REST operations below.

Fleet fields of other operations: the scanner allow list (`list-scanner-allow-list` entries have `source` `local|fleet|shared|auto` and `shared_by`; `add-scanner-allow-entry` takes `fleet: true` and `remove-scanner-allow-entry` takes `fleet=true` for the fleet list, controller only, else 409 `fleet_wrong_role`; removing a shared or automatic entry on an instance is 409 `fleet_managed`); blocks (`block-ip` takes `fleet: true` on a controller, see [Shared blocking rules and fleet blocks](#shared-blocking-rules-and-fleet-blocks); block rows have `fleet`); the rules (`get-scanner-rules` has `source` and `controller`, `update-scanner-rule-overrides` works only with shared rules, else 409 `fleet_not_managed`); uptime monitors (input `check_from {mode: local|selected|all, instances: [instance ID or name, or local]}` and `down_rule` `any|majority|all`, controller only, else 422 `invalid_input`; output adds `check_from.instance_names` and `locations[]` with `id`, `name`, `state` `pending|up|down|unknown`, `last_check_at`, `last_ms`, `last_error`, `status_code`); status pages (entries take `instance` (an instance ID, or `controller`) with `monitor_id`, or `instance_name` with `monitor_name`; the answer adds `fetched_at` and `error` (the problem codes of [Status pages across instances](#status-pages-across-instances)); the public page adds `data_from`). The fleet connection itself (not reachable with a token) carries the checks (`/fleet/probes/check`, results as notices) and the status data (`/fleet/status-entries`, `/fleet/status-snapshot`, `/fleet/status-feeds`); the snapshot answers 403 `missing_scope` unless the controller's rights on the instance include `uptime:read` on all resources. Error codes: `fleet_role_in_use` (409, the role cannot change while instances or a controller exist), `fleet_wrong_role` (409), `fleet_conn_text_invalid` (422), `fleet_pairing_invalid` (422, the text is used, expired or replaced), `fleet_host_key_mismatch` (422), `fleet_already_managed` (409), `fleet_unreachable` (502), `fleet_not_open` (404, on the fleet paths of the admin host), `fleet_managed` (409, a shared copy), `fleet_unavailable` (503), `admin_host_required` (409), `name_taken` (409), `fleet_version_mismatch` (409, a write to an instance with another major.minor version), `fleet_chain_refused` (403), `fleet_not_managed` (409, rule overrides without shared rules), `fleet_blocks_full` (409, 10 000 fleet blocks). Audit actions: `fleet.role_changed`, `fleet.pairing_created`, `fleet.paired`, `fleet.instance_added`, `fleet.instance_updated`, `fleet.instance_removed`, `fleet.controller_rights_updated`, `fleet.controller_removed`, `fleet.controller_connection_lost`, `fleet.reset` (`npme fleet-reset`), `fleet.share_updated` (kind, name, mode, instance names), `settings.fleet_updated`.

## Tracking and analytics

nginx sends every HTTP request of every host (and of the default server) as one JSON line to `npme` over a unix socket in `NPME_RUN_DIR`. `npme` stores it in its own analytics tables (prefix `an_`): with SQLite in `<data>/analytics.db`, with PostgreSQL in the same database as the configuration. Stream hosts are not tracked. Turn storage off with `NPME_ANALYTICS=off`; the metrics (below) still count. If the analytics database cannot be opened, `npme` logs an error and keeps running without analytics; the analytics endpoints then answer 503 `analytics_unavailable`.

Stored per request: time, host and domain, method, path, query (parameters such as `token`, `password`, `key`, `secret`, `code`, `session` or `sig` are removed, also in the referrer), status, HTTP version, bytes sent and received, request time, upstream time, address and status, client IP (depending on the privacy level), country, region, city, ASN and organization, browser, OS, device type, bot flag, referrer and its domain, TLS version, cache status, request ID, `CF-Ray` (only from a trusted proxy profile) and a visitor hash. The visitor hash is built from IP, user agent, domain and a random salt per UTC day; the salt of a past day is deleted, so a visitor cannot be followed across days. The API never returns visitor hashes.

Privacy levels:

| Level | Stored IP | Top IPs | Geo | Unique visitors |
| --- | --- | --- | --- | --- |
| `full` | full IP while the raw request is kept | yes | yes | yes |
| `anonymize_after` (default, 7 days) | full IP, truncated after `anonymize_days` | for `anonymize_days` | yes | yes |
| `anonymous` | IPv4 /24, IPv6 /48 (for example `203.0.113.0/24`) | network ranges only | yes | yes |
| `no_ip` | none | no | yes | yes |
| `off` | nothing per request | no | no | no |

The geo lookup uses the full IP before it is truncated. A host can override the global level with its `privacy` field (`""` = use the global setting); requests for unknown domains (default server) follow the global level. A stricter level also applies to requests that are already stored; a looser level never restores removed data. On requests that are already stored, `no_ip` and `off` only remove the IP: these rows stay until the raw retention deletes them (`off` stores no new rows). Truncating or removing stored IPs (after `anonymize_days`, or after a change to a stricter level) runs once an hour, so it can lag up to one hour. `off` still counts the request in `/metrics`.

Retention: raw requests are kept `raw_retention_days` (default 30). Rollups per minute (kept 7 days), per hour (1 year) and per day (forever) count requests, bytes, request time and upstream errors by host, domain, country, status class and bot flag. Daily unique visitors (humans only) and daily top lists (top 100 per host and domain: paths, referrers, browsers, OS, devices, ASNs) are kept forever. All days are UTC days.

Size: with SQLite and the default retention (30 days of raw requests), the analytics work well up to about 20 requests per second on average (about 50 million stored requests). Above that, use PostgreSQL (`NPME_DB_DRIVER=postgres`): queries over raw requests get slow on a large SQLite file.

Request bursts: nginx sends each log line as one datagram and drops a line when the socket queue is full. On Linux this queue holds only 10 datagrams by default (`net.unix.max_dgram_qlen`, set per container), so a burst of requests can lose lines: they are then neither stored nor counted in `/metrics`. Start the container with a larger queue; `npme` logs a warning at start when the value is below 512.

```sh
docker run ... --sysctl net.unix.max_dgram_qlen=512 ...
```

```yaml
services:
  npme:
    image: ghcr.io/niclas3332/nginx-proxy-manager-extended:latest
    sysctls:
      net.unix.max_dgram_qlen: 512
    stop_grace_period: 30s
```

Stopping: when the container stops, `npme` first handles the log lines it has read (up to 5 s) and then stores the queued requests (up to 8 s); requests that are not stored by then are counted in `npme_ingest_dropped_total{reason="shutdown"}`. Docker kills a container 10 s after `docker stop` by default, so give it more time: `docker run --stop-timeout 30` (Compose: `stop_grace_period: 30s`).

Settings (`analytics:read` to read, `settings:write` to change; recorded in the audit log):

```sh
curl -sk -b cookies.txt -X PUT https://<host>:8081/api/v1/settings/analytics -H 'Content-Type: application/json' -H 'X-NPME-Request: 1' \
  -d '{"privacy":"anonymize_after","anonymize_days":7,"raw_retention_days":30,"bots":"store"}'
```

`bots: drop` stores no rows for bot requests (they are still counted in `/metrics`).

Own traffic: every request is stored with a traffic class, also in the rollups, daily visitors and top lists, so hiding works on long ranges too. `own` = an address of the scanner's never-block entries (its CIDRs, hostname entries and the fleet's addresses) or of the analytics setting `own_extra` (IP addresses, CIDRs and up to 20 host names, at most 100 entries; host names are resolved every 5 minutes and the last good answer is kept); `special` = loopback, private ranges (RFC 1918, `fc00::/7`), link-local and `100.64.0.0/10`; `check` = npme's uptime probes (`npme-uptime/…`) and app health checks (`npme-health`); `honeypot` = a request to a honeypot host (never hidden); everything else is `remote`. The class is set when the request is stored and works like a filter on stored data: when the own set changes (an entry added or removed, a host name that resolves to another address, a fleet address that comes or goes), npme relabels the stored requests about a minute later. Raw requests of the whole UTC days within the raw retention whose address is still stored in full get their class again (`own`, `special` or `remote`; `check` and `honeypot` requests keep theirs), the rollups move with them and closed days are closed again. Requests whose address the privacy level already truncated or cleared, and daily data older than the raw retention, keep the class they were stored with. The setting `hide` (`own`, `special`, `checks`, all `true` by default) decides what the analytics answers leave out; every query, the CSV export and the live stream take `traffic` = `all`, `remote` (with honeypot requests) or `local` (special, own and check), and answers say `hidden: true` when a class was left out. Request rows carry `traffic`, `blocked` (the check that refused the request: `scanner`, `crowdsec`, `ua`, `rate`, `conn`, `appsec`, `captcha`, `deny`, `misdirected`, `honeypot`) and `rule` (the blocking rule it hit); the CSV export has the last columns `blocked` and `rule`.

Queries need the `analytics:read` scope (a token limited to some hosts sees only those hosts):

- `GET /api/v1/analytics/summary`: requests, visitors, bytes, error rate, average request time; `compare=previous` adds the previous range.
- `GET /api/v1/analytics/timeseries`: buckets per minute, hour or day (chosen from the range), `group_by` = `none`, `host`, `country` or `status_class`.
- `GET /api/v1/analytics/top/{dimension}`: `domains`, `paths`, `referrers`, `browsers`, `os`, `devices`, `countries`, `asns`, `status`, `ips`, `slowest_paths`, `bots`. Keys of the top lists are cut at 512 characters, so a longer path from a top list does not match the exact `path` filter.
- `GET /api/v1/analytics/requests`: raw requests, newest first, with a cursor.
- `GET /api/v1/analytics/split`: requests, visitors and requests per status class (`s2xx`, `s3xx`, `s4xx` with `s403` and `s404`, `s5xx`) with one point per bucket; `compare=true` adds `previous` (the range of the same length right before). The classes come from the rollups; 403 and 404 only from raw rows, so they are `null` when the range starts before the raw retention. `source` is `rollup` or `raw` (a raw-only filter).
- `GET /api/v1/analytics/values/{dimension}?q=`: the values of a dimension that contain `q` (ignoring case), by requests, for filter suggestions: the dimensions of the top lists without `slowest_paths` and `bots`, plus `methods` and `user_agents` (raw rows only). When the answer needs raw rows and the range starts before the raw retention, `source` is `none` and `items` is empty.

Long-lived connections (WebSocket upgrades with status 101 and server-sent events answers with `Content-Type: text/event-stream`) count as requests and bytes, but never in response times: averages, `slowest_paths`, the response-time chart, the `npme_http_request_duration_seconds` histogram and the passive uptime check leave them out; a raw request has `long_lived: true`, and its `request_ms` is how long the connection stayed open.

All take `from` and `to` (unix ms or RFC 3339, default the last 24 hours) and the filters `host`, `domain`, `country`, `status_class` and `bots` (`include`, `exclude`, `only`). Ranges older than the raw retention are answered from the rollups; lists that need raw data answer 422 `range_outside_raw_retention` there. A query that runs longer than 15 s answers 503 `analytics_query_timeout`.

Filter conditions: repeat `filter=field:op:values` (at most 20 conditions with at most 20 values each). All conditions and the single filters must match (AND); the values of one condition are alternatives (OR), separated by commas (`\,` is a comma and `\\` a backslash inside a value). Fields `domain`, `path`, `referrer_domain`, `browser`, `os`, `method`, `user_agent` take `is`, `not`, `contains`, `prefix` (the last two ignore case); `status` and `asn` take `is`, `not`, `between` (`low,high`); `country`, `device`, `bot` (`true`/`false`), `status_class` (1–5), `blocked` (why npme refused the request: `none`, `scanner`, `crowdsec`, `ua`, `rate`, `conn`, `appsec`, `captcha`, `deny`, `misdirected`, `honeypot`), `rule` (the scanner rule the request hit: `none`, `attack_paths`, `default_server`, `no_user_agent`, `user_agents`, `honeypot`) and `ip` take `is`, `not`. An `ip` CIDR also matches truncated IPs inside it; `not` keeps rows without IP. `domain` conditions and `country`, `status_class`, `bot`, `blocked`, `rule` conditions also work on the daily data; every other condition needs a range inside the raw retention (else 422 `range_outside_raw_retention`). The live stream applies the conditions on the server. In a fleet, an instance of another npme version gets no query with conditions (entry error `instance_outdated`; the fleet CSV leaves it out).

```sh
curl -sk -H 'Authorization: Bearer npme_...' 'https://<host>:8081/api/v1/analytics/top/paths?from=2026-12-01T00:00:00Z&domain=app.example.com'
curl -sk -H 'Authorization: Bearer npme_...' 'https://<host>:8081/api/v1/analytics/summary?filter=path:prefix:/api&filter=status:between:500,599'
```

### Saved filters (segments)

Any set of filters can be saved under a name (for example "Retro plugin" = `domain:is:retro.example` and `browser:is:Java`) and applied with one click on every analytics view. Saved filters are shared by all admins of the instance and stored in the setting `analytics.segments` (at most 100).

- Fields: `name` (1–100 characters, unique ignoring case; a duplicate is 409 `segment_exists`), `filters` (conditions as for `filter`, at most 20; a bad one is 422 naming `filters[i]`), `host` (a host ID or `_`), `bots`, `traffic` (empty, `all`, `remote`, `local`), `range` (`24h`, `7d` (default), `30d`, `90d`), `pinned` (a dashboard card with requests, visitors, the status split and a small chart), `compare` (the card compares with the previous range) and `alert`.
- `fleet: true` (fleet controller only, else 409 `fleet_wrong_role`): the saved filter is kept on the controller and runs on every instance under **All** through the live operations (there is no copy on the instances); a card then sums the instances. A fleet saved filter names a host of one instance as `<instance ID>:<host ID>` (`local:<host ID>` for the controller).
- Alert (optional): `metric` `requests`, `share_2xx`, `share_4xx`, `share_403`, `share_404` or `share_5xx` (percent of the requests), `op` `above` or `below`, `threshold` (requests 0 or more, shares 0–100), `window_minutes` (15–1440, default 60), `min_requests` (shares only, default 20: a window with fewer requests is not evaluated). npme evaluates every 5 minutes and raises `analytics.segment_alert` once; one evaluation on the other side of the threshold resolves it. A fleet saved filter is evaluated on the controller over itself and every online instance of the same version; the instances it could not count are named in the event (`skipped`).
- Paths: `GET /api/v1/analytics/segments` (`analytics:read` on all resources), `POST /api/v1/analytics/segments`, `PUT`/`DELETE /api/v1/analytics/segments/{id}` (`settings:write` on all resources, `dry_run`; audit `analytics_segment.created|updated|deleted` with the name; an unknown ID is 404 `segment_not_found`, 503 `segments_unavailable` when the saved filters cannot be served). The local saved filters are part of the YAML export as `segments` (host by name); fleet saved filters are not.

### GeoIP

IP geolocation by DB-IP, https://db-ip.com, licensed CC BY 4.0. `npme` downloads the free DB-IP Lite city and ASN databases to `<data>/geoip` at start and checks once a day for a new monthly release (only while analytics storage is on). To use MaxMind GeoLite2 instead, set `NPME_MAXMIND_ACCOUNT_ID` and `NPME_MAXMIND_LICENSE_KEY` (free MaxMind account). `NPME_GEOIP=off` turns the downloads off; databases that are already in `<data>/geoip` (`city.mmdb`, `asn.mmdb`, MaxMind DB format) are still used. Without a database, the geo fields stay empty.

### Importing history from accesslog-collector

If an accesslog-collector instance has the request history of your old setup, npme can add it to the analytics, so charts reach back before npme. Open **Import** (Administration) and use the card **Accesslog-collector**.

1. Enter the URL of the collector's API. npme reads its hosts through that API (`GET /api/hosts`, `GET /api/logs`); it never touches the collector's database.
2. Match every collector host to an npme host (npme suggests hosts with the same domain) or choose **Skip**. The matching lives for one hour.
3. Choose the days (whole UTC days) and start. The import runs in the background, one UTC day at a time; the page shows the progress.

Rules:

- **Only days before npme's own data are imported.** The day on which npme stored its first request, and every later day, are never imported: they would be counted twice. The page shows the first day that is already counted.
- **The start date decides what is possible later.** npme remembers how far it imported each source. Days before the start date you chose cannot be imported later for that source: a skipped range stays a gap. The default start date is the first day of the collector's data.
- Each row goes through the privacy level of the npme host it is stored for (`off` skips it, `anonymous` and `no_ip` shorten or drop the address; with the level "anonymize after" the address is shortened after that time), and bots are dropped when your settings say so. Visitor counts per day work; the salt for them is kept in memory during the import and never stored.
- The counts shown (**queued**) are rows npme handed to its writer, not a guarantee that each one is stored. Rows the page calls skipped have no matching host, an unusable timestamp or the privacy level `off`.
- Imported rows do not go to the live view or to the request metrics. Raw rows are kept for the raw retention (default 30 days); the daily values stay.
- One import runs at a time (409 `accesslog_import_running`), and one range per instance: a day that an earlier import already covered is not imported again, also not from another collector. **Cancel** stops the import at once: npme removes the rows of the unfinished day, and the next start imports that day again whole. After a restart, npme removes the unfinished day and imports it again whole.
- Needs `settings:write`. Audit: `accesslog_import.completed`. It is not available through MCP. Paths: `POST`/`GET`/`DELETE /api/v1/import/accesslog` (open, show, discard) and `POST /api/v1/import/accesslog/run`.

## Metrics

`GET /metrics` on the admin port serves Prometheus metrics: requests, request time, bytes and upstream errors per host (`npme_http_*`, `npme_upstream_errors_total`; `host` is the host ID, `_` the default server), `npme_host_info{host,name}`, certificate expiry, ingest counters, database sizes (`npme_db_size_bytes{db}`; with PostgreSQL `config` is the size of the whole database, analytics tables included), `npme_nginx_up`, the MCP tool calls (`npme_mcp_tool_calls_total{tool,outcome}`), the notification counters (`npme_notification_events_total{type}`, `npme_notification_events_dropped_total`, `npme_notification_deliveries_total{channel_type,outcome}`; outcome is `sent`, `failed` or `suppressed`), the uptime metrics (`npme_uptime_monitor_up{monitor,name,type}` is 1 for up and 0 for down, `npme_uptime_response_seconds{monitor}`, `npme_uptime_checks_total{type,result}` with result `ok`, `failed` or `unknown`, `npme_uptime_records_dropped_total` for check results that could not be stored), the error metrics (`npme_error_log_lines_total{result}` with result `classified`, `ignored` or `invalid`, `npme_errors_total{cause}`, `npme_errors_dropped_total{reason}` with reason `queue_full`, `shutdown`, `held_full`, `buffer_full` or `store_failed`, `npme_error_spikes_open`), the site metrics (`npme_site_deploys_total{source,result}` with source `upload`, `upload_url`, `push`, `release` or `git` and result `ok` or `failed`, `npme_site_release_checks_total{result}` with result `not_modified`, `unchanged`, `deployed`, `failed`, `rate_limited` or `skipped`, `npme_site_storage_bytes` for the stored versions of all sites), the app metrics (`npme_app_up{app}` is 1 while the app runs and is healthy, `npme_app_memory_bytes{app}`, `npme_app_cpu_ratio{app}` in cores, `npme_app_processes{app}`, `npme_app_restarts_total{app,reason}` with reason `crash`, `start_timeout`, `unhealthy` or `memory`, `npme_app_builds_total{result}` with result `ok` or `failed`, `npme_app_guard_stops_total`; `app` is the app name), the git build metrics (`npme_builds_total{target,result}` with target `site` or `app` and result `succeeded`, `failed`, `cancelled` or `superseded`, `npme_build_duration_seconds{target}` (histogram), `npme_build_queue_length`, `npme_git_polls_total{result}` with result `unchanged`, `changed` or `failed`, `npme_git_webhooks_total{result}` with result `accepted`, `ignored`, `bad_signature`, `unknown` or `rate_limited`, `npme_previews{target}`), the container memory (`npme_container_memory_working_set_bytes`, and `npme_container_memory_limit_bytes` when the container has a memory limit; cgroup v2 only), the scanner metrics (`npme_scanner_hits_total` (requests with a rule hit), `npme_scanner_blocks_total{reason}` with reason `auto` (rule and honeypot blocks), `manual` or `fleet` (fleet block copies applied here), `npme_scanner_blocked_ips`, `npme_fleet_blocks_skipped_total{reason}` with reason `fleet_full` (10 000 fleet blocks on the controller) or `instance_full` (50 000 blocks on this instance), `npme_scanner_blocked_requests_total`, `npme_scanner_tracker_full_total` for hits of new addresses that were not scored because 50000 addresses are tracked), the fleet live cache of a controller (`npme_fleet_cache_requests_total{result}` with result `fresh`, `stale`, `pending` or `miss`, `npme_fleet_cache_bytes`, see [One dashboard](#one-dashboard)), the backup metrics (`npme_backup_last_success_timestamp_seconds`, `npme_backup_last_size_bytes`, `npme_backup_runs_total{kind,result}`, `npme_backups_bytes`, see [Backups and restore](#backups-and-restore)), the security metrics (`npme_security_findings{severity}`, `npme_security_scans_total{result}` with result `ok` or `failed`, `npme_security_last_success_timestamp_seconds`, see [Security scanning](#security-scanning)) the identity metrics (`npme_oauth_tokens_issued_total{grant_type}` with grant type `authorization_code` or `refresh_token`, `npme_crowdsec_syncs_total{result}` with result `ok` or `failed`, `npme_crowdsec_skipped_total{reason}` with reason `unsupported_type`, `unsupported_scope`, `invalid_value`, `range_too_large`, `protected` or `limit`, `npme_crowdsec_decisions{scope}` with scope `ip`, `range` or `other`, `npme_crowdsec_blocked_addresses`, `npme_crowdsec_last_success_timestamp_seconds`, `npme_crowdsec_alerts_total{result}` with result `sent`, `failed` or `dropped`, `npme_crowdsec_appsec_requests_total{result}` with result `allow`, `block` or `error`, `npme_crowdsec_captcha_total{result}` with result `solved`, `failed` or `error`, `npme_access_log_file_lines_total{result}` with result `written` or `dropped`, see [CrowdSec](#crowdsec)) and the Go process metrics. The metrics count at every privacy level and with `NPME_ANALYTICS=off`.

`/metrics` needs a session or a token with the `metrics:read` scope on all resources (included in the `analytics-readonly` preset). `NPME_METRICS_PUBLIC=1` serves it without authentication on the admin port only (`NPME_ADMIN_ALLOW` still applies); through an admin host, `/metrics` always needs `metrics:read`. When the admin port is limited to this machine (see [Security](#security)), scrape `https://<admin domain>/metrics` with a token instead.

```yaml
scrape_configs:
  - job_name: npme
    scheme: https
    tls_config:
      insecure_skip_verify: true # self-signed admin certificate
    authorization:
      credentials: <token with metrics:read>
    static_configs:
      - targets: ["192.0.2.10:8081"]
```

## Notifications

npme can tell you when something needs attention. The flow has three parts: a **channel** says where a message goes, a **rule** says which events go to which channels, and the **history** shows what happened. Open **Notifications** in the web UI (needs the scopes `notifications:read` and `notifications:write`; deleting needs `notifications:delete`).

### Channels

| Type | What you enter |
|---|---|
| E-mail (SMTP) | Server, port (587), encryption (`starttls`, `tls` or `none`), username, password, sender address, 1 to 10 recipients. `none` cannot be used with a username. |
| Pushover | User key, API token, optional device. |
| Browser push (Web Push) | Nothing. Browsers subscribe on the admin domain (see below). |
| Webhook | Format (`json`, `discord`, `slack` or `custom`), URL, optional extra header. The `custom` format needs a [template](#webhook-templates). |
| ntfy | Server (default `https://ntfy.sh`), topic, optional access token. |
| Gotify | Server and application token. |
| Telegram | Bot token and chat ID (a number or `@channelname`). |

Passwords, tokens, webhook URLs and topics are stored encrypted like DNS credentials and are never shown again. If you send new secrets when you edit a channel, they replace all old ones. If you change the SMTP host, port or encryption, or the ntfy/Gotify server, you must enter the secrets again.

**Send test** sends a test message to one channel at once, ignoring rules, repeat and quiet hours. It shows whether the send worked. At most 10 tests per minute.

### Rules

A rule connects event types, an optional host filter and one or more channels. A rule with the event type `*` matches every event type that you can select. npme has 33 event types; 32 can be selected (`GET /api/v1/notifications/event-types`), the internal `notify.test` of **Send test** cannot. The uptime events are listed under [Uptime monitoring](#uptime-monitoring).

| ID | Name | Severity | Host filter | Key (one problem = one key) |
|---|---|---|---|---|
| `cert.order_failed` | Certificate order failed | warning | yes | certificate ID |
| `cert.expiring` | Certificate expiring | warning, critical at 3 days or less left, or expired | yes | certificate ID, expiry date and stage (warning, critical, expired), so a new stage notifies again |
| `analytics.segment_alert` | Saved filter alert | warning | no | saved filter ID; sent once when the request count or status share of a saved filter crosses its threshold (fields `segment`, `metric`, `value`, `threshold`, `skipped`), resolved after one evaluation (every 5 minutes) on the other side |
| `domain.expiring` | Domain registration expiring | warning, critical at 7 days or less left (or expired) | yes (hosts that use the domain) | domain; sent at most every 24 hours while the expiry is inside `warn_days`, resolved when it is renewed or no host uses the domain |
| `dns_credential.invalid` | DNS credential invalid | warning | yes (hosts of the certificates that use it) | credential ID |
| `auth.login_new_ip` | Login from a new IP address | critical | no | user and IP address |
| `npme.release_available` | New release available | info | no | release tag |
| `nginx.reload_failed` | nginx reload failed | critical | yes | `nginx` |
| `errors.spike` | Error spike | warning | yes | host ID |
| `errors.spike_ended` | Error spike ended | info | yes | host ID |
| `host.endpoint_broken` | Endpoint broken | warning | yes | host ID and a hash of the path; resolved when the path answers 2xx/3xx again or gets no request for 24 hours |
| `scanner.blocked` | IP addresses blocked | info | yes | period start |
| `site.deployed` | Site deployed | info | yes (hosts that serve the site) | site ID and version ID |
| `site.deploy_failed` | Site deploy failed | warning | yes (hosts that serve the site) | site ID |
| `app.crashed` | App crashed | warning | yes (hosts that serve the app) | app ID |
| `app.crash_loop` | App crash loop | critical | yes (hosts that serve the app) | app ID |
| `app.memory_limit` | App memory limit | warning (level `warn`), critical (levels `limit` and `container`) | yes (hosts that serve the app) | app ID and level |
| `app.deployed` | App deployed | info | yes (hosts that serve the app) | app ID and version ID |
| `app.deploy_failed` | App deploy failed | warning | yes (hosts that serve the app) | app ID |
| `git.source_failed` | Git repository unreachable | warning | yes (hosts that serve the site or app) | git source ID |
| `security.vulnerabilities_found` | New vulnerabilities found | critical, warning or info (the worst new finding) | yes (hosts that serve the site or app) | target and scan |
| `backup.failed` | Backup failed | warning | no | `backup`; `backup:upload` for a failed copy to the remote target (field `stage` = `upload`) |
| `oauth.client_authorized` | MCP client authorized | warning | no | grant ID |
| `crowdsec.lapi_unreachable` | CrowdSec not reachable | warning | no | `lapi` |
| `system.resource_high` | Resource use high | warning | no | `memory` or `disk`; resolved below 85 % |
| `fleet.instance_offline` | Fleet instance offline | critical | no | instance ID |
| `fleet.instance_unhealthy` | Fleet instance problem | warning | no | instance ID and check |
| `fleet.controller_offline` | Fleet controller offline | critical | no | `controller` |
| `fleet.peer_offline` | Fleet peer offline | critical | no | instance ID |

- **Certificate order failed** covers issuing and renewal. **Certificate expiring** is checked every 6 hours; the **Notifications** card on the **Settings** page sets how many days before expiry it starts (1 to 60, default 14). Let's Encrypt certificates renew about 30 days before expiry, so this event means renewal has failed for weeks. Uploaded certificates are never renewed, so for them it is the main warning. **DNS credential invalid** is sent when a test or a DNS-01 order shows that the DNS provider rejects a credential (fields: credential name, provider, error, tested domain and the certificates that will fail to renew); it ends when the credential works again (see [Certificates and HTTPS](#certificates-and-https)).
- **Login from a new IP address** is sent when a user signs in from an address that this user has not used before (IPv6: another /64). The first login of a user and the first login after the upgrade are recorded without a message. Addresses unused for 365 days are forgotten.
- **nginx reload failed** carries no nginx output, because messages can leave your network. Open Settings → nginx for the error. Its field `stage` is `config_test` (`nginx -t` rejected the new configuration) or `reload` (nginx did not load it).
- **Site deployed** is sent for every new version, whatever its source. **Site deploy failed** is sent when an unattended deploy fails: the GitHub release poller (stage `download`, `extract` or `activate`) or a git build of the production branch (stage `fetch`, `prepare`, `runtime`, `install`, `build`, `package` or `deploy`, with the fields `build_id`, `build_number`, `branch` and `commit`); failed uploads report the error to whoever uploaded. It stops when the next deploy of this site works. See [Deploying sites](#deploying-sites).
- **App crashed** is sent when an app exits, does not get healthy in time or stays unhealthy, and is restarted after a delay; it stops after 10 minutes healthy. **App crash loop** is sent after 5 crashes within 10 minutes (no more restarts until you start the app again); it stops with the next healthy start. **App memory limit** has the field `level`: `warn` (above `memory_warn_mb`, stops 10 % below), `limit` (restarted at `memory_limit_mb`) or `container` (stopped by the memory guard, stops when the app runs again). **App deployed** is sent for every version that goes live (also when a stopped app only gets a new active version). **App deploy failed** (stage `extract`, `build`, `start`, `health` or `switch`, or for a git build of the production branch `fetch`, `prepare`, `runtime`, `install`, `build`, `package` or `deploy` with `build_id`, `build_number`, `branch` and `commit`) says which version serves traffic now; it stops when the next deploy or restart of this app works. See [Apps](#apps-nodejs-and-php).
- **Git repository unreachable** is sent when npme could not read the repository of a git source 3 times in a row (network, credentials, host key or a deleted branch); the next successful poll ends it. Preview builds send no events. See [Deploying from Git](#deploying-from-git).
- **Error spike**, **Error spike ended** and **IP addresses blocked** are described under [Error reporting](#spike-detection-and-incidents) and [Scanner blocker](#event-and-privacy).
- **MCP client authorized** is sent when an MCP client gets a new grant through OAuth (fields: client name, client ID, kind, redirect host, scopes, expiry). The name is chosen by the client and is not verified; the message marks it as such. Revoke the grant on the Tokens page if you did not approve it. See [Connect with OAuth](#connect-with-oauth).
- **CrowdSec not reachable** is sent when the syncs with the CrowdSec Local API failed for 5 minutes in a row, or when it rejected the bouncer key. The current blocks stay. The next successful sync ends it. See [CrowdSec](#crowdsec).
- **Fleet instance offline**, **Fleet instance problem**, **Fleet controller offline** and **Fleet peer offline** are described under [Fleet](#alerts) (preview image only).
- **Resource use high** (`system.resource_high`) is described under [System page](#system-page).
- A host filter only applies to event types that belong to hosts. Other events never match a rule that has a host filter. A rule whose hosts were all deleted matches nothing.

**Repeat:** the first event of a key is sent at once. The same key is sent again only after the rule's repeat time (15 minutes to 30 days, `0` = never; the UI suggests 1 day). In between, the event is stored as suppressed. The repeat time also covers problems that last: while an uptime monitor stays down, the rule sends a reminder ("Still down: …") every repeat time (see [Uptime monitoring](#notifications-1)). When the problem is solved (the next certificate order works, nginx loads a configuration), the key is reset and the next occurrence is sent at once.

**Quiet hours:** a rule can have a start and end time (`HH:MM`, may cross midnight) in the time zone of the container (`TZ`, for example `TZ=Europe/Berlin`; the image knows all zones). During quiet hours, notifications that are not critical wait and are sent when the window ends. Critical events are sent at once. Uptime reminders ("Still down") that fall into quiet hours are dropped, not held; the next one after the window is sent.

**Delivery:** every event is stored first, then sent. A failed send is tried again after 1 minute, 5 minutes and 30 minutes (4 attempts); an error that cannot get better (for example HTTP 401) fails at once; a delivery that is still pending after 24 hours fails. Pending deliveries survive a restart.

### History

The history shows every event with its deliveries (sent, failed, suppressed and why). It is kept for 1 to 365 days (default 30; **Notifications** card on the **Settings** page).

### Update check

Once a day npme asks `https://api.github.com/repos/niclas3332/nginx-proxy-manager-extended/releases/latest` for the newest release and shows it in Settings → About. It sends only a GitHub API request with the header `User-Agent: npme/<version>`; no data about your instance. If the release is newer than your version, a **New release available** event is created (once per release). Turn it off in the **Notifications** card on the **Settings** page or with `NPME_UPDATE_CHECK=off`; the variable wins over the setting. Development builds never report an update.

### Browser push and the app

Web Push sends notifications to browsers, also when the npme page is closed. It works only on your [admin domain](#admin-host) (HTTPS), never on port 8081. Create a channel of the type "Browser push", open npme on the admin domain and press **Subscribe this browser**. A channel takes up to 20 browsers; you can remove a browser at any time (also from port 8081 or with a token). A browser belongs to one push channel: subscribing it to another channel removes it from the first one (the UI asks first). The push service of the browser vendor sees the encrypted message. npme uses a VAPID key that it creates on first use; an optional contact address for the push services is set in the **Notifications** card on the **Settings** page.

The admin UI is an installable web app (manifest and a service worker that only handles push messages; it caches nothing). Use "Install" in the browser menu. On iPhone and iPad, notifications work only after you add npme to the Home Screen (Share, Add to Home Screen) and open it from there.

### Outbound connections

npme sends notifications with POST requests to `http` and `https` URLs and never follows redirects. Targets in your local network are allowed (self-hosted ntfy, Gotify and webhooks). npme never shows the answer of a configured URL: errors say only "HTTP <status>" or a short class such as `timeout`, `connection failed` or `TLS error`; only Telegram and Pushover may add their error text. Requests time out after 15 seconds. `HTTP_PROXY` and `HTTPS_PROXY` from the environment are used.

### Webhook templates

The `custom` webhook format renders your template with Go `text/template` and sends the result. Content type `application/json` (default) must produce valid JSON; `text/plain` is also possible. Saving a channel renders the template with a sample event and rejects errors (422 `invalid_template`).

| Field | Content |
|---|---|
| `.Type`, `.TypeName` | Event type ID and its name |
| `.Severity` | `info`, `warning` or `critical` |
| `.Title`, `.Message` | Short title and text |
| `.Time` | Time of the event, RFC 3339, UTC |
| `.URL` | Link to the related page in npme (empty without an admin host) |
| `.Color` | Number for Discord embeds |
| `.Hosts` | List of hosts; each has `.ID`, `.Name` and `.Domains` (a list) |
| `.Fields` | Map of extra values of the event type, for example `.Fields.certificate_name` |
| `.Version` | npme version |
| `.AdminURL` | Address of the admin UI |

Functions: `json` writes any value as JSON (with quotes), `truncate` cuts a text to a length (`truncate 100 .Message`). No other functions, no `define`/`template`/`block`, number literals only as the length of `truncate`, and `range` at most 2 levels deep. The template may be 8 KiB, the result 64 KiB. The built-in `json` format sends the whole object with lowercase keys (`type`, `type_name`, `severity`, `title`, `message`, `time`, `url`, `color`, `hosts`, `fields`, `version`, `admin_url`).

```
{"text": {{json (truncate 200 .Title)}}, "severity": {{json .Severity}}, "hosts": [{{range $i, $h := .Hosts}}{{if $i}},{{end}}{{json $h.Name}}{{end}}], "cert": {{json .Fields.certificate_name}}}
```

## Domain registration expiry

npme reads when the registration of your domains ends, so a lapsed domain does not take your hosts down. For every domain of every host (all kinds) it takes the registrable domain (`a.b.example.co.uk` → `example.co.uk`; wildcards without `*.`; IP addresses and single-label names are skipped; at most 500 domains) and asks the registry through RDAP.

**Privacy: this is the only feature that sends your domain names to third parties.** Only the registrable domain name is sent, to the public RDAP server of its registry (found through the IANA file `https://data.iana.org/rdap/dns.json`, cached 24 hours) and to the registrar server a registry refers to. Requests are https only, at most one per second per RDAP host, with the user agent `npme/<version>` and the environment proxies honoured. Turn it off with `enabled: false` (`PUT /api/v1/settings/domains`, needs `settings:write`): no requests and no events, open events are resolved.

- Result per domain (`GET /api/v1/domains/expiry`, `hosts:read`, only the hosts the caller may read): `expires_at`, `days_left`, `state` `ok|unknown|not_found|error|pending`, `note`, `registrar`, `checked_at`. A registry without an RDAP server or without an expiry date (for example `.de`) is `unknown` with the note "This registry does not publish an expiry date". A failed check is `error` and keeps the previous expiry. Under **All** instances the list is merged by domain.
- Every domain is checked once a day (up to one hour of jitter per domain); a new domain within a few minutes; `POST /api/v1/domains/expiry/check` (`hosts:write`, 2 per minute) starts a check of all domains in the background (202).
- Settings (**Settings → Domain expiry**, `GET`/`PUT /api/v1/settings/domains`): `enabled` (default on) and `warn_days` (default 30, 1–180). While it is off, **Check now** answers 409 `domain_expiry_disabled`. The Dashboard lists domains inside `warn_days` under **Needs attention**. The event `domain.expiring` (see the event table) is critical at 7 days or less. MCP tools: `list_domain_expiry`, `get_domain_expiry_settings`, `update_domain_expiry_settings`. The setting is part of the YAML export as `domains`.

## System page

The **System** page (menu group Administration, needs `metrics:read` on all resources) shows the resources of this instance: **CPU** (the container's share of its CPUs from cgroup v2, else the host's) and load, **RAM** (working set and limit, or the host's memory without a limit), **Disk (data volume)** with the sizes of the data folders (walked every 15 minutes), **nginx** (active connections, requests per second and workers; "not available" when nginx has no `stub_status` module), **npme** (version, uptime, goroutines, open files) and **Queues and drops** (fill of the analytics, notification, uptime and error queues and the entries dropped in the last minute). **History** draws CPU, RAM, disk and nginx requests per second for the last hour, 24 hours or 7 days. Values turn amber from 80 % and red from 90 %. Under **All** in a fleet the page has one row per instance (version, online, CPU, RAM, disk, requests per second, last seen); a click opens that instance.

npme samples every 10 seconds and keeps one averaged sample per minute for 7 days in the analytics database (`an_system_samples`). Without analytics storage only the current values are shown. REST: `GET /api/v1/system/status` (`get-system-status`), `GET /api/v1/system/history?range=1h|24h|7d` (`get-system-history`; 503 `analytics_unavailable` without storage); MCP `get_system_status`, `get_system_history`. 503 `system_unavailable` means the sampler is not running.

The event `system.resource_high` (warning, no host filter, key `memory` or `disk`) is sent when memory or the data disk is at 90 % or more in every sample for 5 minutes and resolved below 85 %. CPU raises no event.

## Uptime monitoring

npme checks whether your services answer and tells you when they do not. Open **Uptime** in the web UI (needs `uptime:read`; changing needs `uptime:write`, deleting `uptime:delete`). A **monitor** runs a check at an interval, keeps the state, and opens an **incident** when the monitor goes down. A monitor can be bound to a host (then it follows the host grants of tokens) or stand alone.

### Monitor types

| Type | What it checks | Options (default) |
|---|---|---|
| `http` | An HTTP or HTTPS URL (no user name or password in the URL) | method `GET` or `HEAD` (`GET`); expected status as codes and ranges, up to 10 parts, for example `200-399` (`200-399`); optional keyword, mode `present` or `absent`, searched case-sensitively in the first 1 MiB of the decoded body; maximum response time in ms (`0` = off); follow redirects, at most 5 (on); verify the TLS certificate (on); optional `Host` header; up to 20 request headers (see [Headers and login](#headers-and-login)); optional basic auth user and password. |
| `tcp` | A TCP connection to host and port | host, port |
| `ping` | ICMP echo to a host: 3 requests 500 ms apart, up when one reply arrives | host |
| `cert` | The TLS certificate of host and port | port (`443`), server name for SNI (the host), fail when fewer than `days` days are left (14, 1 to 365), verify chain and name (on) |
| `passive` | The real traffic of a host (see below) | error rate in percent (50, 5 to 100), minimum requests (10, 1 to 100000), window in minutes (5, 1 to 60) |
| `traffic` | The number of requests of a host against its usual level (see [Traffic drop checks](#traffic-drop-checks)) | minimum share in percent `min_percent` (20, 1 to 99), minimum usual requests per hour `min_baseline` (100, 1 to 10000000) |

Common settings: interval 20 to 86400 seconds (default 60; `cert` 6 hours; `passive` always 60 seconds; `traffic` always 5 minutes), timeout 1 to 60 seconds and shorter than the interval (default 10; `cert` 15), failure threshold 1 to 10 (default 3; `passive` 2; `traffic` 1), severity `warning` or `critical` (default `warning`). An `http` check on an HTTPS URL also remembers the expiry date of the certificate. At most 1000 monitors of your own (default checks do not count). On a [fleet](#fleet-multiple-instances) controller an `http`, `tcp`, `ping` or `cert` monitor can also check from other instances with a down rule: see [Checks from several instances](#checks-from-several-instances).

### Headers and login

An `http` monitor can send up to 20 request headers (`headers`: `name`, `value`, `secret`) and HTTP basic auth (`basic_auth_user`, `basic_auth_password`). For an API key, add a header such as `X-Api-Key` with `secret: true`.

- Secret header values and the basic auth password are stored encrypted and are write-only: the API returns a secret header without `value` and `basic_auth_password_set: true` instead of the password. To keep a stored value, send the header again without `value` (or leave the password out). Not-secret header values are returned as they are.
- A stored value is only kept while the URL points to the same server (scheme, host and port). When you change the URL to another server, enter the secret values again (else 422 `invalid_input`), so a changed URL never sends a stored key to a new server.
- When a redirect leads to another server, npme drops the secret headers and the basic auth header for that request.
- Headers that npme sets itself (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`) are refused; use the `Host header` option for `Host`. `Authorization` cannot be used together with basic auth.
- The config export never contains secret values (see [Secrets](#secrets)); after an import enter them again.
- The default checks keep their headers and login when the host changes.

### Default checks

Every proxy host gets two monitors by itself, and every stream host with protocol `tcp` or `both` gets one TCP monitor. Redirect, 404, admin and status page hosts and UDP-only streams get none.

- **HTTP check** (named like the host): npme asks the **upstream directly**, the way nginx does: scheme, forward host and port of the host, with the first domain without a wildcard as `Host` header (or, if all domains are wildcards, the first one without `*.`), TLS certificate not verified, no redirects followed. Any answer below 500 counts as up (`100-499`). It does not go through nginx on purpose: the host's network restriction, access list or HTTPS redirect would answer 403, 401 or 301 instead of your service, and every probe would show up in your analytics. nginx itself is covered by `/healthz` and the metric `npme_nginx_up`. A broken nginx server block of one host (for example a faulty snippet) is therefore not found by this check: add an `http` monitor with the public URL for that.
- **Traffic check** (named `<host> (traffic)`): see the next section.
- **TCP check** for stream hosts.

They follow the host: the name, URL, `Host` header and port change with the host, and they are deleted with the host (with their results and incidents). Those fields are read-only on the monitor; interval, timeout, threshold, severity and the other options can be changed. A default check cannot be deleted (409 `managed_monitor`). To opt out for one host, **pause** its monitor; it stays paused. **Settings → Uptime** switches the default checks for new hosts off (HTTP and TCP, and traffic checks separately). Turning a setting off creates no new default checks and keeps the existing ones. After an upgrade from a version without uptime monitoring, every existing host gets its checks. Changes of default checks are not written to the audit log (the host change is). The dot in the hosts list shows the worst state of the default checks of a host only, not of monitors that you added yourself.

### Traffic checks (passive)

A traffic check does not send requests. It counts what nginx saw: for every minute, the requests that reached the upstream and how many of them failed (the upstream answered 5xx, or nginx could not reach it). Every minute it looks at the window (default 5 minutes). It fails when there are at least `min_requests` requests and the share of failed requests is at least `error_rate_percent`; the error text is for example `error rate 62% (31 of 50 requests)`. Little or no traffic is a success, so a down traffic check recovers when requests stop; the active check decides then. The threshold is absolute (no comparison with earlier days). A host whose upstream normally answers half of its requests with a 5xx would be down all the time: raise the threshold or pause the check. It uses the access log, so it also works with `NPME_ANALYTICS=off`, at every privacy level.

### Traffic drop checks

A monitor of type `traffic` finds a host that suddenly gets far fewer requests than usual, for example when a DNS record, a tunnel or a firewall in front of npme breaks. Every 5 minutes it counts the requests of its host in the last 60 minutes (the window ends 2 minutes before now, because the analytics need that long to store them) and compares them with the **baseline**: the average number of requests in the same 60 minutes on each of the previous 7 days, from the hourly analytics data. The check fails when the requests are below `min_percent` (default 20 %) of the baseline; the error text is for example `traffic low: 12 requests in the last hour, usually 480`. When the baseline is below `min_baseline` (default 100 requests per hour), the hour is not judged and the check passes, so quiet hours at night do not alert. Days without data count as 0 requests, so a host with less than 7 days of history gets a lower baseline (later alerts, never earlier ones).

- It needs a host and analytics storage. With `NPME_ANALYTICS=off` or a broken analytics database the state is `unknown` (`analytics storage is off`). Stream hosts and hosts with the privacy level `off` store no analytics data, so a check on them never fails (the baseline stays 0).
- When it goes down, npme sends `uptime.traffic_low` (not `uptime.monitor_down`). When the traffic is back, the event is resolved; no up message is sent.
- There is no default traffic drop check; add one per host.

### States, incidents and uptime

States: `pending` (no result yet), `up`, `down`, `unknown` (the check cannot run, for example ping without permission), `paused`.

- A failed check does not change the state at once. After `failure threshold` failures in a row the monitor goes `down` and an incident opens. While a monitor is failing but not yet down, the next check runs after the interval or 30 seconds, whichever is shorter, so a 60 second monitor with threshold 3 is down about 60 seconds after the first failure. One successful check sets it `up` and closes the incident. `unknown` never closes an incident.
- Pausing a monitor (or disabling its host) closes an open incident without a message. Resuming sets it `pending`.
- **Check now** runs one check at once and shows the result (10 per minute). It takes at most about the monitor's timeout: while a check of the monitor is already running, it waits for that one and shows its result. On a paused monitor it runs, but returns the state `paused` and stores nothing.
- **Uptime %** = checks in state `up` / (checks in state `up` + checks in state `down`). Checks count in the state the monitor has after the check, so a failed check below the threshold counts as up. `pending`, `unknown` and paused time are not counted; without checks the value is empty. It is shown with two decimals for 24 hours, 7, 30 and 365 days. Daily values use the time zone of the container (`TZ`).
- **Retention:** single results are kept 7 days (Settings → Uptime, 1 to 90 days). Hourly sums and closed incidents are kept 400 days. Results are stored in the configuration database (SQLite or PostgreSQL); a check result reaches the database within about 2 seconds, the shown state is current at once.
- Checks start at a random time after the start, at most 16 run at the same time. State, failures and open incidents survive a restart.

### Notifications

Three events for the [Notifications](#notifications) rules:

| ID | Name | Severity | Host filter | Key |
|---|---|---|---|---|
| `uptime.monitor_down` | Monitor down | the severity of the monitor (`warning` or `critical`) | yes (the host of the monitor) | monitor ID |
| `uptime.monitor_up` | Monitor up again | info | yes | monitor ID |
| `uptime.traffic_low` | Traffic low | the severity of the monitor | yes | monitor ID |

A monitor with severity `critical` is also sent during quiet hours. While an outage lasts, npme sends a reminder (`uptime.monitor_down` with the field `reminder` = `true` and the title "Still down: <monitor>") according to the rule's repeat time (at most every 15 minutes; a rule with repeat `0` sends none). Reminders are not sent during quiet hours, and a reminder that no rule sends is not stored. **Flap guard:** a down message is sent only when the last one of this monitor is at least 15 minutes old. A monitor that goes down again sooner gets an incident without a message, and the message follows once the incident has lasted until the 15 minutes have passed (at most 15 minutes late); an up message is sent only for incidents that were announced. Messages never contain the target of the check, only the monitor name, type, cause and times.

### Ping (ICMP)

npme sends ping only through unprivileged ping sockets, never with raw sockets or `NET_RAW`. The kernel setting `net.ipv4.ping_group_range` must include the group of npme. Docker sets it for every container by itself (Docker 20.10 or newer, own network namespace), and the Compose files set it again for clarity:

```yaml
    sysctls:
      net.ipv4.ping_group_range: "0 2147483647"
```

With `docker run`: `--sysctl net.ipv4.ping_group_range="0 2147483647"`. With `--network host` the setting of the Docker host applies: set it there (`sysctl -w net.ipv4.ping_group_range="0 2147483647"`, and in `/etc/sysctl.d/` to keep it). With user namespace remapping the container is not allowed to set it: set it on the host as well. If ping is not permitted, ping monitors show the state `unknown` with the error `ICMP not permitted`, count as neither up nor down and open no incident. Settings → Uptime shows whether ping works, and npme logs a warning at start when ping monitors exist and ping is not available.

### Status pages

A status page is a public page with the state of the monitors you choose, under your own domain, without a login.

1. Create a host of kind **Status page** (Hosts → New host). It is a normal host: domains, certificate, HTTPS options, network restriction and access list work as for other hosts. Its only content is the status page, nginx forwards only `GET` and `HEAD`.
2. Open **Uptime → Status pages**, create a page, choose the status host, a title, a description, how many days of history to show (30, 60 or 90) and the monitors (with a label each; the default is the monitor name when you save). A page without host is a draft. **Hide paused monitors** (`hide_paused`) leaves out every listed monitor that is paused (by you or because its host is disabled) when the page is built, together with its incidents; it shows again once the monitor is resumed. The monitor choice offers paused monitors only after **Show paused monitors**.

The page link in the list is `http://` as long as the status host has no certificate. Edits show up on the public page within 60 seconds (the page is built at most once per minute per page, so many visitors cause one database read per minute).

What is public: the title, the description, the overall state (`operational`, `degraded` or `down`), for every listed monitor its label, state (`up`, `down`, `unknown` or `paused`), uptime over the history and one bar per day, and the incidents of the last 14 days (label, start, end or ongoing, duration). Never public: targets, URLs, host names, IDs, error texts, causes and response times. The HTML page needs no JavaScript and refreshes itself every 60 seconds. `/status.json` returns the same data as JSON. Everything else on the status host (admin API, MCP, UI, `/metrics`) does not exist.

In a [fleet](#fleet-multiple-instances) a page can also list monitors of other instances: see [Status pages across instances](#status-pages-across-instances).

### Outbound connections

Monitors are created by users with `uptime:write` and may point at your LAN or at this machine, so private and loopback targets are allowed. What is limited is what comes back: only `GET` and `HEAD`, no request body, only the headers you set on the monitor (secret ones never to another server after a redirect), no proxy from the environment, and the answer is read only to find a keyword and never stored or returned. Errors are one of a fixed list of short texts (for example `timeout`, `connection refused`, `HTTP 503`), never addresses, URLs or response content.

## Error reporting

npme shows what fails in your services and why. Open **Errors** in the web UI (needs `logs:read`; a token limited to some hosts sees only those hosts).

### What counts as an error

- A request that nginx answered with status 500 or higher (`source` `request`). 499 and 4xx are not errors here: the [analytics](#tracking-and-analytics) status codes and the [scanner blocker](#scanner-blocker) cover them.
- A line of the nginx stream error log with a known cause (`source` `stream`), for stream hosts.
- A system failure (`source` `system`): `nginx.reload_failed` (the config test failed or the reload failed), `cert.order_failed` and `cert.expiring`. They are stored once per host (or without a host).

### Causes

Every error gets one cause:

| Code | Name | Where it comes from |
|---|---|---|
| `upstream_timeout` | Upstream timeout | nginx error log (`upstream timed out`), or status 504 |
| `upstream_refused` | Connection refused | nginx error log |
| `upstream_unreachable` | Upstream unreachable | nginx error log (no route to host, network unreachable, host is down) |
| `dns_failed` | Upstream not found | nginx error log: the upstream host name could not be resolved (for a Docker container name: the container is stopped or not in a Docker network shared with npme). Never the domain of the host itself. |
| `upstream_tls` | Upstream TLS or certificate error | nginx error log |
| `upstream_closed` | Upstream closed the connection | nginx error log (closed prematurely, connection reset) |
| `upstream_unavailable` | No live upstream | nginx error log |
| `upstream_bad_response` | Invalid upstream response | nginx error log (`upstream sent ...`) |
| `upstream_5xx` | Upstream server error | access log: the upstream answered 500 or higher |
| `bad_gateway` | Bad gateway | access log: status 502 without a more specific cause |
| `nginx_error` | Error inside nginx | access log: 5xx without an upstream |
| `server_error` | Server error | access log: any other 5xx |
| `config_test_failed` | nginx config test failed | system (`nginx.reload_failed`, stage `config_test`) |
| `reload_failed` | nginx reload failed | system (`nginx.reload_failed`, stage `reload`) |
| `certificate_failed` | Certificate order failed | system (`cert.order_failed`) |
| `certificate_expiring` | Certificate expiring | system (`cert.expiring`; a reminder every 6 hours adds one row each time) |

How the cause is found: nginx sends its error log (level `error` and higher) to npme over a second unix socket, `<NPME_RUN_DIR>/log/error.sock`, next to the access log. npme holds a 5xx access log line for 2 seconds and gives it the cause of the error line with the same nginx worker process ID and connection number; without a match the cause comes from the access log line (the "access log" rows above).

Known limitation: with HTTP/2 or keep-alive, many requests share one connection. If two requests on the same connection fail with 5xx within 2 seconds, their causes can be swapped. The count per cause stays correct over many errors; a single row can show the cause of its neighbour.

From an nginx error line npme uses only the message before `, client: ` (cut to 300 bytes), never the client, request, host, referrer or upstream fields, because a client can forge parts of them and the upstream field contains the request path and query. The upstream address comes from the access log. An error line that matches no cause (for example `access forbidden by rule` or a failed basic-auth login) is only counted in `npme_error_log_lines_total{result="ignored"}`.

Request errors of nginx (upstream timeouts, refused connections, ...) now go to the error reporting and no longer appear in `docker logs`. Errors of nginx itself (`[emerg]`, `[alert]`, a crashed worker) and the reload watch stay in the log.

### Groups, filters and raw errors

**Groups** is the overview. By default it groups by host, domain, path, status and cause with the count, first and last time and one sample message, most frequent first. `group_by` accepts any non-empty subset of `host`, `domain`, `path`, `status` and `cause`; `group_by=host,cause` gives a short overview. A broken host that is hit by a scanner with random paths makes many small groups; group by `host,cause` then. Filters: time range (default the last 24 hours, inside the raw retention, else 422 `range_outside_raw_retention`), `host`, `domain`, `path` (exact), `status`, `cause` and `source`. The **timeseries** counts errors per cause per minute (ranges up to 6 hours), hour (up to 14 days) or day.

**Raw** lists the single error rows, newest first, with a cursor. A row has time, host, domain, method, path, status, upstream status and address, cause, message, request ID and request time. **It never has the client IP, the query string, the request line, the `Host` or the `Referer`.**

Retention: error rows are kept `raw_retention_days` (the [analytics](#tracking-and-analytics) setting, default 30 days) and are stored in the analytics database. They are stored only while analytics storage runs, and for requests only when the privacy level of the host is not `off`; stream and system rows and rows of the default server follow the global level. Without analytics storage the error list answers 503 `analytics_unavailable`; spike detection, incidents, events and metrics keep working.

### Spike detection and incidents

npme watches the share of 5xx answers per host (all kinds except stream hosts; the default server is not watched), at every privacy level and with `NPME_ANALYTICS=off`. Every minute it compares the last `window_minutes` complete minutes with the host's own baseline: the previous 24 hours, without the window and without minutes that belonged to an incident. A baseline with fewer than 100 requests counts as rate 0. A spike opens when all three hold:

- at least `min_errors` errors in the window (default 10, 1 to 100000),
- an error rate of at least `min_rate_percent` (default 5 %, 1 to 100),
- an error rate of at least `factor` times the baseline rate (default 3, 1.5 to 100).

`window_minutes` is 5 by default (1 to 60). The spike closes after 10 evaluations in a row without that condition. Change the values in **Settings → Error reporting** or with `PUT /api/v1/settings/errors` (`settings:write`); `spike_detection: false` turns it off. At start npme fills the baseline of every host from the hourly analytics data of the last 24 hours (requests and 5xx answers of an hour spread evenly over its minutes), so spike detection works at once after a restart. Only the baseline is filled: the last `window_minutes` before the start stay empty, so the first spike window holds only requests npme counted itself. Without analytics storage (or when that query fails) the baseline is empty and no spike opens during the first 30 minutes after npme starts; an outage in this time is found by the [uptime monitors](#uptime-monitoring). Incidents that are still open at a restart are loaded again and close by the same rule, without the wait.

An **incident** (`Errors → Incidents`) has the host, start, end (or open), baseline rate, peak rate and the minute of the peak (`peak_at`), error and request totals and the most common cause. Closed incidents are kept 400 days.

Events for the [notification rules](#rules):

| ID | Name | Severity | Host filter | Key |
|---|---|---|---|---|
| `errors.spike` | Error spike | warning | yes | host ID |
| `errors.spike_ended` | Error spike ended | info | yes | host ID |

`errors.spike` reports the error rate at the moment the incident opens, which is the first evaluation after the spike began. The peak of the incident can rise afterwards; the Incidents tab and `errors.spike_ended` (fields `peak_rate` and `peak_at`, and the message text) show the peak. The messages never contain addresses or paths.

Difference to the uptime traffic checks: an outage can raise both `uptime.monitor_down` and `errors.spike`. The traffic check of the uptime monitors watches upstream failures against an absolute rate; the spike compares all 5xx answers with the host's own usual level. Route only one of the two events to a channel if one message is enough.

### Broken endpoints

npme finds single paths that worked for real visitors and now fail, for example a page that a deploy removed. It needs analytics storage (raw rows); without it the check is off and `GET /api/v1/settings/errors` has `broken_unavailable: "needs analytics storage"`.

Only requests that are not from bots, not own traffic, private addresses or npme's checks, not refused by a check (scanner, CrowdSec, user agents, rate limits, access rules), without a scanner rule hit, to a host (not the default server, not a honeypot) count. An address with a scanner rule hit in the last hour is left out entirely. Paths are compared without the query string.

- **Known good**: once an hour npme reads the paths with at least `min_success` successful answers (2xx, 3xx) in the `window_days` days that end one hour ago and keeps them in memory (at most 100 000 paths, the ones with the most successes).
- **Check** every 10 minutes over the last hour: a known-good path is **broken** when it has at least `min_failures` failed answers (404, 410 and, with `include_5xx`, 5xx) from at least `min_visitors` distinct visitors (the visitor hash, or the stored address without one) and not one success.
- An open entry closes when the path answers 2xx/3xx again or gets no request for 24 hours. At most 500 entries are open; they are kept in the settings store (`errors.broken`), so a restart neither loses them nor sends them again.

Settings (`broken` in `PUT /api/v1/settings/errors`; an absent `broken` keeps the stored values): `enabled` (default on), `min_success` 20 (5–10 000), `window_days` 7 (1–30), `min_failures` 5 (2–1000), `min_visitors` 3 (1–100), `include_5xx` on.

`GET /api/v1/errors/broken?host=` (`list-broken-endpoints`, `logs:read`; tokens see only their hosts; also a live operation of the Fleet; MCP `list_broken_endpoints`) returns `enabled`, `unavailable_reason` and `items` with `host_id`, `domain`, `path`, `since` (the first failed answer), `failures`, `visitors`, `statuses` (failed answers per status code of the last hour in which the path failed) and `last_good_at`.

The event `host.endpoint_broken` (warning, host filter, key = host ID and the first 16 hex digits of the SHA-256 of the path) is sent once per entry with the fields `path`, `status` (the most common failed status), `visitors`, `since` and `last_good_at` and the text "Was working until 2026-12-18 12:29 UTC, now 404 for 3 visitors: shop.example.com/old-page". It contains the path, never an address.

## Scanner blocker

Internet scanners probe every server for weak paths (`/wp-login.php`, `/.env`, `/.git/config`, ...), walk through every domain of a server or send the user agent of a known scanner tool. The scanner blocker finds addresses that do this and closes their connections. Open **Blocked IPs** in the web UI (needs `logs:read` on all resources; blocking and unblocking need `scanner:write`; the settings need `settings:write`) and **Rules** for the [blocking rules](#blocking-rules).

### Blocking rules

The **Rules** page (menu group Security) lists every rule with its switch, its settings, a sentence that says what it does and its counters of the last 24 hours (hits counted in memory since the start, blocks from the stored blocks). Hits of all rules of one address count together toward the **threshold** within the **window** (see [Defaults](#defaults)); a rule with "ban at once" blocks without a threshold. Every automatic block stores its reason `rule:<rule id>` and the patterns and rule hits that led to it (column **Patterns** on Blocked IPs).

| Rule (ID) | What it does | Default | Settings |
|---|---|---|---|
| Attack paths (`attack_paths`) | a request for a known attack path that answers 401, 403 or 404 is one hit (see [What counts as a hit](#what-counts-as-a-hit)) | on | built-in list on/off (`builtin_patterns`), up to 100 own patterns (`custom_patterns`) |
| Many 404s (`many_404s`) | an address with this many 404 answers (any path) in the window is blocked | off | `not_found_threshold` 0 (off) or 20 to 10000 |
| Host sweep (`host_sweep`) | an address that requests many different domains within a short time is blocked (see [Host sweep](#host-sweep)) | on, 8 hosts in 10 minutes | `hosts` 3 to 64, `window_minutes` 1 to 60 |
| Default server (`default_server`) | a request for a domain no host serves, or for the bare IP address, is one hit (not ACME challenges, not the HTTPS answer 421) | on | |
| No user agent (`no_user_agent`) | a request without `User-Agent` header is one hit | off | |
| Blocked user agents (`user_agents`) | nginx refuses requests of known scanner tools (444); each refused request is one hit (see [Blocked user agents](#blocked-user-agents)) | on, every built-in entry on | built-in entries on/off, up to 100 own entries, "ban at once" per entry |
| Honeypot hosts (`honeypot`) | any request to a [honeypot host](#honeypot-hosts) blocks the address at once | on | |
| Request rate per address (`request_rate`) | nginx's DoS limits (429/503, see [Request limits](#request-limits-dos-protection)) | on, 50 requests per second, burst 1000 | rate, burst, upstream and connection limits, total per address |
| Ban on flooding (`rate_limit`) | an address with 500 answers 429 within one minute is blocked | on | `threshold` 50 to 100000 |

The rules are part of the scanner settings (`GET`/`PUT /api/v1/settings/scanner`, fields `host_sweep`, `default_server`, `no_user_agent`, `user_agents`, `honeypot`, `request_rate`, `rate_limit` next to the older fields; a rule object left out of a PUT keeps its stored value). `GET /api/v1/scanner/rules` (`get-scanner-rules`, `logs:read` on all resources, MCP `get_scanner_rules`) lists every rule with `enabled`, `off_here`, `hits_24h` and `blocks_24h`, where the rules come from (`source` `local` or `fleet` with the `controller`), the settings in use, the limited requests per host (`limits`) and the honeypot hosts (`honeypots`). The Rules page also lists the proxy, site and app hosts with their **CrowdSec AppSec** switch: `PUT /api/v1/hosts/{id}/crowdsec-appsec` (`set-host-crowdsec-appsec`, `hosts:write` on the host, MCP `set_host_crowdsec_appsec`, audit `host.appsec_enabled|appsec_disabled`) changes only that field (see [AppSec](#appsec)). The general settings (threshold, window, block duration, escalation, IPv6 /64 and **Never block private addresses**) are on the Rules page too; **Settings → Scanner blocker** only links to the Rules page and to the allow list on Blocked IPs.

In a [fleet](#shared-blocking-rules-and-fleet-blocks) the controller shares its rules with the instances; a managed instance can turn single rules off for itself: **Turn off on this instance** (badge "Off on this instance"), `PUT /api/v1/scanner/rules/overrides` with `{"off": [rule IDs]}` (`update-scanner-rule-overrides`, `settings:write` on all resources, `dry_run`, MCP `update_scanner_rule_overrides`, audit `scanner.rule_overrides_updated`; without shared rules 409 `fleet_not_managed`, an unknown rule ID 422 `invalid_input`). While an instance uses the shared rules, a change of a rule field in `PUT /api/v1/settings/scanner` is 409 `fleet_managed`; `allow_cidrs`, `allow_hosts` and `never_block_private` stay editable. The overrides are dropped when the instance leaves the fleet.

**After the update** host sweep and default-server hits are on (both defaults are on): an address that requests 8 of your domains within 10 minutes, or that keeps requesting unknown domains or the bare IP address, is blocked. If you run something that walks your own domains from outside (an external uptime service, a link checker, a monitoring server), add its addresses or host name to the [allow list](#allow-list-allow-and-forget) first, or turn the rule off.

### Host sweep

Scanners that walk IP ranges or certificate transparency logs request many different domains of one server within minutes; a real visitor opens one or two. The rule `host_sweep` counts per address the different hosts it requested inside `window_minutes` and blocks it (reason `rule:host_sweep`, the first host names as patterns) once it reaches `hosts`. One host counts once however often it is requested; all subdomains of a wildcard host (`*.example.com`) count as one host. Requests to the default server, to the admin host and requests a block check already closed (444) do not count. At most 50 000 addresses are tracked at once (64 hosts each).

In a [fleet](#shared-blocking-rules-and-fleet-blocks) every instance also sends the hosts each address requested to the controller (every few seconds), and the controller counts the hosts of all instances together: an address that requests 4 domains on one instance and 4 on another reaches 8 and becomes a fleet block on every instance. While the controller is not reachable each instance counts only its own hosts.

### Blocked user agents

The rule `user_agents` (default on) refuses requests whose `User-Agent` header contains an entry of the list (case-insensitive), in nginx, before they reach your app: nginx closes the connection (444) and the request counts as one hit for its address (a **ban at once** entry blocks the address at the first request). Built-in entries (each can be turned off and set to ban at once on the Rules page; fields `builtin_off`, `builtin_ban`):

`l9scan`, `l9explore`, `l9tcpid`, `zgrab`, `masscan`, `nuclei`, `sqlmap`, `nikto`, `nmap scripting engine`, `gobuster`, `dirbuster`, `wpscan`, `ffuf`, `feroxbuster`, `censysinspect`, `expanse`

Own entries (`custom`, up to 100, `{"pattern": "badbot", "ban": false}`): 2 to 64 characters, lowercase letters, digits, space and `._/+()-`, starting with a letter or digit; the text is matched as a plain substring.

- Never refused: ACME challenges (`/.well-known/acme-challenge/`), the deploy endpoint (`/api/deploy`), git webhooks (`/api/hooks/git/`), the fleet paths (`/api/fleet/`) and every request to the admin host. Streams are not covered.
- The list is the nginx file `<NPME_RUN_DIR>/blocks-ua.conf` (`map $http_user_agent $npme_ua_match`, included in `http {}`). A change is written and nginx reloaded at most every 2 seconds, so a save takes effect within a few seconds.
- The access log field `uab` holds the matched entry and `blk` is `ua`; the analytics rows show the badge "Blocked UA" and the filter `blocked:is:ua` finds them. Addresses of [What is never blocked](#what-is-never-blocked) are refused too (the user agent is refused, not the address), but never blocked.

### What counts as a hit

A request is an **attack-path hit** when its status is 401, 403 or 404 and its path (lowercased, without the query) matches a pattern. A request that nginx answers with 200 is never an attack-path hit. The rules `default_server`, `no_user_agent` and `user_agents` add one hit each (see [Blocking rules](#blocking-rules)). The built-in list has 39 patterns:

- exact paths: `/wp-login.php`, `/xmlrpc.php`, `/wp-config.php`, `/config.php`, `/phpinfo.php`, `/info.php`, `/server-status`, `/.ds_store`, `/.htaccess`, `/.htpasswd`, `/web.config`, `/hnap1`, `/boaform/admin/formlogin`, `/owa/auth/logon.aspx`, `/autodiscover/autodiscover.xml`, `/sftp-config.json`, `/actuator/env`, `/solr/admin/info/system`
- beginnings: `/.env*`, `/.git/*`, `/.svn/*`, `/.hg/*`, `/.aws/*`, `/.ssh/*`, `/.vscode/*`, `/wp-admin/*`, `/phpmyadmin*`, `/pma/*`, `/myadmin/*`, `/adminer*`, `/cgi-bin/*`, `/vendor/phpunit/*`
- endings and parts: `*/.env`, `*/.git/config`, `*/wp-login.php`, `*/xmlrpc.php`, `*/phpinfo.php`, `*.sql`, `*/.ds_store`

`/wp-content/*` and `/wp-includes/*` are not in the list on purpose: a WordPress site with a missing theme file would block its own visitors.

**Custom patterns** (up to 100) are lowercase, start with `/` or `*`, are 2 to 200 characters long, have no spaces or control characters, and use `*` only as the first and/or last character: `/a` matches the exact path, `/a*` a prefix, `*a` a suffix, `*a*` a part. Turn the built-in list off with `builtin_patterns: false`. Optionally, `not_found_threshold` (default `0` = off, else 20 to 10000) also blocks an address that causes that many 404 answers on any path within the window.

### Defaults

These settings apply to every rule: hits of all rules count toward `threshold`, and every rule block lasts `block_minutes` with the escalation.

| Setting | Default | Range |
|---|---|---|
| `enabled` | on | |
| `threshold` (hits in the window) | 5 | 1 to 1000 |
| `window_minutes` | 10 | 1 to 60 |
| `block_minutes` (duration of an automatic block) | 1440 (1 day) | 1 to 43200 |
| `escalate` | on | each automatic block of the same address in the last 30 days doubles the duration, at most 30 days |
| `not_found_threshold` | 0 (off) | 0 or 20 to 10000 |
| `never_block_private` | on | |
| `allow_cidrs` | none | up to 100 addresses or CIDRs |
| `allow_hosts` | none | up to 20 host names (see [Allow list](#allow-list-allow-and-forget)) |
| `ipv6_prefix_block` | `off` | `off` or `64` (an automatic block of an IPv6 address blocks its /64; each such block and its expiry is a [range change](#how-blocks-work) with an nginx reload, at most one per minute) |

Change them on the **Rules** page or with `PUT /api/v1/settings/scanner` (`settings:write`). If the stored settings cannot be read, the blocker stays off (`stored_invalid`) and the form shows the defaults with the blocker switched off, until you switch it on and save, so a broken allow list never starts blocking.

### Block and limit responses

By default nginx closes the connection of a blocked address without an answer (status 444) and answers a request the DoS limits refuse with 429 and a small npme page. **Rules → Responses** chooses other answers, for every host of the instance; a host can choose its own (host form → **Responses**):

- **When an address is blocked** (scanner and CrowdSec blocks, blocked ranges, blocked user agents; not captcha decisions, not the admin host): `close` (444), `status` (400–599 except 444 and 499, default 403) with npme's page (`body: page`) or an empty body (`body: empty`), or `site`: a [static site](#static-sites) of this instance with a status (default 403). A site answers every path with its file of that path, else its `index.html`, also for POST; dotfiles are never served.
- **When a visitor is rate-limited** (the request rate of a host or the default): `close` (444), `status` 429 (default, keeps `Retry-After: 1`) or 503 with npme's page or an empty body, or `site` with 429 or 503. A connection limit always answers 503 with the same page or site.

Cloudflare shows its own 520 error page for `close`; choose a page so visitors behind Cloudflare see yours. Refused requests stay refused in the analytics, on Threats and in the error counts: the access log stores the status nginx answered and the block check (`blk`), so a 403 page of a blocked address never counts as a visit, and a 5xx block page is never an error of the host. A blocked address that gets a static site is never rate limited.

- REST: `GET`/`PUT /api/v1/settings/responses` (`get-block-responses` with `logs:read`, `update-block-responses` with `settings:write`, both on all resources; `dry_run`; audit `settings.responses_updated`; MCP `get_block_responses`, `update_block_responses`): `mode` (`own` or `fleet`), `blocked`, `limited` (`{kind, status, body, site_id}`; a PUT may name the site by `site_name` instead of `site_id`). The answer adds the fleet default (`fleet`, `controller`), the answers in use (`in_use`, `source`) and `blocked_fallback`/`limited_fallback`.
- Hosts: `block_response` (kinds proxy, redirect, dead, status, site, app) and `limit_response` (proxy, site, app), each `{kind: inherit|close|status|site, …}`; omitted on create or update means `inherit`. A site that does not exist is 422 `invalid_input`.
- Fleet: a controller shares its own answers with the instances that take its blocking rules (sites by name). An instance with `mode: fleet` (the default) uses them; without a site of that name it answers status 403 (blocked) or 429 (limited) with npme's page, and Rules → Responses says so. Under **All** the Responses tab shows every instance, **Edit the settings of** one instance and **Apply to all instances** (sites by name).
- Deleting a site that a host, a honeypot or the instance setting uses as an answer is 409 `in_use`; the detail names where.
- YAML v2: the setting `responses` (sites by `site_name`) and the host fields `block_response` / `limit_response` (`site:` by name; absent keeps the stored answer, `kind: inherit` resets it).

### What is never blocked

An address is never blocked, neither automatically nor by hand (a manual block answers 422 `ip_not_blockable`):

- loopback addresses,
- the addresses of every enabled [proxy profile](#proxy-hosts) (Cloudflare ranges, tunnel container, other trusted proxies): a blocked proxy address would block everyone behind it,
- your `allow_cidrs` and the addresses of your `allow_hosts` (host names, resolved),
- in a [fleet](#shared-allow-list): the fleet allow list with its host names (on the controller) or the entries the controller shares (on a managed instance),
- in a fleet: the **automatic fleet addresses** (Allow list tab, "Fleet (automatic)", read-only): the public addresses of every instance (the address of its fleet connection and the A/AAAA addresses of its URL), the addresses the instances see each other connect from on their peer connections and the controller's address as each instance sees it, so the instances never block each other (for example an uptime check from another instance that visits many domains),
- while **Never block private addresses** (`never_block_private`) is on: the private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local addresses (`169.254.0.0/16`, `fe80::/10`) and the carrier-grade NAT range `100.64.0.0/10` (Tailscale).

When this set grows (a new `allow_cidrs` entry, a host name that resolves to a new address, a new automatic fleet address, a new or enabled proxy profile, or `never_block_private` switched back on), npme releases the active blocks of the addresses inside it at once (`released_by` `allow_list`); a restart does the same. The never-block set applies to every rule, to manual blocks, to [fleet blocks](#shared-blocking-rules-and-fleet-blocks) and to [CrowdSec](#crowdsec) decisions, and its addresses are never [rate limited](#request-limits-dos-protection).

**Services that check your hosts from outside** (an external uptime service, a status page provider, a monitoring server of your own) request many of your domains from the same few addresses; with **Host sweep** on they get blocked. Add their addresses, ranges or host names to the allow list.

The **admin host** never has the block check, so you can always reach the UI to unblock an address, also when your own address is blocked. Port 8081 is not behind nginx and is not affected either.

Turn **Never block private addresses** off only when you know what it does. Then a scanner or a faulty device in your own LAN can be blocked, and so can every client that reaches npme through one private address: with Docker Desktop, the Docker userland proxy, or a reverse proxy in front of npme that is not set up as a trusted [proxy profile](#proxy-hosts), all visitors have the same private source address, and one scanner would block them all. The help text of the setting in the web UI describes this risk.

### Allow list, Allow and forget

The tab **Allow list** on the Blocked IPs page lists the entries of `allow_cidrs` (and, in a fleet, the fleet entries, see [Shared allow list](#shared-allow-list)) and adds or removes entries one at a time, without opening the settings:

- **Add** takes an address, a CIDR range without host bits (an address is stored as /32 or /128) or a **host name** (for example the dynamic DNS name of your home connection; up to 20 per list, field `allow_hosts`). npme resolves a host name (A and AAAA, at most 16 addresses, 5 seconds per lookup) at once and every 5 minutes; every address it resolves to is never blocked. When a lookup fails, the last good answer stays in use, also after a restart (it is stored in the setting `hostwatch.resolved`), so a DNS outage never lets your own address get blocked. The tab shows the resolved addresses, the time of the last good answer and the last error next to the entry. The entry is saved at once, the active blocks inside it are released at once (a range block within about 10 seconds), and while CrowdSec is on npme deletes the CrowdSec decisions whose value is exactly this address or range at the Local API with the machine login (see [Report scanner blocks to CrowdSec](#report-scanner-blocks-to-crowdsec); the entry is saved also when that fails). Adding an entry that is already in the list changes nothing.
- **Allow** next to an active block or a CrowdSec decision does the same for that address or range.
- **Remove** takes the entry out of the list; the address can be blocked again from its next scored request (released blocks are not restored).
- **Remove** in the **Watching** list (addresses with hits below the threshold) forgets the address's score: it starts at zero with its next hit. It does not allow the address.

REST: `GET /api/v1/scanner/allow-list` (`list-scanner-allow-list`, `logs:read`; entries with `cidr` or `hostname` (with `resolved`, `resolved_at`, `resolve_error`), `source` `local|fleet|shared|auto`, `shared_by`, and `max` 100, `max_hostnames` 20), `POST /api/v1/scanner/allow-list` (`add-scanner-allow-entry`, body `{cidr | hostname, fleet?}`, `settings:write`; answers `added`, `resolved`, `released_blocks` and `crowdsec {deleted, error}`), `DELETE /api/v1/scanner/allow-list?cidr=|hostname=&fleet=` (`remove-scanner-allow-entry`, `settings:write`; 404 `not_found` when the entry is not in the list) and `DELETE /api/v1/scanner/suspects/{ip}` (`forget-scanner-suspect`, `scanner:write`; 404 `not_found` when the address is not watched), all on all resources and with `dry_run`. While the stored scanner settings cannot be read, adding and removing are 422 `invalid_input` (save the scanner settings first). Audit: `scanner.allow_added` (with `crowdsec_deleted`), `scanner.allow_removed`, `scanner.suspect_forgotten`. MCP: `list_scanner_allow_list`, `add_scanner_allow_entry`, `remove_scanner_allow_entry`, `forget_scanner_suspect`.

### How blocks work

For every blocked address npme creates an empty marker file in `<NPME_RUN_DIR>/blocks/` (named like the address as nginx prints it; an IPv4 address also gets its IPv4-mapped IPv6 name). Every HTTP server block except the admin host, and the default server, checks `if (-f <blocks>/$remote_addr) { return 444; }` first. 444 closes the connection without an answer. A block or unblock works with the next request. **nginx is not reloaded**, so a scan wave does not interrupt websockets or run `nginx -t`. The check costs one `stat()` of a missing file per request. Stream hosts are not covered.

Automatic blocks are single addresses, unless **Block the whole IPv6 /64** (`ipv6_prefix_block: "64"`, default `off`) is on: then an automatic block of an IPv6 address blocks its /64, because a client usually owns a whole /64 and can rotate its address in it. If the /64 contains a never-blocked address, only the address is blocked. The blocked requests show in the analytics with status 444 and in `npme_scanner_blocked_requests_total`.

**Range blocks:** a manual block also takes a CIDR range (`203.0.113.0/24`, `2001:db8:1::/48`): IPv4 /16 or smaller, IPv6 /48 or smaller, without host bits. A range that contains a never-blocked address is refused (422 `ip_not_blockable`). Ranges cannot be marker files: npme writes every blocked range into one nginx file, `<NPME_RUN_DIR>/blocks-net.conf` (`geo $npme_block_net { … }`, included in `http {}`), and every server block that has the address check also has `if ($npme_block_net) { return 444; }`. A range change **reloads nginx**, and every reload ends the WebSockets and server-sent event streams of the old nginx workers after 30 seconds. So npme batches range changes and checks them every 10 seconds: a manual block or unblock (and an allow-list change) takes effect within about 10 seconds; an automatic change waits until at least 1 minute passed since the last reload when it adds a range (an IPv6 /64 auto block, a new CrowdSec range) and 5 minutes when it only removes ranges (expired blocks). An automatic range block can therefore take up to about a minute during a scan wave. The list of blocks shows a range block with its range in `ip`; **Check an address** on the Blocked IPs page (`GET /api/v1/scanner/check?ip=`, MCP `check_ip_block`) lists every block that covers an address, also range blocks and CrowdSec decisions.

The blocker takes the real client IP that nginx sees (with [proxy profiles](#proxy-hosts) the forwarded one) and scores it per minute in memory, at most 50000 addresses at once. It works at every privacy level, also `off` and with `NPME_ANALYTICS=off`.

Blocks are stored in the configuration database and survive a restart: at start npme reads the active blocks, releases expired ones and writes the marker files **before nginx starts**. Expired blocks are released every 30 seconds, the files are checked every 60 seconds. At most 50000 blocks are active at once. Released blocks stay in the list for 90 days (history and escalation).

**Manual block and unblock:** on the Blocked IPs page, or `POST /api/v1/scanner/blocks` (`ip`, `duration_minutes` `0` = until unblocked or 1 to 525600, optional `note` up to 200 characters) and `DELETE /api/v1/scanner/blocks/{id}`. Blocking an address that is already blocked updates that block (`replaced: true`). Unblocking also clears the address's score. Both are recorded in the audit log (`scanner.ip_blocked`, `scanner.ip_unblocked`); automatic blocks are not. Every automatic block stores its reason (`rule:<rule id>`, `honeypot:<domain>`, `fleet:<rule>`, `fleet:honeypot:<domain>` or `fleet:manual` for a [fleet block](#shared-blocking-rules-and-fleet-blocks)) and the patterns and rule hits that led to it.

**Access log fields:** the `npme_json` access log line carries `blk`, the check that refused the request: `scanner` (a scanner block or range), `crowdsec` (a CrowdSec ban), `ua` (a [blocked user agent](#blocked-user-agents)), `rate` (429 of a request limit), `conn` (503 of a connection or upstream limit), `appsec` (refused by [AppSec](#appsec)), `captcha` (the captcha page) or empty, and `uab`, the matched blocked user-agent entry or empty. The analytics store them as the request's `blocked` class (filter `blocked`, which also has `deny` for access lists and networks, `misdirected` for 421 answers and `honeypot`).

If the block directory cannot be created at start, npme logs `scanner: blocks are not applied (check NPME_RUN_DIR)` and nginx cannot read the marker files. If npme starts but the directory is not readable for nginx, nginx logs a `[crit] ... stat() "<NPME_RUN_DIR>/blocks/<address>" failed` line for every request and blocks do not work. Request error lines go to the error log socket and not to `docker logs`, so look for the npme line first; the nginx lines only raise `npme_error_log_lines_total{result="ignored"}`. Check that `NPME_RUN_DIR` is writable for the `npme` user.

### Request limits (DoS protection)

nginx limits how fast one address may send requests, so a single client cannot flood a host. The global defaults are the scanner rule `request_rate` (`PUT /api/v1/settings/scanner`, field `request_rate`; in a [fleet](#fleet-multiple-instances) part of the shared blocking rules, with local overrides like the other rules):

| Setting | Default | Range |
|---|---|---|
| `request_rate.enabled` | on | off: only the own values of hosts apply, the total is off |
| `request_rate.rate` (requests per second per address and host) | 50 | 1 to 10000 |
| `request_rate.burst` (requests above the rate an address may send at once) | 1000 | 0 to 100000 |
| `request_rate.upstream_concurrency` (concurrent requests to the upstream of each proxy and app host) | 0 (off) | 0 or 1 to 10000 |
| `request_rate.conn_per_address` (concurrent connections per address and host) | 0 (off) | 0 or 1 to 10000 |
| `request_rate.total` (`enabled`, `rate`, `burst`: requests per second per address across every limited host) | off, 200, 2000 | rate 1 to 10000, burst 0 to 100000 |
| `rate_limit.enabled` (block an address that keeps hitting the limit) | on | |
| `rate_limit.threshold` (answers 429 to one address within one minute) | 500 | 50 to 100000 |

Each proxy, site and app host has the field `limits` with `rate`, `upstream_concurrency` (proxy and app hosts only) and `conn_per_address`. Each one is `{"mode": "inherit"}` (default: the global value), `{"mode": "off"}` (no limit) or `{"mode": "own", "value": N}` (the rate also takes `burst`). The total has no per-host setting. All rates in use (the global rate and the own rates of the hosts) may be at most 16 different values; a host save, a scanner settings change or a rule override that would make a 17th answers 422 `invalid_input` ("Too many different request rates", also as a dry run), and a fleet copy of the blocking rules that would make a 17th is skipped (the copy in use stays).

Above the rate plus the burst nginx answers **429** with `Retry-After: 1`; above a connection limit it answers **503**. The upstream limit applies only to requests that go to the upstream (not to ACME challenges, the deploy endpoint or git webhooks). The access log names the limit in the field `blk` (`rate` or `conn`), and the Blocked IPs rules (`GET /api/v1/scanner/rules`, field `limits`) count the limited requests per host for 24 hours (in memory).

An address that gets `rate_limit.threshold` answers 429 within one minute is blocked like a scanner (reason `rule:rate_limit`, with escalation). Answers 503 of a connection limit never lead to a block: they protect the upstream, and an innocent client can hit them while the app is slow.

**Memory:** every distinct rate gets its own nginx zone of 20 MB (`limit_req_zone`, key = address + host; at most 16 zones), the total per address one more 20 MB zone, the connections per address one 20 MB zone and the upstream limit one 1 MB zone keyed by host. A zone exists only while something uses it; nginx reserves this shared memory at start: 20 MB with the defaults (one rate; total, connection and upstream limits off), at most 16 × 20 + 20 + 20 + 1 = 361 MB.

**Global defaults and hosts:** the Rules page sets the global values for every host; the **DoS protection** section of the host form sets each value to **Inherit** (shows the global value), **Off** or an own value. A host with **Off** is still covered by the total per address when the total is on.

Not limited: every address of [What is never blocked](#what-is-never-blocked) (npme writes them to `<NPME_RUN_DIR>/ratelimit-exempt.conf`, within about 10 seconds of a change), the admin host, status pages, TCP/UDP streams and the HTTPS default server. The plain-HTTP default server uses the global rate and the total. A change of the global values re-renders the nginx config (an nginx test and a reload); if nginx rejects it, the old limits stay and `nginx.reload_failed` is raised. Like HSTS, a location-level `add_header` in a snippet drops the `Retry-After` header of that location.

### Honeypot hosts

A **honeypot host** (kind `honeypot`) is a trap: a domain you never link anywhere, so no real visitor ever opens it. Only scanners that walk DNS records, certificate transparency logs or IP ranges find it. Any request to it (except an ACME challenge) blocks the address **at once**, without a threshold, with reason `honeypot:<first domain of the host>` (scanner rule `honeypot`, default on). In a [fleet](#fleet-multiple-instances) the block is reported to the controller and copied to every instance (reason `fleet:honeypot:<domain>` there), like the other automatic blocks.

```json
{"name": "trap", "kind": "honeypot", "domains": ["trap.example.com"], "network": {"mode": "everyone"},
 "certificate_id": "…", "honeypot": {"response": "close", "ban": "scanner"}}
```

Set it up:

1. Pick a name nobody would guess or link, for example `vpn-qkzrta.example.com` (the host form suggests one).
2. Create a DNS record (A and AAAA) for it that points to npme, **not proxied through Cloudflare** (grey cloud): through the Cloudflare proxy npme sees only Cloudflare's addresses, which a trusted proxy profile then never blocks.
3. Give it its **own** Let's Encrypt certificate (HTTP-01 works, ACME challenges never ban). Every issued certificate is published in the certificate transparency logs, and that is where most scanners learn new names; a wildcard certificate does not reveal the name.

Only completed HTTP requests on port 80 or 443 ban: a TLS handshake with the honeypot's name that sends no request is not counted (nginx logs nothing for it), and a honeypot host never listens on QUIC (HTTP/3).

- `honeypot.response`: `close` (default: nginx closes the connection without an answer, 444), `not_found` (404), `it_works` (200 with a tiny "It works!" page) or `site`: the static site `honeypot.site_id` with `honeypot.status` (200, default, or 400–599 except 444 and 499); every path answers the site's file of that path, else its `index.html`.
- `honeypot.ban`: `scanner` (default: the scanner block duration with its escalation) or `forever` (until you unblock the address).
- A honeypot host can have a certificate (HTTP-only without one) and HTTP/2, but no wildcard domain, snippet, access list, network other than `everyone`, force-HTTPS, HSTS, security headers, CrowdSec AppSec or deploy endpoint (422 `invalid_input`). Its privacy is always `full`. It gets no HTTP/3, no default uptime check, no captcha and no request limits.
- Addresses of [What is never blocked](#what-is-never-blocked) are never blocked by a honeypot either. npme logs `honeypot: would have banned an address in the never-block set` with the host and the address (at most once per address per hour) and counts them: **would have banned** on the Rules page means that one of your own, private or allowed addresses opened the honeypot (for example you tested it yourself). The requests are not hidden as own traffic.
- A second request of a blocked address is closed by the block check and makes no second block. With the rule `honeypot` turned off (also as a local override in a fleet) the honeypot still answers and counts requests, but blocks nothing.
- The Blocked IPs rules (`GET /api/v1/scanner/rules`) list each honeypot host under `honeypots` with `hits_24h`, `last_hit_at` and `would_ban_24h` (counted in memory since the start); the rule's `blocks_24h` counts `honeypot:*` and `fleet:honeypot:*` blocks. The requests show in the analytics as traffic class honeypot.
- The YAML export carries honeypot hosts (v2, matched by kind and domains); a fleet deploys them like other hosts.
- **How well your honeypots work** (Rules → Honeypot, at the bottom; range 24 hours, 7 days or 30 days): `GET /api/v1/honeypots/stats?range=24h|7d|30d[&salt=<hex>]` (`get-honeypot-stats`, `logs:read` and `analytics:read` on all resources, MCP `get_honeypot_stats`; 503 `analytics_unavailable` without analytics storage) answers per honeypot host and in total the hits (not ACME challenges, not 421 answers), the distinct addresses caught (stored form: the full address, or the /24 or /48 the privacy level keeps; rows without an address do not count), the addresses blocked because of a honeypot (reason `honeypot:<domain>`, blocks made in the range), how many of those had sent requests to real hosts (not a honeypot, not the default server) before the block, the refused requests to real hosts after the block (requests saved), the first hit after the host was created (`first_hit_at`; for a host older than the raw retention from the hour rollups, `first_hit_hourly`) and the top 5 countries by caught addresses. `fleet_blocked`, `fleet_hit_real_before` and `fleet_saved_requests` are the same numbers for copies of other instances' honeypot blocks (`fleet:honeypot:<domain>`). The numbers come from raw request rows: a range that starts before the raw retention reads from its start (`partial`). With `salt` (a random hex key of 16 to 64 bytes; shorter or invalid → 422 `invalid_input`) the answer adds `address_hashes`: the caught and blocked addresses as HMAC-SHA256 under that salt over the stored address text, first 8 bytes (at most 10 000, `address_hashes_more`). The page sends one new random salt to every instance, so under **All** it adds up the instances and counts an address seen on several instances once (the hits and saved requests are summed; with `address_hashes_more` the fleet counts add that instance's numbers). Without the salt a hash cannot be reversed; REST and MCP calls without `salt` get only the counts.

### Threats and block checks

The **Threats** page (menu group Security, needs `logs:read` and `analytics:read` on all resources; range 24 hours, 7 days or 30 days, with the analytics filters) shows what npme refused on purpose, what the blocking rules detected and how many of those addresses were blocked and banned: the totals **Refused requests**, **Share of all requests**, **Refused addresses**, **Detected addresses** (a rule hit, or a many-404s, host-sweep or rate-limit block), **Detection rate** (detected / all addresses) and **Watched now** (the scanner's watch list); **Refused requests over time** by reason; **Detection by rule**; **Block conversion** (detected → watched → blocked by npme → pushed to CrowdSec → banned by CrowdSec → came back); top countries (with a map), hosts, networks, paths and user agents; and the **Addresses** with a refused request or a rule hit. Every number opens the matching requests. An address opens its **Address profile** (`/threats/address/<address>`, also from the "Blocked" badges of the analytics pages): **Timeline**, **Blocks** (its own blocks and the range blocks that contain it, ended ones too, with the requests after each ended), **CrowdSec decisions** and **Rule hits**. Under **All** in a fleet the request counts are summed over the instances, and every address number (refused and detected addresses, detection rate, watched now, detection by rule, every step of the block conversion, addresses seen on several instances) counts an address seen on several instances once: the page sends one random salt to every instance and joins their keyed address hashes (asked once per range or filter change and then every 5 minutes, separately from the counts, which refresh every minute; the controller keeps a salted answer 5 minutes and does not refresh it in the background). An instance with more than 10 000 addresses in the range, or with an older npme version, adds the addresses it could not list, and the page names it.

The reasons (the `blocked` class of a request):

| Reason | Answer | Meaning |
|---|---|---|
| `scanner` | 444 (connection closed) | the address or a range containing it is blocked by the scanner blocker (a rule, a manual block or a fleet block) |
| `crowdsec` | 444 | a CrowdSec ban decision covers the address |
| `ua` | 444 | the `User-Agent` matches the [blocked user agents](#blocked-user-agents) |
| `rate` | 429 | the address sent more than the [request rate](#request-limits-dos-protection) plus burst |
| `conn` | 503 | a connection or upstream limit was full |
| `appsec` | 403 | the CrowdSec [AppSec](#appsec) component refused the request |
| `captcha` | captcha page | a CrowdSec captcha decision; the address must solve it first |
| `deny` | 403 | an access list or a network of the host refused the address (a 403 without upstream on a host with a network or an access list) |
| `misdirected` | 421 or the default server's answer | a request to the default server: a domain no host serves, the bare IP address, or (421) a domain the TLS connection was not made for |
| `honeypot` | close, 404 or 200 | a request to a [honeypot host](#honeypot-hosts) |

The refused requests over time come from the rollups and work for any range. The address numbers (refused and detected addresses, detection rate, addresses per rule, top lists), the block funnel and the address profiles need raw rows: for a range that starts before the raw retention (`raw_retention_days` in the analytics settings) they are not shown and the page says why.

`GET /api/v1/threats?range=24h|7d|30d` (`get-threats`, MCP `get_threats`, takes the analytics filters) shows what npme refused on purpose: the requests per hour (24h, 7d) or per day (30d) by class (`blocked`: scanner and CrowdSec blocks, blocked user agents, request limits (`rate` 429, `conn` 503), AppSec, captcha pages, access lists (`deny`), misdirected requests (421) and honeypot hosts), from the rollups, so 30 days also work beyond the raw retention. Inside the raw retention it adds the address numbers: refused addresses, detected addresses (a rule hit, or a `many_404s`, `host_sweep` or `rate_limit` block) and the detection rate (detected / all addresses), addresses per rule, the top autonomous systems, paths and user agents, and the block funnel: detected → on the watch list now → blocked by npme (`rule:*`, `auto`, `honeypot:*`, `fleet:*`; single addresses) → pushed to CrowdSec (a CrowdSec decision of origin class npme that lasted until the block) → banned by CrowdSec (any decision that lasted until the block) → came back (a request after the block ended), with `known_to_crowdsec_before`, the median time from the first rule hit to the block and the repeat offenders (blocked twice or more). Above 10000 blocks in the range the newest 10000 are joined (`funnel_sampled`). Beyond the raw retention these fields are null, `funnel` is absent and `funnel_note` says why. With `salt` (a random hex key of 16 to 64 bytes, like `get-honeypot-stats`; shorter or invalid → 422 `invalid_input`) the answer adds `address_hashes`: `addresses` (all distinct addresses of the range) and `items`, the addresses as HMAC-SHA256 under that salt over the stored address, first 8 bytes, with what each did (requests, refused requests, rule hits, last request, detecting rules, watched, npme blocks, pushed, banned, came back, known to CrowdSec before); refused, detected, watched and blocked addresses first, at most 10 000 (`more`). Beyond the raw retention only the watched addresses. Calls without `salt` (REST, MCP) get only the counts.

`GET /api/v1/threats/addresses` (`list-threat-addresses`, `limit` 1–500) lists the full addresses that were refused or hit a rule (truncated addresses are left out). `GET /api/v1/threats/addresses/{ip}` (`get-threat-address`, MCP `get_threat_address`) is the profile of one address: its timeline, every block of the address and every range block containing it (ended ones too, with the requests after each ended), its CrowdSec history and its first and last request. An address the analytics store only keeps truncated (privacy level) answers `note: profile_unavailable` and nothing else. All three need `logs:read` and `analytics:read` on all resources and analytics storage (else 503 `analytics_unavailable`). In a fleet they run on every instance through `get-fleet-live` (`get-threat-address` takes its address as the query parameter `ip`).

`POST /api/v1/scanner/check` (`check-ip-blocks`, `logs:read` on all resources, read-only, at most 30 calls per minute per user or token, else 429 `rate_limited`) checks up to 500 addresses and 500 user agents (each at most 1024 characters; more is 422) at once: `{"ips": [...], "user_agents": [...]}` → for each address `state` `blocked` (an active block of the address or a range containing it, a fleet copy or an applied CrowdSec ban or captcha decision), `was_blocked` (a block of exactly this address or a CrowdSec decision of it ended in the last 30 days; ended ranges are not checked), `none` or `invalid` (not an address) with its `sources` (`kind` `scanner`, `fleet` or `crowdsec`, `reason`, `id`, `until`, `ended_at`, unix ms, 0 = none), and the user agents that the blocked user-agent list refuses with their pattern. The analytics pages use it for the "Blocked" and "Was blocked" badges. In a fleet `POST /api/v1/fleet/live/check-ip-blocks` (`post-fleet-live`, same rights as `get-fleet-live`, body at most 64 KiB) sends the body to every selected instance of the same npme version (others: `instance_outdated`).

### Event and privacy

Automatic blocks are reported in one aggregated event, not one per address:

| ID | Name | Severity | Host filter | Key |
|---|---|---|---|---|
| `scanner.blocked` | IP addresses blocked | info | yes (the hosts the blocked addresses hit, at most 20) | `scanner:<start of the period>` |

A period starts with the first automatic block and lasts 60 minutes; the event is sent at the end (or at shutdown). It has the number of blocks, the number of active blocks and the most common patterns, never addresses. Manual blocks are not counted. So the first block of a quiet day can be reported up to an hour later.

Privacy: a block stores the blocked IP address (nginx needs it) at **every** privacy level: for the block duration plus 90 days of history. The scoring keeps addresses only in memory and forgets them after the window. The error rows never contain a client IP.

## CrowdSec

npme can act as a CrowdSec bouncer: it takes the ban decisions of a CrowdSec instance (the community blocklist, decisions from your other machines, decisions you add with `cscli`) and closes the connection of those addresses, like the [Scanner blocker](#scanner-blocker). Optionally it also shows a captcha page for `captcha` decisions, checks requests with the CrowdSec AppSec component, reports its scanner blocks to CrowdSec and writes an access log file that CrowdSec reads (see the sections below).

Setup:

1. Run CrowdSec where npme can reach its Local API (LAPI): put it in the same Compose file as npme (or in the same Docker network), because the name `crowdsec` in `http://crowdsec:8080` resolves only there. On Unraid with the default bridge network the name does not resolve: use the IP address of the CrowdSec container or server instead (`http://192.0.2.10:8080`).

```yaml
services:
  crowdsec:
    image: crowdsecurity/crowdsec:latest
    container_name: crowdsec
    restart: unless-stopped
    volumes:
      - crowdsec-data:/var/lib/crowdsec/data
      - crowdsec-config:/etc/crowdsec
volumes:
  crowdsec-data:
  crowdsec-config:
```

2. Create a key for npme: `docker exec crowdsec cscli bouncers add npme` (if your CrowdSec container has another name, use that name). The key is shown once.
3. Settings → **CrowdSec**: turn on **Block addresses from CrowdSec**, enter the Local API URL (`http://crowdsec:8080`) and the bouncer key, and press **Save**. Saving checks the Local API with the key before CrowdSec turns on. The key is stored encrypted and never shown again. A warning appears when an `http` address points to a public host name or address: then the key crosses the network in plain text.

Settings: **Seconds between syncs** (10 to 300, default 10) and **Decision origins** (`crowdsec`, `cscli`, `CAPI`, `lists`, `console`; none ticked = all). The card shows the state (`ok`, `failing`), how many addresses are blocked from how many decisions, the last success and the skipped decisions, and has **Sync now** (6 times per minute at most) and the list of the current decisions.

What is blocked:

- Decisions of type `ban` with the scope `Ip` or `Range`. A range up to a /24 (IPv4) or /120 (IPv6) becomes one block per address; a larger range down to a /16 (IPv4) or /48 (IPv6) goes into nginx's range file like a scanner [range block](#how-blocks-work) (an nginx reload, at most one per minute for new ranges and one per 5 minutes for removed ones; at most 10 000 ranges); even larger ranges are skipped (`range_too_large`). Decisions of type `captcha` get the captcha page when a captcha provider is set (see [Captcha](#captcha)), else they are skipped (`unsupported_type`). Other types and scopes are skipped too. When an address has both a ban and a captcha decision, the ban wins.
- At most 100 000 addresses; more are skipped (`limit`). When the limit is reached, decisions of the origins `cscli`, `crowdsec` and `console` (your own bans and local detections) go first, then the older decisions before newer ones, so community lists are cut first. Every blocked address is an empty marker file in `<RunDir>/blocks-cs`, so up to 100 000 addresses can mean up to 200 000 files (IPv4 and the `::ffff:` form), about 200 MB of inodes in a RAM disk (the default `NPME_RUN_DIR` is in `/tmp`, which is RAM with `--tmpfs /tmp`). Set `NPME_RUN_DIR=/data/run` on a small machine.
- Addresses that the scanner blocker never blocks are never blocked here either (loopback, trusted proxies, your own allow list, private addresses while "never block private" is on), nor are ranges that contain one of them. They are counted as skipped (`protected`).

How: nginx answers requests of a blocked address with 444 (no answer) in every HTTP server block except the admin host, and in the default server. nginx is not reloaded for a block. TCP and UDP stream hosts are not covered, and neither is the admin host. The scanner blocker and CrowdSec are independent: an address that both block stays blocked until both release it.

If the Local API is not reachable, npme keeps the current blocks and tries again with a growing delay (up to 5 minutes). After 5 minutes the event `crowdsec.lapi_unreachable` is sent. A key that the Local API rejects (401 or 403) stops the syncs until you save a new key. After a restart npme first removes the blocks that are no longer allowed and then asks the Local API for all decisions; an empty answer without the `new` and `deleted` keys is treated as an error. Every 6 hours npme asks for all decisions again instead of only the changes, so its blocks cannot drift from CrowdSec (for example after the Local API's database was recreated). The marker files live in `NPME_RUN_DIR`: with the default `/tmp/npme` on a tmpfs they are gone after a container restart, so CrowdSec blocks do not work until the first sync after the start.

Troubleshooting:

- **Saving says the key was rejected (401 or 403)**: create the key again with `cscli bouncers add npme` (or `cscli bouncers delete npme` first) and enter it with **Replace**.
- **The Local API is not reachable**: check the URL and that both containers are in the same Docker network. Use the container name, not `localhost`.
- **An address is not blocked**: look at the skipped list in the card (`protected`, `range_too_large`, `limit`) and at the **CrowdSec** tab of the Blocked IPs page.
- **An address is blocked that should not be**: enter it in **Check an address** on the Blocked IPs page: it says whether the scanner blocker or CrowdSec blocks it. The **CrowdSec** tab lists the current decisions (filter by address, scope and type) with scenario and origin. Press **Remove** next to the decision (on the CrowdSec tab or in the check result): npme deletes it at the Local API with the machine login (see [Report scanner blocks to CrowdSec](#report-scanner-blocks-to-crowdsec); without it the button is disabled), so every npme and every other bouncer that pulls from this Local API lets the address through again, and npme drops its own block at once. **Unblock** of a scanner block also deletes the CrowdSec decisions whose value is exactly that address or range (for example the alert npme pushed); a CrowdSec ban of a larger range that contains the address stays. Without the machine login use `docker exec crowdsec cscli decisions delete --ip <address>` (npme lifts the block at its next sync), or add the address to the scanner allow list (Blocked IPs → **Allow list**, `allow_cidrs`): adding it lifts the CrowdSec block at once, and the decision is then counted as skipped (`protected`).

Metrics: `npme_crowdsec_*` (see [Metrics](#metrics)). The audit log records `settings.crowdsec_updated`, `crowdsec.sync_requested` and `crowdsec.decision_deleted` (ID, value, scope, scenario, origin); `scanner.ip_unblocked` has `crowdsec_deleted` while CrowdSec is on. The MCP tools are `get_crowdsec_status`, `get_crowdsec_settings`, `update_crowdsec_settings`, `update_crowdsec_captcha`, `sync_crowdsec`, `list_crowdsec_decisions` (filters `ip`, `scope`, `type`; pages with `cursor`), `delete_crowdsec_decision` and `check_ip_block`; they need `logs:read` (read), `settings:write` (settings) and `scanner:write` (sync, remove). REST: `DELETE /api/v1/crowdsec/decisions/{id}` (`delete-crowdsec-decision`, `dry_run`) uses `DELETE /v1/decisions/{id}` of the Local API; `unblock-ip` uses `DELETE /v1/decisions?value=<address or range>` and answers `crowdsec {deleted, error}` while CrowdSec is on (the unblock itself always succeeds). Error codes: `crowdsec_disabled` (409), `crowdsec_machine_required` (409, no machine login), `crowdsec_unreachable` (422 when saving the settings, 502 when the Local API fails or rejects a delete), `not_found` (404, a decision that is not listed or that the Local API does not know; then npme keeps it and reloads the full list, because the Local API gives the same answer when its database fails), `rate_limited` (429, sync).

### CrowdSec analytics

The **CrowdSec** page (menu group Security; the item shows only while CrowdSec is on, else the page says "CrowdSec is not set up" with a link to Settings → CrowdSec) has the range 24 hours, 7 days or 30 days and shows: the totals **Active bans**, **New bans**, **Refused requests**, **AppSec blocks**, **Captcha solved** and **Captcha failed**; **New bans over time** by origin (UTC); **Top countries**, **Top scenarios**, **Top networks** (autonomous systems) and **Top hosts by refused requests**; and the **Decisions** history, newest first, with filters and **Remove** on active rows (needs `scanner:write` and the machine login). Under **All** in a fleet the instances are summed and each decision names its instances. Without analytics storage on an instance only its active decisions are shown.

**Decision history and counters.** While analytics storage runs (at every privacy level), npme keeps a history of the CrowdSec decisions it saw for 30 days (at most 1 000 000 rows, analytics table `an_cs_decisions`): value and scope, type, origin, origin class (`npme` for scenarios `npme/…`, `capi`, `lists:<list>`, `cscli`, `console`, `crowdsec`, `other`), scenario, country and autonomous system of the address from npme's GeoIP data, first and last seen, end and why it ended (`deleted` by the Local API, `removed` by npme, `gone` from a full answer, `stopped` when CrowdSec is turned off or another Local API is used, `expired`). One row is one episode: a decision of the same scope, value, type, origin class and scenario that comes back within an hour (the community list refresh deletes and re-adds its decisions with new IDs) continues the row, so such a refresh adds no rows. npme also counts per hour the requests refused by CrowdSec blocks per host, AppSec blocks and captcha outcomes (`an_cs_counts`, stored every minute). REST: `GET /api/v1/crowdsec/analytics?range=24h|7d|30d` (`get-crowdsec-analytics`: KPIs `active_bans`, `new_bans`, `refused`, `appsec_blocks`, `captcha_solved`, `captcha_failed`; `bans_over_time` by origin class in hour buckets, day buckets for 30d; top countries, scenarios, autonomous systems and hosts) and `GET /api/v1/crowdsec/history` (`list-crowdsec-history`: filters `country`, `scenario`, `origin_class`, `type`, `q` (value contains), `active`; pages with `cursor`, `limit` up to 500). Both need `logs:read` on all resources and answer 409 `crowdsec_disabled` while CrowdSec is off and 503 `analytics_unavailable` without analytics storage. MCP: `get_crowdsec_analytics`, `list_crowdsec_history`.

### Report scanner blocks to CrowdSec

With a machine login npme sends every **automatic** scanner block to the Local API as an alert with a ban decision (scenario `npme/scanner`, blocks of a [honeypot host](#honeypot-hosts) `npme/honeypot`; scope `Ip` or `Range`, duration = the rest of the block), so your other bouncers (a firewall bouncer, another proxy) block the address too. Manual blocks are not sent. **Unblock** in npme deletes the decision at CrowdSec again (and an alert still waiting in npme is not sent); the same login lets **Remove** delete any CrowdSec decision (see the troubleshooting list above).

1. Create a machine: `docker exec crowdsec cscli machines add npme --password '<a long random password>'`.
2. Settings → **CrowdSec** → **Report scanner blocks**: enter the machine name (`npme`) and the password, and save. With CrowdSec on, saving logs in at `/v1/watchers/login` to check them. The password is stored encrypted (never shown again).

npme logs in again before the token expires. A failed push is retried with a growing delay (up to 5 minutes, at most 8 tries, and never after the block ended); the scanner never waits for it, and at most 1024 alerts wait in memory (more are dropped). The card shows a failing push with its reason. Metric `npme_crowdsec_alerts_total{result}` (`sent`, `failed`, `dropped`).

**Remove CrowdSec decisions for never-blocked addresses** (`remove_protected`, on by default; works only with the machine login above): when the decision stream brings a ban or captcha decision for exactly one address (scope `Ip`) that is one of your own addresses in npme's never-block set — your scanner allow list, resolved hostname entries, the shared fleet allow list and the automatic fleet addresses — npme deletes it at the Local API with `DELETE /v1/decisions?value=<address>`, like **Remove**. So a ban of your own dynamic home address (a hostname entry) also ends in every other bouncer of the same Local API. The same happens for decisions that are already active when an address joins the never-block set (a new allow entry, a hostname that resolves to a new address). At most one delete per address every 5 minutes, so a scenario that keeps firing does not loop; a failed delete is shown in the card (`protected_error` of `get-crowdsec-status`) and tried again after 5 minutes. Decisions of ranges are never deleted, only skipped (`protected`). The other never-block addresses (loopback, trusted proxy profiles and, with **Never block private networks**, private ranges, also when an allow entry covers them) are never deleted at the Local API either: the Local API may serve several instances and bouncers, so they are only skipped (`protected`) in npme. Each removal is recorded in the audit log as `crowdsec.decision_removed_protected` (value, scenario, origin; actor kind `system`), and the status counts them (`protected_removed_24h`). Limit: a firewall bouncer of the same Local API may block the address until npme's next sync plus the bouncer's own poll interval (seconds). For no gap at all, add the address to a CrowdSec allowlist as well (CrowdSec 1.6.8 or later; the Local API then creates no decision for it): `docker exec crowdsec cscli allowlists create home --description "own addresses"` and `docker exec crowdsec cscli allowlists add home 203.0.113.7`. A CrowdSec allowlist holds addresses and ranges, not hostnames, so update it when a dynamic address changes.

### Access log file for CrowdSec

With **Write an access log file for CrowdSec** (`access_log_file`, off by default; it works also while blocking is off) npme writes every request to `/data/logs/access.log` in nginx's `combined` format with the host name in front, like Nginx Proxy Manager, so the `crowdsecurity/nginx` collection parses it:

```
shop.example.com 203.0.113.9 - - [18/Dec/2026:10:00:05 +0000] "GET /wp-login.php HTTP/2.0" 404 153 "-" "Mozilla/5.0"
```

The address is the real client address (with [proxy profiles](#proxy-hosts) the forwarded one) at **every** privacy level: the file exists for CrowdSec, which needs the address. The file is rotated at 50 MiB; `access.log.1` and `access.log.2` are kept (at most 150 MiB). Lines are dropped (not waited for) when the disk is too slow; metric `npme_access_log_file_lines_total{result}` (`written`, `dropped`).

Give the CrowdSec container the npme data volume (read-only) and an acquisition file:

```yaml
services:
  crowdsec:
    image: crowdsecurity/crowdsec:latest
    environment:
      COLLECTIONS: crowdsecurity/nginx
    volumes:
      - npme-data:/var/log/npme:ro       # the volume that npme mounts as /data
      - ./acquis.d:/etc/crowdsec/acquis.d
      - crowdsec-data:/var/lib/crowdsec/data
      - crowdsec-config:/etc/crowdsec
```

`acquis.d/npme.yaml`:

```yaml
filenames:
  - /var/log/npme/logs/access.log
labels:
  type: nginx
```

On Unraid mount the appdata folder of npme (`/mnt/user/appdata/nginx-proxy-manager-extended`) read-only into the CrowdSec container instead. The log folder is `0750` and the file `0640`, owned by the npme user and group (10001, or 99:100 on Unraid): the CrowdSec container must run as root or with that group to read them.

### AppSec

The CrowdSec [AppSec component](https://docs.crowdsec.net/docs/appsec/intro) checks HTTP requests against WAF rules (virtual patching). Turn on **CrowdSec AppSec** on a proxy, site or app host (field `crowdsec_appsec`, in the host form under Access list). nginx then asks npme for every request of the host (`auth_request` to the socket `<NPME_RUN_DIR>/appsec/appsec.sock`), and npme asks the AppSec component with the method, URI, client address and headers of the request. **The request body is never sent**, so rules that look at bodies (form fields, JSON) do not match.

- AppSec answers 200 → the request goes on; 403 (ban or captcha remediation) → the client gets 403.
- AppSec is not reachable, answers anything else or takes longer than 500 ms → the request goes on (fail open), so an AppSec outage never takes your sites down. Metric `npme_crowdsec_appsec_requests_total{result}` (`allow`, `block`, `error`).
- The AppSec URL is **AppSec URL** in Settings → CrowdSec (`appsec_url`); empty means port 7422 on the Local API host (`http://crowdsec:7422/`). It uses the bouncer key. Set up the AppSec acquisition in CrowdSec as its documentation says (`listen_addr: 0.0.0.0:7422`, `appsec_config: crowdsecurity/appsec-default`).
- The admin host never has it. A host with an access list that lets a visitor in when **any** rule passes (`satisfy any`) cannot use it (nginx would let an AppSec answer replace the login): saving answers 422.

### Captcha

With a captcha provider, addresses that have a CrowdSec `captcha` decision get a check page instead of the site on proxy, site and app hosts (the admin host and streams never). After they solve it, npme lets the address through for **Grace time** (`captcha_grace_minutes`, default 240, 5 to 10080) and then asks again while the decision lasts. The grace time is kept in memory: after a restart the page shows again.

1. Create a site at [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) or [hCaptcha](https://www.hcaptcha.com/) for your domains.
2. Settings → **CrowdSec** → **Captcha**: choose the provider, enter the site key (field `captcha_site_id`) and the secret key, and save. The secret is stored encrypted.

**Only the captcha fields:** `update-crowdsec-captcha` (`PATCH /api/v1/settings/crowdsec/captcha {"provider", "site_id", "secret"}`, `settings:write`, `dry_run`, MCP `update_crowdsec_captcha`) changes provider, site key and secret (absent keeps, empty removes) and keeps every other CrowdSec setting as stored, in one save under the settings lock (the Local API is not checked); 409 `stored_settings_invalid` while the stored settings cannot be read. Audit `settings.crowdsec_updated` with `captcha_secret_changed`.

**In a fleet** the provider and the site key are one value for all instances under **All** (mixed values show per instance); the secret key is write-only: one input sets it on every instance, and the line below says where a secret is set. When some instances have a secret and others not, **Use the secret of <instance>** copies it to the others; when you turn a provider on for an instance without a secret while another instance has one, the form preselects that copy, so one Save does it. The copy runs on the servers and the secret never reaches the browser: `copy-captcha-secret` (`POST /api/v1/fleet/captcha-secret/copy` on the controller, body `{"from": "<instance ID or local>", "to": ["<instance ID or local>", …]}`, `dry_run`, MCP `copy_captcha_secret`) reads the provider, site key and secret on `from` and writes all three to each instance of `to` through `update-crowdsec-captcha` (its other CrowdSec settings stay). It needs `settings:write` on all resources, and `config:export-secrets` on all resources when a target is not `local` (the secret then leaves the controller, like an export with secrets; the admin's web session has it); a managed source answers only while its preset for the controller has `settings:write`. A dry run never reads or sends the secret: it checks the source's settings and lets each target validate a placeholder. Each target has its own result (`results[]` with `ok`, `code`, `detail`); a source without provider, site key or secret answers 409 `captcha_secret_missing`. The audit log records `fleet.captcha_secret_read` on a managed source (actor: the controller and its user), `fleet.captcha_secret_copied` (instance names and provider) on the controller and `settings.crowdsec_updated` with `captcha_secret_changed` on each target, never the secret.

The page loads the provider's script (the page's Content Security Policy allows only the provider), posts the answer back to npme, which checks it at the provider and then redirects to the page the visitor asked for. Captcha decisions use marker files in `<NPME_RUN_DIR>/blocks-captcha` (no nginx reload); ranges larger than a /24 (IPv4) or /120 (IPv6) are skipped. Without a provider captcha decisions are skipped (`unsupported_type`). Metric `npme_crowdsec_captcha_total{result}` (`solved`, `failed`, `error`).

## MCP server (AI agents)

npme serves the Model Context Protocol at `/mcp` (Streamable HTTP, stateless, JSON responses, POST only), on the admin port and through the admin host. Every tool runs one REST operation in process, so permissions, validation, errors and the audit log are the same as for the REST API.

npme has 239 tools. Tools by group (an agent only sees the tools its token allows):

| Group | Tools |
|---|---|
| Hosts | `list_hosts`, `get_host`, `create_host`, `update_host`, `delete_host`, `enable_host`, `disable_host`, `set_host_crowdsec_appsec`, `check_host_dns`, `get_public_addresses`, `get_dns_check_settings`, `update_dns_check_settings`, `get_lan_address_settings`, `update_lan_address_settings` |
| Access lists | `list_access_lists`, `get_access_list`, `create_access_list`, `update_access_list`, `delete_access_list` |
| Networks | `list_networks`, `get_network`, `create_network`, `update_network`, `delete_network` |
| Proxy profiles | `list_proxy_profiles`, `get_proxy_profile`, `create_proxy_profile`, `update_proxy_profile`, `delete_proxy_profile`, `list_proxy_profile_suggestions` |
| Certificates | `list_certificates`, `get_certificate`, `create_certificate`, `update_certificate`, `delete_certificate`, `renew_certificate` |
| DNS providers and credentials | `list_dns_providers`, `get_dns_provider`, `list_dns_credentials`, `get_dns_credential`, `create_dns_credential`, `update_dns_credential`, `delete_dns_credential`, `test_dns_credential`, `set_dns_credential_management` |
| DNS management | `list_dns_zones`, `list_dns_records`, `create_dns_record`, `update_dns_record`, `set_dns_record_proxied`, `delete_dns_record`, `sync_host_dns`, `list_host_dns_records`, `delete_host_dns_records` |
| Analytics | `get_analytics_summary`, `get_analytics_timeseries`, `get_analytics_top`, `get_analytics_values`, `get_analytics_split`, `list_analytics_requests`, `get_analytics_settings`, `update_analytics_settings`, `list_analytics_segments`, `create_analytics_segment`, `update_analytics_segment`, `delete_analytics_segment` |
| Domain expiry | `list_domain_expiry`, `get_domain_expiry_settings`, `update_domain_expiry_settings` |
| Notifications | `list_notification_event_types`, `list_notification_channel_types`, `list_notification_channels`, `get_notification_channel`, `create_notification_channel`, `update_notification_channel`, `delete_notification_channel`, `test_notification_channel`, `list_notification_rules`, `get_notification_rule`, `create_notification_rule`, `update_notification_rule`, `delete_notification_rule`, `list_notification_events`, `get_notification_settings`, `update_notification_settings`, `get_update_status` |
| Uptime | `list_uptime_monitors`, `get_uptime_monitor`, `create_uptime_monitor`, `update_uptime_monitor`, `delete_uptime_monitor`, `pause_uptime_monitor`, `resume_uptime_monitor`, `check_uptime_monitor`, `list_uptime_results`, `get_uptime_history`, `list_uptime_incidents`, `get_uptime_overview`, `get_uptime_settings`, `update_uptime_settings`, `list_status_pages`, `get_status_page`, `create_status_page`, `update_status_page`, `delete_status_page` |
| Errors | `list_error_groups`, `list_errors`, `get_error_timeseries`, `list_error_incidents`, `list_broken_endpoints`, `get_error_settings`, `update_error_settings` |
| Sites | `list_sites`, `get_site`, `create_site`, `update_site`, `delete_site`, `list_site_versions`, `activate_site_version`, `rollback_site`, `delete_site_version`, `create_site_upload_url`, `get_site_release_source`, `put_site_release_source`, `delete_site_release_source`, `check_site_release`, `get_site_release_check`, `get_site_workflow`, `get_sites_settings`, `update_sites_settings` |
| Apps | `list_apps`, `get_app`, `create_app`, `update_app`, `delete_app`, `start_app`, `stop_app`, `restart_app`, `get_app_logs`, `put_app_env`, `list_app_versions`, `create_app_upload_url`, `build_app_version`, `get_app_build_log`, `activate_app_version`, `rollback_app`, `delete_app_version`, `get_app_resources`, `get_app_workflow`, `get_apps_system`, `get_apps_settings`, `update_apps_settings`, `list_runtimes`, `install_runtime`, `delete_runtime` |
| Git builds | `list_git_sources`, `get_git_source`, `create_git_source`, `update_git_source`, `delete_git_source`, `rotate_git_source_key`, `test_git_source`, `detect_git_source`, `trigger_build`, `list_builds`, `get_build`, `get_build_log`, `cancel_build`, `list_previews`, `delete_preview`, `clear_build_cache`, `get_build_settings`, `update_build_settings` |
| Security | `get_security_overview`, `list_security_findings`, `get_security_finding`, `list_security_packages`, `scan_security`, `get_security_settings`, `update_security_settings` |
| Backups | `list_backups`, `get_backup`, `create_backup`, `delete_backup`, `get_backup_settings`, `update_backup_settings` |
| Config (YAML) | `export_config`, `import_config` |
| Scanner | `get_scanner_status`, `list_scanner_blocks`, `block_ip`, `unblock_ip`, `check_ip_block`, `list_scanner_allow_list`, `add_scanner_allow_entry`, `remove_scanner_allow_entry`, `forget_scanner_suspect`, `get_scanner_settings`, `update_scanner_settings`, `get_scanner_rules`, `update_scanner_rule_overrides`, `get_block_responses`, `update_block_responses` |
| Threats | `get_threats`, `get_threat_address` |
| Honeypots | `get_honeypot_stats` |
| Single sign-on (OIDC) | `get_oidc_settings`, `update_oidc_settings`, `list_oidc_links`, `delete_oidc_link` |
| MCP clients (OAuth) | `get_oauth_settings`, `update_oauth_settings`, `list_oauth_clients`, `delete_oauth_client` |
| CrowdSec | `get_crowdsec_status`, `get_crowdsec_settings`, `update_crowdsec_settings`, `update_crowdsec_captcha`, `sync_crowdsec`, `list_crowdsec_decisions`, `delete_crowdsec_decision`, `get_crowdsec_analytics`, `list_crowdsec_history` |
| System | `list_audit`, `nginx_status`, `nginx_config`, `get_me`, `list_token_scopes`, `get_system_status`, `get_system_history` |
| Fleet | `get_fleet`, `list_fleet_instances`, `get_fleet_list`, `get_fleet_live`, `post_fleet_live`, `list_fleet_shares`, `get_fleet_share`, `use_dns_credential_on_instance`, `copy_captcha_secret` |

Not available through MCP: tokens, login and sessions, the OIDC sign-in and linking, the OAuth consent, creating OAuth clients with a secret, the live view, CSV export, backup download, upload and restore (also remote backups, the remote connection test and the moved app folders), the NPM importer, the accesslog-collector import and Web Push subscriptions (they need a browser or a file). Archive uploads (use `create_site_upload_url` or `create_app_upload_url` and let the agent upload with `curl`), the live app log and the live build log are not tools. Trusting an SSH host key needs the web UI (a logged-in user); a new webhook secret needs the web UI or REST.

### One MCP for the whole fleet

On a [fleet](#fleet-multiple-instances) controller, one MCP connection controls every instance. Every tool except the fleet tools then has the argument `instance`: the ID or name of an instance (`list_fleet_instances` lists them); absent or `local` means the controller. The tool runs on that instance through the controller's fleet proxy, exactly like the web UI with that instance selected: reads, writes and deletes, `dry_run` included. Rights are the same as in the web UI: the token (or OAuth grant) needs the scope on all resources, the instance applies only the scopes that are in both the token and the instance's preset for this controller, read-only copies stay read-only (409 `fleet_managed`), and an instance with another npme version refuses writes (409 `fleet_version_mismatch`). The fleet tools themselves always run on the controller. On an instance that is no controller, the tools have no `instance` argument.

Deploys work the same way: `create_site_upload_url` and `create_app_upload_url` with `instance` return a one-time URL and a curl command on the controller's address (`https://<controller>/api/v1/fleet/instances/<id>/api/v1/site-uploads?token=…`); the agent's curl uploads the archive through the controller to that instance, without a token. Git sources, builds, apps and runtimes work with `instance` like every other tool.

`get_fleet_list` (cached lists) and `get_fleet_live` (asks every instance now; the operation's own query parameters go into `query`, for example `{"operation": "get-analytics-summary", "query": {"from": "2026-12-20T00:00:00Z"}}`) answer for all instances at once.

Example: "Deploy ./dist as the site blog on server web-2" becomes

1. `list_fleet_instances` → finds the instance `web-2`,
2. `create_site` with `{"instance": "web-2", "name": "blog"}` (when the site does not exist yet),
3. `create_site_upload_url` with `{"instance": "web-2", "id": "blog"}`,
4. the returned curl command with the zipped folder.

### Token

Create a token on the Tokens page with the preset "AI agent". It has no sensitive scopes. It does include `scanner:write`, so the agent can block and unblock IP addresses, `logs:read`, so it can read errors, error incidents and the scanner state, and `sites:write`, so it can create and change sites and their GitHub release source (`sites:deploy` is included too: it can upload, activate and roll back versions; `sites:delete` is sensitive and not included). It also has `apps:read`, `apps:write` and `apps:deploy`: with apps on, it can create, change, start and deploy apps and install runtimes, so it can run code inside the app sandbox (`apps:delete` is sensitive and not included). `config:export` is included too: the agent can export the YAML configuration without secrets and can list, show and create backups (downloading a backup needs the sensitive `config:export-secrets`). Grant sensitive scopes (for example `hosts:delete`, `certs:delete`, `hosts:snippets` or `settings:write`) only on purpose. `get_me` shows what the token may do.

### URL

Use `https://<admin domain>/mcp` (the admin host has a trusted certificate). If the admin host has an access list with users and passwords, nginx asks for Basic auth and removes the `Authorization` header before it reaches npme, so the Bearer token never arrives: for MCP through the admin host, use an access list with IP rules only (or none). This is true for OAuth too: a client that connects through an admin host with a Basic auth access list cannot use its OAuth token either. On the admin port, `https://<server>:8081/mcp` uses the self-signed certificate. Node-based clients then need the certificate (`docker cp npme:/data/tls/admin.crt .`, then `NODE_EXTRA_CA_CERTS=admin.crt`) and a hostname from `NPME_ADMIN_HOSTNAMES`. If a name in `NPME_ADMIN_HOSTNAMES` is missing from the self-signed admin certificate, npme generates a new certificate at the next start (the new fingerprint is logged).

### Client setup

Replace `https://npme.example.com/mcp` with your URL and export the token as `NPME_TOKEN` (`npme_...`). Do not write the token into files that you commit.

Claude Code:

```sh
claude mcp add --transport http npme https://npme.example.com/mcp \
  --header "Authorization: Bearer ${NPME_TOKEN}"
```

Claude Desktop (`claude_desktop_config.json`, through `mcp-remote`):

```json
{
  "mcpServers": {
    "npme": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://npme.example.com/mcp",
        "--header",
        "Authorization:${NPME_AUTH}"
      ],
      "env": {
        "NPME_AUTH": "Bearer npme_<id>_<secret>"
      }
    }
  }
}
```

Other clients that read `.mcp.json`:

```json
{
  "mcpServers": {
    "npme": {
      "type": "http",
      "url": "https://npme.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${NPME_TOKEN}"
      }
    }
  }
}
```

### Connect with OAuth

Instead of a pasted token, an MCP client can connect with a sign-in and a consent page (OAuth 2.1 with PKCE). Use the MCP URL `https://<admin domain>/mcp`, for example `https://npme.example.com/mcp`.

1. The client calls `/mcp`, gets 401 with a pointer to the metadata, and discovers npme (`/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server`).
2. The client opens your browser on npme. If you are not signed in, you sign in first (password, TOTP, passkey or single sign-on).
3. npme shows the consent page "Connect an MCP client": the client name (marked "name not verified"), the verified host of a client that is identified by a metadata document, the host the browser returns to, the permissions (the scopes the client asked for; sensitive scopes are unticked by default) and how long the access lasts (1 day to 1 year, default 90 days). You tick what you allow and press **Approve**, or **Deny**.
4. The client gets an access token (valid 1 hour) and a refresh token. The refresh token is replaced at every use; a refresh token that is used again after a short grace period ends the whole grant.

Each approval creates a grant. It appears on the **Tokens** page with the label "OAuth", the client name and the redirect address you approved (grants approved before v1.1 show the host of the client's first redirect address); revoke it there. A grant cannot create API tokens (the MCP tools have no token operations and `/api/v1` does not accept OAuth access tokens), so revoking a grant leaves no API token of that client behind; one-time upload URLs it created stop working with it. **Settings → MCP clients (OAuth)** lists the known clients; deleting a client revokes all its grants. A grant never has more permissions than you had when you approved it, and it gives them on all resources. Grants live at most 365 days, there can be at most 100 active grants, and the event `oauth.client_authorized` ([Notifications](#notifications)) tells you when one is created. The audit log records `oauth.grant_approved`, `oauth.grant_denied`, `oauth.grant_revoked_reuse`, `oauth.client_registered`, `oauth.client_created`, `oauth.client_deleted` and `settings.oauth_updated`.

Settings → **MCP clients (OAuth)** has three switches and the browser origins for `/mcp` (see [Browser clients](#browser-clients-mcp-inspector)):

- **Allow MCP clients to connect with OAuth**: off = every OAuth endpoint answers 404 and OAuth access tokens stop working.
- **Clients identified by a metadata document** (client ID metadata documents): the client's ID is an https address and npme fetches the document there. Only the host of that address is verified, not the name in the document.
- **Clients may register themselves** (dynamic client registration, RFC 7591, `POST /oauth/register` with `application/json`): for older MCP clients. Their names are never verified. At most 200 registered clients are kept; registrations are limited per address.

Rules:

- OAuth works only through the admin domain (the admin host). On port 8081 the endpoints answer 404 and the consent page asks you to open npme through the admin domain.
- The client must reach the admin domain from where it runs. A connector in a cloud service (for example in claude.ai) needs an admin domain that is reachable from the internet; if yours is not, use a [token](#token) with a client on your network.
- An admin host with a Basic auth access list removes the `Authorization` header: OAuth (and Bearer tokens) do not work through it, see [URL](#url).
- Errors found before you act on the consent page (unknown client, bad redirect address) show an error page and never redirect to the client. Only **Approve** and **Deny** send the browser back.
- A client only gets scopes that npme knows and that you tick; unknown scope values are ignored.

| Client | How to connect |
|---|---|
| Claude Code | `claude mcp add --transport http npme https://npme.example.com/mcp`, then `/mcp` in Claude Code and choose to authenticate |
| claude.ai, Claude Desktop | Add a custom connector with the URL `https://npme.example.com/mcp` and approve in the browser |
| Others | Any client that supports MCP authorization (OAuth 2.1, metadata discovery) with the MCP URL |

#### Clients with a secret

An MCP client that runs on a server and can keep a secret can use a client you create in npme instead of registering itself. Settings → **MCP clients (OAuth)** → **Add client** (needs `settings:write`; REST `POST /api/v1/oauth/clients` with `name` and `redirect_uris`) returns the client ID and the client secret. The secret is shown once; npme stores only its SHA-256. Enter both in the client. The client still uses PKCE and still needs your approval on the consent page; at the token endpoint it sends the secret with HTTP Basic (`client_secret_basic`) or in the form (`client_secret_post`), one of the two. A token or refresh request of such a client without the right secret answers 401 `invalid_client`. Delete the client to revoke all its grants; to replace a lost secret, delete the client and add a new one.

### Browser clients (MCP Inspector)

`/mcp` refuses browser requests from other origins by default. To use a browser-based client such as the [MCP Inspector](https://github.com/modelcontextprotocol/inspector) in direct mode (the browser calls `/mcp` itself, without the Inspector's proxy), add its origin under Settings → **MCP clients (OAuth)** → **Browser origins for /mcp** (REST: `mcp_cors_origins` in `PUT /api/v1/settings/oauth`), for example `http://localhost:6274` for a local Inspector. Each entry is an exact origin (`scheme://host[:port]`, no path, no wildcard), at most 20; empty turns browser mode off.

For a listed origin, `/mcp` answers the CORS preflight and sends `Access-Control-Allow-Origin` with that origin, allows the headers `Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version` and never allows credentials: the browser sends no cookie, only the Bearer token the client holds. This works for API tokens and OAuth access tokens, also with OAuth turned off. In the Inspector choose the transport "Streamable HTTP", connection type "Direct", the URL `https://<admin domain>/mcp` and either a token in the `Authorization` header or the OAuth flow (the OAuth endpoints already allow every origin).

Risk: every page served from a listed origin can call `/mcp` with a token it gets hold of, and a token that a browser page holds can be read by any script on that page. List only origins you control (a local Inspector on `localhost`), use a token with few scopes, and remove the origin when you are done.

### Safety

- The server instructions tell agents to call changing tools with `dry_run=true` first. For hosts, access lists, networks and proxy profiles the result is the nginx config diff.
- `update_*` replaces the whole object: the agent must read it first and send every field. `update_host` requires `privacy` (`""` keeps the global level) and sets `security_headers` to `none` and `crowdsec_appsec` to off when they are left out. `create_host` and `update_host` take the optional `dns` field (`manage`, `proxied`, `address`, `domains`) to keep the host's DNS records in the same call, `delete_host` takes `delete_dns_records`; left out, DNS stays as it is.
- Errors carry a `code` and a `hint`, as in the REST API.
- Limits: request body 1 MiB, 5 requests per second per token with bursts of 30, 55 seconds per request. Requests with a wrong or expired token are limited per address (429 with `Retry-After`); a valid token is never slowed by this. JSON-RPC batches and `subscriptions/listen` are rejected (400 `invalid_input`). Cookies are not accepted (Bearer tokens only), and browser requests from another origin are rejected (403 `origin_not_allowed`) unless the origin is listed as a [browser origin](#browser-clients-mcp-inspector).
- Every change is in the audit log with the token as actor.

## Recovery

Forgot the password, lost the TOTP device or the passkeys? Run on the server:

```sh
docker exec -it npme npme reset-admin
```

It prints a new random password once (only to your terminal, never to a log), turns TOTP off, deletes all passkeys and all single sign-on links, ends all sessions, revokes all OAuth grants of MCP clients (approve the clients again afterwards) and opens the admin port to the network again (`NPME_ADMIN_ALLOW`). If the login then answers 429, wait 15 minutes or restart the container. API tokens are not changed: review them on the Tokens page, or add `--revoke-tokens` to revoke every API token too (for example when a token may have leaked; the output says how many). The reset is recorded in the audit log (`auth.admin_reset`, with the number of revoked tokens).

```sh
docker exec npme npme reset-admin --admin-port-only
```

only opens the admin port to the network again (after it was limited to this machine and the admin domain stopped working); with `--revoke-tokens` it also revokes every API token and leaves the account alone. The running npme picks this up within 30 seconds, without a restart.

Both forms also turn **Only sign in with OIDC** off, so password sign-in works again when the identity provider is down (`--admin-port-only` keeps your password, TOTP and passkeys). The output says so, and the audit entry has `oidc_only_disabled: true`.

With [apps](#apps-nodejs-and-php) on, or with `NPME_PUID`/`NPME_PGID` set, `docker exec` runs as root: `npme reset-admin` then switches to the owner of `/data` before it opens the database, so no file gets a root owner.

Before the instance is claimed, there is nothing to reset: restart the container and use the new setup code from the log. On Unraid the container is named `nginx-proxy-manager-extended`; use that name, or run `npme reset-admin` in the container's console. More in the [setup guide](docs/setup.md#12-troubleshooting), including what to do without the master key.

## Security

- Notification secrets (SMTP password, Pushover keys, webhook URLs and header values, ntfy topic and token, Gotify and Telegram tokens, Web Push subscriptions) are stored encrypted like DNS credentials, never returned by the API and never written to the log or the audit log. See [Notifications](#notifications) for the outbound rules.
- Apps mode (`NPME_APPS=on`, off by default) starts the container as root with the capabilities `SETUID`, `SETGID`, `KILL` and `CHOWN`; npme switches to the owner of `/data` at once and keeps only these four; nginx (as its own user, uid 199000) and the apps have none. `NPME_PUID`/`NPME_PGID` with `--user 0:0` and `CHOWN`, `SETUID`, `SETGID` work the same way without apps and keep no capability (see [Start as root with NPME_PUID and NPME_PGID](#start-as-root-with-npme_puid-and-npme_pgid)). See [Apps](#apps-nodejs-and-php) for the sandbox and its known limits.
- Hardened container: npme writes only to `/data` and `/tmp`, so it runs with `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges` (Docker 20.10 or newer; ports below 1024 in macvlan mode need no capability). The Compose files and the Unraid template use these flags, and the CI end-to-end tests run the image this way. The nginx proxy cache lives in `NPME_RUN_DIR` (`/tmp/npme`), which is RAM with `--tmpfs /tmp`; set `NPME_RUN_DIR=/data/run` for a cache on disk.
- Admin port access: once an admin host with a valid certificate works, limit port 8081 to this machine (setup wizard step 6, Settings → Admin port 8081, or `PUT /api/v1/settings/admin-port` with `{"access":"loopback"}`; needs `settings:write` and a login session). Inside Docker, "this machine" means the inside of the container (Docker health check, `docker exec`): the Docker host is blocked too, because Docker changes the source address of published ports, and Prometheus can no longer scrape `/metrics` on port 8081 (scrape through the admin domain with a token). The switch to `loopback` works only from the admin domain or from the container itself, else 409 `admin_host_required`. npme re-reads the setting every 30 seconds; `npme reset-admin --admin-port-only` sets it back to `network` (see [Recovery](#recovery)). To close the port completely, also remove the port mapping.
- Password login (`POST /api/v1/auth/login`), the claim (`POST /api/v1/setup/claim`) and the passkey sign-in (`/api/v1/auth/passkey-login/options`, `/api/v1/auth/passkey-login`) need the header `X-NPME-Request: 1` (else 403 `csrf_header_missing`), like every other request with the session cookie that changes something. The web UI sends it. Scripts should use API tokens (`Authorization: Bearer ...`) instead of a password login.
- Passkeys, single sign-on (OIDC), OAuth for MCP clients and browser push work only through the admin domain (HTTPS through the admin host), never on port 8081: there the passkey and OIDC operations answer 409 (`passkeys_unavailable`, `oidc_unavailable`), the OAuth endpoints 404 and the consent API 409 `oauth_unavailable`, and subscribing a browser 409 `web_push_unavailable`. A passkey belongs to the domain it was created for; the browser origin may include a port (for example `https://npme.example.com:18443`).
- With `-p 8081:8081`, Docker may present clients (especially over IPv6, or with Docker Desktop or rootless Docker) with an internal address inside `172.16.0.0/12`, which the default allowlist accepts. On a server that is reachable from the internet, bind the port to a LAN or VPN IP or to 127.0.0.1 (`-p 192.168.1.10:8081:8081` / `-p 127.0.0.1:8081:8081`) and set `NPME_ADMIN_ALLOW`. The active allowlist is logged at startup.
- A token created with an API token must have an expiry, and it can't expire later than the token that created it. Revoking a token does not revoke tokens it created; they expire no later than it.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

### Known limits

- Outside apps mode nginx runs as the same user as npme. A separate user for nginx needs `SETUID` and `SETGID`, which only apps mode keeps (there nginx runs as uid 199000, see [Security model](#security-model)). So without apps, custom snippets (scope `hosts:snippets`) can read the database and the master key: treat `hosts:snippets` like full admin. An exploit of an nginx worker could read them too.
- A custom snippet that adds its own `add_header` in a location drops the server's headers there: HSTS, `Alt-Svc` (HTTP/3) and the security headers. Add the ones you need in the snippet.
- The admin host does not use HTTP/3 (see [Admin host](#admin-host)).
- The limits of apps and their sandbox are in [Apps → Known limits](#known-limits).

### Single sign-on (OIDC)

The admin can sign in with an OpenID Connect provider (for example Authelia, Authentik, Keycloak or Google) instead of the password. npme has one admin: the provider only proves who signs in, it does not create accounts.

- Link first: sign in with your password, open **Account → Single sign-on** and press **Link <button label>**. npme stores the issuer and subject (`iss` and `sub`) of that sign-in. The e-mail address is never used to find the account. After that the login page shows **Sign in with <button label>**. **Delete** next to a link removes it.
- Settings → **Single sign-on (OIDC)**: issuer URL (npme loads `<issuer>/.well-known/openid-configuration`; the issuer in it must match exactly), client ID, client secret (optional: leave it empty for a public client, npme always uses PKCE with S256) and the button label. Saving with the switch on checks the provider. Changing the issuer deletes the links of the old provider.
- Register this redirect URI at the provider: `https://<admin domain>/api/v1/auth/oidc/callback`. Settings shows the exact address with a copy button. Scopes: `openid profile email` (plus `groups`, see required groups).
- It works only through the admin domain over HTTPS, never on port 8081.
- Two-factor login stays: with TOTP on, npme asks for the 6-digit code after the provider sign-in. You can try up to 5 times within 5 minutes; after the 5th wrong code, or when the time is over, sign in with the provider again.
- The password and the passkeys stay valid, unless you turn on **Only sign in with OIDC** (below). `npme reset-admin` deletes the OIDC links too (see [Recovery](#recovery)).
- **Only sign in with OIDC** (`oidc_only`): password and passkey sign-in answer 403 `password_login_disabled`, and the login page shows only the provider button (on port 8081 it shows a note to open the admin domain). Turning it on needs OIDC on and an identity linked at the issuer (else 409 `oidc_not_linked`); while it is on, the last linked identity cannot be deleted. API tokens and OAuth grants keep working. If the provider is down or the link is lost, run `npme reset-admin` (see [Recovery](#recovery)): every run turns `oidc_only` off and records it in the audit entry `auth.admin_reset` (`oidc_only_disabled: true`).
- **Required groups** (`required_groups`, up to 20, and `groups_claim`, default `groups`): a sign-in (and linking) is refused with `oidc_group_missing` unless the claim names one of the groups. npme reads the claim from the ID token and, when it is missing there or has none of the groups, from the userinfo answer of the same subject. The claim may be a string, a list of strings or an object whose keys are the groups (Zitadel roles); groups compare exactly. With required groups npme also asks for the scope `groups` when the provider lists it in its discovery document (Authelia sends groups only for that scope). Groups give no separate rights: npme has one admin, so a group only decides whether the linked identity may sign in.
- The audit log records `auth.login` with the method `oidc`, `auth.login_failed` with the reason `group_missing`, `auth.oidc_linked`, `auth.oidc_unlinked` and `settings.oidc_updated`.

Examples (menu names depend on the version of your provider):

| Provider | Issuer URL | Client type |
|---|---|---|
| Authelia | `https://auth.example.com` | OpenID Connect client, confidential (with secret) or public with PKCE |
| Authentik | `https://auth.example.com/application/o/<slug>/` | OAuth2/OpenID provider, client type confidential or public; redirect URI mode "Strict" |
| Keycloak | `https://auth.example.com/realms/<realm>` | OpenID Connect client; "Client authentication" on (confidential) or off with PKCE S256 |
| Google | `https://accounts.google.com` | OAuth client of type "Web application" (confidential) |

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NPME_MASTER_KEY` | none | Master key, at least 32 characters. Set this or `NPME_MASTER_KEY_FILE`; if both are set, `NPME_MASTER_KEY` wins. |
| `NPME_MASTER_KEY_FILE` | none | Path to a file that contains the master key, for example a Docker secret. |
| `NPME_DATA_DIR` | `/data` | Directory for the SQLite file and other data. |
| `NPME_DB_DRIVER` | `sqlite` | `sqlite` or `postgres`. |
| `NPME_DB_DSN` | `file:/data/config.db` (SQLite) | Database DSN. Required for `postgres`. |
| `NPME_DB_DSN_FILE` | none | Path to a file that contains the database DSN, for example a Docker secret. Not together with `NPME_DB_DSN`. |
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
| `NPME_ANALYTICS` | `on` | `off` stores no requests (no analytics database); `/metrics` still counts them. |
| `NPME_GEOIP` | `on` | `off` downloads no GeoIP databases; files already in `<data>/geoip` are still used. |
| `NPME_MAXMIND_ACCOUNT_ID` | none | MaxMind account ID: use GeoLite2 instead of DB-IP Lite. Set together with `NPME_MAXMIND_LICENSE_KEY`. |
| `NPME_MAXMIND_LICENSE_KEY` | none | MaxMind license key (never logged). Set together with `NPME_MAXMIND_ACCOUNT_ID`. |
| `NPME_MAXMIND_LICENSE_KEY_FILE` | none | Path to a file that contains the MaxMind license key. Not together with `NPME_MAXMIND_LICENSE_KEY`. |
| `NPME_METRICS_PUBLIC` | `0` | `1` serves `/metrics` without authentication (the admin allowlist still applies). |
| `NPME_UPDATE_CHECK` | `on` | `off` never contacts GitHub for new releases (see [Notifications](#update-check)). Wins over the setting in the UI. |
| `NPME_IMPORT_PATH` | `/import` | Folder the NPM importer reads when you choose "Server folder". Mount NPM's folder there read-only. |
| `NPME_BACKUP_DIR` | `/data/backups` | Folder for backups, absolute, outside `NPME_DATA_DIR` and `NPME_RUN_DIR` (or the default). See [Backups and restore](#backups-and-restore). |
| `NPME_APPS` | `off` | `on` runs Node.js and PHP apps. Needs the container flags of [Apps](#apps-nodejs-and-php) (`--user 0:0` and four `--cap-add`). |
| `NPME_SECURITY_SCAN` | `on` | `off` never contacts OSV.dev (no vulnerability scans). Wins over the setting in the UI. See [Security scanning](#security-scanning). |
| `NPME_PUID`, `NPME_PGID` | none | With `--user 0:0`: the user and group npme gives a root-owned `/data` to and runs as (both or neither; not 0, not 199000 to 219999). See [Start as root with NPME_PUID and NPME_PGID](#start-as-root-with-npme_puid-and-npme_pgid). |

An empty value means the default. `TZ` sets the time zone (quiet hours, backup schedule, daily uptime values). `npme deploy` reads `NPME_URL` and `NPME_TOKEN` (see [`npme deploy`](#npme-deploy)). HTTP/3 has no variable: it is on when nginx has the module.

## Development

```sh
make test       # unit tests
make check      # vet, OpenAPI drift check, tests, PostgreSQL tests (needs Docker), govulncheck
make openapi    # regenerate api/openapi.yaml
make test-nginx # all tests with a real nginx in a Debian container (needs Docker)
make pebble-up test-acme pebble-down  # ACME issuer test against a local Pebble CA (needs Docker)
```

The web UI lives in `web/` (React, TypeScript, Vite, Tailwind CSS; Node.js 22.13 or a newer 22.x, or Node.js 24 or newer). For development, run
the API and the Vite dev server side by side; Vite proxies `/api` to the API:

```sh
make dev-api                 # API on https://127.0.0.1:8081 (data in ./data/dev, nginx off)
cd web && npm ci && npm run dev   # UI on http://localhost:5173
```

For real analytics data, run the container image instead of `make dev-api` and point Vite at it:

```sh
make e2e-image e2e-up        # image on https://127.0.0.1:18081 (proxy port 18080); make e2e-down stops it
cd web && NPME_API=https://127.0.0.1:18081 npm run dev
```

In `web/`: `npm run typecheck`, `npm run lint`, `npm test`, and `npm run gen:api` after `make openapi` (regenerates
the typed API client `src/api/schema.d.ts`; CI checks that it is up to date). `make web` builds the UI into
`internal/webui/dist` for packaging only; the container image does this in its own build stage. A Go build without it
serves a "UI not built" page.

```sh
make e2e   # builds the image, runs the Playwright smoke tests (web/e2e) against a fresh container, removes it
make screenshots  # renews the screenshots of docs/setup.md (docs/images) from a fresh container
```

## Releases

Releases are git tags `vX.Y.Z` ([semantic versioning](https://semver.org)). Each release publishes the image as `:X.Y.Z`, `:X.Y` (and `:X` from 1.0 on) and `:latest`, so `:latest` is always the newest release. Builds of the `main` branch are published as `:main` and `:<full commit sha>`; use them only for testing. Prereleases (`vX.Y.Z-rc.1`) get only their own tag.

[CHANGELOG.md](CHANGELOG.md) lists the changes and the upgrade notes of every release; read it before you update. Every [GitHub release](https://github.com/niclas3332/nginx-proxy-manager-extended/releases) has the OpenAPI spec (`openapi.yaml`) of that version attached.

Update with Compose: `docker compose pull && docker compose up -d` (PostgreSQL variant: `docker compose -f compose.postgres.yaml pull && docker compose -f compose.postgres.yaml up -d`).

### Verify the image

Every image that CI publishes is signed with [cosign](https://docs.sigstore.dev/cosign/) (keyless, with the GitHub Actions identity of this repository), so you can check that it was built by this project's workflow. Use cosign 3 or newer. The signature belongs to the image index, which every tag (`:X.Y.Z`, `:latest`, `:main`) points to, and the index holds the SBOM and the provenance, so the signature covers them too.

A release tag (replace `X.Y.Z`; the identity names the tag):

```sh
cosign verify ghcr.io/niclas3332/nginx-proxy-manager-extended:X.Y.Z \
  --certificate-identity https://github.com/niclas3332/nginx-proxy-manager-extended/.github/workflows/ci.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The `:main` image (the identity names the branch):

```sh
cosign verify ghcr.io/niclas3332/nginx-proxy-manager-extended:main \
  --certificate-identity https://github.com/niclas3332/nginx-proxy-manager-extended/.github/workflows/ci.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`:latest` is a release tag, so verify it with the `refs/tags/vX.Y.Z` identity of that release. To check what is inside, read the SBOM and the provenance from the registry:

```sh
docker buildx imagetools inspect ghcr.io/niclas3332/nginx-proxy-manager-extended:X.Y.Z --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/niclas3332/nginx-proxy-manager-extended:X.Y.Z --format '{{ json .Provenance }}'
```

Every GitHub release also has the SBOM of that image attached (`npme-X.Y.Z-sbom.json`, one SPDX document per platform). CI scans every image with [Trivy](https://trivy.dev) before it is published: a CRITICAL vulnerability with an available fix stops the release; the full report (HIGH and CRITICAL) is in the code scanning alerts of the repository.

## Roadmap

Not in 1.1, possible later:

- CrowdSec: request bodies for AppSec; captcha grace that survives a restart.
- Security scanning: real reachability analysis (does your code call the vulnerable function). OSV.dev has no function data for npm and Composer packages, so npme shows whether your code imports the package (the import check).
- Apps: a UDP limit to DNS before the kernel offers Landlock ABI 10 (see [Known limits](#known-limits-1)).
- A separate user for nginx outside apps mode (apps mode has one; see [Known limits](#known-limits-1)).

## Third-party data

World map: Natural Earth (public domain) via [world-atlas](https://github.com/topojson/world-atlas) (ISC).

Vulnerability data from [OSV.dev](https://osv.dev); for npm and Packagist mostly the GitHub Advisory Database (CC-BY 4.0).

## Support the project

npme is free and open source. If it saves you time, you can support its development:

- [GitHub Sponsors](https://github.com/sponsors/niclas3332)
- [PayPal](https://www.paypal.com/paypalme/niclas3332)

## License

MIT, see [LICENSE](LICENSE).
