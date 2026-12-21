# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Upgrade notes

- **Host sweep and default-server hits are on by default after the update.** An address that requests 8 different domains within 10 minutes, or keeps requesting unknown domains or the bare IP address, is blocked. Add external uptime services, link checkers and your own monitoring servers to the allow list first (addresses, ranges or host names), or turn the rules off on the Rules page.
- Analytics migration 6 rebuilds the keys of the rollup, daily visitor and top-list tables once at the first start (on SQLite every keyed table is copied, which takes a while on a large `analytics.db`; keep the free disk space of its size). Migrations 7 and 8 add the CrowdSec history and the system samples.
- New block reasons: `rule:<rule id>` for every automatic block (`attack_paths`, `many_404s`, `host_sweep`, `default_server`, `no_user_agent`, `user_agents`, `rate_limit`), `honeypot:<domain>`, and for fleet block copies `fleet:<rule id>`, `fleet:honeypot:<domain>` and `fleet:manual`. Automatic blocks made before the update keep `auto`.

### Blocking rules

- New page **Rules** (menu group Security) with every blocking rule, its switch, settings and 24-hour hit and block counters; the general scanner settings and **Never block private addresses** moved there from Settings → Scanner blocker. New operation `get-scanner-rules` (`GET /api/v1/scanner/rules`, `logs:read`, MCP `get_scanner_rules`).
- New rules in the scanner settings: **Host sweep** (`host_sweep`, on, 8 hosts in 10 minutes; 3–64 hosts, 1–60 minutes; a wildcard host counts once), **Default server** (`default_server`, on: a request for an unknown domain or the bare IP is a hit), **No user agent** (`no_user_agent`, off), **Blocked user agents** (`user_agents`, on). Hits of all rules count toward the threshold; a rule object left out of a PUT keeps its stored value.
- Blocked user agents: nginx closes (444) requests whose `User-Agent` contains an entry of the list (16 built-in scanner tools, each can be turned off or set to ban at once, up to 100 own entries), except ACME challenges, the deploy endpoint, git webhooks, the fleet paths and the admin host. The list is `<NPME_RUN_DIR>/blocks-ua.conf`, written and reloaded at most every 2 seconds. Access log field `uab` (the matched entry) and `blk` `ua`.
- Every automatic block stores its rule reason and the rule hits that led to it.
- The MCP server now has 210 tools.
- New operation `set-host-crowdsec-appsec` (`PUT /api/v1/hosts/{id}/crowdsec-appsec`, `hosts:write` on the host, MCP `set_host_crowdsec_appsec`, audit `host.appsec_enabled|appsec_disabled`): the AppSec switch per host on the Rules page.
- Allow list host names: `allow_hosts` (up to 20 per list, also in the fleet allow list) resolved at once and every 5 minutes (A and AAAA, at most 16 addresses, 5 s per lookup); the last good answer is kept across restarts and DNS failures (kv `hostwatch.resolved`). `add-scanner-allow-entry` takes `hostname`, `remove-scanner-allow-entry` `hostname=`; entries show `resolved`, `resolved_at`, `resolve_error`.

### Threats

- New `get-threats` (`GET /api/v1/threats`): refused requests by class (scanner, CrowdSec, user agent, rate and connection limits, AppSec, captcha, access list, misdirected, honeypot) per hour or day from the rollups, refused and detected addresses, detection rate, addresses per rule, the block funnel to CrowdSec (detected, watched, blocked, pushed, banned, came back, known before, median time to block, repeat offenders) and top hosts, countries, autonomous systems, paths, user agents and rules. New `list-threat-addresses` and `get-threat-address` (address profile: timeline, blocks, CrowdSec history, returns after a block). MCP `get_threats`, `get_threat_address`.
- Analytics filter conditions `blocked` and `rule` (also on the daily data).
- New `check-ip-blocks` (`POST /api/v1/scanner/check`): block state of up to 500 addresses (blocked, was blocked in the last 30 days, none) and matching blocked user agents; in a fleet through the new `post-fleet-live`.
- Requests refused by AppSec are now logged with `blk` `appsec`, captcha pages with `captcha`.
- New page **Threats** (menu group Security): totals, refused requests over time by reason, detection by rule, block conversion, top countries (map), hosts, networks, paths and user agents and the addresses; every number opens the matching requests. New **Address profile** (`/threats/address/<address>`, also from the "Blocked" badges): timeline, blocks, CrowdSec decisions and rule hits. Under All the instances are summed.

### Saved analytics filters

- Any filter set can be saved under a name (`analytics.segments`, at most 100, shared by all admins): conditions, host, bots, traffic class, default range, dashboard pin, comparison and an optional alert. New operations `list-analytics-segments` (`analytics:read`), `create-analytics-segment`, `update-analytics-segment`, `delete-analytics-segment` (`settings:write`, audit `analytics_segment.created|updated|deleted`; 409 `segment_exists`). On a fleet controller `fleet: true` keeps a saved filter for every instance (else 409 `fleet_wrong_role`).
- New `get-analytics-split` (`GET /api/v1/analytics/split`): requests, visitors and the status split (2xx, 3xx, 4xx with 403 and 404, 5xx) with one point per bucket and `compare=true`; 403 and 404 come from raw rows only (`null` before the raw retention). It is a live operation of the Fleet, so a card under All sums the instances.
- Alerts: new event `analytics.segment_alert` (warning) when the request count or a status share of a saved filter crosses its threshold over the last `window_minutes` (evaluated every 5 minutes; shares need `min_requests`). Fleet saved filters sum the controller and its online instances and name the skipped ones.
- Saved filter errors: 404 `segment_not_found`, 503 `segments_unavailable`.
- Five MCP tools (`get_analytics_split`, `list_analytics_segments`, `create_analytics_segment`, `update_analytics_segment`, `delete_analytics_segment`); YAML section `segments` (local saved filters, host by name).

### Domain registration expiry

- npme reads the registration expiry of the registrable domains of your hosts through RDAP (IANA bootstrap, https only, 1 request/s per host) and raises `domain.expiring` (warning, critical at 7 days or less). Only the registrable domain names are sent; turn it off in the settings (`/api/v1/settings/domains`). New operations `list-domain-expiry` (also a live operation of the Fleet), `get-domain-expiry-settings`, `update-domain-expiry-settings`, `check-domain-expiry`; three MCP tools; YAML settings key `domains`. **Check now** while the check is off is 409 `domain_expiry_disabled`.

### Broken endpoints

- npme finds paths that answered 2xx/3xx for real visitors over the last days and now fail (404, 410, 5xx) for several visitors without a success in the last hour (needs analytics storage). Bots, own traffic, refused requests, scanner rule hits and addresses with a rule hit in the last hour never count. Event `host.endpoint_broken` (warning, host filter), resolved when the path answers again or gets no request for 24 hours. Settings `broken` in the error settings; new operation `list-broken-endpoints` (also a live operation of the Fleet) and MCP tool `list_broken_endpoints`.

### CrowdSec follows the never-block set

- With the machine login, npme deletes CrowdSec decisions of exact own addresses it never blocks (allow list, resolved hostname entries, fleet addresses; never trusted proxy profiles or private ranges) at the Local API as soon as they appear in the decision stream or an address joins the never-block set, so firewall bouncers of the same Local API drop them too. Setting `remove_protected` (on by default), at most one delete per address every 5 minutes, ranges are never deleted; audit `crowdsec.decision_removed_protected`, status `protected_removed_24h` and `protected_error`.

### Fleet (preview)

Only in the image `:fleet-test` (branch `fleet-test`); see [Fleet](README.md#fleet-multiple-instances).

- New page **Fleet** (Administration): one instance is the **Controller**, others are **Managed instances**. Pairing with a one-time connection text (valid 1 hour) created on the instance; it needs an admin host with a valid certificate. The connection is a WebSocket with SSH on the admin host's HTTPS port (`/api/fleet/connect`), no new port.
- The controller shows each instance's state, version, last contact, round trip and health, and can rename, reorder (alert priority), reconnect and remove instances. A managed instance shows its controller, the rights of the controller (presets Full admin, AI agent, Analytics read-only) and the other instances, and can remove the controller. A banner "Managed by <controller>" on every page.
- Rights of the controller on an instance = the caller's global scopes on the controller ∩ the instance's preset; resource-limited grants give no remote rights; the controller cannot call fleet operations on an instance.
- Events `fleet.instance_offline`, `fleet.instance_unhealthy`, `fleet.controller_offline` and `fleet.peer_offline`. The instances keep heartbeat connections to each other, so only one instance reports a controller outage, an instance that only lost its own connection stays quiet, and the controller treats the loss of all instances at once as its own outage.
- Notification channels (with secrets), rules and browser push subscriptions of the controller are copied to every instance (read-only there, 409 `fleet_managed`, badge "Shared by controller"); rules keep only the hosts that exist on the instance. After "Remove controller" the copies stay as normal local objects.
- Fleet data lives in its own tables (own migration set, created only when the instance becomes a controller or managed instance) and `fleet.*` settings, never in backups. Going back to off (Stop being the controller, Remove controller) drops the tables and the settings; new command `npme fleet-reset` does the same without the web UI. Go back to `:latest` only after that, else `:latest` cannot restore its own backups.
- The fleet paths `/api/fleet/pair` and `/api/fleet/connect` are reachable even when the admin host is limited to the local network (they authenticate on their own); connections have their own, looser limiter per address and key. The controller retries a failed peer list push; an instance waits 5 minutes before it dials a peer that refused it.
- The controller's Fleet page lists the shared notification objects each instance could not take.
- Removing the controller also revokes the tokens created through the fleet token.
- One dashboard for all instances (controller only): an instance selector (All, this instance, one instance; kept in the URL `?instance=`, never in the browser storage) for users with a grant on all resources. Without a controller role every page works as before.
- Merged lists with an Instance column and grouping by instance: hosts, certificates, DNS credentials, access lists, networks, proxy profiles, sites, apps, builds, uptime monitors and status pages, error incidents, blocked IPs and the security overview. Objects of another instance open under `/i/<instance id>/…` and are edited on that instance; "New …" and create dialogs ask on which instance ("Runs on").
- The controller caches these lists per instance (new fleet table `fleet_cache`, never in backups) and answers from the cache at once, with the age and state of each instance (online, offline, stale, version mismatch). Refresh right after each connect, every 60 s with `If-None-Match` (ETag), about 1 s after a change on the instance (change notices with list names only) and right after a write through the controller. Limits: 8 MiB per cached list; builds, blocked IPs and error incidents keep the newest page per instance.
- Live data across instances: dashboard (new "Instances" card), analytics (summary, charts, summed top lists, requests, Live with up to 10 streams), audit log, notification history, uptime incidents and overview, errors and security findings; 5 s per instance (analytics 15 s), a slow instance is named, the others still show.
- Proxy `/api/v1/fleet/instances/{id}/api/v1/…`: rights on an instance = the caller's global scopes ∩ the instance's preset; the browser's credentials and `X-NPME-*` headers never reach the instance; answers pass an allow-list of headers with a sandbox CSP; a 401 from an instance never signs the user out of the controller. Writes to an instance with another major.minor version → 409 `fleet_version_mismatch` with the hint which side to update; reads still work. New operations `list-fleet-instances`, `get-fleet-list`, `get-fleet-live` (not MCP tools).
- Settings cards, Tokens and the YAML export work on the selected instance. Account, OAuth/OIDC/admin port settings stay local (link to the instance's own UI).
- Proxied live streams count against the instance's limit of 3 per principal, shared by all users of the controller.
- Shared objects: the controller shares certificates, DNS credentials and access lists with all or selected instances (card **Share with instances** on the object's page; default: not shared). Only uploaded and DNS-01 certificates can be shared (422 `invalid_input` otherwise), because an HTTP-01 renewal on the controller fails for domains that point to another instance. The instance gets an uploaded certificate with the same chain and key, the DNS credential with its values, the access list with the controller's password hashes; renewals and changes on the controller reach it within a few seconds through its normal upload path (nginx test and reload).
- Notification channels can be kept from single instances (**Selected instances** or **None**; default still all): the left-out instance loses the copy and its push subscriptions, a rule whose only channels are excluded for an instance is not sent there, so its copy on that instance is deleted (no Fleet-page entry).
- Copies are read-only on the instance (409 `fleet_managed`, badge "Shared by <controller>"; a YAML import that would change one blocks the item with `fleet_managed`). A local object with the same name is never overwritten: the copy is skipped and listed on the controller's Fleet page (new card **Shared objects**).
- Narrowing a share or deleting a shared certificate or access list while a host on an affected instance uses the copy → 409 `in_use` ("Used by host … on instance …."); online instances are asked at once, offline ones by their last reported state. After "Remove controller" or `npme fleet-reset` every copy stays as a normal local object.
- New operations `list-fleet-shares`, `get-fleet-share`, `update-fleet-share` (`settings:write` plus the kind's write scope; not MCP tools), audit `fleet.share_updated`, fleet table `fleet_shares`. Secrets travel only inside the fleet connection; one sync sends at most 16 MiB (many large uploaded certificates can exceed it).
- Uploads through the controller: the proxy streams site and app archives, one-time upload URLs and NPM import archives (256 MiB, 10 min), backups (8 GiB, 60 min) and the config import (4 MiB document, 10 min) to the instance without buffering; every other proxied body stays limited to 1 MiB (413 `body_too_large` before anything is sent). The instance checks its own limits again; an instance that goes offline during an upload ends it with 502 `fleet_unreachable`.
- The web UI uploads to the selected instance: the upload zone of sites and apps, the Deploy tab (the workflow generator offers the instance's hosts with the deploy endpoint, so GitHub deploys go straight to the instance), Backups (everything but the restore, which needs a login on the instance), config import and NPM import. Tokens created on an instance through the controller must expire; the token dialog and **Create deploy token** default to 365 days for the deploy presets and say so. The `npme deploy` command on the Deploy tab shell-quotes its values (instance names with spaces).
- Deploy through the controller: `POST /api/deploy?instance=<name or ID>&site=…|app=…` on a controller host with the deploy endpoint forwards the archive to the instance and passes its answer on. The controller token needs `sites:deploy` or `apps:deploy` on all resources (a token for one site gets 403 `missing_scope`); errors `fleet_wrong_role` (409), `not_found` (404, unknown instance), `fleet_unreachable` (502), `fleet_version_mismatch` (409), empty `instance=` → 422 `invalid_input`.
- `npme deploy --instance <name|id>`: with `--url` the CLI resolves the instance on the controller and sends the upload, `--list`, `--rollback`, `--activate-version` and the app build wait through the proxy; with `--deploy-url` it adds `instance=` to the controller's deploy endpoint.
- REST: `upload-site-version` and `upload-app-version` take `source` (`upload` default, or `push` like a deploy through a deploy endpoint). `upload-app-version` takes `wait` (201 done, 422 `app_deploy_failed` with `version` and `deploy`, 202 after 540 s; documented in the OpenAPI file) and its answer, like `upload-app-version-with-url`, now carries `deploy`.
- Shared scanner allow list: the controller keeps a fleet allow list (up to 100 entries, next to each instance's own 100) that always applies to the controller and, by default, to every instance (share kind `allow_list`, card **Share with instances** on the Allow list tab). An instance stores its copy (kv `fleet.allow_list_copy`) and applies it at once and at every start; shared entries are read-only there (409 `fleet_managed`). When the fleet ends (Remove controller, removal, Stop being the controller, `npme fleet-reset`), the entries move into the local `allow_cidrs` up to 100; the rest is dropped and logged, and the audit entry counts them.
- An instance takes a shared allow list with entries only while the controller's rights there include `settings:write` on all resources; otherwise it holds no copy and the controller's Fleet page names the reason. A preset change removes the copy at once.
- **Allow** next to active blocks and CrowdSec decisions asks "This instance" or "All instances" (the fleet list).
- Blocked IPs under All: summed counts, the watch list (with **Remove**), history, CrowdSec tab, **Check an address** and the new **Allow list** tab show every instance; actions run on the row's instance; active blocks load older rows of every instance with **Load more**.
- One analytics CSV of every instance under All (`export-fleet-analytics-requests`, `GET /api/v1/fleet/analytics/requests.csv`): the usual 34 columns plus a last column `instance`, newest first, at most 100 000 rows over all instances. An instance that is offline, fails its first page or keeps raw rows for a shorter time than the range is left out and named (header `X-NPME-Fleet-Skipped`, note next to the button); a failure after the file has started aborts the download.
- More pages under All: tokens (revoke and create on the row's or picked instance), notification channels and rules (copies read-only, create with Runs on), builds and error incidents with **Load more**, app runtimes (install with Runs on), protections and container memory per instance, site storage per instance, the ping note of Uptime, the backups list (create and upload with Runs on, download and delete on the row's instance; restore, schedule and remote copy need one instance) and Import (Runs on). Settings and the YAML export stay one instance at a time (one form and one document per instance).
- New live operations of `get-fleet-live`: `get-scanner-status`, `list-scanner-blocks`, `check-ip-block`, `list-scanner-allow-list`, `get-crowdsec-status`, `list-crowdsec-decisions`, `list-tokens`, `list-builds`, `list-error-incidents`, `get-apps-system`, `list-runtimes`, `get-sites-settings`, `get-uptime-settings`, `list-backups`, `list-proxy-profile-suggestions` (the untrusted proxy hints of every instance on the Dashboard and Proxy profiles; **Trust this proxy** acts on the row's instance).
- Uptime checks from several instances: monitors of type http, tcp, ping and cert on a controller get **Check from** (This instance, Selected instances, All instances = the controller and every instance) and a **Down rule** (all locations fail = default, most locations fail, any location fails). The instances run the checks from their own network and send the results over the fleet connection; the controller keeps state, incidents, uptime and messages (down messages get the field `locations`). Offline instances, instances with another version and results older than 2 × interval + timeout + 30 s count as unknown and are ignored; when every location is unknown the monitor is unknown (no up message, an open incident stays open). Results are judged by the controller's clock. **Check now** checks from every location. New card **Locations** on the monitor page.
- An instance runs these checks only when the controller's rights there include `uptime:write`; otherwise the controller sends it nothing and the location shows the reason. Secret headers and the basic auth password are held only in memory on the instance. A preset change reaches the controller at its next sync (at most 10 minutes). REST: `check_from`, `down_rule` (422 `invalid_input` outside a controller or for other monitor types), output `locations`; the YAML export names the instances.
- After the controller role ends, a stored Check from counts as This instance: monitors answer `local`, a save that sends the old value back stores `local`, and a YAML import on an instance that is not a controller imports such a monitor as local with the warning `check_from_local`.
- Status pages across instances: a page can list monitors of other instances (the monitor choice on the controller is grouped by instance). The controller copies their public data (state, uptime, day bars, incidents) every 60 s and 2 s after a change to the instance that serves the page, which stores it (new fleet table `fleet_status_entries`) and keeps showing it while the controller or the other instance is offline, with "data from <time>" (`data_from` in `/status.json`) after 180 s. Problem codes per entry: `instance_offline`, `instance_outdated`, `instance_not_found`, `missing_scope` (needs `uptime:read` in the source instance's preset), `monitor_not_found`, `ambiguous_name`, `same_instance`, `snapshot_failed`; the last data stays. A missing monitor is replaced by one with the same name; a stale instance ID is resolved by the instance name. At most 50 monitors per page, local and remote together.
- A restore keeps the remote status page entries (they are not in backups); entries of pages the restored data no longer has are removed at the next start. An instance that leaves the fleet loses its remote entries (the fleet tables are dropped).
- Shared blocking rules: the controller shares its blocking rules (share kind `rules`, default all instances, card **Share the rules** on the Rules page); an instance takes them only while the controller's rights there include `settings:write` on all resources, keeps its own settings unchanged and applies them again when the copy goes. A change of a rule field on the instance is 409 `fleet_managed`. **Turn off on this instance** turns single shared rules off locally (`update-scanner-rule-overrides`, `PUT /api/v1/scanner/rules/overrides`, MCP `update_scanner_rule_overrides`, audit `scanner.rule_overrides_updated`; without shared rules 409 `fleet_not_managed`); the overrides are deleted when the fleet ends.
- Fleet blocks: every automatic block of an instance is reported to the controller and becomes a fleet block on every instance (share kind `fleet_blocks`, default all, card **Share the fleet blocks** on Blocked IPs; needs `scanner:write` on the instance); **Block** with **All instances** (`block-ip` `fleet: true`) makes one by hand (reason `fleet:manual`). The controller keeps at most 10 000 (409 `fleet_blocks_full`, metric `npme_fleet_blocks_skipped_total{reason}`), fleet table `fleet_blocks`. Each instance applies its own never-block set; **Unblock** on the controller ends a fleet block everywhere, on an instance a copy is read-only (409 `fleet_managed`). Copies are never pushed to CrowdSec. After the fleet ends the copies stay as normal blocks until they end. Audit `scanner.fleet_block_created`, `scanner.fleet_block_ended`; block rows have `fleet`.
- Host sweep across the fleet: the instances send their host sweep counts to the controller, which counts the hosts of all instances together (4 domains on one instance and 4 on another make a sweep). Without the controller each instance counts alone.
- Automatic fleet addresses: the public addresses of every instance (the address the controller's connection reached and the A/AAAA addresses of its URL) and the controller's address as each instance sees it are never blocked anywhere in the fleet (Allow list source "Fleet (automatic)", `source` `auto`). The Fleet page shows them with copy buttons; `list-fleet-instances` has `addresses`, `GET /api/v1/fleet` has `controller.controller_addresses` and `managed.controller_addr`.

### System

- `GET /api/v1/system/status` (`get-system-status`) and `GET /api/v1/system/history?range=1h|24h|7d` (`get-system-history`), `metrics:read` on all resources, also MCP tools `get_system_status` and `get_system_history` and live operations of `get-fleet-live`: CPU (the npme container's share of its CPUs from cgroup v2, the host's `/proc/stat` without a cgroup), memory (working set and limit), load, the data disk, open file descriptors, goroutines, nginx connections, requests per second and workers (`-1` when nginx has no `stub_status` module), the fill of the analytics, notification, uptime and error queues, entries dropped in the last minute and the sizes of the data folders (every 15 minutes).
- The values are sampled every 10 s; one averaged sample per minute is kept for 7 days in the analytics database (table `an_system_samples`, analytics migration 8). Without analytics storage only the current values are served (history answers 503 `analytics_unavailable`).
- With a `stub_status` module nginx gets a small status server on the unix socket `<run dir>/nginx/status.sock`; only npme reads it.
- Event `system.resource_high` (warning): memory or the data disk at 90 % or more in every sample for 5 minutes; resolved below 85 %. The event registry now has 33 types (32 selectable).
- New page **System** (menu group Administration): CPU, RAM, disk, nginx, npme and the queues of this instance with history charts (1 hour, 24 hours, 7 days); amber from 80 %, red from 90 %; under All one row per instance. 503 `system_unavailable` while the sampler does not run.

### Scanner blocker

- New tab **Allow list** on Blocked IPs and **Allow** next to active blocks: adds an address or range to `allow_cidrs` without opening the settings, releases its blocks at once and, while CrowdSec is on, deletes the CrowdSec decisions of exactly that address or range (machine login). **Remove** in the Watching list forgets an address's score. New operations `list-scanner-allow-list`, `add-scanner-allow-entry`, `remove-scanner-allow-entry` (`settings:write`), `forget-scanner-suspect` (`scanner:write`), MCP tools `list_scanner_allow_list`, `add_scanner_allow_entry`, `remove_scanner_allow_entry`, `forget_scanner_suspect` (191 tools), audit `scanner.allow_added`, `scanner.allow_removed`, `scanner.suspect_forgotten`.
- DoS protection zones: 20 MB per distinct rate (at most 16), 20 MB for the total per address, 20 MB for the connections per address and 1 MB for the upstream limit; a zone exists only while it is used.
- `npme_scanner_hits_total` counts requests with any rule hit; `npme_scanner_blocks_total{reason}` also has `fleet` (fleet block copies applied).
- DoS protection: nginx limits the requests per address and host (scanner rule `request_rate`, default 50 per second with a burst of 1000; 429 with `Retry-After: 1`), optionally the concurrent requests to a host's upstream and the connections per address (503), and an instance-wide total per address (off by default). Each proxy, site and app host has `limits` (`rate`, `upstream_concurrency`, `conn_per_address`: inherit, off or an own value; YAML export/import and the fleet carry them; REST/MCP `update-host` resets them to inherit when omitted). An address with 500 answers 429 within one minute is blocked (rule `rate_limit`, reason `rule:rate_limit`); 503s never block. Never-blocked addresses are never limited (`<NPME_RUN_DIR>/ratelimit-exempt.conf`). The access log field `blk` gets the values `rate` and `conn`; `get-scanner-rules` has the limited requests per host (`limits`). At most 16 different request rates.

- Honeypot hosts: new host kind `honeypot` (`honeypot {response close|not_found|it_works, ban scanner|forever}`). Any request to it except an ACME challenge blocks the address at once (scanner rule `honeypot`, default on, part of the shared fleet rules with local overrides; reason `honeypot:<domain>`, in a fleet copied as `fleet:honeypot:<domain>`; `forever` blocks have no end, also as fleet copies). No wildcard domains, snippets, access lists, networks other than everyone, force-HTTPS, HSTS, security headers, AppSec or deploy endpoint; privacy always full; no HTTP/3, uptime check, captcha or limits. Addresses of the never-block set are only logged (`honeypot: would have banned …`, once per address per hour). `GET /api/v1/scanner/rules` lists `honeypots` with `hits_24h`, `last_hit_at`, `would_ban_24h`; the CrowdSec alert push uses scenario `npme/honeypot` for them; YAML v2 carries the hosts.

### CrowdSec

- New page **CrowdSec** (menu group Security, shown while CrowdSec is on): active and new bans, refused requests, AppSec blocks and captcha outcomes, new bans over time by origin, top countries, scenarios, networks and hosts, and the decision history with **Remove**; backed by `get-crowdsec-analytics` and `list-crowdsec-history` (decision history in `an_cs_decisions`, 30 days, analytics migration 7; also live operations of the Fleet).
- Remove CrowdSec blocks from npme: **Remove** on the CrowdSec tab of Blocked IPs and in **Check an address** deletes the decision at the Local API with the machine login (new operation `delete-crowdsec-decision` `DELETE /api/v1/crowdsec/decisions/{id}`, `scanner:write`, MCP tool `delete_crowdsec_decision`, audit `crowdsec.decision_deleted`), so every bouncer of that Local API lets the address through again; npme drops its own block at once. Without the machine login 409 `crowdsec_machine_required`; a Local API error is 502 `crowdsec_unreachable`.
- **Unblock** (`unblock-ip`) now also deletes the CrowdSec decisions whose value is exactly the unblocked address or range (with the machine login) and drops a queued alert push of it. The answer carries `crowdsec {deleted, error}`, the toast says how many CrowdSec blocks were removed or why CrowdSec may still block the address, and the audit entry `scanner.ip_unblocked` gets `crowdsec_deleted`.

### Analytics filters

- Filter conditions on every analytics query, the CSV exports and the live stream: repeated parameter `filter=field:op:values` (at most 20, each with at most 20 values, ORed; conditions are ANDed with each other and with the old single filters, which keep working). Fields `domain`, `path`, `referrer_domain`, `browser`, `os`, `method`, `user_agent` (is, not, contains, prefix; contains and prefix ignore case), `status`, `asn` (is, not, between), `country`, `device`, `bot`, `status_class`, `ip` (is, not; an IP condition with a CIDR also matches truncated IPs inside it, `not` keeps rows without IP). `domain` conditions and `country`, `status_class`, `bot` conditions work on daily data; every other condition needs a range inside the raw retention (422 `range_outside_raw_retention`, never a silent daily answer).
- New operation `get-analytics-values` (`GET /api/v1/analytics/values/{dimension}?q=`, MCP `get_analytics_values`, fleet live): the values of a dimension that contain a text, by requests, for filter suggestions; `methods` and `user_agents` are new raw-only dimensions there.
- Fleet: an instance of another npme version gets no query with filter conditions (live entries `instance_outdated`, the fleet CSV leaves it out and names it).
- Own traffic is hidden: every request, rollup, daily visitor count and top list stores a traffic class (`remote`, `special` = loopback and private ranges, `own` = the scanner's never-block addresses plus the new setting `own_extra`, `check` = npme's uptime and health checks, `honeypot`), set when the request is stored (analytics migration 6; older rows count as remote). New settings `hide` (`own`, `special`, `checks`, all on) and `own_extra` (IPs, CIDRs and up to 20 host names); new query parameter `traffic` (`all`, `remote`, `local`) on every analytics query, the CSV export and the live stream; answers carry `hidden: true` when a class was left out. Request rows carry `traffic`, `blocked` (the check that refused the request) and `rule` (the blocking rule it hit); the CSV gets the last columns `blocked` and `rule`. Fleet: an instance of another version gets no query with `traffic`.

## [1.2.0] - 2026-12-19

### Analytics

- Requests that came through a proxy no proxy profile trusted yet (for example cloudflared before **Trust this proxy**) are corrected when a profile starts trusting that proxy: npme now also stores the client address the proxy named (`CF-Connecting-IP`, else the right-most `X-Forwarded-For` entry, with the privacy treatment of the client IP; analytics migration 5) and about one minute after the profile change replaces the proxy address by it, with country, region, city, ASN, rollups and the top lists of closed days. Only whole days within the raw retention are corrected. Requests stored before this version keep the proxy address: older versions did not record the forwarded address.

### Certificates

- The certificate list marks certificates whose DNS credential does not work ("DNS login invalid") and certificates no host uses ("Not used"); an unused certificate can be deleted from the list.
- The certificate page shows the state of its DNS credential. The DNS credential choice shows for each login whether it works and which other certificates use it, and warns when the chosen one does not work.
- DNS credentials: "Move certificates…" switches every certificate of a credential to another one (each is ordered again with the new login), so the old credential can be deleted.

### Hosts

- The host form lists the certificates that cover all of the host's domains first ("Covers all domains", wildcards count for one label only) and offers the best one with "Use it" while no certificate is chosen. "New Let's Encrypt certificate for these domains" orders a certificate for exactly the host's domains (HTTP or DNS challenge, test mode) when the host is saved, without going to the Certificates page.
- The hosts list shows only the enabled hosts by default; the filters Enabled, All and Disabled (URL `?state=all|disabled`) combine with the kind tabs and the search, and the kind counts follow them.
- The hosts list and the uptime monitor list can group their rows by domain (the registrable domain of the first domain, `example.co.uk` included) or by parent domain (the first domain without its first label; a wildcard `*.dev.example.com` counts as `dev.example.com`); URL `?group=domain|parent`.

### Uptime

- The monitor list shows the active monitors (every monitor that is not paused) by default; **All** (`?state=all`), **Down** and **Paused** stay.
- Status pages: the option **Hide paused monitors** (`hide_paused`, default off) leaves out monitors that are paused when the page is built, also in `/status.json`, with their incidents. Migration `00020`. The monitor choice of a status page hides paused monitors unless **Show paused monitors** is on; chosen paused monitors are marked.

## [1.1.0] - 2026-12-19

### Security scanning

- Import check: each finding of an app or of a site built from Git shows whether the project's own JavaScript, TypeScript or PHP files import the package ("Your code imports this package" / "Only used by other packages"; `usage` field and `?usage=` filter of `GET /api/v1/security/findings`, Usage filter on the Security page). It is a hint and never hides a finding.
- pnpm lockfiles of version `5.4-inlineSpecifiers` (pnpm 7 with inline specifiers) are read.
- **Scan now** allows at most 5 requests per minute per token or user (10 per minute in total stay); above that 429 `rate_limited` with `Retry-After`.

### Certificates

- DNS credential status: npme tests a credential by creating and removing one TXT record at the provider. The status (`ok`, `invalid`, `untested`, with time, error and the tested domain) is in the API (`check`) and on the DNS credentials page. Tests run after a credential gets new values (also after a config or NPM import), with every DNS-01 order and once a day for credentials of auto-renewing certificates. `POST /api/v1/dns-credentials/{id}/test` (optional domain, 10 per minute) and the MCP tool `test_dns_credential` test at once. Migration `00015`.
- Event `dns_credential.invalid` (warning) names the certificates that will fail to renew; it ends when the credential works again. The certificate page warns when its DNS credential is invalid. Audit action `dns_credential.tested`.
- A host whose certificate does not cover all its domains is still saved, but the answer has `warnings` with the code `certificate_mismatch`; the host form shows the same warning before you save.
- NPM import from MySQL/MariaDB or PostgreSQL: TLS modes `off`, `verify`, `ca` (your own CA in PEM) and `skip_verify` (insecure). Without a choice, private addresses and container names use `off` (as before) and other addresses `verify`.
- The error cause `dns_failed` is now called "Upstream not found" and explains the Docker case (container stopped or not in a network shared with npme).
- Fixed: deleting a certificate while a host was saved with it could leave the host pointing at a deleted certificate. The in-use check and the delete now run under the same lock as host changes.
- The NPM API source documents that NPM's API cannot end or shorten the login token: it stays valid at NPM for NPM's default of one day.

### Identity (OIDC, OAuth, MCP)

- Sign in with OIDC only: the OIDC setting `oidc_only` turns sign-in with password and passkey off (403 `password_login_disabled`); the login page then shows only the OIDC button. It needs OIDC on and an identity linked at the issuer (409 `oidc_not_linked`), and the last linked identity cannot be deleted while it is on. API tokens keep working. `npme reset-admin` turns it off again (audit field `oidc_only_disabled`).
- Required groups for OIDC: `required_groups` (up to 20) and `groups_claim` (default `groups`). A sign-in or link is refused with `oidc_group_missing` unless the claim of the ID token or of the userinfo answer names one of the groups. npme asks for the scope `groups` when the provider lists it. Groups give no separate rights.
- Confidential OAuth clients: `POST /api/v1/oauth/clients` (needs `settings:write`) creates a client with a name and redirect URIs and returns its client secret once (npme stores its SHA-256). The token endpoint accepts `client_secret_basic` and `client_secret_post` for these clients; the OAuth settings card lists, adds and deletes them. Audit `oauth.client_created`.
- OAuth grants keep the redirect URI the admin approved; the Tokens page shows it.
- MCP browser mode: the OAuth setting `mcp_cors_origins` lists browser origins that may call `/mcp` cross-origin with a Bearer token (CORS preflight, `Access-Control-Allow-Origin` for these origins only, never credentials). Empty (the default) keeps the old behaviour.
- Database migration `00016` (client secret hash, grant redirect URI).

### Monitoring

- HTTP monitors can send custom request headers (up to 20; a header marked secret, such as an API key, is stored encrypted) and HTTP basic auth (password stored encrypted). Secret values are never shown again or exported, and npme drops them when a redirect leads to another server.
- New monitor type `traffic` ("Traffic drop"): every 5 minutes it compares the requests of a host in the last 60 minutes with the same 60 minutes on the previous 7 days and goes down below 20 % of that baseline (when the baseline is at least 100 requests per hour; both values can be changed). New event `uptime.traffic_low`, resolved when the traffic is back. Needs analytics storage.
- Error spike detection starts at once after a restart: it seeds the last 24 hours of every host from the hourly analytics data instead of waiting 30 minutes. Only the baseline is seeded, never the minutes of the first window, so an outage just before a restart does not open a spike from the hourly data.
- Error spike incidents store the time of their peak error rate; the end notification names the peak.
- Live streams (analytics live view, app logs, build logs): tokens created by a token now share the 3 slots of the token at the top of their chain.
- Analytics: WebSocket upgrades and server-sent events no longer distort response times. They still count as requests and bytes, but averages, "Slowest pages", the response-time chart, the request duration metric and the passive uptime check leave them out; the request detail shows "Connection open for 5 min (WebSocket)" instead of a response time. Raw requests have the new field `long_lived` (also in the CSV export). Requests stored before count as timed.

### Git builds

- Git submodules: the submodules listed in `.gitmodules` are fetched at their commit (relative URLs like git, up to 3 levels, at most 50); the source's credentials are used only on the same host and owner. Setting `submodules` per source, on by default.
- Git LFS: pointer files are replaced by their files from the LFS batch API (https; SSH sources use `git-lfs-authenticate`), checked by SHA-256 and size and counted against `repo_max_mb`. Setting `lfs` per source, on by default.
- Build commands can use `git` and `ssh` (now part of the image) for `git+https`/`git+ssh` dependencies and Composer `vcs` repositories; builds may connect to port 22. The README shows how to give private dependency repositories a token.
- Webhooks: GitLab signing tokens (Standard Webhooks `webhook-signature`, ±5 minutes) and Bitbucket Cloud (`X-Hub-Signature` with `sha256=`, `repo:push`). `webhook_secret` sets your own secret, for example GitLab's `whsec_…` token; the Git tab lists the steps for Bitbucket. An `X-Hub-Signature` with `sha1=` is ignored, so older Gitea and Gogs senders that also send it are still checked by `X-Gitea-Signature`.
- `create-git-source` with `apply_start_command`: when setting the start command fails after the source was saved, the answer is now 201 with the one-time webhook secret and a `warning` (before it was an error and the secret was lost).

### Sites, nginx and config import

- Sites quota: `sites_quota_mb` limits the size of all stored site versions; a deploy over it fails with 507 `storage_full`. The Sites page shows the use. REST `GET`/`PUT /api/v1/settings/sites`, MCP `get_sites_settings`, `update_sites_settings`, audit `settings.sites_updated`.
- nginx reloads report success as soon as nginx starts the new worker generation and the old workers shut down (no fixed wait; a crashed worker that nginx starts again does not count); no new generation within 15 seconds is `nginx_reload_failed`. A reload requested while nginx is still starting waits until nginx is ready instead of sending a signal.
- HTTP/3: a browser that reuses a QUIC connection of one host for another host's domain (connection coalescing, for example onto the admin domain with a wildcard certificate) gets 421, so it opens a new connection for that domain.
- "Check now" of a GitHub release source runs in the background: `POST …/release-source/check?async=true` answers 202 with a check ID, `GET /api/v1/sites/{id}/release-source/checks/{check}` reports the result. The UI shows the running check; MCP `check_site_release` waits up to 50 seconds and then answers 202 (`get_site_release_check` reads the result).
- Site folders without a site in the database are only removed when npme marked them while deleting the site; other unknown folders are kept with a warning.
- Untrusted proxy hint: when one address sends at least 50 requests in 24 hours with `CF-Connecting-IP` or `X-Forwarded-For` while no enabled proxy profile trusts it, the Proxy profiles page and the dashboard offer to trust it with one click. Only private, loopback, link-local and CGNAT addresses get this button; a public address gets a warning instead (anyone can send these headers, and a trusted proxy can set any visitor address). REST `GET /api/v1/proxy-profiles/suggestions`, MCP `list_proxy_profile_suggestions`.
- Config import: when hosts share a name, the export adds `host_key` (kind and domains, or port and protocol) to the host references of monitors, status pages and their default-check entries, so a re-import picks the right host instead of skipping the default check. A failure of stages 3–6 before anything was saved names the item in the problem detail. A backup remote target (S3 or SFTP) without a secret in the document or a stored one for the same server gets the warning `secret_missing`.
- Fixed the React Router warning "leaf route without element" on the notification tabs.

### Backups

- Backups can include the app files: the active and previous version and the data folder of every app (setting `include_apps`, checkbox on the Backups page, `npme backup --apps`). npme reads them as the app users. Runtimes are not stored: after a restore npme installs every runtime an app uses again and starts the app once it is ready. With apps mode off the option is ignored and the backup says so.
- Remote copies: after every successful manual or scheduled backup npme uploads the file to S3 (any S3-compatible storage) or SFTP. Scheduled backups follow the keep count there too. A failed upload keeps the local backup and sends `backup.failed` with stage `upload`. The list shows the upload state of every backup, "Test connection" checks a target (and shows the SFTP host key to trust), and a remote backup can be downloaded and restored. Use one prefix (S3) or folder (SFTP) per npme instance: the keep count there counts every scheduled backup in it.
- Restore before the claim: the setup page of a new instance can restore a backup with the setup code; afterwards the admin of the backup logs in. When an admin account is created while the backup is uploaded or prepared, the restore stops (409 `already_claimed`); the uploaded file stays in the backup list.
- The Backups page lists the app folders a restore moved aside (`<data>/restore/orphaned-apps-*`) with their size and can delete them.
- Fixed: uploading a backup file (Backups page, `POST /api/v1/backups/upload`) always failed with an internal error, because npme could not read the uploaded file back to check it.

### CrowdSec and scanner blocks

- Blocked IPs has a **CrowdSec** tab with the current CrowdSec decisions (filter by address, scope and type, pages of 200) and a **Check an address** field that says whether the scanner blocker or CrowdSec blocks an address, or whether it gets the captcha page. New operation `GET /api/v1/scanner/check` (MCP tool `check_ip_block`); `GET /api/v1/crowdsec/decisions` now filters by `scope` and `type`, pages with `cursor`/`next_cursor` and returns the decision `type`.
- Alert push: with a CrowdSec machine login (`machine_id` and `machine_password` in the CrowdSec settings) npme reports every automatic scanner block to the Local API as an alert with a ban decision for the rest of the block (scenario `npme/scanner`), so your other bouncers block the address too. Failed pushes are retried with backoff and never hold up the scanner. Metric `npme_crowdsec_alerts_total{result}`.
- Access log file for CrowdSec: the setting `access_log_file` writes every request to `/data/logs/access.log` in nginx's combined format with the host in front (like NPM), rotated at 50 MiB with 3 files. The README shows the acquisition file for the CrowdSec nginx collection. Metric `npme_access_log_file_lines_total{result}`.
- CrowdSec AppSec: proxy, site and app hosts can switch on `crowdsec_appsec`. nginx then asks npme for every request, and npme asks the CrowdSec AppSec component (`appsec_url`, default port 7422 on the Local API host) with method, URI and headers (never the body). A rejected request gets 403; an error or no answer within 500 ms lets the request through. Metric `npme_crowdsec_appsec_requests_total{result}`.
- Captcha decisions: with a captcha provider (Cloudflare Turnstile or hCaptcha, site key and secret in the CrowdSec settings) addresses with a CrowdSec `captcha` decision get a check page on proxy, site and app hosts; after they solve it, they are not asked again for `captcha_grace_minutes` (default 240). Without a provider captcha decisions stay skipped. Metric `npme_crowdsec_captcha_total{result}`.
- Range blocks: a manual block takes a CIDR range (IPv4 /16 or smaller, IPv6 /48 or smaller); the scanner setting `ipv6_prefix_block: "64"` makes automatic blocks of an IPv6 address block its /64. A range that contains a never-blocked address is refused (422 `ip_not_blockable`). CrowdSec ban ranges larger than IPv4 /24 or IPv6 /120 (down to /16 and /48) are now blocked instead of skipped. Ranges live in one nginx `geo` file; a change reloads nginx. A manual change applies within 10 seconds; automatic changes reload nginx at most once a minute (new ranges) or once in 5 minutes (only removed ranges), so a scan wave or a CrowdSec sync does not keep cutting WebSockets.

### Apps and privileges

- `NPME_PUID` and `NPME_PGID`: start the container as root (`--user 0:0 --cap-add CHOWN --cap-add SETUID --cap-add SETGID`) and npme gives a root-owned `/data` (as Docker creates a missing bind-mount folder) to that user, switches to it and drops every capability (apps mode keeps its four; add `--cap-add KILL`). `--user 99:100` works as before. The log says which path npme took.
- Apps mode: nginx runs as its own user (uid and gid 199000) without capabilities. It reads only the rendered config, the certificates, the ACME webroot, static sites and the app version folders, and can no longer read the database, the master key or backups. Existing app version folders get the group 199000 at the next start.
- Apps sandbox: `socket` and `socketpair` allow only `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` with `NETLINK_ROUTE`; every other socket family fails with `EPERM`.
- App previews have their own limits: `preview_memory_mb` (0 = the app's limit) and `preview_connect_ports` (empty = the app's ports), used by preview instances and preview builds. The memory of every preview is measured on its own and shown on the app's **Resources** tab; a preview above its limit is restarted.
- Node.js app hosts: `max_body_mb` (1 to 10240, default 1) sets the largest request body (`client_max_body_size`).
- `npme deploy --app` says "active, but stopped" for an app stopped while its new version started, and reports the real result of a deploy that a newer deploy replaced (`list-app-versions` has the field `deploy`, the deploy state the field `stopped`).

### Fixed (apps)

- A healthy start of an app no longer resolves `app.deploy_failed` every time: only once after a failed deploy.
- The memory guard stops the previews of the chosen app before the app itself, also when it falls back to the biggest app, and cancels preview builds too.
- Removing a failed preview while the app is busy is retried every 15 seconds instead of being given up.

### Upgrade notes

- `update_host` (REST `PUT /api/v1/hosts/{id}` and MCP) turns `crowdsec_appsec` off when the body leaves it out, like `security_headers`. Scripts and agents written for v1.0 that update a host switch AppSec off on it; send the field to keep it.
- At the first start of v1.1 the daily DNS credential check tests every credential of an auto-renewing certificate once (none has been checked yet): it creates and removes one TXT record at your DNS provider for each.
- `NPME_PUID`/`NPME_PGID` on an install that ran as root: npme gives only `/data` and its direct root-owned entries to the user, never recursively, so deeper root-owned folders (`certs/<id>`, `tls`, ...) stay unreadable. Run `chown -R <PUID>:<PGID>` on the data folder once with npme stopped.

## [1.0.0] - 2026-12-18

npme 1.0 adds notifications, uptime monitoring, error reporting, static sites, apps, git deploys, security scanning, backups, single sign-on, OAuth for MCP clients, CrowdSec and HTTP/3 to 0.1.0. Read the upgrade notes at the end of this section first.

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
- Deploy by upload: drag and drop of a folder or archive in the web UI, `POST /api/v1/sites/{id}/versions`, the command `npme deploy` (upload, `--list`, `--rollback`, `--activate-version`; HTTPS, or plain HTTP for a loopback address or with `--allow-http`; `--fingerprint` pins the self-signed certificate) and one-time upload URLs for AI agents. Archives (zip, tar, tar.gz) are checked strictly (no links, no path tricks, 256 MiB, 1 GiB unpacked, 20 000 files).
- GitHub Actions: a host can switch on a deploy endpoint (`POST https://<domain>/api/deploy`, HTTPS only, served by a separate socket) for the push variant; npme can also poll the GitHub releases of a repository (pull variant, token for private repositories stored encrypted, rate limit aware). The site's Deploy tab generates the workflow file.
- Events `site.deployed` and `site.deploy_failed`, metrics `npme_site_deploys_total`, `npme_site_release_checks_total` and `npme_site_storage_bytes`, and 15 MCP tools for sites.
- Apps (off by default): npme runs Node.js and PHP apps in its own container, each app as its own Linux user in a sandbox (Landlock filesystem, port and scoping rules where the kernel has them, a seccomp filter that also blocks hard links, resource limits, no capabilities). Turn them on with `NPME_APPS=on` and the container flags `--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN`; the new Compose override `compose.apps.yaml` sets them. npme switches to the owner of `/data` at start and keeps only these four capabilities.
- Runtimes on demand: Node.js from nodejs.org (checked against `SHASUMS256.txt`, whose signature must come from a Node.js release key built into npme) and PHP with php-fpm and Composer from static-php builds (checked against SHA-256 values pinned in npme), installed into `/data/runtimes`, several versions side by side.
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
- Security scanning: npme checks the lockfiles of the live version of every site and app (npm, pnpm, Yarn, Bun, Composer) against OSV.dev once a day, 10 seconds after a deploy and on "Scan now". Only the ecosystem, name and version of registry packages are sent. The new Security page lists findings with severity and the fixed version, sites and apps show a badge, and the dashboard has a card. Event `security.vulnerabilities_found`, metrics `npme_security_*`, 7 MCP tools, settings (minimum severity, development dependencies, packages never checked) and the environment variable `NPME_SECURITY_SCAN` (`on` or `off`, default `on`; `off` never contacts OSV.dev).
- `npme deploy --site <site> --lockfile <file> <folder>` adds a lockfile as `.npme/<name>` to the upload. The folder `.npme/` is never served.

- Backups: encrypted backups (age with your master key) of the whole configuration, users, tokens, secrets and site files, optionally the analytics. Schedule (default daily at 03:30, keep 7), retention, upload and download, and restore from the web UI (npme restarts in place) or the command line. New commands `npme backup` and `npme restore` and the environment variable `NPME_BACKUP_DIR` (default `/data/backups`). A backup can only be opened with the master key it was made with: keep the master key outside the backup folder. App files, app data and runtimes are not in backups; a restore moves the folders of apps that are not in the backup to `/data/restore/orphaned-apps-<time>` instead of deleting them. Backups move between SQLite and PostgreSQL and between npme versions.
- Config export and import as YAML (`apiVersion: npme/v2`; `GET /api/v1/config/export`, `POST /api/v1/config/import`, dry run with nginx diff): hosts (all kinds except the admin host) with their networks, proxy profiles, access lists, DNS credentials and certificates, plus sites, apps, git sources, notification channels and rules, uptime monitors, status pages and the feature settings. Import merges and never deletes; certificate keys, DNS values, password hashes and snippets only on request (`secrets=true`), the secrets of the newer sections never. Files and versions of sites and apps move only through backups.
- NPM import from the API of a running Nginx Proxy Manager 2 (URL and login), next to archive, folder and database. The API does not return keys of uploaded certificates, DNS credentials and access list passwords.
- Import of request history from an accesslog-collector into the analytics (days before npme's own data, day by day, resumable).
- Event `backup.failed`, metrics `npme_backup_*` and `npme_backups_bytes`, and 8 MCP tools for backups and config. The web UI has the pages **Backups** and **Export / import** (Administration); the page **Import from NPM** is now called **Import**.
- OIDC login: the admin can sign in with an OpenID Connect provider (Authelia, Authentik, Keycloak, Google and others). Link the account on the Account page first; npme binds it to the issuer and subject, never to an e-mail address. It works only through the admin domain, keeps the two-factor code and leaves the password and passkeys valid. New Settings card "Single sign-on (OIDC)".
- OAuth 2.1 for the MCP endpoint: clients such as Claude Code or a claude.ai connector discover npme (protected resource and authorization server metadata), identify themselves with a client ID metadata document or register themselves, and connect through a sign-in and a consent page with scopes and lifetime. Access tokens last 1 hour, refresh tokens are rotated, grants last at most 365 days (100 at most), appear on the Tokens page and can be revoked there. New Settings card "MCP clients (OAuth)" and the event `oauth.client_authorized`.
- CrowdSec bouncer: npme takes ban decisions (IP addresses and ranges from /24 or /120) from the CrowdSec Local API and closes the connection of those addresses like the scanner blocker (answer 444, no reload). Never-block rules apply, an unreachable Local API keeps the current blocks and sends the event `crowdsec.lapi_unreachable`. New Settings card "CrowdSec". npme does not send anything to CrowdSec.
- Metrics `npme_oauth_tokens_issued_total` and `npme_crowdsec_*`, and 13 MCP tools for single sign-on, OAuth clients and CrowdSec.
- HTTP/3: when nginx has the HTTP/3 module (the image's nginx has it), every HTTPS host with the HTTP/2 option on (not the admin host) also answers HTTP/3 over QUIC on the UDP side of the HTTPS port and announces it with `Alt-Svc`. The Compose files publish `443:8443/udp`, the Unraid template has the new port "HTTPS port (UDP, HTTP/3)" (18443). Without the UDP port browsers use HTTP/2.
- Security header presets per proxy, site and app host (`security_headers`: `none`, `basic` or `strict`); nginx removes the same headers from the upstream's answer.
- Apps: the token preset "Deploy one app" and a generated GitHub Actions workflow on the app's Versions tab (`GET /api/v1/apps/{id}/workflow`, MCP `get_app_workflow`; 180 MCP tools in total).
- Uptime reminders: while a monitor stays down, rules with a repeat time send "Still down: <monitor>" again (at most every 15 minutes, not during quiet hours).
- Security scanning: previews are scanned too (shown with "Include previews", no events, not counted), OSV records with only a CVSS 4 score get a severity, and `yarn.lock` and `bun.lock` mark development dependencies (`yarn.lock` needs the `package.json` next to it; `npme deploy --lockfile package.json` adds it).
- `npme reset-admin --revoke-tokens` revokes every API token too.

### Changed

- Requests to `/mcp` with a wrong or expired token are rate-limited per address (429 with `Retry-After`). A valid token is never slowed down.
- `npme reset-admin` also deletes the OIDC links.
- The Tokens page also lists the grants of OAuth clients (marked "OAuth").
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
- The host field `security_headers` is reset to `none` by a REST or MCP update that leaves it out (like the other host fields); the YAML import keeps the stored value.
- PHP apps get `X-Forwarded-For` from nginx like Node.js apps.
- npme logs in JSON everywhere (also the messages of libraries).
- The browser upload packs long file paths (up to 4096 bytes) instead of refusing them; the server still allows 1024 bytes per path.
- Apps are unavailable when `/proc` is mounted with `hidepid` (npme could not see the processes of apps); the Apps page says so.

### Fixed

- API: a NUL character or invalid UTF-8 in a path, query or JSON body answers 422 `invalid_input` (PostgreSQL answered 500); `.` and `..` path segments answer 404; analytics CSV lines end with CRLF; a request that times out answers 503 and a client that leaves gets no error log; clearer MCP error details.
- Certificates and nginx: a renewed certificate and an upload that replaces a pending certificate are tested with nginx before they are saved (a rejected chain keeps the old files); a host dry run that changes snippets is in the audit log; the Let's Encrypt challenge works on PHP app hosts; one unreadable app config takes only that app offline (503) instead of stopping every host.
- Analytics and scanner: GeoIP downloads are capped and must use HTTPS; 444 answers no longer count as errors in spike detection; every 444 (also CrowdSec) counts in `npme_scanner_blocked_requests_total`; new metric `npme_scanner_tracker_full_total`; the history import counts timestamps without milliseconds.
- Notifications and uptime: a channel with an unreadable stored secret fails only its own deliveries; the event queue holds 2048 events; nothing is sent while npme shuts down; clearer probe details.
- Sites: upload URLs stop working when the session that created them ends, its token is revoked or OAuth is turned off, and one token or user can hold at most 20 open; npme keeps site files when it starts with an empty database; `npme deploy --no-wait` and `--timeout` with `--site` are usage errors; cleaner deploy CLI output.
- Apps: deploy events are sent once and a later success ends a failed deploy; uid slots stay reserved until the app's processes and files are gone; stop timeouts are kept at shutdown; a dry run of an app change also runs `nginx -t`.
- Git builds: the shutdown waits for the running build within its budget; a changed SSH host key and an unknown one have their own errors; a source of a site or app you may not read answers 404.
- Security scanning: lockfile edge cases (comments, unusual entries) and less memory for large YAML lockfiles.
- Backups and YAML: retention after a clock change keeps the newest backup; PostgreSQL backups contain only npme's tables; builds queued in a backup are cancelled on restore; the YAML export reads one consistent snapshot; reserved ports are blocked on import; clearer NPM API messages.
- Sign-in and OAuth: grants without a usable refresh token are removed; at most 8 open OIDC sign-ins per address; Teredo addresses are not fetched as client documents; the setup wizard no longer takes over the OAuth consent page.
- CrowdSec: a full sync every 6 hours; over the 100 000 address limit your own bans (`cscli`, `crowdsec`, `console`) go first; the settings show `stored_invalid`; saving cancels a running request.
- Web UI: a deploy token created on a Deploy tab expires after 365 days; grant editors show site names; many page details on Uptime, Errors, Apps and Security.
- Web UI uploads: a folder above 256 MiB stops while it is packed, not after the upload.

### Security

- Images are signed with cosign (keyless, GitHub identity), the SBOM of each release is attached to its GitHub release, and CI scans the image with Trivy (a CRITICAL vulnerability with a fix stops the release). How to verify: README, "Verify the image".
- Node.js runtimes: `SHASUMS256.txt` must carry a valid signature of a Node.js release key built into npme.
- App sandbox: the seccomp filter denies what Docker's default seccomp profile denies (so a host without that profile gets the same protection), plus AF_ALG and AF_VSOCK sockets and unusual `personality` values.

### Upgrade notes

- HTTP/3: publish the UDP side of the HTTPS port (`-p 443:8443/udp`, in Compose `"443:8443/udp"`, on Unraid the new port UDP 18443) and forward UDP 443 on your router. Without it nothing changes: browsers use HTTP/2.
- Apps are off by default. To use them, start the container with the flags of `compose.apps.yaml` (`NPME_APPS=on`, `--user 0:0`, `--cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN`) and a stop timeout of 90 seconds (`stop_grace_period: 90s`, `docker run --stop-timeout 90`), so builds and apps can stop in order.
- Backups run daily at 03:30 and keep 7 by default, in `/data/backups` (`NPME_BACKUP_DIR`). A backup can only be opened with its master key: keep the master key somewhere else too. App files, app data and runtimes are not in backups.
- The PHP runtimes are 8.3.32, 8.4.23 and 8.5.8 (the newest that static-php-cli has built).
- The YAML export writes `apiVersion: npme/v2`. Documents of 0.1.0 (`npme/v1`) still import.
- `npme reset-admin --revoke-tokens` revokes every API token in addition to the reset (also with `--admin-port-only`).
- After the upgrade every proxy and TCP stream host gets default uptime checks, and notification rules with the event type `*` match every new event (see Changed).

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

[Unreleased]: https://github.com/niclas3332/nginx-proxy-manager-extended/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/niclas3332/nginx-proxy-manager-extended/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/niclas3332/nginx-proxy-manager-extended/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/niclas3332/nginx-proxy-manager-extended/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/niclas3332/nginx-proxy-manager-extended/releases/tag/v0.1.0
