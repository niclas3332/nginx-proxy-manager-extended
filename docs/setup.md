# Setup guide

This guide takes you from nothing to npme running under your own domain with HTTPS. It is written for people who have not set up a reverse proxy before. Every step says why it is needed.

In this guide, `npme.example.com` stands for your own domain and `192.0.2.10` for the address of your server in your home network. Replace them with your own values.

Contents:

1. [Before you start](#1-before-you-start)
2. [Install npme](#2-install-npme) (Unraid or Docker Compose)
3. [Get the setup code](#3-get-the-setup-code)
4. [Open the admin page](#4-open-the-admin-page)
5. [Step 1: Account](#5-step-1-account)
6. [Step 2: Domain](#6-step-2-domain)
7. [Step 3: Certificate](#7-step-3-certificate)
8. [Step 4: Admin host](#8-step-4-admin-host)
9. [Step 5: Switch to HTTPS](#9-step-5-switch-to-https)
10. [Step 6: Admin port](#10-step-6-admin-port)
11. [After the setup](#11-after-the-setup)
12. [Troubleshooting](#12-troubleshooting)

## 1. Before you start

You need:

- **A server with Docker**, for example an Unraid server or any Linux machine with Docker Compose. npme runs in one container.
- **A domain that you own**, for example `example.com`. npme gets a name below it, for example `npme.example.com`. Why: browsers only trust HTTPS for a real domain name, not for an IP address.
- **A DNS record** for that name: an A record (IPv4) or AAAA record (IPv6) that points to your public IP address (the address your internet provider gives your router). You create it where you manage your domain, often the company where you bought it. Why: this is how the internet finds your server under the name.
- **Ports 80 and 443 forwarded** on your router to the server. Why: port 443 is HTTPS, port 80 is HTTP; Let's Encrypt (the free certificate service) checks your domain through port 80. Optional: also forward **UDP** port 443 for HTTP/3 (faster for browsers; without it they use HTTP/2). If you cannot open port 80, npme can prove the domain through your DNS provider instead (see [Step 3](#7-step-3-certificate)).

You can follow the guide without the DNS record and the port forwarding: the wizard checks them and tells you what is missing.

## 2. Install npme

### Unraid

1. Add the template repository. In the Unraid web UI open **Docker**, scroll down to **Template repositories**, add this line and click **Save**:

   ```
   https://github.com/niclas3332/unraid-templates
   ```

   Why: npme is not yet a verified app in Community Applications. Once it is listed there, you can also find it in the **Apps** tab by searching for `nginx-proxy-manager-extended`, and you can skip this step.
2. Click **Add Container**, open the **Template** list and choose **nginx-proxy-manager-extended**.
3. Fill in the fields:

   | Field | What to enter | Why |
   |---|---|---|
   | HTTP port | `1880` (default) | Port 80 belongs to the Unraid web UI, so npme uses another port on the server. |
   | HTTPS port | `18443` (default) | Port 443 belongs to the Unraid web UI as well. |
   | HTTPS port (UDP, HTTP/3) | `18443` (default) | The same number as the HTTPS port, for HTTP/3. Optional: without it browsers use HTTP/2. |
   | Admin port | `8081` (default) | The admin page that you use for the setup. |
   | Master key | Random text of at least 32 characters, for example from a password generator | npme encrypts stored passwords, keys and certificates with it. **Keep a copy** in your password manager: without it, the stored secrets cannot be decrypted. |
   | App data | `/mnt/user/appdata/nginx-proxy-manager-extended` (default) | The database, certificates and settings live here. |
   | Time zone | Your time zone | Times in the log. npme stores all times in UTC. |

   The other settings (under **Show more settings**) can stay as they are.
4. Click **Apply**.
5. On your router, forward the internet ports to the server: **port 80 → `192.0.2.10:1880`** and **port 443 → `192.0.2.10:18443`** (for HTTP/3 also **UDP port 443 → `192.0.2.10:18443`**). Why: visitors and Let's Encrypt use the normal ports 80 and 443; the router passes them on to npme.

Own IP address instead (advanced): set **Network type** to **Custom: br0** and give npme its own IP address, for example `192.0.2.20`. Then set the variables `NPME_HTTP_PORT` to `80` and `NPME_HTTPS_PORT` to `443`, and forward ports 80 and 443 (and UDP 443 for HTTP/3) on the router to `192.0.2.20`. The admin page is then at `https://192.0.2.20:8081`. By default, Unraid itself cannot reach containers with their own IP address (see **Settings → Docker → Host access to custom networks**).

The template runs npme as the Unraid user `nobody` (99:100) with a read-only system, so npme can write only to its app data folder and to temporary memory. The container starts as root (`--user 0:0` with the capabilities `CHOWN`, `SETUID` and `SETGID`) only for its first moment: Unraid creates a new app data folder for the root user, so npme gives that folder to `nobody` (the variables `NPME_PUID` 99 and `NPME_PGID` 100), switches to `nobody` and drops every capability before it reads any file. You do not need to change folder owners yourself.

On Unraid, the container is called `nginx-proxy-manager-extended`. Where this guide writes `docker logs npme` or `docker exec npme ...`, use that name instead of `npme`, or use the buttons described in each step.

### Docker Compose

1. Create a folder for npme and download the Compose file into it:

   ```sh
   mkdir npme && cd npme
   curl -fsSLO https://raw.githubusercontent.com/niclas3332/nginx-proxy-manager-extended/main/compose.yaml
   ```

2. Create the master key:

   ```sh
   mkdir secrets && docker run --rm ghcr.io/niclas3332/nginx-proxy-manager-extended:latest genkey > secrets/master_key
   ```

   Why: npme encrypts stored passwords, keys and certificates with this key. **Keep a copy** of `secrets/master_key` somewhere safe (for example in your password manager): without it, the stored secrets cannot be decrypted. The Compose file passes it to npme as a Docker secret, so it does not show up in `docker inspect`.
3. Start npme:

   ```sh
   docker compose up -d
   ```

4. On your router, forward port 80 and port 443 to the server (`192.0.2.10`), and UDP port 443 for HTTP/3 (optional). Ports 80 and 443 on the server must be free: stop any other web server or proxy that uses them, for example an old Nginx Proxy Manager.

The Compose files publish port 8081 on all addresses of the server (`"8081:8081"`). On a server that is reachable from the internet, use `"127.0.0.1:8081:8081"` or a LAN/VPN IP of the server (for example `"192.0.2.10:8081:8081"`) instead. Why: over IPv6, Docker can show clients to npme with an internal `172.x` address, which the default allowlist accepts.

[`compose.yaml`](../compose.yaml) stores everything in SQLite in the volume `npme-data`. That works well up to about 20 requests per second on average. For more traffic, use PostgreSQL with [`compose.postgres.yaml`](../compose.postgres.yaml):

```sh
curl -fsSLO https://raw.githubusercontent.com/niclas3332/nginx-proxy-manager-extended/main/compose.postgres.yaml
mkdir secrets && docker run --rm ghcr.io/niclas3332/nginx-proxy-manager-extended:latest genkey > secrets/master_key
openssl rand -hex 24 > secrets/postgres_password
echo "postgres://npme:$(cat secrets/postgres_password)@db:5432/npme?sslmode=disable" > secrets/db_dsn
docker compose -f compose.postgres.yaml up -d
```

Both files publish UDP port 443 for HTTP/3 next to TCP 80 and 443 (`"443:8443/udp"`). They run npme with a read-only system, without extra privileges, with a larger queue for request logs (`net.unix.max_dgram_qlen`, so the analytics keep every request during bursts), with ping allowed for unprivileged users (`net.ipv4.ping_group_range`, for ping monitors) and with 30 seconds to stop (so npme can store the last requests). The nginx cache lives in RAM (`/tmp`); set `NPME_RUN_DIR=/data/run` for a cache on disk. To use the NPM importer with a folder, add your Nginx Proxy Manager folder as a read-only volume (the commented line `/path/to/npm:/import:ro` in the file).

## 3. Get the setup code

When npme starts for the first time, it prints a one-time setup code to its log. Why: only someone who can read the server log can create the admin account, so nobody else in your network can take over a fresh npme.

- Docker Compose: `docker logs npme`
- Unraid: **Docker** tab → click the npme icon → **Logs**

Look for the line with `setup code`:

```json
{"time":"...","level":"WARN","msg":"setup code (claim the instance with POST /api/v1/setup/claim, see README)","code":"ABCD-EFGH-JKLM"}
```

The code is `ABCD-EFGH-JKLM` in this example. It works only once. npme prints a new code at every start until the account exists, so if you lost the code, restart the container (`docker restart npme`) and use the new one.

## 4. Open the admin page

Open `https://192.0.2.10:8081` in your browser (on Unraid: the **WebUI** entry of the npme icon). Use `https://`, not `http://`.

Your browser warns that the connection is not private. Why: on port 8081 npme uses a certificate that it made itself, because it has no domain yet. This is expected. To be sure that you talk to your npme, compare the fingerprint: the log has a line `admin TLS certificate ready` with `sha256_fingerprint`. In the browser, open the certificate details (click the warning sign next to the address) and compare its SHA-256 fingerprint. Then continue to the page (for example **Advanced → Proceed**).

Port 8081 accepts only addresses from your home network (private addresses such as `192.168.x.x` or `10.x.x.x`). If the page does not open, see [I cannot reach port 8081](#i-cannot-reach-port-8081).

The setup wizard has six steps. You can leave it with **Skip the wizard** at any time and start it again later under **Settings → Run the setup wizard again**.

## 5. Step 1: Account

![Claim page with the fields Setup code, Username, Password and Repeat password](images/setup-claim.png)

Enter the **Setup code** from the log, a **Username** (default `admin`) and a **Password** of at least 12 characters, twice. Click **Create account and log in**. Why: this is the only admin account of npme. Store the password in your password manager.

Moving npme to a new server? Start it with the master key of the old instance and click **Restore a backup instead**: enter the **Setup code**, pick the backup file (`.npmebak`) and click **Restore backup**. npme restores the backup and restarts; then log in with the admin of the backup and skip the rest of this guide. Details are in the [README](../README.md#restore).

![Two-factor login step with the button Set up two-factor login](images/setup-2fa.png)

Next, the wizard offers **Two-factor login**. Why: npme controls every site behind it. With two-factor login, a stolen password is not enough: the login also asks for a 6-digit code from an app on your phone.

1. Click **Set up two-factor login**.
2. Scan the QR code with an authenticator app (for example Aegis, 2FAS, Google Authenticator or 1Password). If you cannot scan it, enter the key below the QR code in the app.
3. Enter the code that the app shows and click **Turn on**.

**Skip (not recommended)** goes on without it. You can turn it on later on the **Account** page.

## 6. Step 2: Domain

![Domain step after a check: npme.example.com has no DNS record yet](images/setup-domain.png)

Enter your domain, for example `npme.example.com`, and click **Check**. Why: right now you use npme on port 8081 with a self-signed certificate, so your browser warns you. With your own domain npme gets a trusted certificate and opens like any other website.

The check asks the DNS for the name and then tries to reach npme through it on port 80, from inside the container. It can take up to about 10 seconds. The result:

| Result | Meaning |
|---|---|
| npme answered through `npme.example.com`. | Everything is ready. |
| … has no DNS record yet. | Create the A or AAAA record (see [Before you start](#1-before-you-start)). New records can take a few minutes. |
| … points to …, but nothing answered on port 80. | The port forwarding for port 80 is missing, or your router has no NAT loopback. See [Port 80 is not reachable](#port-80-is-not-reachable). |
| Another server answered for … | The domain or the port forwarding points to another server, for example your old Nginx Proxy Manager. |

The check is only a hint: **Continue** is always possible. Why: many home routers cannot reach their own public address from inside the home network (no NAT loopback). Then the check fails, although the setup works from the internet.

## 7. Step 3: Certificate

![Certificate step with the question: Can the internet reach this server on port 80?](images/setup-certificate.png)

npme orders a free certificate from Let's Encrypt for your domain. Why: the certificate makes your browser trust npme on your domain (the lock in the address bar). npme renews it by itself.

The step asks: **Can the internet reach this server on port 80 for `npme.example.com`?**

- **Yes**: the domain points to your public IP address and the router forwards port 80 to npme. Let's Encrypt checks the domain through port 80 (HTTP challenge).
- **No or not sure**: npme proves that you own the domain through your DNS provider (DNS challenge). This also works when the internet cannot reach your server. Choose your provider under **Who manages your DNS?**, then click **Add DNS credential** and enter the API login of your provider. The window says where to find it at your provider. npme stores the login encrypted and uses it to create a temporary DNS record.

**Email** is optional: Let's Encrypt may write there about problems with your certificate. Click **Create certificate**. The certificate is called `Admin npme.example.com`.

## 8. Step 4: Admin host

![Admin host step with the button Create admin host and the note that the certificate is issued](images/setup-admin-host.png)

Click **Create admin host**. Why: the admin host makes nginx (the web server inside npme) serve the admin page under your domain with the certificate. npme creates it as **local only**: only private addresses (your home network, such as `192.168.x.x` or `10.x.x.x`) can open it, not the internet. You can change this later on the **Hosts** page.

Then the step waits for the certificate. Let's Encrypt usually needs less than a minute. If the order fails, the step shows the error from Let's Encrypt with two buttons:

- **Try again** orders again, for example after you fixed the port forwarding.
- **Use DNS instead** goes back to Step 3 with the DNS challenge.

See [The certificate failed](#the-certificate-failed) for common errors.

If you already have stream hosts, the step shows a warning: a stream that forwards to npme's own HTTP or HTTPS port skips the admin host's local-only rule. Check your streams on the **Hosts** page after the wizard.

## 9. Step 5: Switch to HTTPS

![Switch to HTTPS step after a successful test, with the button Open https://npme.example.com](images/setup-switch.png)

Click **Test**. npme checks that nginx serves the trusted certificate for your domain and that the admin host answers. If it says "Not ready yet", wait a moment and test again.

Then click **Open https://npme.example.com** and log in again there. Why: from now on you use npme on your domain with a trusted certificate. Your browser treats the new address as a new site, so it asks for the login again. The rest of the wizard runs there.

If the test passes but the domain does not open in your browser, your router probably has no NAT loopback (it cannot reach its own public address from inside your network). Add a DNS entry in your home network (for example in your router or Pi-hole) that points `npme.example.com` to the server, `192.0.2.10`. On Unraid with the ports 1880 and 18443, open `https://npme.example.com:18443` in your home network then.

## 10. Step 6: Admin port

![Admin port step with the choice Only this machine (recommended) selected](images/setup-admin-port.png)

If you skipped two-factor login, the wizard offers it again first. Then it offers **Add a passkey (optional)**: sign in with the fingerprint, face or PIN of your device instead of a password. See [Passkeys](#passkeys).

Then choose who may still use port 8081:

- **Only this machine (recommended)**: port 8081 answers only to requests from inside the container (the Docker health check and `docker exec` commands). You use npme only through your domain. Why: port 8081 has a self-signed certificate and is not needed anymore. Closing it leaves one way in less.
- **Keep port 8081 for my local network**: your home network can still use port 8081. A way in if the domain ever stops working.

Good to know about **Only this machine**:

- "This machine" means the inside of the container. The Docker host itself (your Unraid server or Linux machine) is blocked too, because Docker changes the address of requests that come through a published port.
- If a Prometheus server collects `/metrics` from port 8081, that stops. Collect them through your domain instead (`https://npme.example.com/metrics`) with an API token that has the `metrics:read` scope.
- You can only choose it on your domain, not on port 8081 (npme answers `admin_host_required` there), so you cannot lock yourself out from the page you are using.
- If your domain ever stops working, open port 8081 again with `docker exec npme npme reset-admin --admin-port-only` (see [I cannot reach port 8081](#i-cannot-reach-port-8081)).

Click **Finish setup**. You can change the choice later under **Settings → Admin port 8081**.

## 11. After the setup

### Passkeys

A passkey signs you in with the fingerprint, face or PIN of your device instead of the password (the device and the PIN or fingerprint together are two factors). Add one on the **Account** page under **Passkeys → Add a passkey**.

- Passkeys work only on your admin domain over HTTPS, never on port 8081. On port 8081 the Account page says "Passkeys work only on your admin domain".
- A passkey belongs to the domain it was created for. If you later change the admin domain, add new passkeys there.
- npme accepts the domain with the port that your browser used, for example `https://npme.example.com` or `https://npme.example.com:18443`.

![Passkeys card on port 8081: Passkeys work only on your admin domain](images/setup-passkeys-8081.png)

### Account page

On the **Account** page you change your password, turn two-factor login on or off, and manage your passkeys and linked sign-in accounts. Changing the password logs out every other browser.

### Close port 8081 completely

**Only this machine** in Step 6 already blocks port 8081 for your network. To close it completely, also remove the port mapping:

- Docker Compose: delete the line `- "8081:8081"` in `compose.yaml` and run `docker compose up -d`.
- Unraid: **Docker** tab → npme icon → **Edit** → remove **Admin port** → **Apply**.

The Docker health check keeps working, because it runs inside the container. Without the mapping, `npme reset-admin --admin-port-only` alone does not bring port 8081 back: add the mapping again too.

### Updates

Docker Compose: `docker compose pull && docker compose up -d` (PostgreSQL: `docker compose -f compose.postgres.yaml pull && docker compose -f compose.postgres.yaml up -d`). Unraid: **Docker** tab → **Check for Updates**, then **apply update**. Read the [CHANGELOG](../CHANGELOG.md) before you update: it lists what changed and what to do.

### Get notified

npme can warn you about failed certificates, logins from a new address and a broken nginx configuration. Open **Notifications**, create a channel (for example e-mail, ntfy or Telegram), then create a rule that sends the events you care about to this channel, and press **Send test**. For push messages in your browser, create a channel of the type "Browser push", open npme on your admin domain and press **Subscribe this browser**; this works only on the admin domain, not on port 8081. Details are in the [README](../README.md#notifications).

### Watch your services

npme checks your hosts by itself: every proxy host and TCP stream host gets default checks, and the **Uptime** page and the dot in the hosts list show the result without any setup. They ask the upstream directly, so they do not appear in your analytics. Add your own monitors on **Uptime → Monitors** (for example the public address of a site, a certificate expiry check or a ping), and send `Monitor down` and `Monitor up again` to a channel in **Notifications**. To show the state to other people, create a status page in two steps: create a host of kind **Status page** (own domain and certificate), then open **Uptime → Status pages**, create a page for this host and choose the monitors. Details are in the [README](../README.md#uptime-monitoring).

### See what fails and who scans you

Open **Errors** to see every failed request (status 500 or higher) with its cause, for example "Upstream timeout" or "Connection refused", grouped by host, path and cause. When a host suddenly fails far more often than usual, npme opens an error spike on the **Incidents** tab; send `Error spike` to a channel in **Notifications** to hear about it. Open **Blocked IPs** to see addresses that npme blocked because they probed for paths such as `/.env` or `/wp-login.php`: by default an address with 5 such requests within 10 minutes is blocked for 1 day, longer when it comes back. This works without any setup. By default npme never blocks your own network (private addresses). It never blocks trusted proxies and your own allow list, and it never blocks the admin host, so you can always open the page and press **Unblock** next to an address (or **Block IP** to add one yourself). Settings → **Error reporting** and **Scanner blocker** change the values. Details are in the [README](../README.md#error-reporting) and [README](../README.md#scanner-blocker).

### Security scans

npme checks the packages of your sites and apps (from their lockfiles, for example `package-lock.json` or `composer.lock`) for known vulnerabilities, once a day and after every deploy. Open **Security** in the menu to see the findings, with the severity and the version that fixes them; sites and apps show a badge too, and the dashboard has a card. Only the name and version of each package go to OSV.dev, never the names of your sites, apps or hosts. Settings → **Security scanning** sets from which severity you are notified (send `New vulnerabilities found` to a channel in **Notifications**) and lists packages that are never checked, for example your private `@your-company/*` packages. A static site needs its lockfile in a `.npme` folder (the generated GitHub Actions workflow and `npme deploy --lockfile` do this). Details are in the [README](../README.md#security-scanning).

### Sign in with your identity provider

If you already use an identity provider (for example Authelia, Authentik, Keycloak or Google), you can sign in to npme with it instead of the password. npme has one admin account; the provider only proves who you are.

1. At your provider, create a client (an "OpenID Connect" or "OAuth" application). As redirect URI enter the address that npme shows in **Settings → Single sign-on (OIDC)**, for example `https://npme.example.com/api/v1/auth/oidc/callback`. Note the client ID and, if the provider gives one, the client secret.
2. In npme open **Settings → Single sign-on (OIDC)**, turn on **Sign in with a provider**, enter the **Issuer URL** (for example `https://auth.example.com`), the **Client ID**, the **Client secret** (leave it empty for a public client) and a **Button label**, and press **Save**. npme checks the provider when you save.
3. Open the **Account** page, find **Single sign-on** and press **Link** (the button carries your button label). Sign in at the provider. Back in npme you see "Account linked".
4. Sign out. The login page now shows **Sign in with** and your button label. If two-factor login is on, npme still asks for the 6-digit code after the provider.

This works only on your admin domain over HTTPS, not on port 8081. Your password and passkeys keep working. If something goes wrong, `npme reset-admin` deletes the links (see [troubleshooting](#i-forgot-my-password-lost-my-phone-two-factor-login-or-my-passkey)). Details are in the [README](../README.md#single-sign-on-oidc).

### Connect an AI agent (MCP) with OAuth

An AI client such as Claude Code or a connector in claude.ai can use npme without a pasted token.

1. Take the MCP address of npme: your admin domain plus `/mcp`, for example `https://npme.example.com/mcp`. Settings → **MCP clients (OAuth)** shows it.
2. Add it in the client. Claude Code: `claude mcp add --transport http npme https://npme.example.com/mcp`, then authenticate with `/mcp`. claude.ai and Claude Desktop: add a custom connector with this address.
3. The browser opens npme. Sign in if needed. The page **Connect an MCP client** shows who asks and what for. Tick the permissions you allow, choose **Access lasts** and press **Approve**.
4. You can revoke access at any time on the **Tokens** page (the entry marked "OAuth"), and **Settings → MCP clients (OAuth)** lists the known clients.

The client must be able to reach your admin domain: a connector in a cloud service needs an admin domain that is reachable from the internet. If the admin host has an access list with users and passwords, it removes the login header and OAuth does not work through it. Details and limits are in the [README](../README.md#connect-with-oauth).

### Block addresses with CrowdSec (optional)

If you run CrowdSec, npme can close the connection of addresses that CrowdSec bans. CrowdSec must run in the same Compose file or Docker network as npme, with the container name `crowdsec` (the [README](../README.md#crowdsec) has a Compose example; with another name, use that name in the commands). Create a key with `docker exec crowdsec cscli bouncers add npme`, then enter the Local API address (for example `http://crowdsec:8080`) and the key in **Settings → CrowdSec**. npme only reads the decisions. Details are in the [README](../README.md#crowdsec).

### Put a website online

npme can also serve a static website, for example the build folder (`dist`) of a React or Vite project. Open **Sites** and press **New site**, enter a name (for example `shop`) and press **Create site**. On the **Versions** tab, drop your build folder or an archive (`.zip`, `.tar.gz`) on the upload area. The version becomes live at once ("Make live after upload" is on). To make the site reachable, open **Hosts**, press **Add host**, choose the kind **Static site**, pick your site, enter the domain and choose a certificate (create one on the **Certificates** page first, or reuse a wildcard certificate). Press **Roll back** on the site page to go back to the previous version at any time. To deploy from GitHub or from the command line, open the **Deploy** tab of the site; it shows the `npme deploy` command and creates the GitHub Actions workflow file for you. Details are in the [README](../README.md#static-sites).

### Run an app (optional)

npme can also run Node.js and PHP apps, each as its own user in a sandbox. Apps are off by default, because they need a different container setup: the container starts as root with four extra capabilities, and npme switches to the owner of `/data` at once. Turn them on only if you want to run apps.

1. Turn apps on.
   - Docker Compose: download [`compose.apps.yaml`](../compose.apps.yaml) next to `compose.yaml`, make the master key readable by npme only, and start with both files:

     ```sh
     curl -fsSLO https://raw.githubusercontent.com/niclas3332/nginx-proxy-manager-extended/main/compose.apps.yaml
     sudo chown 10001:10001 secrets/master_key && sudo chmod 400 secrets/master_key
     docker compose -f compose.yaml -f compose.apps.yaml up -d
     ```

     Use both files in later commands too (`docker compose -f compose.yaml -f compose.apps.yaml pull`), or put `COMPOSE_FILE=compose.yaml:compose.apps.yaml` into a file `.env` next to them.
   - Unraid: **Docker** tab → npme icon → **Edit**, switch to **Advanced View**. In **Extra Parameters** replace the whole line (`--user 0:0 --cap-add CHOWN --cap-add SETUID --cap-add SETGID --stop-timeout=30`, or `--user 99:100 --stop-timeout=30` in older templates) with `--user 0:0 --cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --stop-timeout=90`, set the variable `NPME_APPS` to `on` and click **Apply**. Nothing else is needed. The Unraid kernel has no Landlock, so apps run with their own users, the seccomp filter (also no hard links), `no_new_privs` and the limits, but without Landlock file and port rules (see the [README](../README.md#turn-apps-on)).

   Open **Apps**. If it still says "Apps cannot run on this instance", the page shows the reason and what to change.
2. Install a runtime: **Apps → Runtimes**, then **Install** next to a Node.js or PHP version. It downloads in the background and shows **Installed** when it is ready.
3. Create the app: **Apps → New app**. Enter a name (for example `shop`), choose the runtime and, for Node.js, the start command (for example `node server.js`; the app must listen on the port in the environment variable `PORT`). An optional build command runs after every upload, for example `npm ci && npm run build`. Click **Create app**.
4. Upload the app: on the **Versions** tab, drop your app folder (without `node_modules`) or an archive (`.zip`, `.tar.gz`) on the upload area. With "Make live when ready" on, npme builds the version and starts the app. Secrets such as database passwords go on the **Environment** tab.
5. Put it on a domain: click **Create host for this app** on the **Overview** tab (or **Hosts → Add host → App**), enter the domain, choose a certificate, click **Preview changes**, then **Create host**.

The **Logs** tab shows what the app prints, **Resources** its memory and CPU. A new upload goes live without downtime, and **Roll back** on the **Versions** tab goes back to the previous version. Details, including the sandbox and its limits, are in the [README](../README.md#apps-nodejs-and-php).

### Deploy from a Git repository (optional)

Instead of uploading, npme can fetch your repository, build it and deploy every new commit. A repository with plain HTML files works right away; a repository that needs `npm install` or a build (Vite, Next.js, Laravel and so on) needs apps turned on (see above), because the build runs in the app sandbox.

1. Create the site (**Sites → New site**) or the app first, open it and click the **Git** tab.
2. Enter the **Repository URL** and choose the access:
   - **Public repository**: nothing else to do.
   - **Deploy key (SSH)**: for a private repository with an SSH URL such as `git@github.com:owner/repo.git`. Click **Continue**: npme shows a deploy key. Add it to the repository as a read-only deploy key (the page lists the steps for GitHub, GitLab, Gitea and Forgejo), then click **I added the key**.
   - **Access token (https)**: for a private repository with an https URL. Create a token that can only read this repository (the page lists the steps) and paste it.
3. Click **Continue**. npme tests the connection when the step opens and shows **Connected** with the branches; then click **Continue** again. For your own git server it first asks you to trust its key: compare the fingerprint with `ssh-keygen -lf` on the server and click **Trust this key**.
   If you use an access token with an `http://` URL, npme warns you: the token would be sent without encryption.
4. The next steps show what npme detected (framework, package manager, Node.js version, output folder), how often it checks for new commits and whether it builds on push (**Build on push (webhook)**, see below), and previews of other branches. The defaults fit most projects: click **Continue** until **Finish and build**. The first build starts; **Show builds** opens its live log.
5. Put the site or app on a domain as in the steps above, if it has no host yet.

npme checks the production branch for new commits every 2 minutes; nothing has to be reachable from the internet. To build right when you push, turn on **Build on push (webhook)** in the wizard's triggers step, or later on the Git tab (**Edit**). This needs a host with a certificate and the **Deploy endpoint** switch on (**Hosts** → the host → **Deploy endpoint**). npme then shows the webhook URL and the secret once, with the steps for your provider. Details, including previews, are in the [README](../README.md#deploying-from-git).

### Backups

npme makes a backup every night at 03:30 and keeps the newest 7. The backups are in `/data/backups` (the same disk as your data), encrypted with your master key. Open **Backups** to make one now, download it, change the schedule or restore one. **Keep your master key somewhere else than the backup folder: a backup can only be opened with the master key it was made with, and without it all backups are useless.** Download a backup now and then and keep it off the server, or let npme copy every backup to S3 or SFTP (**Backups → Remote copy**). App files and app data are in a backup only with apps mode on and the app files option ticked (**Include the app files** on the Backups page, or the schedule option). Details and the command line restore are in the [README](../README.md#backups-and-restore).

### Next steps

Create your first proxy host on the **Hosts** page, or move your hosts from Nginx Proxy Manager on the **Import** page. See the [README](../README.md) for all features.

## 12. Troubleshooting

### The DNS does not point to this server

The domain check says "has no DNS record yet" (`dns_not_found`) or "Another server answered" (`other_server`).

- Check the A record (IPv4) and AAAA record (IPv6) of `npme.example.com` at your DNS provider. Both must point to your public IP address. Delete an old AAAA record that points somewhere else: browsers and Let's Encrypt prefer IPv6.
- New or changed records can take some minutes, sometimes hours, to be visible everywhere. `nslookup npme.example.com` shows what your computer sees.
- `other_server`: another server answers on port 80, often an old Nginx Proxy Manager that still holds the port forwarding of your router. Point the forwarding to npme or stop the old proxy.

### Port 80 is not reachable

The domain check says "nothing answered on port 80" (`not_reachable`).

- Forward port 80 on your router to npme: Docker Compose → port 80 of the server; Unraid → port 1880 (or port 80 of npme's own IP address).
- Some internet providers block port 80. Then choose **No or not sure** in Step 3: the DNS challenge does not need port 80.
- Routers without NAT loopback cannot reach their own public address from inside your network, so the check fails although Let's Encrypt can reach your server from the internet. Then continue: the certificate order in Step 4 shows whether port 80 works.

### The certificate failed

Step 4 (or the **Certificates** page) shows the error from Let's Encrypt (`last_error`). Read it first: it usually names the cause.

- "Connection refused", "Timeout" or a wrong IP address: Let's Encrypt could not reach port 80 through your domain. Fix the DNS record or the port forwarding (see above), then click **Try again**, or click **Use DNS instead**.
- "Too many failed authorizations" or "rate limit": Let's Encrypt limits failed attempts. Wait an hour, fix the cause, then try again. To experiment without limits, create a certificate on the **Certificates** page with **Test certificate (staging)** turned on (browsers do not trust test certificates, so the HTTPS test of Step 5 fails with them).
- DNS challenge errors: check that the DNS credential has the right permissions for your domain at your DNS provider.

npme retries a failed order by itself (after 1 hour, then 2, 4 and up to 24 hours).

### I cannot reach port 8081

- **The page does not load at all**: check that port 8081 is published (Compose: `- "8081:8081"`; Unraid: Admin port) and that you use `https://`.
- **`admin_network_denied` with "This address is not allowed to use the admin port"**: your address is not in the allowlist. By default only private addresses may connect (home network, not the internet or a VPN with public addresses). Add your network to `NPME_ADMIN_ALLOW`, for example `NPME_ADMIN_ALLOW=192.0.2.0/24` (Compose: a line `NPME_ADMIN_ALLOW: 192.0.2.0/24` under `environment:`, then `docker compose up -d`; Unraid: the `NPME_ADMIN_ALLOW` variable in the container settings). Docker can show your browser to npme with the address of its own network gateway (for example `172.17.0.1`), especially over IPv6 or with Docker Desktop; the default allowlist includes these addresses, a custom one must too.
- **`admin_network_denied` with "The admin port is limited to this machine"**: you chose **Only this machine** in Step 6. Use your domain, or open port 8081 for your network again:

  ```sh
  docker exec npme npme reset-admin --admin-port-only
  ```

  Port 8081 accepts your network again within 30 seconds, without a restart. On Unraid: **Docker** tab → npme icon → **Console**, then run `npme reset-admin --admin-port-only`.

### I created the admin host with a mistyped domain

Click **Skip the wizard**, open the **Hosts** page and edit the admin host: fix the domain there. Then start the wizard again under **Settings → Run the setup wizard again**.

### I forgot my password, lost my phone (two-factor login) or my passkey

Run this on the server:

```sh
docker exec -it npme npme reset-admin
```

On Unraid: **Docker** tab → npme icon → **Console**, then run `npme reset-admin`.

It prints a new password once (it is not stored in any log, so copy it now). It also turns two-factor login off, deletes all passkeys and single sign-on links, logs out every browser and opens port 8081 for your network again. Log in with the new password and change it on the **Account** page.

- If the login then answers "too many attempts" (HTTP 429), wait 15 minutes or restart the container.
- API tokens are not changed. Check them on the **Tokens** page and revoke the ones you do not know.

Why this is safe: only someone with access to the server (Docker) can run the command.

### I lost the master key

The master key cannot be recovered. Without it, npme cannot decrypt the stored passwords, DNS logins and certificate keys, and it does not start (the log says `master key does not match this database`).

Start fresh: stop npme, delete its data (Docker Compose: `docker compose down -v` deletes the volume `npme-data`, with PostgreSQL `docker compose -f compose.postgres.yaml down -v` also deletes `npme-pg`; Unraid: delete the app data folder; with PostgreSQL also delete the database volume `npme-pg`), create a new master key and start again. If you came from Nginx Proxy Manager, import your hosts again on the **Import** page.

### The container does not start with a read-only system

npme writes only to `/data` and `/tmp`, so it runs with a read-only system. If it does not start on your system, remove the read-only setting (Compose: delete `read_only: true`; Unraid: remove `--read-only` from **Extra Parameters**) and [report an issue](https://github.com/niclas3332/nginx-proxy-manager-extended/issues).

If the log says "permission denied" for `/data` on Unraid, the app data folder belongs to another user. Fix it in the Unraid terminal: `chown -R 99:100 /mnt/user/appdata/nginx-proxy-manager-extended`. With apps, leave out the folder `apps` (its files belong to the app users 200001 and higher on purpose): `find /mnt/user/appdata/nginx-proxy-manager-extended -path /mnt/user/appdata/nginx-proxy-manager-extended/apps -prune -o -exec chown 99:100 {} +`.

### Requests are missing in the analytics

nginx sends every request through a small queue to npme. Docker containers have room for only 10 waiting requests there, so bursts lose requests. Start the container with a larger queue: Compose files and the Unraid template already do this with `net.unix.max_dgram_qlen=512`. For `docker run`, add `--sysctl net.unix.max_dgram_qlen=512`. npme logs a warning at start when the value is too small.
