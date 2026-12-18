test:
	go test -race ./...

pg-up:
	docker run -d --rm --name npme-test-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:18
	@until docker exec npme-test-pg pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2

pg-down:
	docker stop npme-test-pg

test-pg:
	NPME_TEST_POSTGRES_DSN="postgres://postgres:test@localhost:55432/postgres?sslmode=disable" go test -race ./...

pebble-up:
	docker run -d --rm --name npme-test-pebble -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 -p 127.0.0.1:14000:14000 ghcr.io/letsencrypt/pebble:2.10.3
	@until curl -sk -o /dev/null https://127.0.0.1:14000/dir; do sleep 1; done

pebble-down:
	docker rm -f npme-test-pebble

# test-acme runs the issuer test against a local Pebble ACME server (PEBBLE_VA_ALWAYS_VALID skips validation).
test-acme:
	NPME_TEST_PEBBLE=https://127.0.0.1:14000/dir go test -race -count=1 -run TestIssueWithPebble ./internal/certs

# test-nginx runs all tests in Debian trixie with a real nginx (1.26 + stream module), as uid 10001 like the
# production container: a root nginx master would run its workers as nobody, which cannot read the 0700/0600
# generation files (htpasswd). policy-rc.d keeps the package from starting a system nginx; --init reaps
# orphaned processes (the supervisor test checks that killed nginx workers are gone). The sysctl lets the access log
# socket queue 512 datagrams like the README asks for production (the burst test in TestAccessLogTracking needs it).
TEST_NGINX_IMAGE := golang:1.26-trixie
TEST_NGINX_SCRIPT := set -e; \
	echo "exit 101" > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d; \
	apt-get update -qq; \
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nginx libnginx-mod-stream > /dev/null; \
	useradd -m -u 10001 npme; \
	chown 10001:10001 /go/pkg/mod /cache; \
	exec setpriv --reuid=10001 --regid=10001 --clear-groups \
	env HOME=/home/npme GOCACHE=/cache GOMODCACHE=/go/pkg/mod GOTOOLCHAIN=local \
	PATH=/usr/local/go/bin:/usr/sbin:/usr/bin:/bin NPME_TEST_NGINX=1 \
	go test -race ./...

test-nginx:
	docker run --rm --init --sysctl net.unix.max_dgram_qlen=512 -v "$(CURDIR)":/src:ro -v npme-test-gomod:/go/pkg/mod -v npme-test-gocache:/cache \
		-w /src $(TEST_NGINX_IMAGE) sh -c '$(TEST_NGINX_SCRIPT)'

# test-sandbox runs the real-kernel tests (privilege drop, sandbox launcher, app stop) in the image's base system as
# root with exactly the apps-mode container flags. The test binaries are built for the Docker host's architecture
# into bin/ and copied through stdin into the tmpfs /t, which allows exec (the /tmp tmpfs is noexec, and Landlock
# rules do not work on Docker Desktop's bind mounts of macOS folders). A package that does not exist yet is skipped.
SANDBOX_IMAGE := debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
SANDBOX_PKGS := privdrop sandbox apps
SANDBOX_TESTS := TestDrop|TestSandbox|TestStopApp|TestSeccompProgram

test-sandbox:
	set -e; arch=$$(docker version --format '{{.Server.Arch}}'); \
	for p in $(SANDBOX_PKGS); do \
		[ -d internal/$$p ] || continue; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go test -c -o bin/$$p.test ./internal/$$p; \
		docker run --rm -i --read-only --tmpfs /tmp --tmpfs /t:exec,mode=0755 --user 0:0 --cap-drop ALL \
			--cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --security-opt no-new-privileges \
			-e NPME_TEST_SANDBOX=1 $(SANDBOX_IMAGE) /bin/sh -c "cat > /t/$$p.test && chmod 0755 /t/$$p.test && \
			exec /t/$$p.test -test.v -test.run '$(SANDBOX_TESTS)'" < bin/$$p.test; \
	done

openapi:
	go run ./cmd/npme openapi > api/openapi.yaml

dnsproviders:
	go generate ./internal/certs/dnscatalog

# phpcatalog renews the pinned PHP runtime catalog (static-php-cli builds + composer.phar, SHA-256 of the real files;
# needs internet). Review the diff before committing it.
PHP_VERSIONS := 8.3.32,8.4.23,8.5.8
COMPOSER_VERSION := 2.11.4

phpcatalog:
	go run ./internal/runtimes/gencatalog -php $(PHP_VERSIONS) -composer $(COMPOSER_VERSION) > internal/runtimes/php_catalog.json.new \
		|| { rm -f internal/runtimes/php_catalog.json.new; exit 1; }
	mv internal/runtimes/php_catalog.json.new internal/runtimes/php_catalog.json

# nodekeys renews the pinned Node.js release keyring (every key of github.com/nodejs/release-keys at the commit
# below; needs internet). Review the diff before committing it.
NODE_KEYS_COMMIT := aa9c60e03ede6da1e133786ee621a6083b3a5e71

nodekeys:
	go run ./internal/runtimes/gennodekeys -commit $(NODE_KEYS_COMMIT) -out internal/runtimes/node_release_keys.asc

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

check:
	go vet ./...
	$(MAKE) openapi
	git diff --exit-code api/openapi.yaml
	$(MAKE) dnsproviders
	git diff --exit-code internal/certs/dnscatalog/providers.json
	$(MAKE) test
	$(MAKE) pg-up
	$(MAKE) test-pg; rc=$$?; $(MAKE) pg-down; exit $$rc
	$(MAKE) vuln

# web builds the UI into internal/webui/dist (embedded by the Go build). Packaging only: during development run
# `make dev-api` and `cd web && npm run dev` instead.
web:
	cd web && npm ci && npm run build

# dev-api runs the API for the Vite dev server (web/vite.config.ts proxies /api to https://127.0.0.1:8081).
# The stream module path only enables stream hosts in the rendered config; without nginx it is never loaded.
dev-api:
	@mkdir -p -m 0700 $(CURDIR)/data/dev
	NPME_DATA_DIR=$(CURDIR)/data/dev NPME_MASTER_KEY=dev-0123456789abcdef0123456789abcdef NPME_NGINX=off \
		NPME_NGINX_STREAM_MODULE=/usr/lib/nginx/modules/ngx_stream_module.so \
		NPME_ADMIN_LISTEN=127.0.0.1:8081 NPME_RUN_DIR=/tmp/npme-dev go run ./cmd/npme serve

e2e-image:
	docker build -t npme:e2e .

e2e-up:
	docker run -d --rm --name npme-e2e --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
		--sysctl net.unix.max_dgram_qlen=512 --add-host host.docker.internal:host-gateway \
		-p 127.0.0.1:18080:8080 -p 127.0.0.1:18081:8081 \
		-e NPME_MASTER_KEY=e2e-0123456789abcdef0123456789abcdef -e NPME_GEOIP=off npme:e2e
	@for i in $$(seq 60); do curl -sfk -o /dev/null https://127.0.0.1:18081/healthz && exit 0; sleep 1; done; \
		echo "npme-e2e is not healthy after 60 s"; docker logs npme-e2e; exit 1

e2e-down:
	docker rm -fv npme-e2e

# gitserve-up serves the repositories of web/e2e/fixtures/git read-only on port 18190 for the git end-to-end tests
# (the containers reach it as host.docker.internal through --add-host); gitserve-down stops it. Test tool only. It
# listens on 127.0.0.1 (Docker Desktop forwards host.docker.internal there) and on Linux also on the gateway of the
# Docker bridge (host-gateway), never on all interfaces.
GITSERVE_LISTEN = 127.0.0.1:18190$(if $(filter Linux,$(shell uname -s)),$(shell gw=$$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null) && [ -n "$$gw" ] && echo ",$$gw:18190"))
gitserve-up:
	@mkdir -p bin && rm -rf bin/gitserve-root
	go build -o bin/gitserve ./internal/gitsrc/gittest/gitserve
	bin/gitserve -root bin/gitserve-root -fixtures web/e2e/fixtures/git -listen '$(GITSERVE_LISTEN)' > bin/gitserve.log 2>&1 & echo $$! > bin/gitserve.pid
	@for i in $$(seq 30); do curl -sf -o /dev/null "http://127.0.0.1:18190/plain-site.git/info/refs?service=git-upload-pack" && exit 0; \
		sleep 1; done; echo "gitserve did not start"; cat bin/gitserve.log; exit 1

gitserve-down:
	@if [ -f bin/gitserve.pid ]; then kill $$(cat bin/gitserve.pid) 2>/dev/null || true; rm -f bin/gitserve.pid; fi
	rm -rf bin/gitserve-root

# e2e-test runs the Playwright smoke tests against a fresh e2e container (make e2e-up), with gitserve around them.
e2e-test:
	$(MAKE) gitserve-up && (cd web && npx playwright install chromium && npx playwright test); rc=$$?; $(MAKE) gitserve-down; exit $$rc

# e2e builds the image, runs the smoke tests against a fresh container and always removes it.
e2e:
	$(MAKE) e2e-image
	$(MAKE) e2e-up e2e-test; rc=$$?; $(MAKE) e2e-down; exit $$rc

# e2e-apps-up starts the existing npme:e2e image with apps turned on: the Compose override flags on top of the
# hardened ones and the 90 s stop grace period. /data is the image's anonymous volume, never a bind mount (Landlock
# denies everything on Docker Desktop's bind mounts).
e2e-apps-up:
	docker run -d --rm --name npme-e2e-apps --read-only --tmpfs /tmp --user 0:0 --cap-drop ALL \
		--cap-add SETUID --cap-add SETGID --cap-add KILL --cap-add CHOWN --security-opt no-new-privileges:true \
		--sysctl net.unix.max_dgram_qlen=512 --stop-timeout 90 --add-host host.docker.internal:host-gateway \
		-p 127.0.0.1:18180:8080 -p 127.0.0.1:18181:8081 \
		-e NPME_APPS=on -e NPME_MASTER_KEY=e2e-0123456789abcdef0123456789abcdef -e NPME_GEOIP=off npme:e2e
	@for i in $$(seq 60); do curl -sfk -o /dev/null https://127.0.0.1:18181/healthz && exit 0; sleep 1; done; \
		echo "npme-e2e-apps is not healthy after 60 s"; docker logs npme-e2e-apps; exit 1

e2e-apps-down:
	docker rm -fv npme-e2e-apps

# e2e-apps runs the apps end-to-end test (e2e/apps.spec.ts, incl. the git builds against gitserve) against a fresh
# apps-enabled container of the existing npme:e2e image and always removes it. The runtimes are downloaded from
# nodejs.org and static-php.dev. On a failure the container log is saved to web/test-results/npme-apps.log first (CI
# uploads that folder).
e2e-apps:
	$(MAKE) e2e-apps-up && $(MAKE) gitserve-up && (cd web && npx playwright install chromium && NPME_E2E_APPS=1 NPME_E2E_CONTAINER=npme-e2e-apps \
		NPME_E2E_URL=https://127.0.0.1:18181 npx playwright test e2e/apps.spec.ts); rc=$$?; \
		if [ $$rc -ne 0 ]; then mkdir -p web/test-results; docker logs npme-e2e-apps > web/test-results/npme-apps.log 2>&1 || true; fi; \
		$(MAKE) gitserve-down; $(MAKE) e2e-apps-down; exit $$rc

# screenshots renews docs/images/setup-*.png (docs/setup.md) from a fresh e2e container and always removes it.
# The container runs on the Docker network npme-shots with a Pebble ACME server (every domain validates), so step 4
# issues a real certificate and steps 5 and 6 run on https://npme.example.com:18443. The alias pebble matches the names
# in Pebble's own certificate. Its issuing root joins its minica root in bin/shots-ca.pem (SSL_CERT_FILE of the
# container), so npme trusts the certificate it issued.
# Never together with the smoke tests: both claim the instance.
SHOTS_CONTAINER := npme-e2e-shots
screenshots:
	$(MAKE) e2e-image
	@mkdir -p bin
	@cleanup() { docker rm -fv $(SHOTS_CONTAINER) npme-test-pebble >/dev/null 2>&1; docker network rm npme-shots >/dev/null 2>&1; rm -f bin/shots-ca.pem; }; \
	trap cleanup EXIT INT TERM; cleanup; \
	set -e; \
	docker network create npme-shots >/dev/null; \
	docker run -d --rm --name npme-test-pebble --network npme-shots --network-alias pebble -e PEBBLE_VA_ALWAYS_VALID=1 -e PEBBLE_VA_NOSLEEP=1 \
		-p 127.0.0.1:15000:15000 ghcr.io/letsencrypt/pebble:2.10.3 >/dev/null; \
	for i in $$(seq 60); do curl -sk -o /dev/null https://127.0.0.1:15000/roots/0 && break; sleep 1; done; \
	{ cat internal/certs/testdata/pebble.minica.pem; curl -sk https://127.0.0.1:15000/roots/0; } > bin/shots-ca.pem; \
	docker run -d --rm --name $(SHOTS_CONTAINER) --network npme-shots --read-only --tmpfs /tmp --cap-drop ALL \
		--security-opt no-new-privileges:true --sysctl net.unix.max_dgram_qlen=512 \
		-p 127.0.0.1:18080:8080 -p 127.0.0.1:18081:8081 -p 127.0.0.1:18443:8443 \
		-v "$(CURDIR)/bin/shots-ca.pem":/etc/npme/pebble-ca.pem:ro -e SSL_CERT_FILE=/etc/npme/pebble-ca.pem \
		-e NPME_ACME_CA_URL=https://pebble:14000/dir \
		-e NPME_MASTER_KEY=e2e-0123456789abcdef0123456789abcdef -e NPME_GEOIP=off npme:e2e >/dev/null; \
	ok=; for i in $$(seq 60); do curl -sfk -o /dev/null https://127.0.0.1:18081/healthz && ok=1 && break; sleep 1; done; \
	[ -n "$$ok" ] || { echo "$(SHOTS_CONTAINER) is not healthy after 60 s"; docker logs $(SHOTS_CONTAINER); exit 1; }; \
	cd web && npx playwright install chromium && NPME_E2E_CONTAINER=$(SHOTS_CONTAINER) NPME_SCREENSHOTS=1 npx playwright test e2e/screenshots.spec.ts

.PHONY: web dev-api e2e-image e2e-up e2e-down gitserve-up gitserve-down e2e-test e2e e2e-apps-up e2e-apps-down e2e-apps screenshots pebble-up pebble-down test-acme openapi dnsproviders phpcatalog nodekeys test test-nginx test-sandbox pg-up pg-down test-pg vuln check
