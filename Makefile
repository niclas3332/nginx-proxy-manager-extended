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

openapi:
	go run ./cmd/npme openapi > api/openapi.yaml

dnsproviders:
	go generate ./internal/certs/dnscatalog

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

.PHONY: pebble-up pebble-down test-acme openapi dnsproviders test test-nginx pg-up pg-down test-pg vuln check
