test:
	go test -race ./...

pg-up:
	docker run -d --rm --name npme-test-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:18
	@until docker exec npme-test-pg pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done; sleep 2

pg-down:
	docker stop npme-test-pg

test-pg:
	NPME_TEST_POSTGRES_DSN="postgres://postgres:test@localhost:55432/postgres?sslmode=disable" go test -race ./...

openapi:
	go run ./cmd/npme openapi > api/openapi.yaml

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

check:
	go vet ./...
	$(MAKE) openapi
	git diff --exit-code api/openapi.yaml
	$(MAKE) test
	$(MAKE) pg-up
	$(MAKE) test-pg; rc=$$?; $(MAKE) pg-down; exit $$rc
	$(MAKE) vuln

.PHONY: openapi test pg-up pg-down test-pg vuln check
