FROM --platform=$BUILDPLATFORM node:25-trixie-slim@sha256:aabbe39553d15ede8a97cc60c9e1a97034ff772afcf696ea42b94e7f5f2ec71b AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY web/ ./
# Uses the committed src/api/schema.d.ts and writes /src/internal/webui/dist.
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-trixie@sha256:d4ca7b1da911392371dfaa6475e733b7a6426da36ab8d28ccc7b0899c8191cf9 AS build
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
COPY --from=web /src/internal/webui/dist ./internal/webui/dist
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/niclas3332/nginx-proxy-manager-extended/internal/version.Version=$VERSION -X github.com/niclas3332/nginx-proxy-manager-extended/internal/version.Commit=$COMMIT" \
    -o /out/npme ./cmd/npme

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
LABEL org.opencontainers.image.source="https://github.com/niclas3332/nginx-proxy-manager-extended" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.title="nginx-proxy-manager-extended" \
      org.opencontainers.image.description="Reverse proxy manager with nginx, Let's Encrypt, request analytics and an MCP server"
# libatomic1: the official Node.js builds for arm64 need it (app runtimes). git and openssh-client: build commands
# fetch git+https/git+ssh dependencies and Composer vcs repositories with them (npme itself uses go-git); ssh-keysign
# loses its setuid bit (nothing here uses host-based SSH auth).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates nginx libnginx-mod-stream tini libatomic1 git openssh-client \
    && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/default \
    && chmod u-s /usr/lib/openssh/ssh-keysign \
    && groupadd --gid 10001 npme \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin npme \
    && mkdir /data /tmp/npme \
    && chown 10001:10001 /data /tmp/npme \
    && chmod 1777 /tmp/npme
COPY --from=build /out/npme /usr/local/bin/npme
VOLUME /data
EXPOSE 8080 8443 8081
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 CMD ["/usr/local/bin/npme","healthcheck"]
USER 10001
ENTRYPOINT ["/usr/bin/tini","--","/usr/local/bin/npme"]
CMD ["serve"]
