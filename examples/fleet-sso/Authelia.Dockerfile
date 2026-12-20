FROM scratch AS pnpm-amd64
ADD --checksum=sha256:672f6842cc67f2141b1d452f456d8dcb262d091e4671afaa3c612667806e54ce https://registry.npmjs.org/@pnpm/exe.linux-x64/-/exe.linux-x64-12.26.0.tgz /pnpm.tgz

FROM scratch AS pnpm-arm64
ADD --checksum=sha256:7f0777954c0226f16879c05a1d4e3bec164de9a38613dd03893517768a8eed28 https://registry.npmjs.org/@pnpm/exe.linux-arm64/-/exe.linux-arm64-12.26.0.tgz /pnpm.tgz

# pnpm 12 ships no native armv7 binary.
FROM scratch AS pnpm-arm
ADD --checksum=sha256:77d51500f5845a21fd15074e9530cfb296597e263bd95575f53d49e68ef1c552 https://registry.npmjs.org/@pnpm/wasm/-/wasm-12.26.0.tgz /pnpm.tgz

FROM pnpm-${BUILDARCH} AS pnpm-package

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS source

ENV GOTOOLCHAIN=local
WORKDIR /src/authelia
RUN go mod download -json github.com/authelia/authelia/v4@v4.39.28 > /tmp/authelia-module.json \
    && grep -Fq '"Sum": "h1:sBA11FNYkZrfopjtMSW0OK2yPtv2iH3XR3YNUKN3F20="' /tmp/authelia-module.json \
    && cp -r "$(go env GOMODCACHE)/github.com/authelia/authelia/v4@v4.39.28/." . \
    && chmod -R u+w .

FROM --platform=$BUILDPLATFORM node:22.23.1-bookworm-slim@sha256:6c74791e557ce11fc957704f6d4fe134a7bc8d6f5ca4403205b2966bd488f6b3 AS frontend

WORKDIR /src/authelia/web
COPY --from=source /src/authelia/web/ ./
COPY --from=pnpm-package /pnpm.tgz /tmp/pnpm.tgz
RUN mkdir /opt/pnpm \
    && tar -xf /tmp/pnpm.tgz --strip-components=1 -C /opt/pnpm \
    && if [ -x /opt/pnpm/pnpm ]; then \
        ln -s /opt/pnpm/pnpm /usr/local/bin/pnpm; \
    else \
        ln -s /opt/pnpm/dist/pnpm.mjs /usr/local/bin/pnpm; \
    fi \
    && pnpm install --frozen-lockfile --ignore-scripts --reporter=append-only

COPY examples/fleet-sso/portal/ /tmp/fleet-portal/
RUN node /tmp/fleet-portal/apply.mjs && pnpm run build

FROM source AS build

COPY --from=frontend /src/authelia/internal/server/public_html/ internal/server/public_html/
# The upstream release replaces x/net with v0.59.0 even when go get raises the requested version.
RUN version_package=github.com/authelia/authelia/v4/internal/utils \
    && version_flags="-X ${version_package}.BuildTag=v4.39.28 -X '${version_package}.BuildState=tagged clean' -X ${version_package}.BuildExtra=mojatinysec -X ${version_package}.BuildCommit=8da42b2348b0351c6284a2940a9c5eec3d4cd3fd" \
    && mkdir -p internal/server/public_html/api \
    && cp -r api/. internal/server/public_html/api/ \
    && go mod edit -dropreplace=golang.org/x/net \
    && go get ./cmd/authelia golang.org/x/net@v0.64.0 github.com/klauspost/compress@v1.20.2 \
    && CGO_ENABLED=1 CGO_CPPFLAGS='-D_FORTIFY_SOURCE=2 -fstack-protector-strong' CGO_LDFLAGS='-Wl,-z,relro,-z,now' \
        go build -mod=readonly -trimpath -buildmode=pie \
        -ldflags "-linkmode=external -s -w $version_flags" \
        -o /out/authelia ./cmd/authelia \
    && go mod verify \
    && go version -m /out/authelia | grep -Eq '^[[:space:]]+dep[[:space:]]+golang\.org/x/net[[:space:]]+v0\.64\.0[[:space:]]+h1:' \
    && go version -m /out/authelia | grep -Eq '^[[:space:]]+dep[[:space:]]+github\.com/klauspost/compress[[:space:]]+v1\.20\.2[[:space:]]+h1:'

FROM authelia/authelia:4.39.28@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54 AS upstream

# Keep the Ubuntu package inventory available for the runtime image scan.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

# Authelia runs its own entrypoint. Drop the unused supervisor shipped in the base.
RUN rm -f /usr/bin/pebble \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --only-upgrade \
        libc-bin=2.43-2ubuntu2.8 \
        libc-gconv-modules-extra=2.43-2ubuntu2.8 \
        libc6=2.43-2ubuntu2.8 \
        login.defs=1:4.17.4-2ubuntu3.2 \
        passwd=1:4.17.4-2ubuntu3.2 \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates tzdata wget \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
ENV PATH="/app:${PATH}" PUID=0 PGID=0 X_AUTHELIA_CONFIG=/config/configuration.yml

COPY --from=upstream --chmod=0755 /usr/sbin/su-exec /usr/sbin/su-exec
COPY --chmod=0644 examples/fleet-sso/su-exec.LICENSE /usr/share/doc/su-exec/copyright
COPY --from=build --chmod=0755 /out/authelia /app/authelia
COPY --from=upstream /app/LICENSE /app/entrypoint.sh /app/healthcheck.sh /app/.healthcheck.env ./

USER 10003:10003
EXPOSE 9091
ENTRYPOINT ["/app/entrypoint.sh"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=1m CMD /app/healthcheck.sh
