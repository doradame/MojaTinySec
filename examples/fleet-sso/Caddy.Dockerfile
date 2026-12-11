FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build

ENV GOTOOLCHAIN=local
WORKDIR /src/caddy
RUN go mod download -json github.com/caddyserver/caddy/v2@v2.11.9 > /tmp/caddy-module.json \
    && grep -Fq '"Sum": "h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE="' /tmp/caddy-module.json \
    && cp -r "$(go env GOMODCACHE)/github.com/caddyserver/caddy/v2@v2.11.9/." . \
    && chmod -R u+w . \
    && go get golang.org/x/net@v0.62.0 github.com/klauspost/compress@v1.20.2 \
    && CGO_ENABLED=0 go build -mod=readonly -trimpath \
        -ldflags '-s -w -X github.com/caddyserver/caddy/v2.CustomVersion=v2.11.9-mojatinysec' \
        -o /out/caddy ./cmd/caddy \
    && go mod verify \
    && go version -m /out/caddy | grep -Eq '^[[:space:]]+dep[[:space:]]+golang\.org/x/net[[:space:]]+v0\.62\.0[[:space:]]+h1:' \
    && go version -m /out/caddy | grep -Eq '^[[:space:]]+dep[[:space:]]+github\.com/klauspost/compress[[:space:]]+v1\.20\.2[[:space:]]+h1:'

FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

RUN apk add --no-cache --upgrade \
        busybox=1.37.0-r32 busybox-binsh=1.37.0-r32 ssl_client=1.37.0-r32 \
        libcrypto3=3.5.10-r0 libssl3=3.5.10-r0
COPY --from=build --chmod=0755 /out/caddy /usr/bin/caddy
COPY --from=build --chmod=0644 /src/caddy/LICENSE /usr/share/licenses/caddy/LICENSE
