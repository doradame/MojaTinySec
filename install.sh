#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

if [ "$(id -u)" -ne 0 ]; then
    printf '%s\n' 'Run with sudo ./install.sh.' >&2
    exit 1
fi

cd -- "$(dirname -- "$0")"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || {
    printf '%s\n' 'Python 3.10 or newer is required.' >&2
    exit 1
}
command -v nft >/dev/null || {
    printf '%s\n' 'Install nftables with apt before continuing.' >&2
    exit 1
}
if ! command -v ip >/dev/null || ! command -v ss >/dev/null; then
    printf '%s\n' 'Install iproute2 with apt before continuing.' >&2
    exit 1
fi

install -d -m 0755 /usr/local/sbin /etc/systemd/system
install -d -m 0750 /etc/mojatinysec /usr/local/share/mojatinysec
install -m 0644 mojatinysec_fleet.py mojatinysec_http.py mojatinysec_engine.py /usr/local/sbin/
install -m 0755 mojatinysec.py /usr/local/sbin/mojatinysec
install -m 0755 examples/update-abuseipdb /usr/local/sbin/mojatinysec-update-abuseipdb
install -m 0755 examples/prepare-release /usr/local/sbin/mojatinysec-prepare-release
install -m 0644 examples/mojatinysec.service /etc/systemd/system/mojatinysec.service
install -m 0644 examples/systemd/mojatinysec-abuseipdb-update.service \
    examples/systemd/mojatinysec-engine.service \
    examples/systemd/mojatinysec-publish-lock.service \
    examples/systemd/mojatinysec-abuseipdb-update.timer \
    examples/systemd/mojatinysec-crowdsec-update.service \
    examples/systemd/mojatinysec-crowdsec-update.timer \
    examples/systemd/mojatinysec-reputation-update@.service \
    examples/systemd/mojatinysec-reputation-update@.timer /etc/systemd/system/
install -m 0644 examples/Caddyfile examples/nginx.conf examples/apache2.conf /usr/local/share/mojatinysec/
install -m 0644 examples/systemd/mojatinysec-isolation.conf examples/systemd/mojatinysec-engine.sysusers /usr/local/share/mojatinysec/
install -m 0644 LICENSE THIRD_PARTY.md /usr/local/share/mojatinysec/
if [ ! -e /etc/mojatinysec/config.json ]; then
    install -m 0640 examples/config.json /etc/mojatinysec/config.json
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
printf '%s\n' 'MojaTinySec is installed. Configure it in /etc/mojatinysec/config.json.'
printf '%s\n' 'Start it with systemctl enable --now mojatinysec.'
