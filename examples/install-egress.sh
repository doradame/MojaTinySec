#!/bin/sh
# SPDX-License-Identifier: MIT
# Stage optional files. Never start, restart or enable services.
set -eu
umask 022
case "${1:-}" in
    probe|probe-isolated|coordinator|both) profile=$1 ;;
    *) echo "usage: sh examples/install-egress.sh probe|probe-isolated|coordinator|both" >&2; exit 2 ;;
esac
root=${DESTDIR:-}
case "$root" in
    ""|/) [ "$(id -u)" -eq 0 ] || { echo "run as root or use DESTDIR" >&2; exit 1; } ;;
    /*) ;;
    *) echo "DESTDIR must be absolute" >&2; exit 1 ;;
esac
cd "$(dirname "$0")/.."
dest="$root/usr/local/sbin/mojatinysec_egress"
units="$root/etc/systemd/system"
install -d -m 0755 "$dest"
install -m 0644 mojatinysec_egress/__init__.py mojatinysec_egress/wire.py "$dest/"
if [ "$profile" = coordinator ] || [ "$profile" = both ]; then
    install -m 0644 mojatinysec_egress/*.py mojatinysec_egress/world.json "$dest/"
fi
if [ "$profile" != coordinator ]; then
    install -m 0644 mojatinysec_egress/collector.py mojatinysec_egress/owners.py mojatinysec_egress/diagnostics.py "$dest/"
    queue="$root/var/lib/mojatinysec-egress"
    if [ ! -d "$queue" ]; then install -d -m 0700 "$queue"; fi
    if [ "$profile" = probe-isolated ]; then
        for service in engine egress services; do
            folder="$units/mojatinysec-$service.service.d"
            install -d -m 0755 "$folder"
            install -m 0644 "examples/systemd/isolated-$service.conf" "$folder/egress-reporting.conf"
        done
    fi
    install -d -m 0755 "$units/mojatinysec.service.d"
    install -m 0644 mojatinysec_egress/observer.service "$units/mojatinysec-egress.service"
    install -m 0644 examples/systemd/mojatinysec-egress-queue.conf "$units/mojatinysec.service.d/egress-queue.conf"
fi
echo "Egress files installed for $profile. Configuration and service state unchanged."
