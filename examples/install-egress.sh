#!/bin/sh
# SPDX-License-Identifier: MIT
# Stage optional files. Never start, restart or enable services.
set -eu
umask 022
short=
if [ "$#" -gt 1 ]; then
    if [ "$#" != 3 ] || [ "$2" != --short ] || [ "$1" = coordinator ] || [ ! -f "$3" ]; then
        echo "use probe, probe-isolated or both with --short /absolute/path/to/short.bpf.o" >&2
        exit 2
    fi
    case "$3" in
        /*) short=$3 ;;
        *) echo "provide an absolute path for the eBPF object" >&2; exit 2 ;;
    esac
fi
case "${1:-}" in
    probe|probe-isolated|coordinator|both) profile=$1 ;;
    *) echo "usage: sh examples/install-egress.sh probe|probe-isolated|coordinator|both [--short /absolute/path/to/short.bpf.o]" >&2; exit 2 ;;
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
install -m 0644 mojatinysec_egress/__init__.py mojatinysec_egress/wire.py mojatinysec_egress/names.py "$dest/"
if [ "$profile" = coordinator ] || [ "$profile" = both ]; then
    install -m 0644 mojatinysec_egress/*.py mojatinysec_egress/world.json mojatinysec_egress/traffic.js mojatinysec_egress/traffic.css "$dest/"
fi
if [ "$profile" != coordinator ]; then
    install -m 0644 mojatinysec_egress/collector.py mojatinysec_egress/sensor.py mojatinysec_egress/correlate.py mojatinysec_egress/sessions.py mojatinysec_egress/owners.py mojatinysec_egress/diagnostics.py "$dest/"
    install -m 0644 mojatinysec_egress/blocks.py "$dest/"
    install -d -m 0755 "$units"
    install -m 0644 examples/egress/mojatinysec-names.service examples/egress/mojatinysec-names.socket "$units/"
    install -m 0644 examples/egress/mojatinysec-peer-blocks.service examples/egress/mojatinysec-peer-blocks.timer "$units/"
    if [ -n "$short" ]; then
        install -m 0644 mojatinysec_egress/short.py "$dest/"
        install -m 0644 "$short" "$dest/short.bpf.o"
        install -D -m 0644 examples/egress/short.conf "$units/mojatinysec-egress.service.d/short.conf"
        echo "Short flow attribution requested for the next observer start after daemon-reload."
    elif [ -f "$units/mojatinysec-egress.service.d/short.conf" ]; then
        echo "Existing short.conf preserved. Rebuild and stage the matching object with --short before restart."
    fi
    queue="$root/var/lib/mojatinysec-egress"
    if [ -L "$queue" ]; then echo "refusing symlinked queue" >&2; exit 1; fi
    if [ ! -d "$queue" ]; then install -d -m 0700 "$queue"; fi
    main="$units/mojatinysec.service.d/egress-queue.conf"
    if [ "$profile" = probe-isolated ]; then
        chmod 0750 "$queue"
        if [ -z "$root" ] || [ "$root" = / ]; then chown root:mojatinysec-engine "$queue"; fi
        if [ -f "$main" ] && cmp -s "$main" examples/systemd/mojatinysec-egress-queue.conf; then rm "$main"; fi
        for service in engine egress services; do
            folder="$units/mojatinysec-$service.service.d"
            install -d -m 0755 "$folder"
            install -m 0644 "examples/systemd/isolated-$service.conf" "$folder/egress-reporting.conf"
        done
    else
        chmod 0700 "$queue"
        if [ -z "$root" ] || [ "$root" = / ]; then chown root:root "$queue"; fi
        for service in engine egress services; do
            drop="$units/mojatinysec-$service.service.d/egress-reporting.conf"
            if [ ! -f "$drop" ]; then continue; fi
            if cmp -s "$drop" "examples/systemd/isolated-$service.conf" ||
                { [ "$service" = engine ] && sed '/^RuntimeDirectoryPreserve=restart$/d' examples/systemd/isolated-engine.conf | cmp -s "$drop" -; } ||
                { [ "$service" = engine ] && sed '/^StateDirectory=/d;/^Environment=MTS_EGRESS_PROJECTION=/d' examples/systemd/isolated-engine.conf | cmp -s "$drop" -; } ||
                { [ "$service" = engine ] && sed '/^RuntimeDirectoryPreserve=restart$/d;/^StateDirectory=/d;/^Environment=MTS_EGRESS_PROJECTION=/d' examples/systemd/isolated-engine.conf | cmp -s "$drop" -; } ||
                { [ "$service" = engine ] && cmp -s "$drop" examples/systemd/mojatinysec-egress-queue.conf; } ||
                { [ "$service" = egress ] && [ "$(cat "$drop")" = "$(printf '[Service]\nGroup=mojatinysec-engine\nStateDirectoryMode=0770')" ]; }; then
                rm "$drop"
            else
                echo "Review custom override $drop before restarting." >&2
            fi
        done
        install -D -m 0644 examples/systemd/mojatinysec-egress-queue.conf "$main"
    fi
    install -m 0644 mojatinysec_egress/observer.service "$units/mojatinysec-egress.service"
fi
echo "Egress files installed for $profile. JSON and running services unchanged."
