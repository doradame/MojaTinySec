#!/bin/sh
# Exercise the actual daemon and kernel from isolated network/mount namespaces.
set -eu
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if [ "${1:-}" != --isolated ]; then
    if [ "$(id -u)" -ne 0 ]; then
        echo 'Run with sudo on a development VPS.' >&2
        exit 1
    fi
    exec unshare --net --mount --propagation private -- "$root/tests/firewall-smoke.sh" --isolated
fi

# Refuse nested setup if invoked directly in the initial network or mount namespace.
if [ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net)" ] ||
   [ "$(readlink /proc/self/ns/mnt)" = "$(readlink /proc/1/ns/mnt)" ]; then
    echo 'Both private namespaces are required.' >&2
    exit 1
fi

mount -t tmpfs -o mode=0755 tmpfs /run
scratch=$(mktemp -d)
server4=
server6=
backend=
daemon=

cleanup() {
    result=$?
    trap - EXIT
    for pid in "$server4" "$server6" "$backend" "$daemon"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if [ "$result" -ne 0 ] && [ -f "$scratch/audit" ]; then
        cat "$scratch/audit" >&2
    fi
    ip netns del client 2>/dev/null || true
    ip netns del backend 2>/dev/null || true
    rm -rf -- "$scratch"
    exit "$result"
}
trap cleanup EXIT

ip netns add client
ip link add edge type veth peer name peer netns client
ip addr add 192.0.2.1/24 dev edge
ip -6 addr add 2001:db8::1/64 dev edge nodad
ip addr add 11.123.9.1/24 dev edge
ip -6 addr add 2600:1234:5::1/64 dev edge nodad
ip link set edge up
ip -n client addr add 192.0.2.2/24 dev peer
ip -n client addr add 192.0.2.3/24 dev peer
ip -n client addr add 192.0.2.4/24 dev peer
ip -n client addr add 192.0.2.5/24 dev peer
ip -n client addr add 192.0.2.6/24 dev peer
ip -n client -6 addr add 2001:db8::2/64 dev peer nodad
ip -n client -6 addr add 2001:db8::5/64 dev peer nodad
ip -n client -6 addr add 2001:db8::7/64 dev peer nodad
ip -n client addr add 11.123.9.2/24 dev peer
ip -n client addr add 11.123.9.3/24 dev peer
ip -n client -6 addr add 2600:1234:5::2/64 dev peer nodad
ip -n client link set peer up

# Use a different backend namespace and port so packets traverse FORWARD,
# as they do for a Docker bridge published port.
ip netns add backend
ip link add inside type veth peer name workload netns backend
ip link add br-smoke type bridge
ip link set inside master br-smoke
ip addr add 198.51.100.1/24 dev br-smoke
ip -6 addr add 2001:db8:1::1/64 dev br-smoke nodad
ip link set br-smoke up
ip link set inside up
ip -n backend addr add 198.51.100.2/24 dev workload
ip -n backend -6 addr add 2001:db8:1::2/64 dev workload nodad
ip -n backend link set workload up
ip -n backend route add 192.0.2.0/24 via 198.51.100.1
ip -n backend -6 route add 2001:db8::/64 via 2001:db8:1::1
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv6.conf.all.forwarding=1

nft -f - <<'RULES'
add table inet mojatinysec_test_nat
add chain inet mojatinysec_test_nat pre { type nat hook prerouting priority dstnat; policy accept; }
add rule inet mojatinysec_test_nat pre iifname "edge" ip daddr 192.0.2.1 tcp dport 18081 dnat ip to 198.51.100.2:28081
add rule inet mojatinysec_test_nat pre iifname "edge" ip6 daddr 2001:db8::1 tcp dport 18081 dnat ip6 to [2001:db8:1::2]:28081
RULES

printf 'ok\n' > "$scratch/probe"
python3 -m http.server 18080 --bind 192.0.2.1 --directory "$scratch" > "$scratch/http4" 2>&1 &
server4=$!
python3 -m http.server 18082 --bind 2001:db8::1 --directory "$scratch" > "$scratch/http6" 2>&1 &
server6=$!
ip netns exec backend python3 -m http.server 28081 --bind :: --directory "$scratch" > "$scratch/http-backend" 2>&1 &
backend=$!

touch "$scratch/access.jsonl"
python3 - "$scratch/geo.zip" <<'PY'
from sys import argv
from zipfile import ZipFile

with ZipFile(argv[1], "w") as archive:
    archive.writestr("Test-Locations-en.csv", "geoname_id,country_iso_code\n1,IT\n2,FR\n")
    archive.writestr(
        "Test-Blocks-IPv4.csv", "network,geoname_id\n192.0.2.2/31,1\n192.0.2.5/32,2\n"
    )
    archive.writestr(
        "Test-Blocks-IPv6.csv", "network,geoname_id\n2001:db8::2/128,1\n2001:db8::5/128,2\n"
    )
PY
expires=$(($(date +%s) + 60))
cat > "$scratch/reputation.csv" <<CONFIG
ip,score,expires_at
192.0.2.3,99,$expires
192.0.2.4,99,$expires
CONFIG
printf 'ip,score,expires_at\n192.0.2.6,95,%s\n' "$expires" > "$scratch/reportedip.csv"
python3 - "$scratch/drop.json" <<'PY'
import json
from pathlib import Path
import sys
import time

metadata = {"type": "metadata", "records": 1, "timestamp": int(time.time()),
            "copyright": "Synthetic test", "terms": "https://example.org/terms/"}
Path(sys.argv[1]).write_text(json.dumps({"ipv4": [{"cidr": "11.123.9.0/24"}, metadata],
                                       "ipv6": [{"cidr": "2600:1234:5::/48"}, metadata]}))
PY
cat > "$scratch/config.json" <<CONFIG
{
  "mode": "enforce",
  "scope": {"interfaces": ["edge"], "tcp": [18080, 18081, 18082]},
  "sources": [{"name": "test", "path": "$scratch/access.jsonl", "format": "json"}],
  "allow": ["192.0.2.4/32", "11.123.9.3/32"],
  "geo": {"mode": "deny", "countries": ["FR"], "database": "$scratch/geo.zip"},
  "reputation": {"file": "$scratch/reputation.csv", "reportedip_file": "$scratch/reportedip.csv", "spamhaus_drop_file": "$scratch/drop.json"},
  "rules": [{"name": "probe", "paths": ["/probe"], "ban_seconds": 12}]
}
CONFIG

wait_event() {
    attempts=0
    until grep -Eq "$1" "$scratch/audit"; do
        kill -0 "$daemon"
        attempts=$((attempts + 1))
        if [ "$attempts" -ge 150 ]; then
            echo "Timed out waiting for $1" >&2
            return 1
        fi
        sleep 0.1
    done
}

request() {
    ip netns exec client curl --noproxy '*' -fsS --max-time 0.4 "$@"
}

must_block() {
    result=0
    request "$@" >/dev/null 2>&1 || result=$?
    if [ "$result" -ne 28 ]; then
        echo "Expected a dropped connection (curl 28), got $result: $*" >&2
        return 1
    fi
}

request --retry 5 --retry-connrefused --retry-delay 1 http://192.0.2.1:18080/probe
request --retry 5 --retry-connrefused --retry-delay 1 'http://[2001:db8::1]:18082/probe'
request --retry 5 --retry-connrefused --retry-delay 1 http://192.0.2.1:18081/probe
request --retry 5 --retry-connrefused --retry-delay 1 'http://[2001:db8::1]:18081/probe'
for address in 192.0.2.2 192.0.2.3 192.0.2.4 192.0.2.5 192.0.2.6; do
    request --interface "$address" http://192.0.2.1:18081/probe
done
request --interface 2001:db8::5 'http://[2001:db8::1]:18082/probe'

python3 mojatinysec.py -c "$scratch/config.json" doctor
python3 mojatinysec.py -c "$scratch/config.json" run > "$scratch/audit" &
daemon=$!
wait_event '"event": "started"'
python3 - "$scratch/config.json" <<'PY'
import sys

import mojatinysec as sec

config = sec.Config(sys.argv[1])
data = sec.Data(config)
for family, wanted in ((4, "rep4"), (6, "drop6")):
    entries = dict(data.feed_entries(config, family))[wanted]
    check = sec.NftSetCheck(wanted, entries, ())
    try:
        check.thread.join(10)
        assert check.outcome == ("matches", None, ()), (wanted, check.outcome)
    finally:
        check.close()
print("PASS: live IPv4 host and IPv6 prefix set deadlines match")
PY
sleep 0.4
request --interface 192.0.2.2 http://192.0.2.1:18080/probe
request --interface 192.0.2.2 http://192.0.2.1:18081/probe
request --interface 2001:db8::2 'http://[2001:db8::1]:18082/probe'
request --interface 2001:db8::7 'http://[2001:db8::1]:18082/probe'
must_block --interface 192.0.2.3 http://192.0.2.1:18081/probe
request --interface 192.0.2.4 http://192.0.2.1:18081/probe
must_block --interface 192.0.2.5 http://192.0.2.1:18081/probe
must_block --interface 2001:db8::5 'http://[2001:db8::1]:18082/probe'
must_block --interface 192.0.2.6 http://192.0.2.1:18081/probe
must_block --interface 11.123.9.2 http://192.0.2.1:18080/probe
must_block --interface 2600:1234:5::2 'http://[2001:db8::1]:18082/probe'
request --interface 11.123.9.3 http://192.0.2.1:18080/probe

for ip in 192.0.2.2 2001:db8::2; do
    printf '{"ts":%s,"ip":"%s","peer_ip":"%s","path":"/probe","status":200}\n' "$(date +%s)" "$ip" "$ip"
done >> "$scratch/access.jsonl"

wait_event '"event": "ban"'
wait_event '"ip": "2001:db8::2"'
must_block --interface 192.0.2.2 http://192.0.2.1:18080/probe
must_block --interface 192.0.2.2 http://192.0.2.1:18081/probe
must_block --interface 2001:db8::2 'http://[2001:db8::1]:18082/probe'
must_block --interface 2001:db8::7 'http://[2001:db8::1]:18082/probe'
nft delete table inet mojatinysec
# The asynchronous set verifier can restore the policy before the next rule check.
wait_event '"event": "firewall_restored"|"event": "firewall_set_reloaded".*"reason": "missing"'
must_block --interface 192.0.2.2 http://192.0.2.1:18081/probe
must_block --interface 2001:db8::7 'http://[2001:db8::1]:18082/probe'
request --interface 192.0.2.4 http://192.0.2.1:18081/probe
python3 mojatinysec.py unban 192.0.2.2
request --interface 192.0.2.2 http://192.0.2.1:18081/probe
sleep 12
request --interface 2001:db8::2 'http://[2001:db8::1]:18082/probe'
python3 mojatinysec.py status --json | python3 -c '
import json
import sys
report = json.load(sys.stdin)
assert report["rule_verification"] == "expressions", report
assert report["set_verifier"] == "running", report
assert any(check["state"] == "matches" for check in report["set_checks"].values()), report
print("PASS: background verification matched a live nftables set")
'

kill "$daemon"
wait "$daemon"
daemon=
python3 mojatinysec.py status --json | python3 -c '
import json
import sys
report = json.load(sys.stdin)
assert report["state"] == "degraded" and report["set_verifier"] == "unavailable", report
assert report["rules_loaded"] and report["rule_verification"] == "expressions", report
print("PASS: stopped verifier reported separately from retained firewall rules")
'
sed 's/"mode": "deny", "countries": \["FR"\]/"mode": "allow", "countries": ["IT"]/' \
    "$scratch/config.json" > "$scratch/allow.json"
python3 mojatinysec.py -c "$scratch/allow.json" doctor
python3 mojatinysec.py -c "$scratch/allow.json" run > "$scratch/audit" &
daemon=$!
wait_event '"event": "started"'
request --interface 192.0.2.2 http://192.0.2.1:18081/probe
request --interface 2001:db8::2 'http://[2001:db8::1]:18082/probe'
request --interface 192.0.2.4 http://192.0.2.1:18081/probe
must_block --interface 192.0.2.5 http://192.0.2.1:18081/probe
must_block --interface 192.0.2.6 http://192.0.2.1:18081/probe
must_block --interface 2001:db8::5 'http://[2001:db8::1]:18082/probe'
echo 'PASS: IPv4, IPv6, pre-DNAT, countries, reputation, allow override, temporary ban, unban and expiry'

kill "$daemon"
wait "$daemon"
daemon=
cat > "$scratch/lock.json" <<'CONFIG'
{"mode":"enforce","scope":{"interfaces":["edge"],"tcp":[18081],"destinations":["192.0.2.1","2001:db8::1"]},"publish_lock":{"enabled":true}}
CONFIG
python3 mojatinysec.py -c "$scratch/lock.json" doctor
python3 mojatinysec.py -c "$scratch/lock.json" run > "$scratch/audit" &
daemon=$!
wait_event '"event": "started"'

nft -f - <<'RULES'
add rule inet mojatinysec_test_nat pre iifname "edge" ip daddr 192.0.2.1 tcp dport 18083 dnat ip to 198.51.100.2:28081
add rule inet mojatinysec_test_nat pre iifname "edge" ip6 daddr 2001:db8::1 tcp dport 18083 dnat ip6 to [2001:db8:1::2]:28081
RULES
must_block http://192.0.2.1:18083/probe
must_block 'http://[2001:db8::1]:18083/probe'
request http://192.0.2.1:18081/probe
request 'http://[2001:db8::1]:18081/probe'
request http://192.0.2.1:18080/probe
request 'http://[2001:db8::1]:18082/probe'
nft list chain inet mojatinysec publish_lock | grep -Eq 'counter packets [1-9][0-9]*'
nft flush chain inet mojatinysec publish_lock
wait_event 'publish_lock rules differ'
must_block http://192.0.2.1:18083/probe
request http://192.0.2.1:18081/probe

rule_ref=$(nft -j list chain inet mojatinysec publish_lock | python3 -c '
import json
import sys
rule = next(item["rule"] for item in json.load(sys.stdin)["nftables"] if "rule" in item)
print(rule["handle"], rule["comment"])
')
handle=${rule_ref%% *}
comment=${rule_ref#* }
nft -f - <<RULES
replace rule inet mojatinysec publish_lock handle $handle counter comment "$comment"
RULES
wait_event 'rule expressions differ'
must_block http://192.0.2.1:18083/probe
request http://192.0.2.1:18081/probe

kill "$daemon"
wait "$daemon"
daemon=
sed 's/"enabled":true/"enabled":false/' "$scratch/lock.json" > "$scratch/unlocked.json"
python3 mojatinysec.py -c "$scratch/unlocked.json" ruleset | nft -f -
request http://192.0.2.1:18083/probe
request 'http://[2001:db8::1]:18083/probe'
echo 'PASS: Publish Lock blocks late IPv4 and IPv6 DNAT while approved and native ports keep working'

cat > "$scratch/ports.json" <<CONFIG
{
  "mode": "enforce",
  "scope": {"interfaces": ["edge"], "tcp": [18081]},
  "sources": [{"name": "test", "path": "$scratch/access.jsonl", "format": "json"}],
  "rules": [{"name": "probe", "paths": ["/port-policy-test"], "ban_seconds": 60}],
  "port_policies": [{
    "name": "mail",
    "tcp": [18080, 18082],
    "allow": ["192.0.2.4/32"],
    "geo": {"mode": "allow", "countries": ["IT"], "database": "$scratch/geo.zip"}
  }]
}
CONFIG
python3 mojatinysec.py -c "$scratch/ports.json" doctor
python3 mojatinysec.py -c "$scratch/ports.json" run > "$scratch/audit" &
daemon=$!
wait_event '"event": "started"'
request --interface 192.0.2.2 http://192.0.2.1:18080/probe
request --interface 192.0.2.4 http://192.0.2.1:18080/probe
request --interface 2001:db8::2 'http://[2001:db8::1]:18082/probe'
must_block --interface 192.0.2.5 http://192.0.2.1:18080/probe
must_block --interface 2001:db8::5 'http://[2001:db8::1]:18082/probe'
request --interface 192.0.2.5 http://192.0.2.1:18081/probe
request --interface 192.0.2.5 http://192.0.2.1:18083/probe
python3 mojatinysec.py -c "$scratch/ports.json" explain 192.0.2.5 --port 18080 | python3 -c '
import json
import sys
report = json.load(sys.stdin)
assert report["decision"] == "geo_allow" and report["port_policy"] == "mail", report
'
python3 mojatinysec.py status --json | python3 -c '
import json
import sys
report = json.load(sys.stdin)
assert any(counter.get("port_policy") == "mail" and counter["action"] == "drop" and counter["packets"]
           for counter in report["counters"]), report
'
printf '{"ts":%s,"ip":"192.0.2.2","peer_ip":"192.0.2.2","path":"/port-policy-test","status":200}\n' +    "$(date +%s)" >> "$scratch/access.jsonl"
wait_event '"event": "ban"'
must_block --interface 192.0.2.2 http://192.0.2.1:18081/probe
request --interface 192.0.2.2 http://192.0.2.1:18080/probe

kill "$daemon"
wait "$daemon"
daemon=
python3 mojatinysec.py -c "$scratch/unlocked.json" run > "$scratch/audit" &
daemon=$!
wait_event '"event": "started"'
request --interface 192.0.2.5 http://192.0.2.1:18080/probe
if nft list set inet mojatinysec geo_p1_4 >/dev/null 2>&1; then
    echo 'The removed port policy still has a kernel set' >&2
    exit 1
fi
echo 'PASS: per-port country decisions, exemptions, web ban isolation, counters and cleanup'
