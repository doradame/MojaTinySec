# Configuration reference

The installed service reads `/etc/mojatinysec/config.json`. Start with the [example configuration](../examples/config.json). JSON keys are case-sensitive, and unknown keys are rejected. For most read-only commands, put `-c /path/to/config.json` before the subcommand to use a different file.

```sh
mojatinysec -c ./examples/config.json check
```

## Top-level settings

| Key | Default | Purpose |
| --- | --- | --- |
| `mode` | `"observe"` | Choose `observe` for audit-only behavior or `enforce` to install firewall rules. |
| `scope` | Empty | Select ingress interfaces, protocols, ports, and optionally destination IPs. |
| `publish_lock` | Disabled | Deny unapproved TCP and UDP ports forwarded through DNAT to selected Docker bridges. |
| `sources` | `[]` | Define access logs to follow. |
| `allow` | `[]` | Exempt trusted IPv4 and IPv6 CIDRs from MojaTinySec blocks. |
| `geo` | Off | Allow or deny selected countries using a local database. |
| `reputation` | Omitted | Load scored, expiring IP entries from a local CSV. |
| `rules` | `[]` | Match access-log events and issue temporary bans. |
| `graylog` | Omitted | Forward audit events to a GELF UDP input. |

## Traffic scope

| Field | Meaning |
| --- | --- |
| `interfaces` | Interface names as reported by `ip -br link`. Match the interface receiving the connection. |
| `tcp`, `udp` | Arrays of port numbers from 1 to 65535. For Docker, use the published host port. Add UDP 443 only if you want the policy to cover HTTP/3. |
| `destinations` | Optional local destination IP addresses. When omitted, all local destinations on the selected interfaces and ports are in scope. When supplied, include each IPv4 or IPv6 destination you want covered. |

Enforcement requires at least one interface and one TCP or UDP port. Publish Lock is the exception for ports: it accepts an empty approval list to deny all forwarded TCP and UDP publications in scope. The scope is shared by all policy types and log sources. A ban triggered by one site affects that IP across all in-scope listeners, including other virtual hosts on the same address and port. TLS server names and HTTP hosts are available in logs for diagnosis. The firewall scope uses network addresses and ports.

## Publish Lock

Set `publish_lock.enabled` to `true` to use `scope.tcp` and `scope.udp` as approved host ports for incoming forwarded DNAT. Choose the external ingress interfaces in `scope.interfaces`. Optional `scope.destinations` restricts matching to the original host IPs. An empty protocol list approves zero ports for that protocol.

`publish_lock.bridges` defaults to `["docker0", "br-*"]`. Add custom Docker bridge interface names here. Each entry is an exact name or a name prefix ending in `*`. The policy applies to DNAT forwarded to interfaces that match those selectors. Use selectors that distinguish Docker bridges from unrelated forwarding paths.

Approval follows the host protocol and port. Replacing a container on an approved port keeps that port approved. Source-IP exemptions are independent. An IP in `allow` still cannot reach an unapproved publication, and approved publications remain subject to source-IP policies and the rest of the host firewall.

## Sources and event rules

Each source supplies a unique `name`, an absolute file `path`, and a `format` of `apache`, `caddy`, or `json`. File paths must also be unique. Set `ingress` to `direct` (the default) when the client's IP is visible on the incoming connection. Use `proxied` for reporting on visitors behind a trusted upstream proxy. Set `allow_private_clients` to `true` on a direct source only when its private or shared-address clients are known to be real connection sources. Its default is `false`. Follow the [logging guide](logging.md) before enabling enforcement.

| Rule field | Behavior |
| --- | --- |
| `name` | Unique rule name used in decisions and audit events. |
| `sources` | Source names eligible for this rule. An empty or omitted list applies to every source. |
| `paths`, `prefixes` | Match an exact HTTP path or literal prefix. Values start with `/`. Either list can match when you specify both. |
| `methods` | HTTP methods to match, such as `POST`. |
| `statuses` | HTTP status codes to match, such as `401` or `403`. |
| `event` | Exact application event name, such as `login_failed`. |
| `hits` | Matches needed to trigger the rule. Default 1, range 1–100. |
| `window_seconds` | Rolling window when a rule requires multiple hits. Default 60, range 1–3600. |
| `ban_seconds` | Lifetime of a temporary ban. Default 900, range 1–604800. |

A rule needs at least one path, prefix, status, or event selector. Different selector types are combined with AND. Rules are evaluated in configuration order. The first rule to trigger wins for that event. Counts are maintained per rule, source, and IPv4 address or IPv6 `/64`. Out-of-order events count while they are still inside the current window. An IPv6 trigger bans the entire prefix. This prevents address rotation inside a single subnet from resetting the count, and it can affect other clients that share the subnet. Trusted CIDR exemptions still apply first.

Path matching drops the query string, decodes percent escapes once, collapses repeated slashes, and resolves dot segments. An explicit trailing slash is preserved so that a prefix such as `/admin/` stays distinct from `/admin`.

## Policy precedence

Inside the configured traffic scope, MojaTinySec applies trusted CIDR exemptions first, then country policy, reputation, and temporary bans. Other firewall rules and application authorization can still reject an exempt IP.

The `allow` list is an exemption from MojaTinySec checks. To restrict a listener to specific CIDRs, enforce a default-deny access policy at your firewall or upstream edge.

### Countries

`geo.mode` accepts `off`, `deny`, or `allow`. The `countries` list contains uppercase two-letter country codes, such as `["IT", "CH"]`. With `deny`, the listed countries are blocked. With `allow`, only the listed countries pass the country check, and unknown or unmapped IPs are blocked unless explicitly exempted.

Set `database` to an absolute path. The optional `format` field selects the reader.

| Format | Input |
| --- | --- |
| `geolite2` (default) | [GeoLite2 Country CSV ZIP](https://dev.maxmind.com/geoip/docs/databases/city-and-country/) with IPv4, IPv6, and English locations CSV files. If the location ID is empty, use the registered country ID when available. |
| `dbip` | [DB-IP Country Lite](https://db-ip.com/db/lite.php) in CSV or gzip-compressed CSV form. IP geolocation data by DB-IP, licensed under CC BY 4.0. |

Publish replacements by atomic rename at the configured path. Geographic data can lag address reassignment and reports the location associated with an IP. A country match alone cannot establish the caller's identity, nationality, or infrastructure provider.

See [third-party data terms and attribution](../THIRD_PARTY.md#ip-geolocation-and-reputation-data) before using or sharing a provider's data.

For DB-IP on a systemd host, the optional [update script](../examples/update-dbip-country)
and [systemd units](../examples/systemd/) check daily for the current month's Country
Lite CSV and skip the download if that release is already installed.

1. Install `curl`, the updater as `/usr/local/sbin/mojatinysec-update-dbip` with mode `0755`,
   and the matching service and timer under `/etc/systemd/system/`.
2. In `/etc/mojatinysec/config.json`, set `geo.format` to `dbip`, choose `geo.mode`
   and `geo.countries`, and set `geo.database` to
   `/etc/mojatinysec/dbip-country-lite.csv.gz`. Keep the current service running
   while preparing the feed.
3. Run `sudo systemctl daemon-reload` and
   `sudo systemctl start mojatinysec-dbip-update.service`. The updater validates the
   GeoIP download independently of any other feeds before publishing it.
4. Run `sudo mojatinysec doctor`, then start or restart MojaTinySec. Enable
   `mojatinysec-dbip-update.timer` with `sudo systemctl enable --now`.

### Reputation

Set `reputation.file` to an absolute path and optionally set `min_score` from 0 to 100. The default threshold is 95. The CSV header is `ip,score,expires_at`. Use one IP address per row, an integer score from 0 to 100, and an expiry as Unix epoch seconds. Expired rows and rows below the threshold are ignored. Accepted entries may expire up to 30 days ahead. For duplicate IPs that pass the threshold, the latest expiry wins.

MojaTinySec consumes the file you supply. Run your provider's downloader or conversion job separately and publish a completed CSV by atomic rename. The service checks configured data files about every 30 seconds and keeps its last loaded data when a refresh fails. On startup, a configured data file must load successfully.

The optional [AbuseIPDB updater](../examples/update-abuseipdb) uses the basic blacklist
endpoint. Install it as `/usr/local/sbin/mojatinysec-update-abuseipdb` and install the
matching [systemd units](../examples/systemd/) under `/etc/systemd/system/`. Store your
API key in `/etc/mojatinysec/abuseipdb.key` with root-only access. Run
`systemctl daemon-reload` and start `mojatinysec-abuseipdb-update.service` once before
setting `reputation.file` to `/etc/mojatinysec/abuseipdb-reputation.csv`. Enable
`mojatinysec-abuseipdb-update.timer` for daily updates. Entries expire 48 hours after
the provider generated the list. [AbuseIPDB API](https://docs.abuseipdb.com/)

The daily timer makes one blacklist API request per enabled host on a normal
day. A manual seed or retry adds a request. Ten hosts running the timer would
therefore make at least ten requests on a normal day, above the five daily
blacklist requests advertised for a Standard account. Keep the timer off on
hosts that receive a feed from another source. If AbuseIPDB authorizes your
deployment to copy the data between hosts, use one downloader and distribute
its validated CSV privately through your existing deployment tooling. Preserve
each row's original expiry. For deployments that need their own downloads,
choose a plan that covers both the request count and the intended use.
[API limits](https://docs.abuseipdb.com/#api-daily-rate-limits) · [Terms of use](https://www.abuseipdb.com/legal)

### Example optional settings

Merge these keys into your existing configuration. The addresses and hostname are documentation examples.

```json
{
  "allow": ["192.0.2.10/32", "2001:db8::1/128"],
  "geo": {
    "mode": "allow",
    "countries": ["IT", "CH"],
    "database": "/etc/mojatinysec/GeoLite2-Country-CSV.zip"
  },
  "reputation": {
    "file": "/etc/mojatinysec/reputation.csv",
    "min_score": 95
  },
  "graylog": {
    "host": "graylog.example",
    "port": 12201
  }
}
```

Replace the country list with the countries intended for your service before enforcing the example. Review the [operations guide](operations.md) for audit and rollout controls.
