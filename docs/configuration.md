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
| `port_policies` | `[]` | Give selected TCP or UDP ports their own country policy and trusted IP exemptions. |
| `reputation` | Omitted | Use ReportedIP, Spamhaus DROP, CrowdSec, and an optional local IP CSV. |
| `refresh_limits` | Omitted | Optional change budgets for managed feed updates and live reloads. |
| `rules` | `[]` | Match access-log events and issue temporary bans. |
| `graylog` | Omitted | Forward audit events to Graylog via GELF UDP or TLS. |
| `fleet.signed_idle_seconds` | `5` | Allow a quiet signed sync to wait 5, 10 or 15 seconds. Higher values delay remote updates. See the [pilot tradeoffs](rule-inventory.md). |
| `fleet.report_rules` | `false` | Send effective rule definitions, including local-only rules, through the [signed inventory pilot](rule-inventory.md). |
| `fleet.report_services` | `false` | Share a separately collected [VPS service inventory and TLS results](fleet.md#vps-services-and-tls) with the coordinator. |
| `fleet.watchdog_snapshot` | Omitted | Publish a bounded local exposure summary after Fleet capability negotiation. |
| `watchdog_response` | Omitted | Approve exact optional ingress responses and protect local management ports. See the [Watchdog configuration](watchdog.md#preview-a-response-policy). |

## Traffic scope

| Field | Meaning |
| --- | --- |
| `interfaces` | Interface names as reported by `ip -br link`. Match the interface receiving the connection. |
| `tcp`, `udp` | Arrays of port numbers from 1 to 65535. For Docker, use the published host port. Add UDP 443 only if you want the policy to cover HTTP/3. |
| `destinations` | Optional local destination IP addresses. When omitted, all local destinations on the selected interfaces and ports are in scope. When supplied, include each IPv4 or IPv6 destination you want covered. |

Enforcement requires at least one interface and one TCP or UDP port. Publish Lock accepts an empty approval list to deny all forwarded TCP and UDP publications in scope. The default inbound policy applies to the ports in `scope` that have no dedicated policy. A ban triggered by one site affects that IP across the default policy's listeners, including other virtual hosts on the same address and port. TLS server names and HTTP hosts are available in logs for diagnosis. The firewall scope uses network addresses and ports.

### Independent country policies by port

Set `port_policies` to an array of up to eight named policies. Each entry has a unique `name`, a nonempty `tcp` or `udp` port list, a `geo` object in `allow` or `deny` mode, and an optional `allow` list of trusted CIDRs. Dedicated policies use the ingress interfaces and destination addresses in `scope`. Each protocol and port can belong to one dedicated policy. A dedicated policy can name a port even if it is absent from `scope.tcp` or `scope.udp`.

The dedicated policy applies its own country decision and exemptions. The top-level geographic policy, reputation feeds, temporary log bans, Fleet quarantines, and top-level `allow` apply to the default policy's ports. Docker Publish Lock uses the explicit `scope.tcp` and `scope.udp` approval lists. Include a dedicated port in those lists as well if it should be approved for a matching Docker bridge publication.

Add this field to a config whose default policy covers web traffic. This applies the Italy allowlist to IMAPS. Include TCP 143 only if clients use it.

```json
{
  "port_policies": [
    {
      "name": "imaps",
      "tcp": [993],
      "geo": {
        "mode": "allow",
        "countries": ["IT"],
        "format": "dbip",
        "database": "/etc/mojatinysec/dbip-country-lite.csv.gz"
      }
    }
  ]
}
```

An IMAPS-only host can keep the port lists in `scope` empty and supply the actual ingress interfaces there. For Internet mail delivery on Plesk, leave TCP 25 out of this policy. Mail submission on TCP 465 and 587 and webmail over HTTPS are separate services. Include any trusted VPN egress addresses in the dedicated `allow` list. [Plesk service ports](https://support.plesk.com/hc/en-us/articles/12377821243159-Which-ports-should-be-opened-in-the-firewall-on-a-Plesk-server)

Use the [timed trial](operations.md#compare-trial-confirm) to test from allowed and excluded IPv4 and IPv6 clients. Check the per-policy counters with `status --json` and use `explain IP --port 993` for the live source-IP decision. Use `--protocol udp` for a UDP port. The policy is evaluated on packets and needs no IMAP access-log source.

## Publish Lock

Set `publish_lock.enabled` to `true` to use `scope.tcp` and `scope.udp` as approved host ports for incoming forwarded DNAT. Choose the external ingress interfaces in `scope.interfaces`. Optional `scope.destinations` restricts matching to the original host IPs. An empty protocol list approves zero ports for that protocol.

`publish_lock.bridges` defaults to `["docker0", "br-*"]`. Add custom Docker bridge interface names here. Each entry is an exact name or a name prefix ending in `*`. The policy applies to DNAT forwarded to interfaces that match those selectors. Use selectors that distinguish Docker bridges from unrelated forwarding paths.

Approval follows the host protocol and port. Replacing a container on an approved port keeps that port approved. Source-IP exemptions are independent. An IP in `allow` still cannot reach an unapproved publication, and approved publications remain subject to source-IP policies and the rest of the host firewall.

## Sources and event rules

Each source supplies a unique `name`, an absolute file `path`, and a `format` of `apache`, `caddy`, or `json`. File paths must also be unique. Set `ingress` to `direct` (the default) when the client's IP is visible on the incoming connection. Use `proxied` for reporting on visitors behind a trusted upstream proxy. Set `allow_private_clients` to `true` on a direct source only when its private or shared-address clients are known to be real connection sources. Its default is `false`. Follow the [logging guide](logging.md) before enabling enforcement.

| Optional source field | Default | Purpose |
| --- | --- | --- |
| `silent_seconds` | `21600` (6 hours) | Warn after this many seconds without a complete line at runtime, and when the active file is older in `doctor`. Range `0` to `2592000`. Use `0` to disable these timed warnings. Checks for empty files and stalled rotation still run. |
| `writer_uid` | Omitted | Numeric writer UID as seen on the host. Used for the parent-directory mode-bit advisory in `doctor`. Without it, the advisory checks the execute bit for others. |
| `writer_gid` | Omitted | Numeric writer GID as seen on the host. Requires `writer_uid`. The advisory uses owner bits, then the supplied group, then others, according to the directory ownership. Check supplementary groups, ACLs and container mounts separately. |
| `rotation_fallback` | `false` | Permit opening the trusted sibling with the `.1` suffix after losing the previous file descriptor. The reader starts at EOF and reads new appends. A fallback file must have the same trust as the active log and its path cannot also be a configured source. |

Use the new fields after upgrading the host components that read the configuration. Existing source definitions work with the defaults.

| Rule field | Behavior |
| --- | --- |
| `name` | Unique rule name used in decisions and audit events. |
| `sources` | Source names eligible for this rule. An empty or omitted list applies to every source. |
| `paths`, `prefixes` | Match an exact HTTP path or literal prefix. Values start with `/`. Either list can match when you specify both. |
| `methods` | HTTP methods to match, such as `POST`. |
| `statuses` | HTTP status codes to match, such as `401` or `403`. |
| `event` | Exact application event name, such as `login_failed`. |
| `hits` | Matches needed to trigger the rule. Default 1, range 1–100. |
| `log_first` | Optional boolean for rules with at least two hits. Aggregate the first match in each tracking window by source and rule into local `rule_first_match` audit counts. No address or path is included. This signal never votes or bans. Default `false`. |
| `distinct_paths` | Count different normalized paths toward `hits`. Default `false`. When `true`, configure exact `paths`, omit `prefixes`, and set `hits` between 2 and the number of unique paths. |
| `window_seconds` | Rolling window when a rule requires multiple hits. Default 60, range 1–3600. |
| `ban_seconds` | Lifetime of a temporary ban. Default 900, range 1–604800. |

A rule needs at least one path, prefix, status, or event selector. Different selector types are combined with AND. Rules are evaluated in configuration order. The first rule to trigger wins for that event. Counts are maintained per rule, source, and IPv4 address or IPv6 `/64`. Out-of-order events count while they are still inside the current window. An IPv6 trigger bans the entire prefix. This prevents address rotation inside a single subnet from resetting the count, and it can affect other clients that share the subnet. Trusted CIDR exemptions still apply first.

Path matching drops the query string, decodes percent escapes once, collapses repeated slashes, and resolves dot segments. An explicit trailing slash is preserved so that a prefix such as `/admin/` stays distinct from `/admin`.

The [optional web probe rules](../examples/fleet-probe-rules.json) combine distinct paths with specific methods, response codes, and time windows. See the [Fleet Guard rule rollout](fleet.md#select-and-review-probe-rules) for selecting suitable sources and reviewing matches before deployment.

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

For DB-IP on a systemd host, the optional updater and its units check daily for the current month's Country Lite CSV and skip the download if that release is already installed. Downloads and redirects require HTTPS. The updater caps the compressed download at 128 MiB, including when the server omits its length. The reader separately caps decompressed data. [Update script](../examples/update-dbip-country) · [systemd units](../examples/systemd/)

1. Install `curl`, the updater as `/usr/local/sbin/mojatinysec-update-dbip` with mode `0755`,
   and the matching service and timer under `/etc/systemd/system/`.
2. In `/etc/mojatinysec/config.json`, select format `dbip`, choose the mode and countries,
   and set the GeoIP database for the default policy or a dedicated port policy to
   `/etc/mojatinysec/dbip-country-lite.csv.gz`. Keep the current service running
   while preparing the feed.
3. Run `sudo systemctl daemon-reload` and
   `sudo systemctl start mojatinysec-dbip-update.service`. The updater validates the
   GeoIP download independently of any other feeds before publishing it.
4. Run `sudo mojatinysec doctor`, then start or restart MojaTinySec. Enable
   `mojatinysec-dbip-update.timer` with `sudo systemctl enable --now`.

Upgrade the updater script along with the CLI. The updater validates all DB-IP policies that use its managed database before publishing it. For a manually staged feed, run `mojatinysec check-feed geo /path/to/candidate.csv.gz --port-policy imaps --report` for the dedicated policy.

The bundled DB-IP unit retains `CAP_CHOWN` to preserve an archive's configured group. It keeps `config.json` read-only and allows publication in `/etc/mojatinysec`. Keep the stock configuration and archive readable by the updater through their normal file ownership and mode. For an existing custom unit, check its effective paths and permissions before adopting the bundled sandbox. [DB-IP service](../examples/systemd/mojatinysec-dbip-update.service)

### Reputation

Local GeoIP CSV readers cap each decompressed input at 128 MiB and limit the number of selected ranges. Local reputation snapshots have a 32 MiB file limit, in addition to entry and expiry checks. Regular files are required for these inputs.

A configured feed path may be a relative or absolute symlink to a regular file, including an archive in a different directory. The symlink must be owned by root, the MojaTinySec reader, or the owner of the directory containing the link. Point the link directly at the archive and keep both directories under the control of trusted operators or publishers. Verify feed permissions with the firewall service and policy engine when using process isolation.

`doctor` emits `feed_permissions_review` when the selected feed or one of its parent directories has a different owner from root or the reader, or grants group or other write access. Review the reported UID, GID, mode and path against the publishing account and its groups. This is a diagnostic for existing deployments, including intentional custom publishers. Inspect named ACLs as well. A trusted publisher needs control of the file and of the directories where the feed or archive link is replaced.

Set `refresh_limits.reputation_changes` to an address change budget for each active CSV feed. Set `refresh_limits.cidr_coverage_percent` to limit the address-space change in each address family for GeoIP and Spamhaus DROP. The coverage comparison measures the address space added or removed as a percentage of the previous coverage. For example, two adjacent IPv4 prefixes that cover exactly the same range as one larger prefix have zero coverage change. An empty or expired previous feed establishes a new baseline.

The bundled ReportedIP, CrowdSec, Spamhaus DROP, DB-IP and AbuseIPDB updaters check the relevant limits before replacing the active file. A rejected update leaves the previous file and its original expiries available across a service restart. Rejections include the counts and limit that blocked the change. Audit output records upstream timestamps or SHA-256 values where available. To validate a manually supplied replacement without publishing it, run `sudo mojatinysec check-feed geo /path/to/candidate.csv.gz` for geographic data or use `check-feed local-csv` for a generic reputation CSV.

Add `--report` to see the proposed change against the active file on disk.

```sh
sudo mojatinysec check-feed local-csv /path/to/candidate.csv --report
```

The JSON shows the previous and proposed counts, additions, removals, configured limit and candidate overlap with the local `allow` networks. CSV comparisons count active hosts. GeoIP and DROP comparisons count distinct addresses for IPv4 and IPv6 separately, and the limit applies to the sum of additions and removals as a percentage of previous coverage. The local allowlist takes precedence in enforcement. The report still exits with code 1 when the configured budget rejects the candidate. Keep a checksum of the exact candidate when reviewing a manual exception.

A rejected live reload keeps the last accepted in-memory policy. If a feed changes while the service is loading a policy, the load is rejected and the next refresh can read the completed publication. Startup validates the files and establishes its baseline from disk. For feed publishers outside the bundled updaters, use `check-feed` before an atomic replacement so the same limits apply across restarts. After reviewing an exceptional change, use the updater's `--approve-large-change` option or validate the specific candidate with that option before publishing it. Restart the service through the normal rollout workflow to use the approved file as the new live baseline. CrowdSec's download interval still applies.

`mojatinysec setup` accepts multiple feed names. Use `keep` to retain the current choices or `none` to remove reputation from the configuration. Each feed is optional. The fields below take absolute paths.

The ReportedIP, Spamhaus DROP and CrowdSec systemd updaters use the configured output directories and mount the installed policy and managed credentials read-only. For feeds stored under `/etc/mojatinysec`, enable the bundled filesystem sandbox for each configured stock unit. For example, for ReportedIP:

```sh
unit=mojatinysec-reputation-update@reportedip.service
sudo install -d "/etc/systemd/system/$unit.d"
sudo install -m 0644 /usr/local/share/mojatinysec/mojatinysec-feed-sandbox.conf \
  "/etc/systemd/system/$unit.d/80-mojatinysec-feed-sandbox.conf"
sudo systemctl daemon-reload
sudo systemctl cat "$unit"
```

Use the corresponding Spamhaus DROP instance or `mojatinysec-crowdsec-update.service` when configured. For an output elsewhere, write a local version of the drop-in with `ReadWritePaths` for the actual output directory, which holds the temporary files, locks and update stamps. `ProtectHome` and `PrivateTmp` change the service's view of home and temporary directories. Review those settings for feeds using such paths, then verify the next update in the unit journal and check the isolated engine's access if applicable. Remove the added drop-in and reload systemd to return to the previous sandbox. [systemd filesystem settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec#ProtectSystem=)

| Setup choice | Configuration field | Credentials |
| --- | --- | --- |
| `reportedip` | `reputation.reportedip_file` | None. Uses the public GitHub snapshot. |
| `spamhaus-drop` | `reputation.spamhaus_drop_file` | None. Uses the public IPv4 and IPv6 DROP snapshots. |
| `crowdsec` | `reputation.crowdsec_file` | Raw IP List integration ID, username, and password in a protected local file. |
| `abuseipdb` | `reputation.file` | API key in `/etc/mojatinysec/abuseipdb.key`. |
| `custom` | `reputation.file` | Depends on your upstream. MojaTinySec reads the local CSV. |

#### ReportedIP and Spamhaus DROP

To use both public feeds, select `reportedip spamhaus-drop` in setup or add these fields to your JSON.

```json
{
  "reputation": {
    "reportedip_file": "/etc/mojatinysec/reportedip-reputation.csv",
    "spamhaus_drop_file": "/etc/mojatinysec/spamhaus-drop.json"
  }
}
```

Seed the choices before starting the service or running policy checks. For a separate proposal, put `-c /etc/mojatinysec/proposed.json` before `update-reputation`. The installer supplies the timers. Enable the timers you want once the corresponding fields are in the installed configuration.

```sh
sudo mojatinysec update-reputation reportedip
sudo mojatinysec update-reputation spamhaus-drop
sudo mojatinysec doctor
sudo systemctl enable --now mojatinysec-reputation-update@reportedip.timer
sudo systemctl enable --now mojatinysec-reputation-update@spamhaus-drop.timer
```

Both timers run daily. The updaters require HTTPS for downloads and redirects. ReportedIP selects web attack categories with a score of at least 90 and a report within the last seven days. An entry also expires at most three days after the upstream snapshot date. The updater verifies the CSV against the upstream manifest and retains attribution in the generated file.

DROP matches the exact address coverage of the published IPv4 and IPv6 prefixes. Blocking uses explicit addresses and prefixes, independent of their cloud provider or autonomous system. Each address family's snapshot expires 48 hours after its upstream timestamp. Add specific trusted client IPs or CIDRs to `allow` when they need an exemption.

Both feeds apply within the configured ingress scope. Review `would_block` events in `observe` before enforcement. A failed update leaves the previous validated file in place. The daemon checks for replacements about every 30 seconds. For a fleet, distribute the ReportedIP CSV with its attribution and original expiries. When turning off a feed, remove its field and disable its timer after adopting the new configuration.

For a failed scheduled update, inspect the feed's service journal. Compare the upstream dates in its last `reputation_updated` event with the time of the failure. A repeated snapshot inside its validity window is accepted and retains its original expiry. The journal includes the error when a snapshot expires, an HTTPS download fails, a checksum differs during publication, or a change exceeds a local budget. Keep the daily schedule for DROP. [ReportedIP public snapshot](https://github.com/reportedip/reportedip-blacklist) · [Spamhaus DROP download guidance](https://check.spamhaus.org/faqs/do-not-route-or-peer-drop/)

```sh
sudo journalctl -u mojatinysec-reputation-update@reportedip.service \
  -u mojatinysec-reputation-update@spamhaus-drop.service --since '3 days ago'
```

#### CrowdSec

Create a **Raw IP List** integration in the CrowdSec Console, select the blocklists you want, and turn off IP aggregation. The import accepts individual public IPv4 and IPv6 addresses, including `/32` and `/128` entries. The Community firewall integration allows one download per 24 hours. Use a single scheduled downloader per integration and consult your plan before sharing the resulting data between hosts or using it for customer environments. [Raw IP List](https://docs.crowdsec.net/u/integrations/rawiplist/) · [Refresh intervals](https://docs.crowdsec.net/u/integrations/intro/#refresh-frequency) · [Plans](https://app.crowdsec.net/pricing?product=stack)

Select `crowdsec` in setup, or set `reputation.crowdsec_file` to `/etc/mojatinysec/crowdsec-reputation.csv`. From the integration URL, copy the identifier between `/integrations/` and `/content`. Enter it, the username, and the password in `/etc/mojatinysec/crowdsec.json` using a local editor. The file needs mode `0600` or stricter. The fields are `integration_id`, `username`, and `password`.

```sh
sudo sh -c 'umask 077; touch /etc/mojatinysec/crowdsec.json'
sudo chmod 0600 /etc/mojatinysec/crowdsec.json
sudoedit /etc/mojatinysec/crowdsec.json
sudo mojatinysec update-reputation crowdsec
sudo mojatinysec doctor
sudo systemctl enable --now mojatinysec-crowdsec-update.timer
```

For a trial configuration, put `-c /etc/mojatinysec/proposed.json` before `update-reputation`. For a local test, pass an absolute `--credentials-file` path. The updater sends Basic Auth over HTTPS to the CrowdSec endpoint and stores the resulting snapshot locally. Keep credentials and downloaded data outside the repository.

The timer checks hourly and the updater records the last attempt in the feed directory, so updates for the same integration in that directory run at least 24 hours apart, including after a restart. A failed request or invalid response preserves the previous snapshot and its original expiry. Entries expire 48 hours after the successful download window starts. The `crowdsec` reason appears in observation, preview, and `explain` output. `status` reports CrowdSec counters separately.

#### Local CSV and AbuseIPDB

Set `reputation.file` to an absolute path and optionally set `min_score` from 0 to 100. The default threshold is 95. The CSV header is `ip,score,expires_at`. Use one IP address per row, an integer score from 0 to 100, and an expiry as Unix epoch seconds. Leading `#` lines may carry attribution. Expired rows and rows below the threshold are ignored. Accepted entries may expire up to 30 days ahead. For duplicate IPs that pass the threshold, the latest expiry wins.

MojaTinySec consumes the file you supply. Run your provider's downloader or conversion job separately and publish a completed CSV by atomic rename. The service checks configured data files about every 30 seconds and keeps its last loaded data when a refresh fails. On startup, a configured data file must load successfully.

The installer supplies the optional [AbuseIPDB updater](../examples/update-abuseipdb) and its systemd units. Set `reputation.file` to `/etc/mojatinysec/abuseipdb-reputation.csv`. Create the key file with restrictive permissions and paste the key in the local editor.

```sh
sudo sh -c 'umask 077; touch /etc/mojatinysec/abuseipdb.key'
sudo chmod 0600 /etc/mojatinysec/abuseipdb.key
sudoedit /etc/mojatinysec/abuseipdb.key
sudo systemctl start mojatinysec-abuseipdb-update.service
sudo systemctl enable --now mojatinysec-abuseipdb-update.timer
```

The service reads the key through systemd credentials. To seed a separate proposal, run `sudo mojatinysec-update-abuseipdb -c /etc/mojatinysec/proposed.json` after setting the file path in the proposal. Entries expire 48 hours after the provider generated the list. [AbuseIPDB API](https://docs.abuseipdb.com/)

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
