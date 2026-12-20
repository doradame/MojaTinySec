# Outbound observation on Linux

See [process, DNS and TLS evidence](flow-names.md) for the optional name sensor, separate consent, mixed versions and rollback.


This is a development feature. Test on a disposable host before considering a pilot. The observer subscribes to connection tracking events. It has no enforcement logic, does not submit ban votes and does not run inference. All collection and transmission are opt-in. The collector, coordinator storage and review workflow have separate failure modes.

[Desktop dashboard](images/egress-desktop.png) · [Mobile dashboard](images/egress-mobile.png) · [Versioned contract](egress-contract.md) · [Lab results](pilot-validation.md)

Optional [IPinfo Lite](fleet-integrations.md) runs only at Fleet Guard. The current network badge can change independently of the country and ASN recorded with a flow. Opening a detail pauses [automatic refresh](fleet.md). Only an explicitly authorized **Check now** sends an individual public IP to IPinfo.

## Understand the evidence

| Capability | What the observer measures | What remains unknown |
| --- | --- | --- |
| TCP over IPv4 and IPv6 | New conntrack entries with original source among discovered local addresses and TCP state SYN_SENT | Application success, data transfer, duration, failed attempts that never produced a tracking event |
| UDP | Original tuple of a new tracked exchange, including unconnected UDP | Datagram count, reply direction after tracking expires, short-lived senders without matching evidence |
| Host namespaces | Local IPv4 and IPv6 from proc, including host networking | Other network stacks, untracked flows, addresses between discovery passes |
| Docker bridge | Original source before host NAT if a container namespace and local address were discovered | Other hosts, unsupported cgroup layouts, host-invisible namespace traffic |
| Ownership | Live socket and cgroup evidence, or optional [short flow attribution](#attribute-short-flows) | Ambiguous owners, unsupported or vanished workloads, unmatched closed sockets |
| Volume | Number of observed new tracked entries | Bytes, payloads, unique application requests |
| Destination | Actual peer address and port | Final destination behind a proxy or resolver, account, organization or person |

The outbound table excludes incoming web requests. The optional ingress counters below aggregate them separately. Midstream TCP observations cannot establish initiation. The collector counts ambiguous TCP states separately. Local-to-local communications can appear. An address match is a heuristic on routers and overlapping network namespaces. Treat a network with spoofed or overlapping sources as unsuitable for reliable attribution. No packet capture, DNS lookup or external geolocation lookup is required.

A systemd unit is identified by its service label on cgroup v2. Two Python applications in separate units therefore have separate profiles. Without executable attribution, processes sharing one service appear under the same label. An additional opaque instance identifier helps surface changes. Docker aliases require an explicit full container ID mapping supplied by the administrator. Replace that association after verifying a deployment change. An unknown container ID stays unattributed. The agent never reads a Docker socket, command line or process environment for this mapping.

## Identify programs and traffic directions

Upgrade Fleet Guard first, then the native core and optional probe files. Keep the existing deployment profile and short-flow option. All three switches default to off. Endpoint reporting requires country reporting. The observer reads them at startup. Merge them into the existing private `/etc/mojatinysec/egress.json`, preserving aliases and corporate ranges.

* `"process_names": true` sends the executable basename for an unambiguous live socket when proc and the workload label agree. Only restricted names up to 31 characters qualify. The observer reads no arguments or environment. If a socket closes before the live scan, a tuple repeats, ownership is ambiguous or either lookup is incomplete, expect a workload alone or an unknown owner. A short-flow hint alone cannot supply an executable. A basename can reveal deployment details and does not authenticate a binary. Use **Filters → Process** to match a name exactly. A process filter narrows the evidence view. Baseline rules still apply to the workload.
* `"incoming_countries": true` uses the optional system Python `maxminddb` reader with a locally maintained country database at `/etc/mojatinysec/egress-country.mmdb`. It reads `country.iso_code` or `country_code`. Use a root-owned regular file without group or public write permission. Restart the observer after replacing the file. By default only country counts for new public-source TCP and UDP flows to local addresses enter the queue. These include attempts that may subsequently fail. Unknown and overflow countries share the dash bucket. A missing database or module generates `ingress_country_unavailable`. The coordinator's IPinfo credentials stay at Fleet Guard.
* With explicit approval for public source addresses, also set `"incoming_endpoints": true`. This adds source IP, protocol, destination port, country and counts to the local queue. No source ports or contents are included. Upgrade the sync client, observer and coordinator together before opting in. The coordinator retains detailed arrivals for seven days with hourly buckets and periodic pruning. Older or overflow totals cannot be converted into IPs. An observation can represent an unsuccessful attempt.

Set the following optional variables in the coordinator environment. With Compose use the existing Egress override. Recreate only the coordinator after validating the combined configuration.

* `FLEET_EGRESS_DOMAINS=example.org,api.example.org` lets the coordinator resolve up to 32 approved names every five minutes. A matching public address shows candidate names, source and UTC time for up to ten minutes. The system resolver sees only configured names. No observed IP is submitted. The correlation is current and cannot prove which domain the original connection used.
* Set `FLEET_ENDPOINT_CITY` to an absolute, coordinator-readable path to an uncompressed [DB-IP City Lite MMDB](https://db-ip.com/db/download/ip-to-city-lite). Check the digest of the uncompressed file, keep it under coordinator or root ownership without group or public write permission and replace it atomically when updating. The map uses offline lookups with [DB-IP](https://db-ip.com/) attribution under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The database is separate from the application image. In Compose, a file in the existing private Fleet state directory can use `FLEET_ENDPOINT_CITY=/var/lib/mojatinysec-fleet/city.mmdb` with read access for UID 10001. A host path outside a mount is invisible to the container.
* A probe marker represents the probe as a whole. It uses a recent public service address as a location estimate, preferring IPv4. `FLEET_EGRESS_COUNTRIES='{"demo":"FR"}'` can narrow ambiguous probe inventory to a country. The map never assigns a peer to a country centre. A separate strip holds peers without coordinates. When all coordinates are missing, the view is a schematic. Locations can reflect registered networks or anycast infrastructure.

## Authorize manual peer blocks

This separate facility needs local authorization and an authenticated operator. The passive observer never writes firewall rules.

**This can interrupt SSH, DNS, Fleet and customer traffic even in observe mode.** Keep an independent recovery console open. An IP, CIDR or country rule covers all ports and workloads on one uplink in the chosen direction. Forwarded Docker traffic can match too. Local exemptions and conntrack replies are skipped. For an inbound service such as IMAP that needs a port-specific policy, use the normal ingress port policies instead.

1. With [Access](fleet.md#manage-access-from-the-console), grant a named Fleet operator **Manage and block** only for the chosen probe. Otherwise add a named operator to `FLEET_BLOCK_ADMINS` on Fleet Guard. For environment-based permissions the account also needs `FLEET_DASHBOARD_OPERATORS` and access to that probe through `FLEET_EGRESS_VIEWERS`. The new control becomes available after the local helper polls Fleet.
2. On that probe install the matching native core and Egress add-on. Create root-owned `/etc/mojatinysec/peer-blocks.json` with mode 0600. Replace every example address with the actual management, resolver and Fleet endpoints, including IPv6 where applicable. Use the actual external interface. Omit `dbip` for address-only deployments. Country rules require a locally maintained DB-IP Country CSV or compressed CSV, independent of the display database. All requested countries share one scan. A missing country, unsafe file or invalid range prevents the entire update.

   ```json
   {
     "probe": "demo",
     "interface": "eth0",
     "credentials": "/etc/mojatinysec/fleet-node.json",
     "protect": ["192.0.2.10/32", "198.51.100.8/32", "2001:db8::10/128"],
     "dbip": "/etc/mojatinysec/dbip-country.csv.gz"
   }
   ```

   With an isolated engine, follow [the separate credential procedure](privilege-separation.md#check-an-isolated-upgrade) before continuing. Country rules exclude reserved ranges and preserve IPv6 neighbor discovery. The coordinator retires old `ZZ` and `XX` rules when the worker polls. Check the next receipt after upgrading both sides.

3. Run `sudo mojatinysec peer-blocks --check`. This read-only check validates local settings, interface, credentials, country file metadata if configured and table visibility. It resolves Fleet through system DNS and exits unsuccessfully if any current address lacks an exemption. Check `fleet_exempt`, the chosen uplink and the exact enrolled name. Separately verify SSH, resolvers, changing DNS answers, alternate routes and both IP families. The check cannot test connectivity, CSV contents or remote authority.
4. Only after approving enforcement, run `sudo systemctl daemon-reload` and `sudo systemctl enable --now mojatinysec-peer-blocks.timer`. Check `sudo journalctl -u mojatinysec-peer-blocks.service --since '5 minutes ago'`. The helper polls over authenticated HTTPS about every 30 seconds. Only the dedicated nftables table `inet mts_peer_blocks` belongs to this helper.
5. Start with one controlled public IP for 15 minutes. Follow its map link to **Outbound → Peer blocks** or enter the target there. Check probe, direction, canonical target, duration and a short reason without secrets. Review leaves policy unchanged. Confirm the signed preview within three minutes. A different operator, changed rules or stale helper report requires a fresh review. Each probe can hold 32 rules. Longer options include one hour, one day, seven days and until manually removed.
6. Wait for **Confirmed by probe**. The first poll fetches the request and a later poll acknowledges local read-back. **Pending** shows desired rules. After 150 seconds without a report the state is unknown and new blocks are disabled. Verify the intended path and a control connection in both directions. Check management access and use `sudo nft list table inet mts_peer_blocks` locally. The receipt covers the requested list, local configuration, file metadata and table structure. It cannot certify every set element, the current network path or packet delivery.
7. Use **Unblock** and wait for confirmation of the empty policy. Test the path again before removing privileges, revoking the probe or rolling back. Removing an account or stopping the timer leaves installed rules in place.

### Recover a peer firewall

Temporary elements use kernel timeouts. A healthy poll repairs a missing table or changed chains. If the table disappears during a transport outage or server error, the helper can rebuild unexpired rules from the private cache for that enrollment. A denied request, old unbound cache or replacement credential cannot authorize offline recovery. Existing rules may survive loss of access. Until the first successful online sync after upgrade, plan for reduced offline recovery.

For emergency local removal, use the recovery console on the affected probe. These commands remove **all manual peer blocks on that probe**. Leave the main ingress table and other firewall owners alone.

```sh
sudo systemctl disable --now mojatinysec-peer-blocks.timer
sudo systemctl stop mojatinysec-peer-blocks.service
sudo nft list table inet mts_peer_blocks
# Only if present
sudo nft delete table inet mts_peer_blocks
```

Privately archive `/var/lib/mojatinysec-peer-blocks/applied` outside the state directory if present. Remove the unwanted Fleet requests while the helper is stopped. Recheck exemptions and desired rules before reactivation. A fresh enrollment with a new credential discards prior peer requests at first contact. Historical observations, baseline decisions and named access grants can still refer to that probe name. Use a fresh name for a different machine.

## Prepare a lab deployment

Use the same checkout for the optional components and their parent deployment. The add-on installer copies files only. It supports an absolute `DESTDIR` for packaging tests. Back up the current configuration, systemd overrides and databases before upgrading.

### Coordinator first

For the native coordinator, run `sudo sh examples/install-egress.sh coordinator`. For Compose, build the Fleet image from this checkout. Only the coordinator needs `FLEET_EGRESS=1`. Set it in the coordinator service environment and restart that service during an agreed window. Leave all authentication, TLS and listener settings in place. The normal authenticated Fleet sync advertises `egress-v1` when the optional database initializes. Check for `fleet_egress_unavailable` if it does not. A newly installed package alone does not enable the capability.

A separate SQLite database with the suffix `.egress.sqlite3` sits alongside the Fleet database. Protect the whole directory and include the side database in consistent SQLite backups. Do not copy just the main file during a running WAL transaction. The database is limited to 131072 pages (512 MiB at 4096 bytes per page), plus SQLite auxiliary files. Reserve space for the main Fleet database and monitor free space. A full history store withholds acknowledgements. Keep the queue and ingestion warnings visible.

### Choose the dashboard audience

The optional [Access console](fleet.md#manage-access-from-the-console) manages per-probe permissions for Authelia users, including future enrollments. Saved profiles override the environment defaults below.

Append `-f fleet.egress.compose.yml` to the existing Fleet Compose invocation. Keep the existing project, profile, environment file, published addresses and other overrides. Add the following entry to the private deployment environment and replace the example identities and probe names.

```dotenv
FLEET_EGRESS_VIEWERS='{"alice":["demo-03"],"bob":["demo-03"]}'
```

With a native coordinator set the same variable to the JSON object. No mapping grants no outbound access. For shared Basic authentication explicitly map `basic-reader` if desired. All Basic sessions share that same read-only access. Authelia writes also require a named `FLEET_DASHBOARD_OPERATORS` entry. That existing role includes other Fleet controls. Review those rights before granting it. The outbound map limits only outbound views. Ordinary Fleet readers can still see the standard dashboard and any enabled service inventory.

Validate Compose with `config --quiet` and recreate the coordinator from the matching image. Log in as a viewer and check access to an allowed probe. Check a denied probe separately. Starting with an empty map is a valid ingestion-only configuration.

### Probe

Install the native probe first. The default installation does not include this add-on. On a disposable test host, run the commands below from the repository root.

```sh
sudo sh examples/install-egress.sh probe
sudo systemctl daemon-reload
sudo systemctl cat mojatinysec-egress.service
sudo systemctl cat mojatinysec.service
```

For an existing [isolated engine](privilege-separation.md), use `sudo sh examples/install-egress.sh probe-isolated` in place of the probe command. Confirm the dedicated `mojatinysec-engine` account and group first. This stages three extra drop-ins. The observer retains its own user and writes new files as root with the worker group and mode 0640. The queue is root-owned, mode 0750. The worker has read access and records acknowledgements in a separate runtime directory. The observer deletes acknowledged batches on its next publish. The service report directory also uses the worker group. These reports cannot authorize a signed firewall response. Keep the trusted response snapshot separate and root-owned. Do not put unrelated users in the group. Preserve pre-existing private batches separately when converting between profiles. The installer does not migrate old ownership or make earlier mode 0600 batches readable.

The updated core still acknowledges legacy v1 queues during a staged upgrade. With the new isolated receipt override and an old extension it retains the file and reports `egress_ack_failed`. For upgrades stop the observer first. Drain or privately archive the old queue, preserve the unit overrides and install the matching core, extension and drop-ins together. Check the directory for unexpected files and permissions before restarting. Reload systemd, restart the sync worker, then start the observer. Check that the isolated engine cannot create a queue file, that it can write to `/run/mojatinysec-egress-ack` and that an acknowledged batch disappears at the next publish. The current isolated drop-in uses `RuntimeDirectoryPreserve=restart`. It retains receipts during automatic restarts and `systemctl restart mojatinysec-engine`. An explicit stop followed by a start, or a reboot, can lose the receipt and cause a safe retry. An older installation needs the updated `probe-isolated` drop-in and a daemon reload for this behavior. Check the Fleet digest and lag before diagnosing a duplicate. Restore the complete previous set together if delivery fails, keeping reporting disabled while profiles differ.

Create `/etc/mojatinysec/egress.json` as a root-owned regular file with mode 0600. The minimal configuration is `{}`. Corporate ranges and container mappings are optional. The following values illustrate the format.

```json
{
  "corporate": ["192.0.2.0/24"],
  "containers": {
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "shop.api"
  }
}
```

Use exact network prefixes. Keep labels short and free of private names. The full container ID stays on the probe. Check the installed unit and start the observer alone before enabling transmission.

```sh
sudo systemctl start mojatinysec-egress.service
sudo systemctl status mojatinysec-egress.service
sudo journalctl -u mojatinysec-egress.service --since '5 minutes ago'
sudo du -sh /var/lib/mojatinysec-egress
```

The service requests CAP_NET_ADMIN to join the kernel event group, then drops it immediately. No general network access is required. The default service has no additional process inspection capabilities. Proc restrictions can limit workload coverage. Check this explicitly on hardened hosts. Do not give the service an unrestricted container engine socket or globally relax proc permissions. An unavailable event group, missing local addresses or a failed capability drop should stop observation. A silent conntrack provider can still produce empty windows. Verify with a controlled local flow.

After at least one minute, check that a valid window has been written. Setting the boolean `report_egress` in the existing `fleet` configuration to true authorizes transmission of the queue, including retained preactivation windows. Review that data scope first. Use the normal configuration validation process and restart the main service in a maintenance window so it picks up the queue override. Verify current heartbeats, acknowledgements and file removal. Enable the observer for subsequent boots only after the canary succeeds. A normal trial does not send Egress batches.

## Attribute short flows

A TCP socket can close before the next one-second scan. A UDP sender can use `sendto` without ever connecting its socket. Both can appear in the outbound totals with workload `unknown`. Measure this gap first. Only opt into the additional Linux observer when the missing attribution matters.

| Profile | Where it runs | Privileges and cost |
| --- | --- | --- |
| Standard | Native Egress service | CAP_NET_ADMIN at startup for conntrack. No BPF object, compiler, extra daemon or packet hook. |
| Short flows | Same native service plus a [cgroup egress program](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SKB/) on `system.slice` | Adds CAP_BPF at startup and permits the bpf syscall. The service drops both startup capabilities. Each outgoing packet in scope incurs some kernel work, outside the observer CPU quota. |
| Fleet and Inspector | Existing receivers | No extra privileges, object, service, fields or capability negotiation. Compatible with the existing Egress v1 reader. |

The optional program always returns pass. It reads IP and transport header fields for TCP SYN without ACK and for UDP. It keeps the original addresses and ports seen at this hook, protocol, monotonic timestamp, socket cookie and [socket cgroup ID](https://docs.ebpf.io/linux/helper-function/bpf_skb_cgroup_id/) in a [bounded LRU map](https://docs.kernel.org/bpf/bpf_map_hash.html) with 4,096 entries. It stores no packet bodies. Entries age out under pressure. An idle entry can remain in kernel memory until eviction or service stop. Nothing is pinned on disk.

Only a local conntrack NEW event can create a row. At the next sample, the observer checks the complete tuple in the receipt second and the preceding second. The first matching packet must precede receipt by at most one second. A trace from after receipt cannot supply an owner. Repeated NEW events for the same tuple within a sample, different socket cookies, a competing cgroup, an unmapped workload or disagreement with live evidence leave attribution unknown. A map miss keeps the standard result. Bridge traffic also needs an unambiguous namespace address and the same configured container ID. Earlier baseline approvals and workload identities are unchanged. An improved observation can reveal a previously unknown dependency.

Attribution identifies the socket's workload, which can differ from the current caller of a shared socket. It cannot prove a particular process, user, successful transfer or intent. A service that disappears before sampling, a busy or unsupported host, rapid address reuse, a missing family, fragments, IPv6 extension headers, address translation between hooks and overlapping networks can all reduce accuracy. The correlation is best effort. Never approve a dependency from attribution alone.

### Try it on one probe

Use an authorized native Linux canary with cgroup v2, `system.slice`, conntrack and libbpf 1.x. Preserve local overrides and confirm the standard observer works first. Leave any existing cgroup policy in place. If an existing policy or the kernel rejects the attachment, keep the standard profile. Never grant CAP_SYS_ADMIN, disable lockdown or run a privileged container to make this work.

Build from the reviewed checkout as a normal user in a private directory. The build host needs Clang with a BPF backend, libbpf headers and Linux userspace headers. The probe only needs the matching object and `libbpf.so.1` at runtime. On Debian 13 or Ubuntu 24.04 with a local build, use the following commands. For an isolated engine substitute `probe-isolated` for `probe`.

```sh
sudo apt install --no-install-recommends libbpf1 clang gcc linux-libc-dev libbpf-dev
test -f /sys/fs/cgroup/cgroup.controllers && test -d /sys/fs/cgroup/system.slice
build=$(mktemp -d)
clang -target bpf -O2 -g -Wall -Werror -I/usr/include/"$(gcc -dumpmachine)" \
  -c examples/egress/short.bpf.c -o "$build/short.bpf.o"
sudo sh examples/install-egress.sh probe --short "$build/short.bpf.o"
sudo systemctl daemon-reload
sudo systemctl cat mojatinysec-egress
sudo systemctl restart mojatinysec-egress
sudo journalctl -u mojatinysec-egress --since '5 minutes ago'
```

The installer stages the object and `short.conf` without restarting anything. Treat the object as privileged code. Never use an object from an unverified source. Rebuild and stage it with each observer upgrade. A standard install preserves existing drop-ins. Do not mix the object and reader from different revisions.

Wait for `egress_short_attached` in the current invocation. Check the observer's effective and permitted capabilities after initialization. Both should be zero with the supplied units.

```sh
pid=$(systemctl show -p MainPID --value mojatinysec-egress)
sudo grep -E '^(CapEff|CapPrm|NoNewPrivs):' "/proc/$pid/status"
```

Use a known unit to make a short connection to an approved local peer. Compare its label, destination, port and count in the next complete window and in Fleet if reporting is enabled. The [lab benchmark](pilot-validation.md#short-flow-validation) can check all four protocol families in a disposable VM.

The journal reports `egress_short_counts` for active windows. Missing counters mean zero. `recovered` adds a label where no live match existed, `confirmed` agrees with a live match, `miss` keeps the standard result and `rejected` withholds an uncertain assignment. The counters describe observations before sampling limits. Fleet shows ordinary workload labels, unknown counts and partial coverage. Only the local journal distinguishes recovered and confirmed totals. On failure, `egress_short_unavailable` identifies the stage. The observer continues with standard attribution and marks windows partial until restart.

- `object` means validation rejected the optional file before loading. Check that the artifact is a verified regular file owned by root, at most 1 MiB, with no group or other write permission. Investigate unexpected changes and reinstall from a trusted build. Never fix an unverified object by changing permissions alone.
- `attach` includes missing files, refused symlinks, unavailable libraries and kernel attachment failures. Check the installed profile and host policy.
- `lookup` means the running observer lost access to the map.

Check for a fresh `egress_short_attached` after recovery. Keep the standard profile if the optional feature cannot be trusted. Failure of mandatory collector configuration, conntrack subscription or capability removal still stops observation.

### Return to standard attribution

Move only the installed `/etc/systemd/system/mojatinysec-egress.service.d/short.conf` to a protected backup outside the drop-in directory. Reload systemd and restart the observer. Closing its link descriptor detaches the program. Confirm the new service invocation has no short flow setting or CAP_BPF, verify another fresh window and record any gap. Keep other overrides, container mappings, queued observations and Fleet history intact. Do this before a downgrade to a build without short flow support.

## Data handling and failure recovery

Each window represents about one minute. Rows contain workload label, instance identifier, method, protocol, destination IP, port, network class, first and last observation times and count. The versioned envelope includes a random window identifier, part index, total parts and quality counters. There is no local source address, PID, UID, full path or command line in the payload. Destination addresses and service labels are operationally sensitive.

The observer stages at most 1024 unmatched tuples per sampling tick and retains up to 256 aggregate keys per window. Above that limit, new unmatched keys have a chance of displacing an earlier key. This permits later rare destinations to appear but cannot guarantee any particular sample. Check excluded counts before drawing conclusions. A lost-event notification counts a loss incident, not the number of missing flows.

Each part carries at most 32 rows and 8192 encoded bytes. The local queue holds up to 360 files and drops expired or oldest batches as new data arrives. This is at most 2.82 MiB of file contents plus filesystem overhead and one temporary file. The 24-hour age limit can shorten retention. At maximum batch splitting, 360 files represent only 45 minutes. A stopped observer does not perform background deletion.

The sender includes a batch only when enough room remains in the shared sync request. An accepted digest acknowledges exactly one part. The coordinator records receipts and summaries in a single transaction. Retries with the same digest cannot increment counts again while that receipt is valid. Coverage is incomplete until all parts of a window arrive. Check timestamps, gaps, unacknowledged files, partial inventory, missing attribution and retention before interpreting a quiet period.

The coordinator targets 35 days of observations, windows and alert history. Cleanup is incremental on ingest. Receipts outlive the sender's accepted timestamp range. Disabling or revoking a probe stops new authenticated submissions but does not erase historical data, decisions or backups. Restrict access when reusing names. Do not reuse a revoked probe identifier for an unrelated customer.

## Optional local enrichment

`FLEET_EGRESS_DATA` names a private, administrator-supplied JSON file on the coordinator. The file is read at startup. Keep it below 4 MiB and 32768 prefixes. Use only data licensed for this purpose. No provider data ships with the observer. An inbound abuse report alone does not establish a dangerous outbound destination.

```json
{
  "source": "synthetic lab data",
  "version": "fixture-1",
  "expires": 1893456000,
  "networks": [["192.0.2.0/24", "IT", 64500, "flagged"]]
}
```

Each row gives prefix, network country or `-`, ASN or 0, and a label of `flagged`, `unlisted` or `unknown`. Longest prefix wins. Expired and absent matches yield unknown. Use a distinct version on each update. An unlisted destination may still violate a private-only constraint. Newly flagged destinations can warrant review even when an approved expectation matches.

## Read the map and investigate a change

For a presentation, choose **Hide IPs** (**Nascondi IP**) on the map. Peer addresses become numbered labels in the list, map and selection. Address links disappear and the search clears. The preference follows the browser tab when session storage works. Choose **Show IPs** to investigate. Labels can change after a reload.

This is a display preference. The authorized browser still receives the data. Names, search input, other panels, URLs, history and exports can identify hosts. Check the entire screen before sharing and use synthetic data for public demos.

**Traffic over time** shows hourly Internet flows and markers for recorded local blocks within the authorized traffic scope. Select a probe on the map to narrow the chart. The other map controls, including protocol, search and top routes, affect the map only. Select an hour or drag across adjacent hours to inspect that interval on the map. Keyboard users can move with the arrow keys and select an hour with Enter. Reset the map interval to see the entire period. The current bucket can still grow.

**60 min** shows new totals per completed reporting window, grouped by the minute in which the window ended. The coordinator stores these counts for about two hours alongside the existing hourly history. It stores no additional addresses for the minute view. A gap means no sample. Hatched intervals lack a traffic sample and amber marks indicate incomplete observations. A probe that omits inbound reporting contributes no inbound value. The one-minute series starts after the coordinator upgrade. Only the hourly series can filter historical routes.


Open **Overview** and choose 24 hours or seven days. The map displays authorized Internet flows in hourly UTC buckets. Green points identify probes. Blue arrows go from the probe to a destination socket. Orange arrows go from a public source to a probe, with the destination port shown in the details. Dashed orange arrows start from country badges and show only the residual inbound totals without source IPs. Clear **Country totals** to see only individual endpoints. Selecting TCP or UDP also excludes aggregates because their protocol is unknown. Shared services have one point with separate routes for each probe. Counts represent observations and animations just indicate direction.

Filter by probe, direction, protocol or a search term such as an IP, port, city, country code, network or process. The service and process describe the latest observation. The response includes up to 2,048 endpoint routes, reserving space for both directions. Truncated results show partial counts. Select 10, 25 or up to 150 entries at once. The ranking reserves space for inbound IPs, outbound IPs and optional country totals. The list also selects endpoints outside the displayed group. Zoom via buttons, pinch or the mouse wheel after focusing the map. Use the arrows to pan, Home for the world and the target button to frame active routes. The map uses local assets and keeps its filters and zoom on timed reloads.

Use **Details** under a selected outbound endpoint or open **Outbound** and expand **Filters**. Select a probe and a rolling UTC interval of 1, 7, 14 or 30 days. Choose flows or unique IP addresses. A country link scopes the table and subsequent question. Check network classes and unknown geography separately. Internal traffic can lack a country.

Start with rare destinations. Inspect the workload, method, instance, first and last times, matched dataset and baseline revision. The history shows the latest 168 active UTC hours. Empty hours can result from missing observations. Relate each alert to its evidence and collection quality. A first-seen peer, new country, new ASN, private-only violation, flagged network and change from an approved profile have different meanings. Reputation and baseline evaluation are independent. Refreshing a dataset affects subsequent ingestion.

A completed hour can be compared after five minutes against three comparable hours in the last fourteen days. Comparisons use the same UTC hour and distinguish weekdays from weekends. The scanner requires good coverage, at least 58 minutes per hour, no unattributed flows and the same tuple in each comparison. It skips overly large windows. A volume alert requires at least 30 flows and four times the median. A cadence alert requires at least 24 active minute slots and three times the median. A slot uses the first time in each reported aggregate. These conservative checks can miss changes, especially on hosts with unconnected UDP.

## Learn and review one server

1. Connect [Inspector](inspector.md#add-outbound-evidence) for advice. Choose the probe in **Outbound** and open **Learn this server**. Supply the purpose, time zone and any verified private-only workload labels. Use UTC for both ends of each maintenance window. Choose 7, 14 or 30 days. A short study can miss a monthly job or an infrequent deployment.
2. Check covered hours, gaps, unassigned flows and the deadline. The prior approved expectations remain active. Private-only constraints apply immediately. A model outage does not pause collection or deterministic checks. Starting another study replaces the role, constraints and window.
3. At the deadline the backend queues a review. Check **Inspector** in the same page. Treat incomplete analysis, truncated evidence and sparse ownership as reasons to collect more evidence. Confirm dependencies independently. A flagged destination remains a concern even when frequently observed.
4. Review the exact peer, workload, protocol and port. Select **Expected**, **Alert**, **Reject** or **Defer** and supply a reason. An operator can override the suggestion within local validation limits. Unknown ownership cannot be approved. A public peer cannot be accepted for a private-only workload. A published decision changes the revision. Reassess remaining entries against the new revision. Reload after a conflict.
5. For later changes use **Review selected changes since learning ended**. This reviews the selected interval after the original study. For a question select the relevant country and workload first. **Open a case** checks now or after the selected delay in minutes, up to seven days. The window ends at the scheduled time. An answer cites one observation and suggests a verification step. Questions are private to the submitting operator. Plan results and approved decisions are shared in the authorized probe scope.
6. In **Decision log** confirm the actor and reason. In **Revision history** compare changes and restore an earlier policy as a new revision if needed. Revision zero is empty. Earlier observations keep their original interpretation. Keep a separate record of approved constraints and study dates.

The coordinator prunes completed review records after 35 days from creation while the review worker is enabled. Current plans, decisions, deferral history and published revisions persist independently of observation retention. A decision can retain its cited proposal. Backups and MojaAgent have independent retention. A revoked probe loses dashboard access to its outbound view. Follow the operator's data policy for retained evidence.

## Interpret baseline maturity

Choose one probe in **Outbound**. **Baseline maturity** uses the entire current study, regardless of the map filters. It runs locally on the coordinator even when Inspector is offline. The indicator never changes policy, creates an approval or blocks a manual decision.

- **Insufficient evidence** means the first full day is missing, the sample lacks activity, or a completed study falls short of a requirement below.
- **Learning** means at least one usable day and some traffic are present while the scheduled period is still running.
- **Ready for human review** requires the full 7, 14 or 30 days. Each consecutive 24-hour period from the UTC start needs at least 95% clean seconds. Overlap counts once. Incomplete multipart reports and windows reporting loss, eviction, exclusions or partial collection contribute no clean time. At least 95% of counted flows must have an owner. The final day needs traffic and no new workload, method, protocol, destination IP and port combination. All three operational cycles must be accounted for.
- **Reassess** flags an expired study or a sample above 32,768 hourly rows. After the deadline it also flags a quiet or changing final day, new combinations since the study, or a missing, degraded or over-three-minute-old latest complete window. Check alerts and each network family's visibility separately. Frequent traffic alone cannot prove legitimacy.

Use **Record an operational cycle** to document an actual backup, software update or deployment. Enter a UTC minute in the study and a brief note safe for authorized viewers. Check the original job log first. A minute outside clean coverage is shown as a gap. For an inapplicable cycle select **Not applicable**, explain why and leave the time empty. A planned maintenance window never confirms a job. Each correction replaces that cycle's note. Starting a new study clears the three entries. Older coordinator versions ignore the extra table. Preserve a consistent side database backup before rollback.

Hourly rows crossing a study edge are omitted from the flow counts. New combinations compare first sightings within the sample. Missing data can hide changes. Once 35 days have elapsed from the start, plan a new study. Use a longer period for infrequent jobs and separate review for recurring CDN address changes.

## Disable and roll back

1. Turn off `fleet.report_egress` and verify normal Fleet sync. Remove the key completely before using a parser that predates this feature.
2. Disable and stop `mojatinysec-egress.service`. Preserve the protected queue pending the operator's retention decision.
3. Restore prior unit overrides, including the optional `egress-queue.conf` and any `egress-reporting.conf` drop-ins, reload systemd and verify the ordinary service. Check ingress status, Watchdog, Pulse and audit forwarding.
4. Disable the coordinator setting after migrating the senders. Preserve the side database and backups. Never delete or rebuild the ingress database to reset outbound learning.

No firewall change is part of these steps. Record the last confirmed sample and any observation gap.
