# Outbound observation on Linux

This is a development feature. Test on a disposable host before considering a pilot. The observer subscribes to connection tracking events. It has no enforcement logic, does not submit ban votes and does not run inference. All collection and transmission are opt-in. The collector, coordinator storage and review workflow have separate failure modes.

## Understand the evidence

| Capability | What the observer measures | What remains unknown |
| --- | --- | --- |
| TCP over IPv4 and IPv6 | New conntrack entries with original source among discovered local addresses and TCP state SYN_SENT | Application success, data transfer, duration, failed attempts that never produced a tracking event |
| UDP | Original tuple of a new tracked exchange, including unconnected UDP | Datagram count, reply direction after tracking expires, attribution of short-lived senders |
| Host namespaces | Local IPv4 and IPv6 from proc, including host networking | Other network stacks, untracked flows, addresses between discovery passes |
| Docker bridge | Original source before host NAT if a container namespace and local address were discovered | Other hosts, unsupported cgroup layouts, host-invisible namespace traffic |
| Ownership | Live socket tuple, inode and stable process metadata observed together | Closed sockets, ambiguous owners and inaccessible processes |
| Volume | Number of observed new tracked entries | Bytes, payloads, unique application requests |
| Destination | Actual peer address and port | Final destination behind a proxy or resolver, account, organization or person |

Incoming web requests with a remote original source are excluded. Midstream TCP observations cannot establish initiation. The collector counts ambiguous TCP states separately. Local-to-local communications can appear. An address match is a heuristic on routers and overlapping network namespaces. Treat a network with spoofed or overlapping sources as unsuitable for reliable attribution. No packet capture, DNS lookup or external geolocation lookup is required.

A systemd unit is identified by its service label on cgroup v2. Two Python applications in separate units therefore have separate profiles. Processes in a shared service cannot reliably be distinguished. An additional opaque instance identifier helps surface changes. Docker aliases require an explicit full container ID mapping supplied by the administrator. Replace that association after verifying a deployment change. An unknown container ID stays unattributed. The agent never reads a Docker socket, command line or process environment for this mapping.

## Prepare a lab deployment

Use the same checkout for the optional components and their parent deployment. The add-on installer copies files only. It supports an absolute `DESTDIR` for packaging tests. Back up the current configuration, systemd overrides and databases before upgrading.

### Coordinator first

For the native coordinator, run `sudo sh examples/install-egress.sh coordinator`. For Compose, build the Fleet image from this checkout. Only the coordinator needs `FLEET_EGRESS=1`. Set it in the coordinator service environment and restart that service during an agreed window. Leave all authentication, TLS and listener settings in place. The normal authenticated Fleet sync advertises `egress-v1` when the optional database initializes. Check for `fleet_egress_unavailable` if it does not. A newly installed package alone does not enable the capability.

A separate SQLite database with the suffix `.egress.sqlite3` sits alongside the Fleet database. Protect the whole directory and include the side database in consistent SQLite backups. Do not copy just the main file during a running WAL transaction. The database is limited to 131072 pages (512 MiB at 4096 bytes per page), plus SQLite auxiliary files. Reserve space for the main Fleet database and monitor free space. A full history store withholds acknowledgements. Keep the queue and ingestion warnings visible.

### Probe

Install the native probe first. The default installation does not include this add-on. On a disposable test host, run the commands below from the repository root.

```sh
sudo sh examples/install-egress.sh probe
sudo systemctl daemon-reload
sudo systemctl cat mojatinysec-egress.service
sudo systemctl cat mojatinysec.service
```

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

## Disable and roll back

1. Turn off `fleet.report_egress` and verify normal Fleet sync. Remove the key completely before using a parser that predates this feature.
2. Disable and stop `mojatinysec-egress.service`. Preserve the protected queue pending the operator's retention decision.
3. Restore prior unit overrides, reload systemd and verify the ordinary service. Check ingress status, Watchdog, Pulse and audit forwarding.
4. Disable the coordinator setting after migrating the senders. Preserve the side database and backups. Never delete or rebuild the ingress database to reset outbound learning.

No firewall change is part of these steps. Record the last confirmed sample and any observation gap.
