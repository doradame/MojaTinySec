# Traffic and Control Room

Use the operator's language. Keep enrollment credentials, access databases, real endpoint lists, process names and private screenshots off chat and Git. No external analysis service is needed. Leave standalone hosts on their current profile unless the user wants Fleet.

## Choose the smallest change

| Request | Action |
| --- | --- |
| “Show me what is happening” | Start read-only. Compare Fleet and traffic scope, heartbeat and sample times. Show the user the current visibility before offering extra collection. |
| “Which program made this request?” | Inspect the route and then the Outbound evidence. Separate workload, executable, timestamp and attempt count. A shared IP, DNS candidate or guessed city cannot identify a request. |
| “Hide IPs / Nascondi IP” | Use the map toggle and check the labels, selection and surrounding panels before sharing. Show IPs restores investigation links. The authorized browser, exports and other views retain the data. Use synthetic data for public screenshots. |
| “Limit this user's login by IP” | Follow [the SSO and network checks](fleet-coordinator.md#add-a-user-or-change-an-allowed-network). Traffic grants control which probes the person can inspect. |
| “Why is the map empty?” | Follow the checks below. Keep missing, filtered, stale, quiet and partial data distinct. |
| “Block this source on IMAP only” | Use the normal per-port ingress policy. Peer blocks affect the whole configured uplink in one direction. |
| “Block a destination across this VPS” | Explain the [manual workflow](#manual-peer-blocks), verify recovery, and review one controlled address with the operator. |

## Inventory and upgrade one probe

1. Follow [upgrade](upgrade.md). Record the running coordinator and agent builds, profile, negotiated capabilities, enabled units, local overrides and existing roles. Preserve the private Fleet databases, Egress side database, configuration, local exceptions and queue. Check whether a peer timer or `inet mts_peer_blocks` table already exists before changing anything.
2. Upgrade Fleet Guard first. For Compose retain the actual project, private environment file, base stack, gateway, TLS, bind address and existing overrides. Include `fleet.sso.compose.yml` for the bundled SSO deployment and `fleet.egress.compose.yml` for Egress. Validate the combined invocation with `config --quiet`. Never dump interpolated secrets. Native deployments need the matching coordinator add-on from `examples/install-egress.sh` and `FLEET_EGRESS=1`. Verify old probe sync before proceeding.
3. Keep the coordinator listener private behind the gateway. Use named Authelia identities. Environment defaults use `FLEET_EGRESS_VIEWERS` as a JSON map of exact users to probe lists. With `FLEET_ACCESS_ADMINS`, open **Access / Accessi**. Saved profiles override defaults. Start with **Read / Lettura** on one probe. **Manage / Gestione** and **Manage and block / Gestione e blocchi** also grant or require global Fleet operator powers. Verify those powers separately. Review future-probe scope explicitly. Test an authorized and an excluded viewer. Basic authentication is shared and read-only.
4. Choose one observing native canary. Stop collection and drain or archive existing batches privately. Update matching core, Egress files, units and any short-flow object together. Use `sudo sh examples/install-egress.sh probe` or `probe-isolated` as installed. Preserve the original short-flow option and group permissions. Follow [the probe guide](../../../../docs/egress.md#probe) for service order and isolated receipts. Installing files does not enable reporting.
5. Check authenticated capability negotiation. No `egress-v1` means no traffic reporting. A v1-only coordinator receives outbound rows without names. `flow-context-v2` permits process labels and country totals. Detailed sources also require `flow-endpoints-v1`. Validate a normal heartbeat, a complete window and queue drain on the canary before another upgrade. A menu or a version string cannot prove coverage.

## Choose the data boundary

Use a private root-owned regular file at `/etc/mojatinysec/egress.json`, mode 0600. Merge only the approved switches. Preserve existing aliases and corporate ranges. Restart the observer after local changes. Enable `fleet.report_egress` only with authorization to send queued data. A change affects future collection. Address older batches and retained history separately.

- `process_names` adds a restricted basename on a verified live match. Never promise names for short or shared sockets. Check [short flow attribution](egress.md#short-tcp-and-udp-flows) for workload recovery.
- `incoming_countries` adds country counts. Check the observer's Python `maxminddb` reader, root-owned `/etc/mojatinysec/egress-country.mmdb` and `ingress_country_unavailable` events. Keep IPinfo on Fleet Guard.
- `incoming_endpoints` also requires country reporting and separate approval for public source IPs, protocols and destination ports. Expect bounded detail and residual totals. Review the [wire contract](../../../../docs/egress-contract.md#probe-to-fleet).
- On the coordinator, optional `FLEET_ENDPOINT_CITY` points inside the deployment to a readable DB-IP City Lite file. Check attribution and permissions. `FLEET_EGRESS_COUNTRIES` can narrow ambiguous probe locations. Only approved names in `FLEET_EGRESS_DOMAINS` should reach the resolver. Avoid live IP lookups without approval.

## Interpret the display

Use **Overview → Control room / Panoramica → Sala controllo**. Try a timed update with a selected route, then open **Check coverage / Verifica copertura**. A hidden tab, selection or open details can pause refresh. Check the age of the snapshot independently of the observer window and the firewall receipt. If refresh fails, the retained snapshot is stale. Close a shared display when leaving it.

1. Clear map search, protocol, interval and probe filters. Check **Read** access and active enrollment. Compare chart scope and route limits. A dash means no sample. A zero needs a sampled interval. Amber indicates loss or incomplete coverage.
2. Compare the last complete report, optional inbound sample and heartbeat. Inspect `systemctl status mojatinysec-egress.service`, the local journal, queue count, free space and sync worker errors without printing queued JSON. A fresh heartbeat alone cannot confirm collection. Check the [recovery guide](../../../../docs/egress.md#data-handling-and-failure-recovery).
3. Reproduce an approved connection to a controlled endpoint. Match direction, probe, time zone, protocol and destination port. Test short TCP and UDP and Docker NAT on the actual topology before claiming coverage. A map route can include several workloads. Use Outbound details and exact process filters to check the latest label. Report unknown owners honestly.

## Manual peer blocks

1. Confirm the request covers **every port** on one interface in one direction, including forwarded workloads. The timer enforces even if automatic ingress is observing. Check current SSH, DNS, Fleet addresses, both IP families and an independent management console. Never use an operator's current route as a test target.
2. Follow [the configuration example](../../../../docs/egress.md#authorize-manual-peer-blocks). Verify the exact enrolled name, private credential path, interface and `protect` addresses. A country needs a separate local DB-IP Country CSV. Run `sudo mojatinysec peer-blocks --check`. Resolve failures before activation. A pass cannot verify remote access, CSV contents or packet behavior.
3. Use **Manage and block** only on the approved probe. With environment defaults verify all three of `FLEET_EGRESS_VIEWERS`, `FLEET_DASHBOARD_OPERATORS` and `FLEET_BLOCK_ADMINS`. Confirm authority for the local timer before enabling it. Check the journal and a report within 150 seconds.
4. In **Outbound → Peer blocks**, review the exact direction, canonical target, reason and duration. Use one controlled public address for 15 minutes first. Leave the final signed confirmation to the authorized operator unless the exact enforcement action was explicitly delegated. The preview expires after three minutes. A map click or an alert never establishes intent to block.
5. Distinguish pending, confirmed and absent reports. Wait through the fetch and acknowledgement polls. Inspect local counters and both the test and control paths. Review `fleet_peer_block_requested` and `peer_blocks_updated` without sharing private data. Unblock, wait for an empty confirmed policy and retest.
6. Before rollback, revocation or replacing credentials, clear manual rules and verify removal. Disabling the timer leaves existing rules in place. If disconnected, follow [local recovery](../../../../docs/egress.md#recover-a-peer-firewall). Restore matching binaries, overrides and supported settings together. Use a new name for a different machine. The old name can retain observation history and access grants.

Finish with a compact report covering the installed profile and capabilities, authorized audience, data collected, last evidence, automatic mode, requested and confirmed blocks, recovery path and remaining blind spots.
