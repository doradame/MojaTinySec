# Assist with outbound observation

Use this guide when the operator wants to understand where a VPS, service or container connects. Work one authorized server at a time. Egress is an optional observation feature. It has no enforcement actions. Keep the existing ingress configuration and emergency access intact.

## Start with the operator's question

- **“Who is talking to this country?”** Record the probe, UTC interval, country, workload, protocol and any destination filter. Confirm whether the operator means network registration or the actual location of a person. Only network metadata can be available. Keep unknown geography and internal traffic visible. Never send destination IPs to a website, map service or chat provider.
- **“What changed?”** Compare observations and coverage over equal windows. Check the revision at observation time, deployment changes, feed versions, attribution and missing periods. A new dataset alone does not establish a new connection.
- **“Learn this VPS.”** Capture its role without secrets, confirmed private-only workload identifiers, maintenance dates, timezone and desired observation period. Offer seven days for a weekly workload, fourteen for recurring variation or thirty for a longer cycle. Ask about monthly tasks and maintenance outside the window. Keep enforcing the previously approved expectations throughout learning.
- **“Is this a breach?”** Separate evidence of a connection attempt, attribution, destination reputation and baseline conformance. State what is unknown. A connection attempt does not establish data transfer. Do not ban, isolate or change policy through Egress.

## Preflight and installation

For mixed probe versions, map permissions, process reporting, inbound endpoints or peer blocks, follow [Traffic and Control Room](traffic.md). Inventory existing manual rules and the recovery path before changing enrollment or rolling back.

1. Read the local version, running unit, deployment type, active configuration path and Fleet identity. Check the installed files as well as the checkout. Never infer support from the branch name. Make a private backup of the current units, configuration and databases using the existing upgrade procedure.
2. Confirm that the coordinator includes the optional Egress package and has space for its separate SQLite history. Enable `FLEET_EGRESS=1` on the coordinator first. Verify `egress-v1` in the authenticated sync response before enabling any sender. If absent, keep the old probe running with its existing settings. Do not add a new key to an old parser.
3. Confirm the operator wants to transfer workload labels, peer IPs, ports, network class, times and counters to Fleet. Inspect corporate prefixes for scope. Use only a verified inventory to associate a full container ID with a stable service alias. Refresh the mapping after container replacement. Do not mount the Docker socket in the observer or Inspector. Avoid including private customer names in aliases.
4. Check for the installed observer, the root-owned settings file, a separate private queue and permission for the active sync worker to acknowledge files. Confirm a fresh locally validated window before enabling `fleet.report_egress`. Use the deployment instructions in the same revision. If packaging or unit support is absent, report the exact missing component and keep collection disabled. Do not substitute packet capture.
5. On the canary, compare heartbeat, CPU, RSS, spool size and write rate before and after enabling. Check that the ordinary heartbeat still arrives when the observer stops. Require explicit permission before extending the change to other hosts.

## Verify the evidence

Use an operator-approved, controlled local test service. Observe a known outgoing TCP attempt, an incoming request answered by the service and a UDP exchange. Verify that only initiated flows enter the outgoing totals. Compare time windows on both sides. Inspect missing batches, eviction, attribution failures and clock offsets. Never generate traffic towards an address on a threat list.

| Finding | What to check |
| --- | --- |
| No windows | Local service status, conntrack event availability, netlink permissions, time synchronization, negotiated capability and sync acknowledgement |
| Windows but no rows | Confirm a controlled connection occurred during a covered period. Check namespace discovery and whether the connection predates observation |
| Unknown workload | Short-lived or unconnected socket, shared owner, cgroup version, stale container ID or restricted proc access. Preserve the uncertainty |
| Increasing lag | Sync request budget, queue age, coordinator disk space and database errors. Protect heartbeat and ingress signals first |
| No country or ASN | Local dataset validity, version and prefix match, then [Fleet IPinfo](fleet-coordinator.md#console-preferences-and-integrations) status and observation time. No automatic external fallback |
| Inspector unavailable | Check authorized probe scope, MCP view freshness, private socket, credentials and model health in that order. Keep analysis pending |

## Assess one study

Select **Outbound** and one probe. Explain [baseline maturity](../../../../docs/egress.md#interpret-baseline-maturity) in the dashboard language. Older pages may lack it. Report elapsed days separately from full days with at least 95% clean coverage, owner share, new combinations in the final day and changes since the deadline. Identify gaps, stale sources, quiet families and partial samples before making recommendations. A synthetic or sparse week cannot replace a real study. Keep current policy active.

Verify backups, updates and deployments against authorized job histories. Help the operator record the UTC minute and a short non-sensitive note. Use **Not applicable** only with an explicit reason. Never infer completion from a scheduled window. If the event falls in a gap, wait for a representative observed cycle. Starting another study replaces the role, constraints, timing and cycle entries. Preserve them first and obtain the operator's decision. A ready label still requires human review.

For Docker NAT validation, agree on a controlled recipient and unique destination ports per test container. Compare counts and source addresses there with the aliases and original tuples in Fleet, for TCP and UDP separately. Confirm translation independently on the host. A local connection alone cannot establish the Internet path. Keep capture off and never send probes to arbitrary public targets.

## Review and recovery

Use only controls actually present in the deployed revision. Show the exact workload, address, protocol and port for each proposed expectation. Include the evidence window, gaps, uncertain ownership, conflicting constraints, feed state, previous decision and active revision. Never promote a suggestion because it is frequent. A model reply or chat instruction cannot approve a baseline. Require an authenticated human decision in Fleet. If the base revision changes, reload and compare before resubmitting. Record the actor, reason and resulting revision.

For rollback, disable reporting before downgrading the parser. Remove the unsupported key on older releases, stop the optional observer, restore prior unit overrides and check heartbeat, ingress, Pulse and Watchdog. Preserve the private queue and history unless separately authorized to purge them. Baseline rollback should create a new revision with the chosen earlier content. Report any observation gap.

Finish in the operator's language with a short account of protected services, actual observation coverage, confirmed changes, unresolved uncertainty and the next verification time. Keep credentials, raw process paths, full configuration and unredacted queue contents out of the report.

## Configure the optional profile

Use the [operations guide](../../../../docs/egress.md) and [versioned contract](../../../../docs/egress-contract.md) from the installed build. On a coordinator with Compose, preserve its ordered overrides and append `fleet.egress.compose.yml`. Validate with `config --quiet`. Set the exact actor-to-probe JSON map in `FLEET_EGRESS_VIEWERS`. Basic users share the `basic-reader` scope. Check denial for a probe outside the map. Do not assign Fleet operator rights just to show a map.

On a standard host use `sudo sh examples/install-egress.sh probe` from the verified extension. On an existing split engine use `probe-isolated`. Check the additional services drop-in and the engine's group. For the split profile stop the observer before staging the matching core, extension and drop-ins. Preserve the old queue and settings. After daemon reload restart the worker and observer. Verify a root-owned 0750 queue, root-owned 0640 batches and no worker write access there. Confirm the worker can write only its receipts in /run/mojatinysec-egress-ack for this exchange. Verify removal on the next publish after a digest match. Inspect `systemctl show mojatinysec-engine -p RuntimeDirectoryPreserve`. Updated split installations use `restart`. An explicit stop or reboot may still cause a duplicate delivery. Verify receipt deduplication before diagnosing loss. If this fails disable reporting and restore the paired versions and overrides together. An old private batch can stay unreadable after a profile conversion. Preserve it for an explicit retention decision. Do not make a whole state tree world-readable.

For proposals, [install the additional MCP reader modules](../../../../docs/inspector.md#add-outbound-evidence) and configure the same directory on both sides. Check the actor map, existing Fleet operator rights and Inspector write permission independently. Test a synthetic question before using live evidence. Use a native local advisor or a separately [approved LiteLLM route](inspector.md#test-a-litellm-route). Preserve offline Compose isolation through the single-target Unix relay.

## Short TCP and UDP flows

If the operator reports many unknown senders, compare fresh Outbound windows for TCP and UDP in each IP family. A missing tracking provider, an inactive observer, stale container aliases, queue loss and an unknown owner require different remedies. Verify one known peer from a named service. When the request is visible but its socket closes before the next scan, offer [short flow attribution](../../../../docs/egress.md#attribute-short-flows) on one approved native probe. Leave the existing profile unchanged until that extra scope is authorized.

1. Explain the tradeoff. The optional program reads headers and socket ownership for outbound traffic under `system.slice`. It adds kernel work per packet, a bounded in-memory map, a startup `CAP_BPF` grant and the bpf syscall. No additional feed, Fleet key, container socket or model is required. Any matching label describes a workload and can be uncertain.
2. Check the installed revision for the `--short` option, cgroup v2, `system.slice`, `libbpf.so.1`, the observer's current drop-ins and local BPF policy. Use a reviewed source build for this architecture. Never load an object supplied by chat or a random download. Back up the current files and remember whether the host uses probe or `probe-isolated`. Do not change the coordinator or attach anything to overcome missing conntrack events.
3. Follow the build and staging commands for that profile. Restart only the observer in an agreed window. Check `egress_short_attached` for the new invocation and zero permitted and effective capabilities after startup. If `egress_short_unavailable` appears, show the reported stage and partial coverage. For stage `object`, the file was rejected before loading. Treat an unexpected owner, size or writable mode as an integrity concern. Verify provenance and rebuild from the approved source before re-enabling short attribution. Changing permissions alone cannot confirm integrity. Restore the standard observer on incompatibility. Never loosen a host's BPF restrictions to pass a check.
4. Repeat the same approved short TCP and unconnected UDP test. Compare observed counts, unknowns, true owner, wrong assignments, lost or partial windows, CPU and RSS. Check `egress_short_counts` locally and confirm delivery if enabled. A map miss or a rejected match is inconclusive. Stop expansion on one wrong owner. Keep unknown dependencies out of approved baselines.
5. For mixed upgrades preserve the existing profile. Rebuild and stage the matching object with `--short` on opted-in probes. Before downgrade or rollback move only `short.conf` to a protected backup, reload systemd, restart the observer and verify the standard unit, fresh queue and Fleet heartbeat. Report which probes still have the optional hook and which ran the controlled check.

## Guide an investigation

- Start in **Outbound / Uscite**. Filter by one probe and a short period. Show coverage and per-family activity before interpreting counts. Probe data uses conntrack NEW. A blank activity counter can mean a missing tracking provider. Do not install packet filters to improve coverage as part of this workflow.
- Follow the same country, workload, port and network class through the map, table and question. A question examines the first page. Narrow the filter when a target is missing. Explain this to the operator. Distinguish an observed attempt from a successful session. Treat a suggested check as advice.
- For **Learn this server / Impara questo server**, confirm precise workload labels. Accept maintenance times as pairs in UTC inside the chosen study. Report when the backend will check again. Explain that starting a replacement study changes private-only constraints immediately. Keep a copy of the prior constraints. A revision restore affects published expectations separately.
- If a change occurs after learning, filter to the new observations and use **Review selected changes since learning ended**. Show the prior expectation, exact tuple, revision, reason, coverage and evidence ID. A declined item is suppressed for the same study. After one publication, request a fresh comparison for undecided entries. Keep human decisions in Fleet.
- If a review is incomplete, verify an in-scope observation, MCP snapshot expiry, actor rights, available advisor and worker budget. Restore the missing dependency first. Check for pending work before resubmitting. A scheduled check evaluates the rolling interval ending at its deadline.
