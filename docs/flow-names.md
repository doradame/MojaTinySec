# Which program requested this name?

Experimental opt-in for the 0.3.0 RC. The ordinary Egress observer works without this extension. Standalone installations need no changes.

An IP can host unrelated services. An operator who expects an editor to contact a particular service may want to review another program using the same address. In **Outbound**, select one probe and open **Who connected where?**. Each card separates the observed socket holder, TLS server name, DNS evidence, destination IP and monitoring revision. Names are plain text. The exact filters operate on the displayed cards in the browser so names stay out of request URLs. The ordinary destination table, map and Inspector questions retain their IP scope.

An opening is an attempt. A program name is a basename, potentially an interpreter. SSH and tmux markers describe the session or a verified ancestor. They cannot identify a person, prove who initiated the flow or say whether a client remains attached. The TLS name is a client assertion. An explicit proxy is the observed peer. A reused connection can carry other requests. UDP/123 is consistent with a time client, even when the IP also hosts HTTPS. Verify the actual socket holder before drawing conclusions.

## Decide what may leave the host

| Decision | Default | Scope |
| --- | --- | --- |
| Read executable basenames | Off | Existing `process_names`. Also affects the ordinary v2 stream. |
| Inspect user scopes | Off | Presence of `user_sessions` enables discovery. Empty mappings give no approval authority. |
| Observe DNS or TLS | Off | Per-probe flags plus a separate socket-activated service. |
| Queue optional metadata | Off | `flow_names.send` controls new detail. Existing `fleet.report_egress` controls upload of the entire queue. |
| Show names | Nobody | Authelia actor listed in `FLEET_NAME_VIEWERS` with existing probe access. |
| Review name groups | No probes | `FLEET_NAME_INSPECTOR` lists probes allowed to submit opaque groups. The actor also needs management access. |

The sensor temporarily handles selected packet bytes in memory, including TCP segments on monitored ports. It parses the first ClientHello and classic DNS. It never writes packet files, requests session keys or decrypts application data. The separate observer gets metadata through a root-only local socket. Source tuples and account data stay local. Keep private suffixes out of persistence with `exclude`. Matching uses full DNS labels. Common local and reverse zones are always excluded. A redacted or uncertain name cannot confirm an expectation.

Names in the Fleet database, queue, persistent expectations, history and backups are sensitive. Connections follow the 35-day observation retention with incremental pruning. Policy revisions and decision history are durable. Treat identifiers derived from names as pseudonymous. Inspector v2 receives group IDs, application labels, peer IPs, counts and quality. The automatic evidence fields omit raw DNS and SNI names. Operator-supplied text can still contain sensitive information. Keep roles, questions and notes free of secrets. Review model routing and retention before enabling Inspector.

## Stage one probe

1. Follow [Egress installation](egress.md). Back up the Fleet database consistently and preserve the original queue, settings and unit overrides. Upgrade Fleet Guard first. Enable the existing Egress override. Set the comma-separated actor list in `FLEET_NAME_VIEWERS`. Leave `FLEET_NAME_INSPECTOR` empty during collection tests. Recreate only the authorized coordinator service. Verify access denial with a second identity.
2. Upgrade the optional Inspector separately if needed. Upgrade probe core and extension together before enabling any new setting. Use the existing native profile, either `probe` or `probe-isolated`. Old parsers reject unknown settings. Confirm the coordinator advertises `egress_features` containing `flow-names-v1` through authenticated sync. Keep any existing short-flow override.
3. For passive collection install the distribution package providing `libpcap.so.0.8` on the probe. Debian 13 and Ubuntu 24.04 use `libpcap0.8t64`. Older releases may use `libpcap0.8`. Merge [the example](../examples/egress/flow-names.json) into the root-owned `/etc/mojatinysec/egress.json`. Preserve existing container aliases, internal networks and inbound settings. Choose the flags independently. Begin with `send` false. Enabling `process_names` authorizes basenames in the existing stream even when optional name sharing is off.
4. Stage the observer override and start only the optional socket. Restart the observer in the approved window.

```sh
sudo install -D -m 0644 examples/egress/names.conf /etc/systemd/system/mojatinysec-egress.service.d/names.conf
sudo systemctl daemon-reload
sudo systemctl enable --now mojatinysec-names.socket
sudo systemctl restart mojatinysec-egress.service
sudo systemctl status mojatinysec-names.socket mojatinysec-names.service
sudo journalctl -u mojatinysec-egress --since '5 minutes ago'
```

The sensor starts as a dynamic user. It opens a filtered Linux packet socket using CAP_NET_RAW and locks the filter before dropping capabilities. It exits on a failed drop. Inspect `CapEff`, `CapPrm` and `CapInh` in the sensor's `/proc/PID/status` after startup. All three must be zero. The open packet socket remains sensitive. The default observer, Fleet and Inspector receive no packet capability. The sensor has a separate 48 MiB memory limit and a 10% CPU quota. These are ceilings. They do not measure actual cost.

The observer needs access to a live socket holder's proc records. Missing permissions leave evidence unknown. If cross-account inspection is explicitly approved, review [the optional observer-only override](../examples/egress/process-access.conf). Its two capabilities are powerful and persist for the observer lifetime. Only then install it alongside `names.conf`, reload systemd and restart the observer. Preserve proc isolation for the rest of the system. Never grant these capabilities to the sensor or the sync worker. Use no extra privileges for the default deployment.

## Bind a user scope locally

Use an opaque, unique alias for each authorized local account. Derive a binding on the probe from the verified extension. For example, to bind the current local account run the following from the source directory.

```sh
python3 -c 'import os; from mojatinysec_egress.sessions import binding; print(binding(str(os.getuid())))'
```

Put the result in the local mapping under the intended decimal UID. Keep it out of tickets and chat.

```json
{"user_sessions":{"1000":{"alias":"dev-a","binding":"REPLACE_LOCALLY"}}}
```

Any replacement or change of the local passwd file invalidates the association conservatively. Recheck account ownership before renewing it. Give a reassigned account a new alias. A changed effective UID disables approval. A user service has a distinct suffix derived from its service path. Session numbers and tmux clients never enter the selector. The existing short-flow kernel program covers system.slice only. Keep an interactive test connection open through a scan, check one SSH shell and one detached tmux job separately, then repeat with two users. Test one changed UID and a changed program. An ambiguous owner is acceptable. A wrong attribution stops the rollout.

## Verify the evidence

Check `egress_name_coverage` for loss, timeouts, ambiguity and tuple reuse. Verify a known opening before turning on `send`, then repeat with the approved queue and reporting settings. Confirm the counters and name visibility on Fleet within two windows. Stop the optional sensor in a lab and verify that heartbeats and opening counts continue. Use a private test suffix and verify that its name never reaches the outbox or Fleet. Keep names out of exported logs and support bundles.

- Classic UDP and TCP DNS on port 53 require matching questions and answers. The shortest valid CNAME or address TTL wins, capped at 300 seconds by default. A reply received after an opening cannot confirm it. A common resolver often gives host evidence only. A short query, local cache or encrypted resolver can leave the result unavailable.
- TLS covers direct TCP on up to eight selected ports. The first ClientHello is bounded at 16 KiB, 32 pieces, 16 records and five seconds. The helper limits active streams to 128. It treats an ECH indication conservatively, including possible GREASE. No name confirmation is available from UDP/443, STARTTLS, midstream connections or Docker bridge translation. The base counters remain available.
- The collector keeps up to 1,024 pending joins and allows a short timing tolerance around a host opening. Conflicts produce uncertain evidence. Healthy base collection does not imply full DNS, TLS or process coverage. Loss can occur under load. Inspect the share without detail as well as the count of eligible TLS attempts.

## Review and undo

Start a normal seven-, fourteen- or thirty-day study. Keep the existing policy active. After the study ends, enable the exact probe in `FLEET_NAME_INSPECTOR` only with a compatible Inspector. Use **Review process and name**. The ordinary review remains IP-based. A missing or older advisor leaves the name review incomplete. The operator owns each decision and records the reason.

Strict matching requires an exact process, workload scope, protocol, port, visible SNI and matching, valid, directly attributed DNS. Shared session DNS alone cannot confirm a user process. **SNI only** is a deliberate relaxation. A changed peer IP remains visible. An IP reputation alert retains priority. These decisions never vote for bans or change nftables. A new review is required after a concurrent revision. Use **Revision history** to restore an earlier policy as a new revision.

For rollback, pause Egress reporting before revoking transfer consent. Turning off `send` affects future batches only. Securely retain or dispose of already queued detail under the operator's retention decision before reenabling sync. Stop the optional socket and service, remove the new settings and only the overrides created for this feature, reload systemd and restart the observer. Keep the original observer profile. Remove the new Fleet grants. Existing history is retained. A previously confirmed name becomes unverifiable on a probe without evidence.

## Reproduce the development checks

```sh
python3 -m unittest discover -s tests -p test_flow_names.py
PYTHONPATH=.:tests MOJAAGENT_DIR=/path/to/MojaAgent python3 -m unittest test_egress_desk.EgressDeskTests.test_name_profile_round_trip
for mode in base dns tls both; do PYTHONPATH=. python3 tests/benchmark_names.py "$mode"; done
```

The integrated test uses a local model stub, synthetic time coverage, a real private API and read-only MCP. It approves a grouped expectation across two peer IPs, replays six openings with a duplicate delivery and checks two expected, two review and two unverifiable outcomes. Set `MTS_NAME_SCREEN` to a private temporary HTML path for a browser preview. The benchmark measures parser and serialized sample costs only. Measure total CPU, RSS, packet drops, kernel memory, SQLite growth and delivery lag during an extended canary before expanding deployment.
