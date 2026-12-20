# Operations

## Command reference

Commands default to `/etc/mojatinysec/config.json`. Commands that inspect the firewall or control the installed service generally require administrative privileges.

| Command | Behavior |
| --- | --- |
| `mojatinysec setup` | Discover local listeners and Docker ports, then interactively write a config or trial proposal. |
| `mojatinysec publications` | Compare running containers' host port mappings with the configured approval list. |
| `mojatinysec check` | Validate configuration and load configured data files. |
| `mojatinysec update-reputation PROVIDER` | Validate and publish `reportedip`, `spamhaus-drop`, or `crowdsec` to its configured path. |
| `mojatinysec doctor` | Validate configured feed data, local interfaces, and log access, freshness and rotation. In `enforce`, also validate the nftables transaction without applying it. |
| `mojatinysec check --firewall-only` | Validate policy and feed data without opening worker-owned Fleet credentials. |
| `mojatinysec doctor --firewall-only` | Check firewall inputs and interfaces, including nftables in enforcement mode. Also [check the isolated worker](privilege-separation.md#check-both-sides-of-an-isolated-probe) as its own account. |
| `mojatinysec tls-check HOST` | Verify an endpoint certificate and report the leaf key and the TLS group negotiated by the check. |
| `mojatinysec ruleset` | Print the generated nftables transaction. No firewall changes. |
| `mojatinysec status` | Check the loaded policy's rule IDs, live packet counters, and log source health. Use `--json` for scripts or `--full` for the nftables table and set contents. |
| `mojatinysec explain IP` | Show configured scope, recorded active scope, kernel decision, and matching audit history when accessible. |
| `mojatinysec replay SOURCE < log` | Simulate log-triggered rules for one named source on chronologically ordered input. |
| `mojatinysec preview CANDIDATE` | Compare the configured policy and the candidate using recent log samples. |
| `mojatinysec trial CANDIDATE` | Preflight and temporarily apply an enforcement policy through the running systemd service. |
| `mojatinysec ssh-trial HOST CANDIDATE` | Start a remote trial from a management client and confirm it through a fresh authenticated SSH connection. |
| `mojatinysec confirm` | Save an active trial candidate as the installed policy. |
| `mojatinysec rollback` | End an active trial and restore the previous policy immediately. |
| `mojatinysec unban IP` | Remove a temporary IPv4 ban or the IPv6 `/64` ban containing the address. Clears the saved ban and its decision cooldown. Use `--trial` for the trial set. |
| `mojatinysec clear` | After stopping the service, remove the managed ingress table, saved bans and cached Fleet leases. Live leases may return on sync. Separate Watchdog holds have their own expiry and cancellation. |

## Guided setup

Run `sudo mojatinysec setup` from a terminal. It displays TCP and UDP listeners and the host port bindings of running containers. For a mapping like `8443:443`, select the row for host port 8443. Type the displayed numbers, a manual entry such as `tcp:9443`, `web` to select the suggested web candidates, or `none`. Web suggestions use common web ports and recognized HTTP process names. Review them against your applications. Loopback-only and recognized SSH listeners are excluded from suggestions.

Choose the ingress interfaces and destination IPs, then review the log sources. Enter `remove NAME` to remove a source, for example `remove edge` on an IMAPS-only host. Setup updates lists of explicitly selected sources, removes any rule that loses all its selected sources, and updates the Fleet voting list. Review the changes before saving. A selected protocol and port applies across the chosen interface and destination scope. Review all bindings in a row when multiple services share the same port. Repeating the same setup leaves the file untouched.

```sh
sudo mojatinysec setup --inventory
sudo mojatinysec setup --proposal
sudo mojatinysec preview /etc/mojatinysec/proposed.json
```

`--inventory` prints JSON without prompting or writing a file. Local listener and interface discovery uses `ss` and `ip` from `iproute2`. Docker discovery is optional and uses the local Unix socket at `/var/run/docker.sock`. Use `--docker-socket /absolute/path/to/docker.sock` for a different local socket. Without the Docker CLI or a reachable socket, host discovery still works. Host-network containers appear in the inventory, and their listeners are discovered through the host socket table.

Ordinary setup writes the observation config. `--proposal` writes an enforcement candidate to `proposed.json` beside the installed configuration. Setup also uses a proposal automatically when the installed config is already in enforce mode. Use `--output` to choose a different proposal path. The wizard leaves the running service and the firewall untouched. Apply a proposal separately with `trial`.

## Publish Lock

Publish Lock keeps a newly published Docker bridge port closed to external connections until you approve that host port. It applies to forwarded TCP and UDP connections that take a DNAT path to a matching bridge. The guard is already installed when a new port is published, so enforcement does not depend on polling Docker. Native services such as SSH and container-to-container traffic outside the configured ingress remain outside this guard.

Prepare a candidate and compare it with current publications.

```sh
sudo mojatinysec setup --proposal --publish-lock
sudo mojatinysec -c /etc/mojatinysec/proposed.json publications
sudo mojatinysec -c /etc/mojatinysec/proposed.json doctor
sudo mojatinysec trial /etc/mojatinysec/proposed.json --seconds 300
```

Select only the host ports that should be externally reachable. For example, select `443/tcp` for the public proxy and leave an accidentally published database port out. Choose the external interfaces and add any custom Docker bridge names to the candidate. `publications` reports approval from the selected config, which may be a draft. Use `status` to see the kernel counter in the `publish_lock` chain.

From an external test client, check an approved mapping, an unapproved mapping, and a native service before confirming. Test IPv4 and IPv6 separately if both are exposed. Docker's userspace proxy can accept a connection on the host instead of using forwarded DNAT, including IPv6-to-IPv4 proxying. Direct routing to a container IP, host networking, and Swarm are outside this guard. Keep those paths restricted separately and verify the actual packet path on the target. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

### Load Publish Lock before Docker

After confirming an enforced Publish Lock policy, enable the optional systemd bootstrap on hosts that should require the guard before starting Docker. It applies the publication chain from the installed configuration, independently of logs, feed loading, and the long-running MojaTinySec service. A bootstrap failure prevents `docker.service` from starting. Keep management access available for the first reboot check.

```sh
sudo mojatinysec publish-lock-rules
sudo systemctl enable mojatinysec-publish-lock.service
sudo systemctl start mojatinysec-publish-lock.service
```

Verify the ordering and the approved and unapproved paths when testing reboot on the target host. Confirm that a fresh SSH login from the management network succeeds after reboot and during a Docker restart. If MojaTinySec is already running when Docker starts, the bootstrap checks the live rule expressions against the installed policy's fingerprint. With a matching policy record and missing or changed rules, it waits up to eight seconds for the daemon to reconcile them. `publish_lock_bootstrap_waiting` records the discrepancy. Docker starts after verification succeeds. If the check times out, inspect and recover the firewall before starting Docker again. Complete or roll back an active policy trial before restarting Docker.

On a host that uses a full nftables replacement, include the output of `mojatinysec publish-lock-rules` inside the same firewall replacement transaction. Refresh that exported fragment after policy changes. A full replacement performed elsewhere can leave a gap before the daemon reconciles its table.

## Compare, trial, confirm

1. Copy the installed configuration, make the changes in the copy, and run `preview`. The default window is 60 minutes. Use `--minutes` from 1 to 1440 and `--limit` from 0 to 1000 to control the report. The report identifies unreadable logs and samples truncated by size. Feed comparisons use today's configured data, and the output lists observed direct sites separately from the port scope. A log line without listener information cannot prove which site shares which port.
2. Set the candidate mode to `enforce` and start a trial. The default duration is 300 seconds. Use `--seconds` from 10 to 3600 to set a different window. The installer-managed service must be running with the current installed config loaded. If an observation-mode service finds a leftover MojaTinySec table, stop and clear it before starting a trial.
3. Test from a separate client against the relevant listeners. Use `status`, `explain`, and journald to inspect results. A block is applied on the scope selected before DNAT. Check trusted exceptions and any other services sharing those ports.
4. Run `confirm` before the deadline to save the policy, or run `rollback`. The service restores the previous policy if the trial expires. The systemd stop hook can recover an interrupted trial from its saved rollback state.

Keep edits in the candidate file until confirmation. MojaTinySec retains bans already in its regular sets. Bans generated during a trial use separate sets and are removed at confirmation or rollback. The installed configuration is written atomically on confirmation.

When a trial keeps an existing feed source and selection, the configured feed change limits apply to its data. A different feed path, country selection, or CSV score threshold is evaluated as part of the proposed policy. If a feed file changes during a trial, confirmation waits until the running service successfully reloads the current file. Check the journal for a rejected update, restore the last valid file or stage a validated replacement, then retry confirmation while the trial is active. [Feed change budgets](configuration.md#reputation)

### Confirm through a fresh SSH connection

Run the command **from your management machine**, using the same SSH hostname or alias you normally use for the VPS. The target needs a running MojaTinySec service and CLI that support protected SSH trials, an absolute path to the candidate on the target, and either a root SSH login or permission to run the installed command with `sudo -n`. The management machine needs OpenSSH, a trusted host key for that destination, and SSH credentials that work without prompts, such as a key available through your SSH agent.

```sh
python3 mojatinysec.py ssh-trial my-vps /etc/mojatinysec/proposed.json --seconds 120
```

The first SSH connection starts the timed trial. Check your other required listeners while the trial is active. Answer `y` to request confirmation. The command then opens a second SSH connection with multiplexing disabled and asks the service to confirm that specific trial. `--yes` authorizes confirmation as soon as the second login succeeds. Use it for automation when SSH is the required external check.

If the login fails or you decline confirmation, the existing timer restores the previous policy. You can also use `mojatinysec rollback` from an authorized console. The service requires the matching trial ID for confirmation, so a plain `confirm` cannot complete a protected trial. If the second connection loses the confirmation reply, verify the journal or installed configuration after access returns. The server may have completed the confirmation before the connection closed.

### Check a TLS certificate and the negotiated group

Run the check from the network whose path you want to test. It uses the OpenSSL command-line client with its current trust store and verifies the server name or IP. Add `--ca-file` for an internal CA. The check opens a TLS connection and sends no application request.

```sh
mojatinysec tls-check admin.example.net
mojatinysec tls-check internal.example.net --port 8443 --ca-file /path/to/ca.pem --json
```

Check the result in this order.

1. **Certificate verification.** Fix an untrusted chain, name mismatch or expired certificate at the TLS endpoint. A valid certificate nearing expiry produces a renewal advisory. Verification failure exits with status 1.
2. **Session key exchange.** `X25519MLKEM768` and `SecP256r1MLKEM768` are examples of hybrid TLS 1.3 groups. If confidentiality must survive for years and the test negotiates a classical group, consider enabling a hybrid group at the terminating proxy and retest from representative clients. A result of `unknown` means the diagnostic cannot classify the negotiated group from this OpenSSL version's output. [Hybrid TLS 1.3 groups](https://www.rfc-editor.org/rfc/rfc10024.html)
3. **Certificate authentication.** A leaf key on P-256 remains classical even when the handshake uses a hybrid group. The result also reports the leaf's issuer signature algorithm. For post-quantum authentication, assess the entire certificate chain and the clients that must trust it. [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

The negotiated group describes the tested connection. A CDN, load balancer or HTTPS proxy can terminate TLS and establish a separate connection to your origin. Test each TLS leg relevant to your deployment.

## Read the audit output

```sh
sudo journalctl -u mojatinysec.service -o cat
sudo mojatinysec explain 192.0.2.20
```

`would_ban` and `would_block` describe simulated or proxied decisions. `ban` records a log-triggered ban applied to a kernel set. Configured static filtering happens in the kernel and contributes to nftables counters. The service does not emit a userspace log for every dropped packet.

To sample dropped packets from reputation feeds in enforcement mode, set
`reputation.log_drops` to `true` and apply the policy through a trial. Read the
source IP (`SRC=`) and feed name from the kernel journal:

```sh
sudo journalctl -k -g 'mojatinysec (reputation|reportedip|spamhaus_drop|crowdsec) '
```

Each feed, protocol, and address family has a limit of two log entries per minute
with an initial burst of two. Packet drops and counters continue at full rate.
These kernel records are local and include source IPs. The option defaults to off.

On a live nftables error, `ban_batch_failed` or `ban_set_full` indicates a retry. For each set, `ban_set_full` is logged at most once per minute, with an `attempts` count that includes the suppressed failures. Retries continue while logging is rate limited. The daemon keeps following its current log files while each address family has a separate retry budget. The queues are bounded. `ban_queue_full` counts decisions that could not be queued and `pending_ban_expired` counts decisions that reached their expiry before installation.

### Firewall status and recovery

The service reads the managed chains directly about every two seconds in enforcement mode. Large sets are checked separately. It reloads the policy and unexpired bans saved under `/run/mojatinysec` if the table disappears, a managed chain is flushed, or its expected rules differ. Traffic can pass during the recovery interval. The saved bans survive service restarts within the same boot and are cleared by reboot or `mojatinysec clear`.

The `status --json` field `state` is `active` when the rule expressions and every expected set have passed verification for the current load and the service confirms the verification record. It is `unverified` while initial checks are pending or when a previous service version supplied no set inventory, `degraded` when a check fails or its baseline is unavailable, and `absent` when the table is confirmed missing. `pending_sets` lists the sets still awaiting a check. `table_present` and `rules_loaded` are `null` if the command cannot read nftables, and the command exits with status 1 after printing the report. The `rule_verification` field identifies expression-level and identifier-only checks. The service captures rule expressions after a successful policy load, excludes packet and byte counters from the comparison, and retries baseline capture after reapplying the policy. Packet counters can reset when the chains are rebuilt.

`set_verifier` reports `running` when the enforcing service confirms that it supplied the current set verification record. A stopped service or one that fails to answer the local status request reports `unavailable`. With rules still loaded, the overall status is then `degraded`. Cached set results remain visible with their check times. During a restart, a record change or a mixed-version upgrade, the result can be `unverified` until the service and record agree.

`policy_mode` is the mode from the last service record. `rules_loaded` reports rules present in MojaTinySec's managed chains. Retained rules keep filtering after a change to `observe`. In that case the status is `degraded`, and an observation-mode systemd service emits `firewall_table_present_in_observe` at startup. Use the explicit [procedure for returning to observation](#upgrade-or-disable-enforcement) when you intend to remove the retained policy.

### Log source health

`status --json` includes a `log_sources` map when the running service can provide it. With process isolation, both the firewall service and policy engine must support reporting and the engine heartbeat must be fresh. Each entry shows its state, the UTC Unix timestamp of the last complete line read, that line's age in seconds, and whether the reader is following a rotated file. The timestamp and age are `null` before the first complete line. Health describes reading activity. Check the `invalid_event` and `stale_event` counters in the journal to diagnose input that arrived but could not be used by policy.

The service emits one `source_silent` warning when a source exceeds its configured silence interval and a `source_resumed` event when a complete line arrives. `source_rotation_stalled` reports a suspected failed reopen even if the reader can still process the old file. `source_rotation_recovered` indicates that writing to the active file has resumed. These events also go to Graylog when configured.

`doctor` warns about empty or stale active files and potential writer access problems. It exits with an error when the uncompressed `.1` file is at least five seconds newer than the active file. During a failure, use the [rotation checks](logging.md#docker-log-paths-and-rotation) from the writer's host or container context.

The service checks the contents and definition of one MojaTinySec set at a time in a read-only background worker. It waits five seconds between checks and allows up to 90 seconds for an nftables set dump. For dumps larger than 256 KiB, a separate local process decodes and compares the data with its own 60-second timeout. The `set_checks` field reports the last check time and result. A set without usable verification data is recorded as `unverified` with a null check time. The main loop discards a result superseded by a policy change or a relevant unban. A detected mismatch stays degraded until the repaired set passes a new check, and a policy reload requires fresh results across the inventory.

For timed entries, the service compares the kernel's remaining lifetime with the expected deadline. It allows for whole-second rounding, the time spanned by the dump and the measured load time. A successful timeout repair emits `firewall_set_reloaded` with `reason: "expiry differs"`. Regular and trial ban checks restore missing unexpired entries from the ban journal and repair individual timeouts only for leases that still match the checked journal snapshot. The set check treats entries outside that snapshot as untracked. If a ban-set definition differs, `firewall_set_repair_required` identifies the set for operator review. Inspect it with `sudo nft -j list set inet mojatinysec ban4`, substituting the reported set name. Replacing it automatically could discard untracked entries. The service emits `firewall_set_verified` once a previously degraded set passes a check again.

`explain` checks nftables set membership and looks for matching MojaTinySec records in the past seven days of available journal history. Kernel and journal permissions are independent. A missing trigger can mean that the matching audit event is outside retention or that the kernel ban outlived the available journal.

### Graylog

For a GELF UDP input, use `graylog.host` and optionally `graylog.port` (default 12201) in the instance configuration. While sending events, MojaTinySec refreshes the hostname resolution every five minutes. If a refresh fails, it retries after 30 seconds and keeps using the last known address while that socket is usable. The local log remains available independently of the UDP destination. GELF UDP is best effort. [Graylog GELF documentation](https://go2docs.graylog.org/current/getting_in_log_data/gelf_format.html)

For direct encrypted forwarding, enable TLS on a GELF TCP input, keep the null-byte delimiter enabled, and set `graylog.transport` to `tls`. The client checks the collector's certificate and hostname. It uses the system trust store or the optional absolute `ca_file` path. Set `server_name` when the address used to connect differs from the name on the certificate. For mutual TLS, give it both `client_cert` and `client_key` as absolute paths and protect the private key. Configure the Graylog input to trust the issuer of the client certificate. TLS failures keep the audit log available in journald and appear as `graylog_tls_unavailable`. Use a journal shipper for durable remote delivery. [Graylog GELF format](https://go2docs.graylog.org/current/getting_in_log_data/gelf_format.html) · [Graylog inputs](https://go2docs.graylog.org/current/getting_in_log_data/inputs.htm)

`graylog.source` sets the sender label indexed in Graylog as `source`. It defaults to the machine hostname. For events tied to an access log, `log_source` contains the name of the source from the MojaTinySec policy. After validating the JSON, run `sudo mojatinysec -c /etc/mojatinysec/config.json audit-test node-01-check` and look for `event:graylog_test AND verification_id:"node-01-check"` in Graylog. The command exits with an error when the sender cannot complete a send. Confirm delivery in Graylog before relying on the input. Restart the instance to read the new configuration and confirm subsequent audit events arrive. Fleet Guard uses the same block in a separate audit file. [Coordinator setup](fleet.md#forward-coordinator-audit-to-graylog)

Local events `graylog_queue_full` and `graylog_delivery_dropped` count events excluded from a full queue or discarded after a transport failure or during its retry delay. On shutdown or audit reconfiguration, `graylog_shutdown_dropped` counts events still in the queue when the bounded drain ends. The `dropped` field covers events the sender explicitly discarded. Check ingestion separately in Graylog.

## Troubleshoot

| Symptom | What to check |
| --- | --- |
| Service starts but reports no events | Check the actual host file path, rotation, source format, source name in rules, and timestamps. The service follows new entries on startup. |
| Requests appear in the log but never produce direct bans | Compare `ip` with `peer_ip`, inspect the ingress mode, check the selectors, and verify that the IP is outside the trusted exemptions. |
| A ban is recorded but traffic still reaches the service | Verify the incoming interface, protocol, original host port, destination IP family, and whether the upstream proxy changes the peer. Confirm that the request comes from outside the host network namespace. |
| A country policy blocks an expected client | Check exemptions, effective IP, and GeoIP data. In `geo.mode: "allow"`, an unmapped IP is outside the permitted countries. |
| `doctor` or `explain` cannot access the kernel | Check effective `CAP_NET_ADMIN` in the host network namespace. Some development containers lack it even when running as root. |
| A dynamic unban changes nothing | Check the static country policy and the reputation feed. Add a trusted CIDR exception only if the client is within your intended network audience. |

## Upgrade or disable enforcement

Record `mojatinysec --profile` when supported. A routine upgrade preserves the installed components. Check [native host profiles](releases.md#native-host-profiles) before adding Fleet functionality. Rerun `sudo ./install.sh` from the updated checkout, then use `sudo systemctl restart mojatinysec`. The installer preserves the existing config and reloads the unit definitions. MojaTinySec normally retains the nftables table across a stop or restart, including existing bans that have yet to expire.

To remove enforcement and return to observation, stop the service, clear its table, set the config to `observe`, then start the service again.

```sh
sudo systemctl stop mojatinysec
sudo mojatinysec clear
sudoedit /etc/mojatinysec/config.json
sudo systemctl start mojatinysec
```

## Feed and installation safeguards

Native reputation update units have a three-minute deadline. DB-IP allows seven minutes for its bounded curl retries. Individual Python transfers have a 75-second deadline and CrowdSec gzip responses are limited on both sides of decompression. The last accepted policy remains active after a rejected file. Publish a corrected replacement to trigger a new parse. If all feed paths are under `/etc/mojatinysec`, install the bundled `mojatinysec-feed-sandbox.conf` as a drop-in for each relevant CrowdSec or reputation updater. Review custom paths first. The drop-in restricts writes and hides home and temporary directories.

DB-IP locks the directory itself. It preserves archives by default. To retain only recent managed archives, explicitly set `DBIP_KEEP_ARCHIVES` in the DB-IP update unit environment to a number from 2 through 24. After publication the updater keeps the newest dated entries, the active archive and its previous target. Store independent backups elsewhere.

Use an operator-owned or root-owned regular file for `--signers`. Remove group and other write permissions. A symlink is rejected. The helper snapshots this file before fetching, protects the previous receipt and known installed files during promotion, then flushes the receipt and its directory. For releases predating inventories, a complete previous file list may be unavailable. Keep a host backup and prefer a forward upgrade.
