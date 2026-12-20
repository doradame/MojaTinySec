# Run the policy engine without firewall privileges

The optional systemd profile runs log following, request parsing, detection rules and the Fleet client as the dedicated `mojatinysec-engine` user. The existing `mojatinysec.service` keeps `CAP_NET_ADMIN` for the MojaTinySec table, policy trials, and recovery. The policy engine uses a group-restricted Unix socket. The firewall service checks the peer UID and only accepts typed operations against the current local policy.

Existing deployments can keep their current service profile when upgrading. Validate this profile on a disposable host before moving an enforcing VPS. Start with a policy in observation mode and check that all selected sources and credentials are available to the policy engine.

## Prepare access

After running the regular installer, create the dedicated account.

```sh
sudo systemd-sysusers /usr/local/share/mojatinysec/mojatinysec-engine.sysusers
```

Grant the account traversal on the directories containing configured inputs and read access to the selected access logs and data files. Keep this access through rotation and atomic replacement. A dedicated proxy log directory or a log rotation group for the selected files makes this easier. For example, on a host with a dedicated Nginx log:

```sh
sudo setfacl -m u:mojatinysec-engine:--x /var/log/nginx
sudo setfacl -m u:mojatinysec-engine:r-- /var/log/nginx/mojatinysec-access.log
sudo setfacl -m u:mojatinysec-engine:--x /etc/mojatinysec
```

Apply the read ACL or the dedicated group to any GeoIP, reputation, HTTP guard report and Graylog TLS files the policy engine uses. Bundled feed updaters carry the existing file's group and access ACL forward within the `0640` mode limit. For DB-IP, configure access on the archive the managed link points to. Upgrade the updater scripts and systemd units together so they have `CAP_CHOWN` to retain a configured nondefault group. That capability applies to the updaters. For externally managed inputs, configure access retention in the producer or rotation job. After the first replacement, verify the policy engine can still read the inputs. The policy engine receives its configuration through the socket.

For enrolled probes, make the dedicated account the owner of the actual Fleet credentials file and any Fleet signing key, with mode `0600` or stricter. Preserve the existing enrollment and key contents. For a verifier migrating from the single-service profile, transfer its `quorum-*.json` replay state from `/var/lib/mojatinysec` to `/var/lib/mojatinysec-engine` while the service is stopped. Keep the new directory private and assign the copied files to `mojatinysec-engine`. GeoIP or reputation files that the privileged service also reads need to be accessible to both identities.

## Check both sides of an isolated probe

On versions that list `--firewall-only` in the help for both commands, check the installed configuration as root. The firewall reads the configuration and feed files. In enforcement mode, its doctor also asks nftables to validate the transaction without applying it. Neither command opens the worker's credentials or access logs.

```sh
sudo mojatinysec check --firewall-only
sudo mojatinysec doctor --firewall-only
```

These checks report `scope=firewall`. After the firewall service starts, run `sudo -u mojatinysec-engine mojatinysec engine --check` to validate the active policy, log access and Fleet credentials through the worker's own identity. This reports `scope=engine` and skips kernel validation. The worker gets its active policy through the service socket. When checking a candidate file with `-c`, the worker continues to see the running policy until the candidate enters a trial or the service loads it.

Ordinary `check` and `doctor` still validate Fleet credentials for the calling identity. They can reject an engine-owned secret when run as root. Leave its ownership and permissions intact. On older builds check the installed help and use the checks supported by that build. Record any unverified part separately.

The firewall rechecks queued bans against current exemptions. The worker reports skipped targets under `pending_ban_exempt` separately from `pending_ban_expired`. A skipped target never enters confirmed ban history. The firewall tolerates up to five seconds of clock adjustment and caps the installed lifetime at the configured rule duration.

## Enable and verify

The drop-in starts the worker alongside the firewall service. Keep existing deployment overrides in mind when installing it.

```sh
sudo install -d /etc/systemd/system/mojatinysec.service.d
sudo install -m 0644 /usr/local/share/mojatinysec/mojatinysec-isolation.conf \
  /etc/systemd/system/mojatinysec.service.d/90-isolation.conf
sudo systemctl daemon-reload
sudo systemctl restart mojatinysec.service
sudo systemctl is-active mojatinysec.service mojatinysec-engine.service
sudo -u mojatinysec-engine /usr/local/sbin/mojatinysec engine --check
sudo mojatinysec status --json
```

Inspect both unit journals. Check an ordinary request and a harmless test rule in observation mode. Where relevant, verify a fresh Fleet heartbeat and Graylog audit receipt. In the firewall status, `policy_engine.state` reflects recent authenticated contact. To verify input access, use `engine --check` and review the worker log. The worker's kernel capabilities should be empty as reported by `/proc/PID/status`.

The root service retains its normal trial and rollback commands. Test a trial against a disposable listener, verify the expected temporary ban, and roll back. A trial whose inputs fail the worker's preflight is rolled back. If the worker is unavailable, the firewall service can still manage the installed policy and expire its existing bans. Resume enforcement only after checking the actual worker and ingress on the target.

## Return to the single-service profile

Stop `mojatinysec-engine.service`, remove the installed isolation drop-in, reload systemd, and restart `mojatinysec.service` with its existing config. Before returning a signed verifier to the single-service profile, preserve the current replay state in that profile's state directory using root ownership and mode `0600`. Remove the drop-in before reinstalling a build that predates the isolation option. Keep the current policy and enrollment files for both paths.

## Check an isolated upgrade

Update the native firewall and engine together. Run `engine --check` as the engine account. A root-only check cannot establish that the worker can read its inputs. Keep each credential, PQ profile, private key and pinned key file private and owned by root or the account opening it. When returning to single-service mode, transfer the active credentials back to root with mode `0600`.

For `fleet.report_services` the probe package includes a group drop-in independently of Egress. Install it after creating the account and before starting the timer.

```sh
sudo install -D -m 0644 /usr/local/share/mojatinysec/isolated-services.conf \
  /etc/systemd/system/mojatinysec-services.service.d/90-isolation.conf
sudo systemctl daemon-reload
sudo systemctl restart mojatinysec-services.service
sudo -u mojatinysec-engine /usr/local/sbin/mojatinysec engine --check
```

Check the next service report in Fleet. Remove this drop-in when retiring the engine user.

**Optional peer blocks** run in a separate root service with `CAP_NET_ADMIN`. Keep a dedicated root-owned node file under `/etc/mojatinysec` and set `credentials` in `peer-blocks.json` to that absolute path. Use the same enrollment and verified origin. For signed sessions, point this copy at a root-owned profile with its own root-owned copies of the private key and pinned manager key. Use mode `0600` and root-controlled parent directories. Provision these files from trusted enrollment material. Never follow key paths supplied by a less privileged user as root. Synchronize both copies during rotation. Run `sudo mojatinysec peer-blocks --check` and verify timer logs and the Fleet receipt. Keep the engine free of firewall capabilities.

A trial requires a successful worker preflight for the current generation. The confirmation client waits up to eight seconds for readiness. Check both journals if the worker has yet to acknowledge the candidate. A failed preflight triggers rollback. An unavailable worker cannot confirm. The firewall continues to enforce trial expiration. The isolated firewall also charges local ban submissions against a 4,096-unit burst replenished each minute, at least 32 units per submission. A rejected batch follows the retry path. Consecutive unbans use a separate cursor, preserving detection history.
