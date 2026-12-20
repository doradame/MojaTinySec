# Fleet rule inventory and signed transport pilot

**Experimental and disabled by default.** Use disposable identities in an isolated environment while the transport awaits independent review. An unsigned probe continues to report its existing summary. Full definitions can reveal application routes and should be shared only after reviewing their scope.

## What the operator sees

Open **Probes** to see the last request the coordinator verified for each registered identity. **Awaiting signed sync** means a key is registered without a verified heartbeat. **Summary only** is a valid sharing choice. **Details enabled** records an attempted transfer, so check inventory freshness separately. Standard HTTPS means the coordinator has no registered application key for that identity. The badge does not measure the gateway’s negotiated TLS group.

Choose **Ban rules** and a probe to see local and customized rules first. Select a rule to load its definition. Use **Compare across probes** to compare the same name across authorized probes. You can also search by exact name from the fleet view. The overview skips full definitions, and the selected view includes the threshold, time window, duration, HTTP methods, exact paths, prefixes, statuses, event, distinct-path requirement, order, log sources and voting eligibility. A rule with a disabled vote is still monitored. A trial or coordinator voting pause overrides eligibility. A proxied source supports observation only. The inventory describes configuration. Use local status and the audit log to verify enforcement.

The coordinator compares effective definitions with its current catalog. A known name with different detection criteria or duration is customized. The display shows the catalog value followed by the configured value. Explicit source assignments and vote settings are separate. A name outside the catalog is local. This comparison cannot identify the original author or infer whether a person or an AI created a rule. The coverage denominator excludes missing, stale and incomplete detailed reports. It includes both observing and enforcing probes.

With SSO, open **Access → Profiles → Read rule definitions**, select the individual probes, review and confirm. Existing profiles, operators and outbound readers start without this permission. It works with Egress disabled. Removing the permission takes effect on the next request. Revoking a probe removes its grants even if its name is reused. Without the Access editor, SSO sessions receive summaries only. The shared Basic dashboard credential can read all shared definitions. Use SSO for individual access control. Detailed definitions stay out of the general dashboard JSON export. Existing bounded summaries, including thresholds and condition counts, retain their original dashboard visibility rules.

## New installations and existing policies

A fresh installation copies [the starter policy](../examples/config.json) only if the configuration file is absent. It starts in observe mode. The [optional catalog](../examples/fleet-probe-rules.json) remains available for individually reviewed sites. Existing configuration and vote selections remain unchanged.

| Starter rule | Condition on one source and client group | Window | Ban duration if enforced |
|---|---|---:|---:|
| git-config-probe | Three 400, 403 or 404 responses on the configured Git path | 60 s | 900 s |
| login-failures | Five POST responses with 401 on the example login route | 60 s | 900 s |
| backup-artifact-survey | Three distinct backup or database export paths | 90 s | 900 s |
| deployment-config-survey | Two distinct deployment configuration paths | 90 s | 900 s |
| developer-credentials-survey | Two distinct developer credential file paths | 90 s | 900 s |

The Git example also enables `log_first`. Check the local `rule_first_match` count before evaluating the ban threshold. The three new families count only GET and HEAD with 403 or 404. The Git example previously triggered on one event for an hour. The new thresholds are project choices to validate locally. OWASP provides [guidance on backup exposure](https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/03-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information/) and [authentication monitoring and throttling](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html). These guides do not prescribe these numerical thresholds.

Review site-specific paths and benign monitoring traffic first. Keep ordinary users sharing an IP or IPv6 /64 in mind. A successful response for a sensitive path warrants a separate exposure review. The login example assumes the application actually uses that route and response status. Application-side throttling, MFA and account-level monitoring remain necessary. Preview candidate changes locally and keep new rules out of `fleet.rules` during evaluation. Observe mode alone can still send eligible votes.

## Communication boundaries

The optional pilot requires a Linux probe, curl built with OpenSSL 3.5 or later, and a Python environment with ML-DSA-65 support for each process that reads Fleet credentials. Tests used cryptography 51.0.1. The coordinator image pins Python 3.13 on Debian 13 and hash-checked wheels. The standard library and standalone installation retain their original role. Check the Python interpreter used by the running probe and by the optional peer-block timer. Both must see the provider and the private key.

- The client requires TLS 1.3 and the single hybrid [X25519MLKEM768 group](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/). The [curl transport](https://curl.se/docs/manpage.html#--curves) verifies the certificate and hostname, ignores proxy environment variables and does not follow redirects. An incompatible endpoint fails closed. The encryption boundary is the HTTPS endpoint. In the SSO topology Caddy sees the plaintext and forwards it over private loopback. Keep that listener private. The public TLS certificate can still use a conventional signature.
- Each protected enrollment and sync request and successful response uses a detached [ML-DSA-65 signature](https://csrc.nist.gov/pubs/fips/204/final) through the cryptography library. The request binds the origin, route, credential digest, timestamp, random nonce and exact body. The reply binds that request and the returned bytes under a separate signature context. The API accepts a clock difference of up to 30 seconds and records consumed nonces in SQLite. Synchronize clocks. The coordinator signs HTTP 400 rejections of authenticated sync requests in a separate context. Only a verified rejection allows the signed client to retry without optional reports. This retry still uses signed transport. Pending signed votes wait for the signature extension and its matching acknowledgment. Unsigned errors, unexpected signatures and excessive clock differences cannot retire a vote. Older managers may return unsigned errors. Upgrade the manager first.
- The manager pins a distinct probe public key before accepting its signed requests. A pinned identity cannot switch to bearer-only sync. A shared key across probe identities is rejected. Legacy nodes with no pin continue using their existing enrollment and sync contract. Quorum voting signatures, authorization for Watchdog and local enforcement limits retain their own roles.
- This is an application integration under evaluation. It has no independent security review. It does not provide end-to-end encryption beyond a TLS terminator, attest the probe host or prevent a compromised endpoint from reporting false information. Treat instance keys, TLS infrastructure, the manager database and backups as sensitive. Do not log request headers, tokens or raw inventories.

## Provision one isolated pilot

Use a throwaway manager and probe first. Keep a consistent database backup and copies of the previous image, executable files, configuration, credentials and key files. Use the same HTTPS origin on both sides. A certificate renewal or proxy rollout should preserve hybrid TLS and the unmodified signed JSON bodies. Both sides need at least 5 KiB of space per signature header and 32 KiB of request body capacity.

1. In the manager runtime, generate its key as the service account. Use the directory containing the Fleet SQLite database. In a container run the commands inside the image with its persistent state volume mounted. The utility refuses to replace existing key files.

```sh
cd /opt/mojatinysec
python3 mojatinysec_pq.py generate /var/lib/mojatinysec-fleet/fleet-pq.key
```

2. Independently generate the probe key in its own protected directory. Use the probe interpreter that has the ML-DSA provider installed.

```sh
python3 /usr/local/sbin/mojatinysec_pq.py generate /etc/mojatinysec/pilot.key
```

3. Exchange only the two `.pub` files through a separate authenticated management channel. Verify their fingerprints independently before accepting them. Keep all files owned by the relevant service account with mode 0600. Place `fleet-pq.key.pub` in the probe configuration directory and `pilot.key.pub` in the manager state directory. Never send private keys through the enrollment code, deployment logs or chat.

4. Prepare this private JSON file at `/etc/mojatinysec/pq.json` on the probe.

```json
{
  "private_key": "/etc/mojatinysec/pilot.key",
  "manager_public_key": "/etc/mojatinysec/fleet-pq.key.pub"
}
```

5. Check the probe **as the account that will run it**. Also check the optional peer-block worker if enabled. Verify time synchronization on both hosts. The command checks the local profile, provider, curl backend and key files without contacting Fleet. Confirm the printed fingerprints independently. Run the manager commands as its service identity in its own runtime.

```sh
# Probe
python3 /usr/local/sbin/mojatinysec_pq.py check /etc/mojatinysec/pq.json
# Coordinator
python3 mojatinysec_pq.py status /var/lib/mojatinysec-fleet/fleet.sqlite3 pilot
python3 mojatinysec_pq.py fingerprint /var/lib/mojatinysec-fleet/pilot.key.pub
```

For a new probe, reserve its exact case-sensitive name with an invitation. On the manager run the following command using that name. For an existing enrollment coordinate this step with a maintenance window. Pinning immediately rejects legacy requests for that identity. Set `PROBE_SHA256` to the independently verified public fingerprint. Repeating the same binding is safe. A different key requires explicit rotation.

```sh
python3 mojatinysec_pq.py require /var/lib/mojatinysec-fleet/fleet.sqlite3 pilot /var/lib/mojatinysec-fleet/pilot.key.pub --expected "$PROBE_SHA256"
```

6. For a new probe add `--pq /etc/mojatinysec/pq.json` to the usual `fleet join` invocation. For an existing probe preserve the existing URL and token and add `"pq": "/etc/mojatinysec/pq.json"` to its private Fleet node credential file. Enable `"report_rules": true` in the separate `fleet` object of the main policy only after reviewing all configured route names. Use `check` and `doctor` before restarting the test probe. Verify two-way sync, the signed section of Ban rules and the optional peer-block poll. Check for normal heartbeat and inventory refresh after five minutes.

7. To stop sharing definitions, disable `report_rules` while keeping signed sync working. The next negotiated inventory withdraws the details. Revocation also removes the report. Key pins persist across revocation. For an emergency response revoke the identity, isolate the affected host and provision fresh keys under a new identity. For a disposable lab rollback restore the complete, matched pre-pilot state offline. Never silently remove signature requirements or restore stale live quarantine and nonce state.

## Planned probe key rotation

Use a maintenance window. Keep the existing manager key and probe token. Prepare a new probe key under a fresh filename, build a second private profile and run `check` under the service identity. Compare the candidate fingerprint with `fingerprint` on the transferred public file. Obtain the old fingerprint with `status`. A planned rotation requires both values.

Pause the probe's Fleet exchanges and optional peer-block timer, allow in-flight exchanges to finish and stop the coordinator for the database change. Keep host recovery access and check the local firewall before the interruption. On Compose use a one-off coordinator container with the same state mount and the Python entrypoint. Run the following in the coordinator environment.

```sh
python3 mojatinysec_pq.py rotate /var/lib/mojatinysec-fleet/fleet.sqlite3 pilot /var/lib/mojatinysec-fleet/replacement.pub \
  --current "$OLD_PROBE_SHA256" --expected "$NEW_PROBE_SHA256"
```

The transaction replaces the pin and clears the previous signed status and detailed inventory. It retains the signature requirement, nonce history and enrollment. Activate the new profile atomically on the probe, start the coordinator and resume the probe. Verify two signed syncs, the desired sharing state, the peer-block timer and a fresh report. Only then retire the old key. If the planned migration fails and both keys remain trusted, use the same command with the fingerprints reversed and the original public file, and restore the old profile. For suspected compromise revoke the identity and provision a new one. Manager key replacement still requires coordinated offline reprovisioning of all signed clients.

## Delta delivery and privacy

No detailed definitions leave a probe unless the local flag, signed channel and remote capability are all present. The first update compares revisions. The capability is `rule-delta-v2`. Upgrade both ends of a disposable pilot together. The original v1 preview and v2 do not negotiate detailed reports with one another. Fleet returns per-entry fingerprints and serialized sizes when it needs changes. Deletions and shrinking rows go first so replacements fit within the same 128 KiB limit. The probe sends only changed entries and explicit removals, plus metadata when order, policy mode, trial state or log source scope changes. An acknowledged summary uses a small reference on subsequent signed heartbeats even when full reporting is off. A change to the sharing preference requires a fresh confirmation. A withdrawal is retried until the coordinator acknowledges the accompanying summary. A lost acknowledgment, client restart or missing row triggers reconciliation. The manager hides partial state until the complete digest agrees. It never imports reported data into enforcement.

The protocol allows 128 rules, 128 source identifiers and 128 KiB per snapshot. Each item must fit one 12 KiB update. The existing 32 KiB sync limit still applies. Templates containing query strings, fragments or control characters in effective paths are excluded by validation. Avoid secrets in paths or event names. The report excludes log filenames, raw request records, credentials, private keys and unrelated configuration. Review [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) before sharing.

Signed revision checks run every five minutes. Details expire from the view after fifteen minutes and old inventory rows are pruned on sync after a day. Missing reports should be investigated independently of vote counts. The legacy summary continues to show up to 24 names.

## Failure handling and polling

A signed probe needs a fresh verified peer-block reply to recreate a missing firewall table, even during a network outage. An error leaves any installed table alone. Check the last successful sync, table presence and remaining expiry times after a restart. Legacy cache behavior is unchanged. Before pinning, confirm that the actual coordinator service account can read its own key. The pin command checks the key as its invoking user. Probes and manager need different keys.

On signed sync, invalid or expired service and Pulse samples are excluded and reported as `services_error` or `pulse_error` without acknowledging the rejected data. Other valid core data can still be accepted. On invalid rule data the manager can acknowledge a valid core sync while reporting `rule_error`. The client logs the rejection and pauses the optional transfer for 60 seconds. A heartbeat alone cannot confirm a policy update. The previous stored report may still appear until it becomes stale. Reports over 15 minutes old or more than 30 seconds in the future are hidden.

Keep `fleet.signed_idle_seconds` at 5 for time-sensitive response. On a signed test identity try 10 or 15 to save bandwidth after a successful quiet exchange. The probe checks local queues every five seconds. Pending signals, local bans, outstanding rule pages, new pulse samples and queued egress data can shorten the wait. Failed core syncs and active leases use the ordinary interval. Remote changes, including Watchdog commands, can take up to 10 additional seconds to reach an idle probe at 15. Network and processing delays apply separately. The independent peer-block timer is unchanged.

## Reproduction

Run the tests from a reviewed checkout in an isolated Linux network namespace with only loopback available. The Caddy test uses temporary identities, a disposable database and fixed local listeners. It requires the path to a trusted Caddy binary. No external target is supported.

```sh
python3 -m unittest discover -s tests -p test_pq_rules.py -v
PYTHONPATH=. LAB_CADDY=/path/to/caddy python3 tests/fleet-pq-loopback.py
PYTHONPATH=. python3 tests/benchmark_fleet_pq.py
```

Check for skipped tests on platforms without hybrid TLS or ML-DSA support. Measure the additional dependency footprint separately from the native script budget. A base64 signature occupies 4,412 bytes in each direction per successful exchange, even when the rules are unchanged. At a continuous five-second interval the signatures alone account for approximately 152 MB per probe per day across both directions. At fifteen seconds the estimate is 51 MB. Additional traffic includes headers, payloads, TLS, retries and separate peer-block polls.
