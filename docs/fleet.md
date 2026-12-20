# Fleet Guard

Fleet Guard correlates selected log-triggered rules across MojaTinySec probes. The default quorum is two distinct probes in ten minutes. A confirmed public IP is quarantined for 15 minutes and can be dropped on the receiving nodes' configured ingress ports. Each decision applies to one IPv4 or IPv6 address. Existing local allow rules retain precedence.

## Fleet console

Open the question below the navigation bar for help with the current task. On small screens, **Menu** shows the current section and opens the full list. The console keeps optional tools out of the menu when they are unavailable to your account. For optional evidence review and follow-up checks, see [Inspector](inspector.md).

Open the coordinator URL after signing in. The console uses the language in the URL first, then the saved Fleet profile preference, then the browser's preferred supported language with English as fallback. Choose **Italiano** or **English** in the header. Bookmark `/?lang=it` or `/?lang=en` to keep that preference. Links carry the language, filters and time range. Authelia stores its own language preference on the login hostname.

The console is read-only by default. Manual refresh is the default. Choose a 30, 60 or 120 second interval to keep a view updated. Bookmark the resulting URL to keep the interval. Each refresh reads the coordinator without polling probes or making an online IP lookup. A recent dashboard update does not guarantee a fresh report from every probe. Check the age of individual reports.

On **Overview**, operators with map access can switch to **Control room**. This mode brings the map and timeline together. It refreshes every 30 seconds if no interval is selected. Exit with Escape or the room button. The browser requests the same authenticated page and updates the overview in place, keeping map zoom, filters and endpoint selection where available. A failed request leaves the previous view visible with a warning. A session that has expired may require signing in again. The chart and selected map period use browser local time. Reports marked UTC remain UTC.

**Fleet** links to probe status. **Fleet protection** counts online probes reporting Fleet enforce mode. Open it for network blocks and per-probe confirmations. A missing or stale receipt cannot confirm application. **Local blocks** counts retained events from the first displayed hour, including the current partial hour. Filters can narrow that value. **Inspector** counts high and medium open cases in the operator's Inspector scope. Its scope can cover fewer probes than Fleet. A disabled model still allows evidence checks. Without Inspector this card shows Watchdog coverage.

Timed refresh and the interactive Overview use local scripts allowed by CSP hashes. A hidden tab, a selection, an open detail or a pending interaction can pause updates. On older views an edit pauses reloading until submission or navigation. Settings, confirmations and POST results stay still. Regular dashboard requests can keep a visible session active. Lock your screen when leaving it unattended.

See [Fleet integrations](fleet-integrations.md) for network labels, manual IP checks, ReportedIP, Graylog and private MojaAgent settings. The [SSO guide](fleet-sso.md#fleet-guard-sign-in) covers the optional remembered session.

| View | What to check |
| --- | --- |
| Overview | Start with **Needs attention**. Check recent syncs, active quarantines, Pulse alerts and Watchdog coverage. Missing or stale measurements do not count as fresh. |
| Probes | Choose a name to isolate one probe. Expand **Monitoring** to compare its version, negotiated features, sources, local rules and voting rules. Local policy and Fleet mode are independent. |
| Ban rules | Pick a probe and expand a rule. Follow **Investigate events** to check that rule on the same probe. |
| VPS & TLS | Check the listening address, port and ingress path against reported controls. Open the certificate and key exchange explanations separately. |
| Health & exposure | Compare fresh Pulse samples, open Watchdog health and findings, inspect the latest action outcome and check temporary HTTP guards. Older probes may provide only part of this information. |
| Investigate | Follow an address from a signal to its witnesses and active quarantine. Signals cover the last hour. The quorum window may be shorter. A reported local ban records a past event and may have expired. |
| Outbound | Use **Filters** to select a probe, period and destination. Check attribution and sample coverage before learning a baseline or blocking a peer. |
| Access | [Prepare a named profile and test the login](fleet-sso.md#add-a-user-and-restrict-their-network) with an access administrator. |
| History | Switch between 24 hours and seven days. Compare gaps in heartbeat coverage with quarantine outcomes and reported local bans. |

For example, select a probe, open **Investigate**, and enter a public IPv4 or IPv6 address and the exact rule name. IP and rule filters apply to event lists. A quarantine matches a probe and rule together only if the same witness reported both. Filters run before the 100-row limit per event list. The active quarantine count includes all matches.

**Export JSON** downloads the filtered snapshot across all views. The `capped` field identifies truncated lists. Treat downloads and filtered URLs as operational data. They can identify clients, hosts, ports and rule names. Keep them out of public issues. This export is separate from the redacted MCP view.

With [explicit SSO operator access](fleet-sso.md#optional-console-actions), an administrator can also pause or restore voting and release a Fleet quarantine after reviewing the target. Enrollment, revocation and signed Watchdog responses remain CLI operations.

An enrolled probe can report its locally configured [temporary HTTP guards](http-guard.md), including the exact request scope, revision, and expiry.

Heartbeat history keeps one sample per probe per five-minute interval, with the most recently reported mode and applied count in that interval. Blank intervals indicate that the coordinator received no heartbeat. The history includes expired quarantines, manual releases, and withdrawals after a probe is revoked. During probe sync, SQLite prunes samples and quarantines older than seven days and caps the quarantine history at 8,192 records. The dashboard displays the latest 100 ended quarantines for the selected range. On upgrade, the coordinator adds the history tables to the existing database and imports the leases still stored there. Heartbeat history starts with the first sync after upgrade.

## Read the Control Room

With [Egress enabled](egress.md#choose-the-dashboard-audience) and traffic access to at least one active probe, open **Overview → Control room** or **Panoramica → Sala controllo**. On the next refresh a lost session or reduced map scope clears the old view and reloads.

| Question | Where to look |
| --- | --- |
| Is the host online and protected? | Compare heartbeat, automatic enforcement mode, Pulse and Watchdog separately. A recent heartbeat can coexist with missing data. Manual peer blocks have their own confirmation. |
| Is the chart complete? | Open **Check coverage / Verifica copertura**. Review each probe’s last complete window and inbound report. A dash means no sample. Zero means no matching attempts in a sample. Amber marks missing contributors, reported loss or a completed hour with fewer than 55 samples per probe. |
| How recent is the map? | The chart can show the last hour by minute. Select an hourly interval for map detail. Map times use browser local time. Evidence and expiry tables label UTC. An old or absent window after 150 seconds warrants checking the observer, queue and Fleet sync. |
| What did the process do? | Routes count attempts by probe, direction, peer, protocol and destination port across workloads. The latest label can explain only one observation. Use **Details** and filter Outbound by process and workload to verify. Incoming country aggregates cannot identify a program or IP. |
| Why do totals differ? | Overview follows Fleet filters. The chart follows the selected traffic probe. Search and protocol narrow the map and its ranked list. The chart also counts observations outside the displayed routes. Local ban markers depend on opt-in history. |

A peer action opens [a separate review](egress.md#authorize-manual-peer-blocks). A requested block can still be pending or unconfirmed. Verify the controlled path independently before relying on it.

## Manage access from the console

On a private coordinator behind the trusted Authelia gateway, set `FLEET_ACCESS_ADMINS` to a comma-separated list of exact Authelia usernames. Configure at least one `FLEET_DASHBOARD_OPERATORS` entry. Recreate only the coordinator after changing environment settings. The feature is off by default. Access administrators can grant themselves or other users Fleet operator, integration and network block privileges. Treat them as trusted administrators. Only deployment configuration controls this recovery role. Access administrators cannot be suspended in the console.

For [email invitations](fleet-invitations.md), deploy the optional SSO overlay and set a preferred language on the profile. The recipient chooses their password on the login hostname.

1. Open **Access** and select a profile or choose **Add user**. Enter the exact identity returned by Authelia. Set allowed IPs or CIDRs for that person. An empty field accepts any network after SSO. Follow the [login and network checks](fleet-sso.md#add-a-user-and-restrict-their-network) before enabling a new account.
2. Select global roles. **Fleet operator** allows voting and quarantine changes across Fleet. **Integration admin** manages the configured integration service. By default other authenticated dashboard users retain general read access. Set `FLEET_REQUIRE_PROFILE=1` to require a named profile, including profiles provided by deployment defaults.
3. Grant **Read rule definitions** only for individually approved probes. This can reveal application paths. The permission is independent of Egress, applies only with [detailed reports](rule-inventory.md), and is cleared on probe revocation. Choose map and outbound permissions per probe. **Read** includes observations, **Manage** adds baseline and review actions, and **Manage and block** adds peer blocks when the probe supports them. Both write levels require the global operator role. Choose **All current and future probes** to replace the individual selection with one level for every active probe, including future enrollments. Returning to per-probe mode captures only the current list.
4. Review the effective permissions and confirm within three minutes. A concurrent change or a change to the probe list requires reopening the editor. Suspension denies subsequent Fleet requests, including exports. It leaves the Authelia account and previously applied rules intact.

Profiles inherit the deployment's operator, integration, block and outbound settings until first saved. A saved profile overrides those settings for that username and persists in the coordinator SQLite database. Changes apply immediately on the single coordinator. The console displays the last 20 changes and stores the last 500. Back up the database before upgrades. With Authelia, disabling the editor restores environment role grants but retains saved suspensions and network restrictions. Strict profile mode requires the editor. Older builds may reject newer profiles or ignore these controls. Before downgrading, enforce equivalent restrictions independently at the gateway, reconcile role grants and restore a compatible private backup or clear network fields and reset languages to **Browser default** using the current editor. Keep the gateway closed to unverified users until denial tests pass.

## Explain a ban

1. Open **Probes → Ban rules** (**Sonde → Regole di ban**). Pick one probe. Check the report time, local policy, Fleet mode, voting state and quorum separately. A stale report describes an earlier configuration.
2. Expand a rule. The probe checks the rules in order. A request can match an exact path **or** a prefix. All other configured conditions must also hold. The first rule to reach its threshold wins. A rule can count matching events or distinct paths within its time window. Counters are separate per rule, log source and client (one IPv4 address or one IPv6 /64). Local allow rules take precedence.
3. Read the effect. For example, five matching events in one minute on a direct source can trigger a 15-minute local ban in `enforce`. In `observe` the probe can still vote for an eligible direct match. Proxied sources only observe. A trial pauses voting. The shared quarantine targets one address and has its own quorum and expiry. The receiving probe needs Fleet enforcement to drop the address.
4. Choose **Investigate events**. Check the witness list and times. Follow a rule name back to its latest reported settings. An older event may predate a policy change. If the event is missing, check the selected period, [local reporting](#local-ban-history) and the probe journal.
5. Check **VPS & TLS** for current port coverage and **Health & exposure** for missing reports. Standard ban ports exclude separate geographic port policies. Manual traffic blocks have [their own scope](egress.md#authorize-manual-peer-blocks). Use `status` and `doctor` on the host for live checks.

After both sides negotiate `ban-rules-v1`, the probe includes a summary for up to 24 rules and 24 named sources. Method and status lists show up to six and twelve values respectively. Path and prefix counts, and the presence of an application event condition, replace the actual strings. Standard port numbers appear only with `fleet.report_services` outside a trial, up to 24 per protocol. The summary yields to other reports within the 32 KiB request limit. When only names arrive, check **Monitoring** and the next sync before inspecting the local configuration. Fleet cannot reconstruct missing thresholds from a rule name.

## Local ban history

Set `"report_local_bans": true` in the probe's `fleet` configuration to report successful direct-ingress rule bans on public client addresses. Upgrade the coordinator and each reporting probe, including both services on probes that use process isolation. In **Local ban history**, select **24 hours** or **7 days** to see when each reporting probe applied a ban, its log source, rule and client IP. Reporting is independent of voting permission, the vote rule list and quarantine quorum. Trial bans, observe-mode decisions and feed matches are excluded.

The coordinator stores up to 8,192 events for seven days and displays the newest 100 in the selected range. Collection starts when enabled. Each probe buffers up to 512 entries in memory, sends batches after capability negotiation and retries until the coordinator acknowledges the batch. Restarting the probe loses unsent events. A full buffer drops new reports and increments the source's `local_ban_history_queue_full` counter.

## Versions and monitoring inventory

The experimental [signed rule inventory](rule-inventory.md) adds access-controlled definitions in **Ban rules**. Select a probe and a rule to load its paths, event and source names. The **Probes** view distinguishes a registered key, the last verified request and the sharing preference. With hybrid TLS, ML-DSA-65 signatures and explicit reporting enabled, the probe sends changes to the effective definitions. Both peers on the signed channel advertise `rule-delta-v2` in place of `ban-rules-v1`. It includes summary support and keeps the existing traffic features within the 16-entry capability limit. Legacy peers continue to negotiate summaries independently.

The build suffix reflects the modules installed for that role. A probe and a coordinator from the same commit can have different suffixes. Compare negotiated capabilities before enabling a feature. The dashboard identifies the running coordinator and each reporting probe by MojaTinySec version and build fingerprint. Use `mojatinysec --version` on a host to identify the installed executable. The build suffix comes from the packaged Python files and changes when their contents change. Fleet protocol versions identify the wire format independently of the software build.

Open **Monitoring** on a probe to see the capabilities shared with the coordinator, the active log policy mode, log source names and ingress types, configured local rules, eligible fleet vote rules, and the settings for ReportedIP and HTTP guard reporting. The inventory reflects the probe's configuration. File access and live firewall state can be checked locally with `doctor` and `status`. Each displayed inventory list contains up to 24 entries, with the full totals shown. Absolute log paths and credentials stay on the probe.

A trial pauses the dispatch of buffered votes while heartbeats and snapshot downloads continue. A request dispatched before the pause can still complete. After confirmation or rollback, buffered votes for still-enabled rule names resume until their original expiry. The probe reports discarded votes for disabled rules as `fleet_signals_discarded` with reason `vote_rules_changed`. In the isolated profile, the engine checks the firewall service's current policy before each batch and holds the votes when it cannot verify that policy.

Upgrades can be rolled out one node at a time. The first sync uses the original v1 payload. The coordinator advertises its capabilities on the authenticated response, and the probe sends compatible inventory and guard details in later syncs. A probe that uses the original payload displays **Unreported** in the version column and continues to exchange votes and quarantines. Older coordinators continue to handle the original payload. A historical coordinator that already accepts HTTP guard reports can still receive them.

Coordinators advertising signal acknowledgments confirm the exact batch after processing it. Once a running probe sees that capability or a receipt, it requires a matching receipt to retire a batch. Once a signing probe sends signatures, it requires receipts for both the signals and signatures for the rest of that run. Valid lease and feed snapshots can still be applied while receipts are pending. A probe that initially syncs with an earlier coordinator uses the existing legacy behavior and retires signals after accepting a valid snapshot. Look for `fleet_signal_ack_unconfirmed` while a receipt is missing or incorrect, and `fleet_signals_expired` when pending signals reach their existing lifetime limit.

Enrollment and each probe sync request have a four-second overall deadline, including address resolution, TLS and receipt of the response. A timed-out sync keeps the unconfirmed batch for retry and reports a `fleet_sync_failed` event subject to the normal audit rate limit. TLS certificate verification and standard HTTPS proxy environment settings apply.

After an intentional rollback to a coordinator without receipts, a probe restart negotiates legacy behavior from the first sync. Pending signals are held in memory. Confirm that voting probes have synced against the outgoing coordinator before a planned restart. When shutdown or a Fleet configuration change closes a session, `fleet_signals_discarded` counts signals still queued or unconfirmed at that moment. The coordinator may already have processed an unconfirmed batch. Applying a Graylog-only change to a running policy keeps the Fleet session and its pending signals. Abrupt process termination can still discard the in-memory queue.

For a dashboard protected by Authelia with verification email through Resend, use the [Authelia deployment](fleet-sso.md).

Exposure Watchdog summaries and signed responses negotiate separate capabilities on the existing authenticated probe sync. The optional MCP server reads a local exported view over stdio. Follow the [Watchdog setup and rollback guide](watchdog.md) for observations, Shadow, and signed holds.

## Public HTTPS deployments

Fleet Guard supports direct TLS and public TLS termination at a reverse proxy. The coordinator bounds the TLS handshake to five seconds and gives HTTP parsing and response I/O a shared eight-second deadline. It accepts a 32 KiB JSON body within a 64 KiB total input budget. There are 16 connection slots. At most 12 can be occupied by dashboard or unauthenticated traffic. A verified join or sync releases its preliminary slot and retains a worker until completion. This leaves capacity for work already authenticated. It cannot guarantee new connections during a distributed flood. Direct TLS allows four concurrent connections per IPv4 address or IPv6 /48. The private Authelia listener requires Caddy to overwrite `X-MojaTinySec-Edge-Peer` with the socket peer on every route and allows six requests per source. Each source shares 40 admissions per second with a burst of 80, including probes behind the same NAT or IPv6 /48. Stagger upgrades and use a buffering gateway on public deployments. Review the [Nginx example](../examples/fleet-nginx.conf) for independent API and dashboard limits. The coordinator reports the first admission limit immediately. It counts additional limits by reason in `fleet_admission_limited` events and emits pending counts after the 30-second reporting interval, even if traffic has subsided.

The probe uses a four-second HTTPS transport timeout. The bundled HTTPS smoke test uses that same value as its end-to-end sync budget. Dashboard reads finish their SQLite transaction before decoding probe reports, so that part of rendering releases the database for syncs. [Fleet availability verification](security-verification.md#fleet-https-availability)

The coordinator checks the probe credential before reading the sync body and checks it again inside the write transaction. The original join and sync payloads, response fields, and enrollment credentials work across rolling upgrades. The bundled Caddy profile puts deadlines on the public connections and buffers the bounded probe request before forwarding it. A loopback listener without trusted peer attribution keeps the shared connection limit. On a custom Authelia gateway, enable `--trusted-edge-peer` only if the proxy overwrites `X-MojaTinySec-Edge-Peer` with its immediate connection source. Keep upstream admission controls on public gateways where ingress needs to be limited before forwarding. [Caddy upstream header settings](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers)

## Standalone coordinator with Docker Compose

Use a DNS name covered by a trusted certificate. Point its A or AAAA record at the selected interface, according to the intended access path. Each probe needs access to the HTTPS port and a synchronized clock.

Create a local environment file outside the repository. Set these values for the real host.

```dotenv
FLEET_FQDN=fleet.example.com
FLEET_BIND_IP=192.0.2.20
FLEET_HTTPS_PORT=8443
FLEET_STATE_DIR=/srv/mojatinysec-fleet/state
FLEET_CERT_DIR=/srv/mojatinysec-fleet/tls
FLEET_REPORTEDIP=1
```

The Compose defaults bind the published port to loopback. Set an explicit reachable host address for remote probes. For an IPv6 binding, use the address as `FLEET_BIND_IP`; Compose uses a named host-IP field. HTTPS terminates inside the container. The container runs as UID/GID 10001 with a read-only root filesystem, a writable private state directory, a read-only TLS mount, and all capabilities dropped.

```sh
sudo install -d -o 10001 -g 10001 -m 0700 /srv/mojatinysec-fleet/state /srv/mojatinysec-fleet/tls
```

Issue a Let's Encrypt certificate for the FQDN with your ACME client. HTTP-01 uses port 80, even if the dashboard runs on 8443. DNS-01 provides automatic renewal through a supported DNS API when port 80 is unavailable. An existing reverse proxy can also handle ACME independently. [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/) · [Certbot guide](https://eff-certbot.readthedocs.io/en/stable/using.html)

Copy the current certificate chain and key into the TLS directory with restricted ownership and permissions. These commands assume Certbot issued a lineage named `fleet.example.com`.

```sh
sudo install -o 10001 -g 10001 -m 0644 /etc/letsencrypt/live/fleet.example.com/fullchain.pem /srv/mojatinysec-fleet/tls/fullchain.pem
sudo install -o 10001 -g 10001 -m 0600 /etc/letsencrypt/live/fleet.example.com/privkey.pem /srv/mojatinysec-fleet/tls/privkey.pem
```

Use a Certbot deploy hook for this lineage to copy the renewed pair and restart the Compose service. Run the two copy commands inside the hook using paths under `$RENEWED_LINEAGE`, then run `docker compose --project-directory /absolute/checkout --env-file /absolute/fleet.env -f /absolute/checkout/fleet.compose.yml restart coordinator`. Keep that hook and the environment file root-owned. [Certbot deploy hooks](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates)

Run these from the checkout. The init command saves the dashboard password to a new mode `0600` file in the mounted state directory. Use the actual host value of `FLEET_STATE_DIR` to retrieve it locally, move the password into your password manager, and remove the temporary file.

```sh
docker compose --env-file /absolute/fleet.env -f fleet.compose.yml build
docker compose --env-file /absolute/fleet.env -f fleet.compose.yml run --rm coordinator init --output-file /var/lib/mojatinysec-fleet/dashboard-password
docker compose --env-file /absolute/fleet.env -f fleet.compose.yml up -d
```

Open `https://fleet.example.com:8443` and sign in as `admin` using the generated password. For a TLS check, `curl -sS -o /dev/null -w '%{http_code}\n' https://fleet.example.com:8443/` should return `401` for an unauthenticated request. Use the same Compose file and environment for all coordinator commands. The original public URL is stored in SQLite and included in issued invites.

## Coordinator behind an existing HTTPS reverse proxy

Install the [native coordinator profile](releases.md#native-host-profiles) with `--profile coordinator`. Compose already packages the server. The installed CLI can run the same coordinator as an unprivileged local user. Store the database in a directory owned by that user, and initialize it with the reverse proxy's public HTTPS URL and port.

```sh
private_dir=$(mktemp -d)
state="$private_dir/fleet.sqlite3"
mojatinysec fleet --state "$state" init --url https://fleet.example.com:8443 --output-file "$private_dir/dashboard-password"
mojatinysec fleet --state "$state" serve --bind 127.0.0.1 --port 8878 --reportedip
```

Signed host installs supply `mojatinysec-fleet.service` for this topology. For a fresh native deployment, initialize it from a root shell. Store the bootstrap password in a root-private directory outside the service's state.

```sh
bootstrap_dir=$(mktemp -d /root/mojatinysec-fleet.XXXXXX)
mojatinysec fleet --state /var/lib/mojatinysec-fleet/fleet.sqlite3 init \
  --url https://fleet.example.com:8443 --output-file "$bootstrap_dir/dashboard-password"
systemctl enable --now mojatinysec-fleet
```

Import the password into your password manager and remove the bootstrap copy after import. If an earlier setup put the password under `/var/lib/mojatinysec-fleet`, move it to root-private storage before starting the unit. The unit runs with a dynamic unprivileged user, an empty capability set, and a private state directory. Use a systemd drop-in to change its port or disable the ReportedIP refresh.

For a persistent deployment, use a fixed private state directory and supervise the command as an unprivileged service. Forward `/`, `/v1/join` and `/v1/sync` to the loopback listener. Preserve `Authorization`, cap request bodies at 32 KiB, and avoid logging Authorization headers or request bodies. Let the proxy handle the certificate and TLS policy. The CLI accepts `--tls-cert` and `--tls-key` for a direct TLS listener on any selected IP and port.

The [Nginx example](../examples/fleet-nginx.conf) bounds dashboard request rate per client and across the gateway, and limits concurrent dashboard requests to four. Enrollments and probe syncs use separate locations and skip the dashboard rate budget. Adapt the sample hostname, port and certificate paths, then run `nginx -t` before reloading. The client key uses Nginx's actual connection address. If you have an upstream load balancer, configure real-IP handling exclusively for that trusted upstream. Tune the dashboard limits for operators sharing an address. [Nginx request limits](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html) · [Nginx connection limits](https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html)

`--output-file` takes an absolute path in an existing private directory and refuses to replace an existing file or symlink. With it, `fleet init` in Basic authentication mode writes the password alone, and `fleet invite` writes the complete invitation. Authelia manages its own login credentials. If you omit the option, the commands retain their existing terminal output. Use a private, unrecorded operator terminal for that workflow.

## Forward coordinator audit to Graylog

The coordinator writes JSON audit events to its local service log. It reports `fleet_auth_denied` for rejected probe requests and `fleet_dashboard_auth_failed` for failed dashboard sign-ins. On a direct TLS listener, repeated failed Basic credentials from a single IPv4 address or IPv6 /64 receive HTTP 429 and are counted in `fleet_admission_limited`. Valid credentials continue through normal authentication. Behind a Basic reverse proxy the backend reports the first failure and aggregates further failures in the `count` field. Apply per-client limits at the gateway using the client address the gateway has verified. The bundled SSO profile handles dashboard authentication through Authelia.

To enable direct GELF forwarding in Compose, place an `audit.json` file next to the SQLite state database. Both Compose profiles mount this directory at `/var/lib/mojatinysec-fleet`. On the host, use the active `FLEET_STATE_DIR` and make the file readable by the coordinator with owner and group `10001:10001` and mode `0600`.

```json
{
  "graylog": {
    "host": "graylog.example.net",
    "port": 12201,
    "transport": "tls",
    "source": "fleet-prod"
  }
}
```

Use the same [TLS and client certificate settings as for an instance](operations.md#graylog). Certificate paths must be readable inside the coordinator runtime. With Compose, mount certificate material read-only or put it in a protected subdirectory of the state mount. Keep the audit file and credentials outside the source checkout. Without an audit file, the coordinator uses local logging. If the file cannot be loaded, the coordinator logs `fleet_audit_config_invalid` and continues to operate with local logging. The `audit-test` command fails for invalid configuration.

To mount the CA and optional client credentials outside the state directory, add a Compose override like this. Use a private host directory and grant the coordinator UID 10001 read access, including traversal of the mounted directory. A directory owned by UID 10001 with mode `0700` and a client key owned by UID 10001 with mode `0600` are sufficient on a standard Docker host. In `audit.json`, use the corresponding container paths, such as `/run/mojatinysec-graylog/ca.pem` for `ca_file`.

```yaml
services:
  coordinator:
    volumes:
      - type: bind
        source: /srv/mojatinysec-fleet/gelf-certs
        target: /run/mojatinysec-graylog
        read_only: true
        bind:
          create_host_path: false
```

With the deployed Compose profile and its usual options, including the override if used, run `docker compose -f fleet.sso.compose.yml run --rm --no-deps coordinator audit-test fleet-prod-check`. The SSO gateway must already be running. Confirm `event:graylog_test AND verification_id:"fleet-prod-check"` in Graylog.

Recreate the coordinator with `docker compose -f PROFILE up -d --no-deps coordinator` and your deployment options if you added or changed a mount. Restart it if you only updated a file in an existing mount or on a native deployment. Verify `fleet_coordinator_started` in Graylog and a fresh probe sync. Coordinator messages include `component:fleet_coordinator` and report enrollments, quarantines and witness names, administrative changes, and refresh activity.

### Graylog on the native systemd coordinator

Save the native audit JSON in a root-owned private directory such as `/etc/mojatinysec/fleet-audit/`. Keep its mode and any client key at `0600`. Use `sudo systemctl edit mojatinysec-fleet.service` to pass the files to the service's dynamic account.

```ini
[Service]
LoadCredential=fleet-audit.json:/etc/mojatinysec/fleet-audit/audit.json
# Add these entries for a private CA or mutual TLS when the input requires them.
# LoadCredential=graylog-ca:/etc/mojatinysec/fleet-audit/ca.pem
# LoadCredential=graylog-cert:/etc/mojatinysec/fleet-audit/client.pem
# LoadCredential=graylog-key:/etc/mojatinysec/fleet-audit/client.key
ExecStart=
ExecStart=/usr/local/sbin/mojatinysec fleet --state /var/lib/mojatinysec-fleet/fleet.sqlite3 --audit-config %d/fleet-audit.json serve --bind 127.0.0.1 --port 8878 --reportedip
```

Preserve the deployed state path, port and flags if they differ from the stock unit. In the native JSON, set `ca_file` to `"credential:graylog-ca"` for a private CA. For mutual TLS set `client_cert` and `client_key` to `"credential:graylog-cert"` and `"credential:graylog-key"`. systemd supplies the selected files at startup. Existing absolute paths remain supported when the service can read them. [systemd credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec#LoadCredential=)

Restart the coordinator and confirm a fresh `fleet_coordinator_started` event from this service in Graylog, and a fresh probe sync. Check its journal for `fleet_audit_config_invalid`, `graylog_tls_unavailable` and delivery losses. Running `audit-test` from the host shell checks the caller's access. The service's startup event checks delivery from the actual unit and its credential mounts. Keep administrative passwords and invitation files outside the service state directory. Use a private, trusted state directory for the SQLite database and its sidecars.

## Enroll one probe

1. Check `mojatinysec --profile`. On a new or standalone host install the [probe profile](releases.md#native-host-profiles) with `--profile probe` before requesting an invitation. The coordinator profile can also enroll. Prepare its local ingress rules and log sources first. Choose existing rule names suitable for correlation, such as a repeated authentication attack or a path that your application never serves.
2. On the coordinator, issue a named invitation in a private file. It is valid for ten minutes and can enroll one node. For Compose, the file below appears under the host's `FLEET_STATE_DIR`. A native coordinator can use another private directory writable by its service account.

   ```sh
   docker compose --env-file /absolute/fleet.env -f fleet.compose.yml run --rm --no-deps coordinator invite vps-staging --output-file /var/lib/mojatinysec-fleet/vps-staging.invite
   ```

3. Transfer the invitation file through a private channel. On that VPS, put it in a protected directory with mode `0600`. Repeat `--rule` to select more than one rule. Omit all rules for a recipient that only receives fleet decisions. Add `--reportedip` if this probe should use the coordinator's ReportedIP snapshot.

   ```sh
   sudo mojatinysec fleet join --coordinator https://fleet.example.com:8443 --invite-file /absolute/private/vps-staging.invite --rule high-confidence-probe --reportedip
   sudo mojatinysec doctor
   sudo systemctl restart mojatinysec
   ```

4. Check that the probe is online and in `observe` in the dashboard, then remove the invitation copies. The join command saves the unique probe token in a separate protected file. A lost enrollment response can be retried with the same invitation and local token before the invitation expires. To enroll from a private terminal, omit `--invite-file` and paste the invitation into the hidden prompt. That workflow also works with older probe builds that predate `--invite-file`.

Fleet settings live in the same policy JSON. The coordinator receives the IP, rule name, and observation time from explicitly selected rules on direct-ingress logs. Feed matches, Wazuh alerts, proxied sources, and trial events stay out of fleet votes. A probe in `observe` can still vote when its operator has selected fleet rules. On the receiver, `fleet.mode: "observe"` logs matches without adding fleet firewall rules. Use a normal policy trial with `fleet.mode` and the main `mode` both set to `enforce` to test activation. The nftables timeouts still expire when the coordinator is unreachable.

### Local snapshot limits

Upgraded probes limit the remote policy they accept, including when a legacy coordinator sends it. Existing configuration files inherit these defaults. Override them under `fleet.limits` on each probe when sizing a deployment.

| Key | Default |
| --- | ---: |
| `max_quarantines` | 4,096 addresses |
| `max_quarantine_ttl` | 3,600 seconds per lease |
| `max_quarantine_changes_per_minute` | 4,096 additions or expiry extensions in a rolling minute |
| `max_continuous_quarantine` | 86,400 seconds of consecutive lease coverage |
| `max_reportedip_ips` | 200,000 addresses |
| `max_reportedip_changes` | 20,000 changed addresses when replacing a feed that still has active entries |

The TTL limit uses the earlier of the probe's clock and the coordinator timestamp. If a snapshot exceeds a limit, review the `fleet_snapshot_rejected` audit event. The previous accepted entries keep their original expiries, and the other remote snapshot can still be accepted. Local policy and trusted exemptions continue to apply. Tune limits using the existing fleet's size and turnover before rolling out to enforcing probes.

The systemd profiles retain quarantine renewal history under their existing state directories. The rolling-minute budget survives a service restart within the same boot. A still-valid lease keeps its original continuous coverage limit after a restart. The firewall service also records the last applied Fleet snapshot under `/run/mojatinysec`. During a service restart or trial rollback within the same boot, it can restore unexpired entries with their remaining lifetimes when the enrollment file and Fleet acceptance settings match. A build upgrade first needs to apply a snapshot before that snapshot can be recovered. Fresh syncs still pass the local budget checks. An invalid budget file emits `fleet_budget_state_unavailable` and pauses Fleet updates for that component while local policy continues.

Use `fleet revoke vps-staging` on the coordinator to invalidate a probe's token and retract its active quarantines. Use `fleet release IP` to end a specific quarantine and clear its recorded votes. Connected probes reconcile with the coordinator on their next sync. Keep abandoned local probe credentials protected until removed.

Coordinator-side voting permission is independent of the probe's local rules. Existing enrolled probes retain their default permission during upgrades. Use `fleet invite --observer vps-staging` to enroll a probe that can sync and receive quarantines with its outgoing votes disabled. Use `fleet vote-permission vps-staging deny` to withdraw a probe's votes and quarantines issued with its evidence while keeping its enrollment. Use `allow` to restore permission. Only observations stamped after the recorded grant can contribute, so votes queued during suspension are discarded when an offline probe returns. Check **Voting** in the dashboard. Deploy a coordinator build with voting permissions before using this feature. During coordinator rollback, check that the restored build supports both voting permission and the grant timestamp before relying on them.

## Require independently verified quarantines

A probe can require locally trusted Ed25519 evidence before accepting quarantines. Each vote covers the fleet realm, enrolled witness name, observed IP, rule, and observation time. The coordinator relays the evidence. A verifying probe checks the signatures, freshness, and its own quorum before using the existing local snapshot limits and allowlist. [Ed25519 specification](https://www.rfc-editor.org/rfc/rfc8032.html)

1. Upgrade the coordinator first. Existing probes and policy files keep working through the same sync endpoint. Install `python3-cryptography` on probes participating in signed voting or verification.
2. Choose a unique realm name and use it on each participating probe. On each voting host, generate its key and record the public key printed by the command. Use the existing enrolled name from the Fleet dashboard.

   ```sh
   sudo apt install python3-cryptography
   sudo mojatinysec fleet vote-keygen /etc/mojatinysec/fleet-vote.key
   ```

3. Add a `quorum_proof` block inside the existing `fleet` configuration. A signing-only probe supplies `realm` and `signer`. A verifying-only probe supplies `realm` and `trusted_keys`. A probe can do both. Transfer each public key directly from its voting host to the receiver using an operator-controlled channel. Keep each private key on its own host.

   ```json
   {
     "realm": "production-edge",
     "signer": {"probe": "edge-a", "key": "/etc/mojatinysec/fleet-vote.key"},
     "trusted_keys": {
       "edge-a": "<64 lowercase hex characters from edge-a>",
       "edge-b": "<64 lowercase hex characters from edge-b>"
     },
     "minimum_votes": 2,
     "max_vote_age": 1800
   }
   ```

4. Validate with `mojatinysec check` and `mojatinysec doctor`. Restart the participating probes to read their config. Enable signing before selecting a verifier in `fleet.mode: "observe"`. Check `fleet_quorum_configured` and verify a chosen quarantine from the trusted witnesses appears in that probe's `fleet_synced` audit with `signed_quorum: true`. Review `fleet_snapshot_rejected` with snapshot `quorum_proof` if evidence is missing or fails the local trust policy.
5. To revoke a key, remove it from the receiver's trust configuration and restart affected receivers. Preserve the required number of distinct trusted voters when rotating keys. Revoke the retired enrollment or suspend its voting permission on the coordinator as appropriate.

The local quorum defaults to two and can require up to ten distinct witnesses. `max_vote_age` defaults to 1,800 seconds and limits the quarantine's effective expiry based on the witness timestamps. Probes can shorten a lease. An unchanged proof cannot extend its accepted expiry or reintroduce a withdrawn or expired lease. The bundled systemd unit preserves this replay history under `/var/lib/mojatinysec` across restarts. A foreground probe without a systemd state directory keeps it in memory. Signed responses carry up to 128 quarantines with up to ten witnesses each. Size the feature using observation on the deployed fleet before enforcing.

A probe configured with `trusted_keys` requires signed evidence even when the coordinator is rolled back. Legacy and signing-only probes keep their existing lease behavior. ReportedIP forwarding has its own local limits. Its independent opt-in `fleet.reportedip` defaults to `false`. Enabling it trusts the coordinator to supply reputation entries outside the signed quorum. The probe emits `fleet_reportedip_outside_quorum` at startup and during input checks when both features are enabled. A receiver can use a locally sourced reputation feed if its policy requires independent provenance. The verifying probe still depends on the coordinator for evidence availability, and a quorum of compromised trusted signers can issue a valid proof.

## Select and review probe rules

The [optional web probe rules](../examples/fleet-probe-rules.json) cover secret files, repository metadata, database admin tools, WordPress files, and management endpoints. A rule requires two or three different exact paths in 90 seconds from the same IPv4 address or IPv6 /64, on the same log source. It counts only GET or HEAD requests that returned 403 or 404. One mistyped URL, repeated requests to a single path, and generic login failures alone do not satisfy these rules.

Copy the relevant entries into the `rules` array of a candidate configuration and add `sources` with the names of the access logs you reviewed. Select families for endpoints that should be absent on those sites. For example, use the WordPress rule on a site without WordPress. If one log covers sites with different applications, use separate logs or choose families absent on all those sites. Exempt the addresses of authorized security scanners when appropriate.

Run `mojatinysec -c /etc/mojatinysec/proposed.json check` and `mojatinysec preview /etc/mojatinysec/proposed.json` against representative access logs. Review the matching client addresses, sources, and rules before putting the candidate into enforcement or adding its names to `fleet.rules`. A probe in observation mode can still vote on rules named in `fleet.rules`, so leave the new names out of that list during review. A vote from one probe still has to meet the coordinator's quorum with other probes before a quarantine is issued.

## Reputation data

`FLEET_REPORTEDIP=1` checks for the public ReportedIP snapshot once per day and shares validated data with opted-in probes. `fleet refresh-reportedip` refreshes it manually. The CSV retains attribution and its original expiries. If a snapshot is temporarily unreadable, the coordinator logs `fleet_reportedip_unavailable` and continues syncing quarantine decisions. Probes keep their previously accepted ReportedIP entries until each entry expires. Remove a probe's local `reputation.reportedip_file` and disable its ReportedIP timer when switching that probe to the central feed. Other provider connectors remain local. [ReportedIP attribution and provider terms](../THIRD_PARTY.md#ip-geolocation-and-reputation-data)

## Coexist with Wazuh

Use MojaTinySec to enforce web ingress rules and Wazuh to monitor host events, file integrity and endpoint health. On machines running both, audit the existing Wazuh Active Response rules. Keep MojaTinySec events out of Wazuh automatic firewall responses to avoid duplicate bans. A stock Wazuh `firewall-drop` is address-based and can affect other services on the endpoint. If you need strict port separation, scope individual responses explicitly. An allow rule in MojaTinySec cannot override a drop elsewhere in the host firewall. [Wazuh response scripts](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/default-active-response-scripts.html)

If Wazuh already collects the complete journal, its collector has this source already. For selective collection, add this block under `<ossec_conf>` in the Wazuh agent configuration and reload the agent through the normal deployment workflow.

```xml
<localfile>
  <location>journald</location>
  <log_format>journald</log_format>
  <filter field="_SYSTEMD_UNIT">^mojatinysec[.]service$</filter>
</localfile>
```

Verify receipt and decoding on the Wazuh manager with `wazuh-logtest` before adding alert rules. Track local `ban`, `fleet_quarantine_received`, `fleet_applied` and `fleet_sync_failed` events for investigation. Give these events alert rules without attaching an Active Response. Verify from a separate client that the intended web test is blocked and SSH management remains reachable. The coordinator container logs are available through `docker compose logs coordinator`. [Wazuh journald collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/journald.html) · [Wazuh JSON decoding](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html)

## VPS services and TLS

**VPS & TLS** shows each participating probe's local interface addresses, non-loopback listeners, Docker publications when collected, and the controls for each original ingress port. Select a probe to see the port and certificate tables. A new coordinator can still receive old heartbeats. Older probes display **Unreported** until upgraded and explicitly opted in.

### Preview on the probe

Use the installed `services` command with the actual configuration. Without `--publish` it prints a local preview. Only supply TLS hosts that you operate or are authorized to check. Each `--tls HOST PORT` runs the existing [certificate and session check](operations.md#check-a-tls-certificate-and-the-negotiated-group) from that probe. An optional `--ca-file` selects a private trust store. Up to four endpoints are supported. Omit these flags for local inventory only.

```sh
sudo mojatinysec services
sudo mojatinysec services --tls app.example.org 443
sudo mojatinysec services --docker-socket /var/run/docker.sock
```

Docker inspection requires privileged local access. The stock timer omits it. Keep the existing Watchdog timer and engine privileges unchanged. A manual Docker preview does not update the recurring sample.

### Opt in one probe

1. Upgrade the coordinator and both local components of an isolated probe. Confirm `services-v1` support and that the dashboard audience can see the internal address inventory. Add `"report_services": true` **inside** the existing `fleet` object, leaving its credentials and mode unchanged. Run `sudo mojatinysec check` and use the normal [policy update procedure](operations.md#compare-trial-confirm). Reports pause during a policy trial.
2. To include TLS, create a drop-in with `sudo systemctl edit mojatinysec-services.service`. Use the example below with approved names. For an isolated installation, also set `Group=mojatinysec-engine` in the same `[Service]` section so the reporting engine can read the group-readable snapshot. This service runs separately from policy evaluation. It needs local firewall inspection privileges.
3. Start the collector once. Verify the timestamp, expected probe and missing data in **VPS & TLS** before enabling the timer. The probe sends only a changed report after capability negotiation when it fits in the remaining sync budget.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/sbin/mojatinysec services --publish --tls app.example.org 443
```

```sh
sudo systemctl daemon-reload
sudo systemctl start mojatinysec-services.service
sudo systemctl status mojatinysec-services.service
sudo systemctl enable --now mojatinysec-services.timer
```

The service writes `/run/mojatinysec-services/report.json` atomically. A report contains up to 32 local addresses with global scope (possibly private), 48 bindings, ingress interfaces and destination constraints, configured controls, service health and the selected TLS summaries. The total counts the bindings seen by the bounded observer. A limited list can omit ports. No certificate bytes, raw errors, process names, credentials or allowlist entries are sent. The report is separate from the MCP exposure view and the general JSON download. All authenticated dashboard readers can inspect the inventory.

### Interpret the evidence

- **Active** means that the sample matched the recorded scope and the running firewall passed the live verification checks. **Trial** indicates a temporary policy. **Observe** records intent. **Unverified** and **Degraded** require local investigation. Read the interfaces and destination constraints alongside each row. Source exemptions and upstream network rules still matter. A wildcard covers a local address family. Public addresses translated upstream may be absent.
- Controls describe the corresponding policy path. Dedicated geographic rules use their own exemptions and geographic sets. Default port filters include local ban sets, any selected reputation sources and Fleet controls. A loaded ban set may be empty. Check log health, actual feed freshness and the last sync separately. Publish Lock applies to its configured forwarded Docker path. Check remote reachability independently from an authorized client.
- Certificate trust, expiry, leaf key, issuer signature, negotiated session group and cipher suite describe the connection made by this probe. A DNS name can reach a proxy or different endpoint. A failed check can mean transport or verification failure. Repeat the local preview or use `tls-check` for details. The coordinator cannot choose remote check targets.
- The timer runs roughly every five minutes. Reports older than 15 minutes or belonging to an offline probe are historical. An unavailable file produces `service_inventory_unavailable` at most every five minutes during negotiated reporting. Check the service journal, file group, clocks and sync capacity. Only the latest report is retained. The next sync after 24 hours prunes old reports. Revocation removes the probe's inventory.

### Disable and roll back

Stop the timer and service with `sudo systemctl disable --now mojatinysec-services.timer` and `sudo systemctl stop mojatinysec-services.service`. Remove `fleet.report_services` through the normal policy workflow before reverting to older probe binaries. Confirm that ordinary sync and the original policy remain active. Remove any dedicated drop-in and the runtime snapshot if retiring collection. The previous report ages out on Fleet.

## Verify witnesses before storing signed votes

The receiving probe always enforces its own `trusted_keys` and `minimum_votes` when configured. For an additional check at the coordinator, set `FLEET_VOTER_KEYS` to a single JSON object with `realm` and `trusted_keys`. Use exactly the public names and distinct lowercase public keys from the receivers. Provide at least two keys. To construct the value from a trusted local policy without printing the rest of the file, use

```sh
sudo jq -ce '.fleet.quorum_proof | {realm, trusted_keys}' /etc/mojatinysec/config.json
```

Compare the public keys independently before setting the coordinator environment. Keep private signing keys on their respective probes. Restart or recreate the coordinator and send a controlled signed vote. An unknown signer, a bad signature or a missing signature from a registered voter prevents acceptance of that batch. Existing non-signing probes outside the registry can still participate in legacy quarantines. They cannot provide verified witnesses. Refresh all receivers when rotating keys. Changing this registry clears cached attestations, so wait for fresh evidence.

An empty registry preserves the earlier relay mode. The coordinator emits `fleet_witness_verification_receiver_only` on the first signed vote of that run. Only receivers with their own trust policy verify the evidence in this mode. Configure the registry before relying on witness availability in a mixed-trust fleet.

## Revoke and replace a probe

Revocation removes saved access grants for that name, rule readers and previous voting restrictions. The original ML-DSA pin remains in force. Rotate it deliberately when the device key changes. A new invitation sets the next enrollment's voting mode. Choose an observer invitation for a replacement until it has been checked.

After re-enrollment, review each profile under **Access** and explicitly restore any necessary permissions. Environment-based per-name defaults stay disabled for a retired name. Deployments without Access should provision a fresh name and update the static scopes. A deliberate grant for all current and future probes continues to apply. Review that grant and the retained history before reusing a name.

## Back up a running coordinator

Fleet and invitation storage use SQLite write-ahead logging. Keep each database and its directory on local writable storage owned by the service account. Use SQLite's online backup API or stop all writers before copying the complete state directories, including any `-wal` and `-shm` siblings. Copying a live database file alone can miss accepted writes. Preserve separate signing keys, token files and authentication state with their original ownership. Restore into an isolated location first and check permissions, enrollment and a signed heartbeat.
