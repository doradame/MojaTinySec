# Observe changes in host exposure

The exposure watchdog compares local TCP and UDP bindings with an operator-approved baseline. It detects a new listener, a wider bind address, a missing expected listener, or a changed Docker host-to-container port mapping. It compares IPv4 and IPv6 separately and preserves a reported interface scope on link-local addresses. It uses no model and does not apply firewall changes.

## Compare a host with its approved exposure

Inspect the target with `mojatinysec setup --inventory`. Select intended bindings explicitly and save the desired JSON as `/etc/mojatinysec/watchdog.json`. Use a file owned by root or the operator without shared write access.

```json
{
  "endpoints": [
    {"kind": "host", "protocol": "tcp", "port": 443, "bind": "192.0.2.10"},
    {"kind": "host", "protocol": "tcp", "port": 443, "bind": "::"},
    {"kind": "docker", "protocol": "tcp", "port": 8443, "bind": "0.0.0.0", "target_port": 443}
  ]
}
```

A wildcard and a specific IP are separate bindings. Loopback-only listeners are outside the exposure inventory. Use an empty list when no non-loopback bindings are expected. Review the intended exposure independently of the policy's `scope`, which selects where MojaTinySec applies traffic filters.

```sh
sudo mojatinysec watchdog
sudo mojatinysec watchdog --docker-socket /var/run/docker.sock --verify-firewall
```

The second command uses the selected operator's existing Docker and nftables access. It checks Publish Lock on the configured ingress interfaces and destinations when the active policy and rules can be verified. Docker mappings are reported separately from native listeners. A known Docker proxy socket is represented by its matching publication. Configured approval and verified rule loading are reported separately. Publish Lock applies on matching forwarded DNAT paths. External reachability stays `unknown` in this local inventory.

The report labels each source `complete`, `partial`, `unavailable`, or `disabled`. A partial inventory can show a positively observed binding. An expected binding is marked missing only when all sources that can establish its presence are complete. A host IPv4 wildcard such as `0.0.0.0:443` can also come from a dual-stack IPv6 socket. A failed IPv6 inventory leaves its absence unknown, including for interface-scoped wildcards. Previously confirmed findings stay in history with `current=false` until evidence returns. Compare separate runs before approving a baseline change.

`--verify-firewall` also reports aggregate firewall, policy-engine and log-source health. It includes the current TinySec packet-drop counter when available and the age of each configured reputation file with a usable modification time. Counter resets and feed file ages do not trigger inference. The existing feed and firewall checks track expiry and enforcement. Fleet receives aggregate diagnostics without log or feed paths. The Watchdog journal emits a health event on state changes or when a configured file becomes unavailable.

## Schedule local observation

For native host exposure, opt in to the installed timer after verifying the baseline with the one-shot command.

```sh
sudo systemctl start mojatinysec-watchdog.service
sudo journalctl -u mojatinysec-watchdog.service -n 20
sudo systemctl enable --now mojatinysec-watchdog.timer
```

The timer runs as a dynamic unprivileged user and receives the baseline through systemd credentials. It writes reconciliation state in its own private state directory and emits structured journal events. Its stock profile observes host listeners and has no access to the Docker socket or the firewall control socket.

After a manual Docker check, wait for a new timer run. Check the timestamp in `sudo systemctl status mojatinysec-watchdog.timer` and compare the latest `observed_at` and `sources` in the timer snapshot with **Health & exposure** in Fleet. A manual run does not grant Docker visibility to the timer. A host-only baseline can match while Docker is disabled. A desired Docker mapping without inventory leaves verification incomplete. A simultaneous confirmed host change can still produce drift. Read each source separately. Historical coverage describes only the last sample. Publish Lock is an independent ingress control.

Two observations within three minutes confirm an unexpected or missing binding. Two confirming observations resolve the finding. Loss of visibility leaves open findings pending a conclusive observation. A baseline change resets reconciliation to the approved revision. The journal includes `watchdog_exposure_opened`, `watchdog_exposure_resolved`, and `watchdog_observation_health`. Stop and disable the timer before removing or rolling back its executable.

## Design record

The watchdog starts as a separate observer. It consumes local socket data and the existing explicit Docker discovery path. The observation command has a bounded output size and deadline. Running it from a timer gives it its own scheduling and state, independent of firewall and log processing.

The operator owns the desired state. The watchdog stores its revision with observations and reconciles transitions locally. It uses monotonic time for debounce and the kernel boot ID to identify a reboot. Scope, configured policy and observed bindings remain separate evidence. Docker inspection stays in the operator path until a narrower inventory source is available.

Fleet receives typed, bounded observations and exposes a separate file for the MCP reader. The firewall service accepts one typed response through the existing root-only control socket or the signed Fleet extension. Observe and Shadow work without either response path.

## Report a summary to Fleet

Upgrade the coordinator first. Install the same build on reporting probes before setting `fleet.watchdog_snapshot` to the absolute path of an observer snapshot. The bundled timer writes `/var/lib/mojatinysec-watchdog/snapshot.json`. This file contains the latest observation time, revision, source coverage and up to 24 confirmed findings. It omits the full listener inventory, process details and log paths.

The 8 KiB snapshot prioritizes current unexpected bindings on complete sources, then other current unexpected bindings, current missing bindings and finally prior findings awaiting resolution. Ties use stable endpoint ordering. The total includes all tracked confirmations. More confirmations than visible entries indicate a shortened list. `tracking_partial` separately indicates that the local tracking limit was reached. Inspect the local journal for confirmed transitions and repeat the one-shot inventory with matching permissions to inspect current bindings. A binding omitted from the snapshot cannot authorize a hold. Shadow retains previous reviews through a truncated snapshot or pending resolution.

A probe reads the file using its existing service identity. On a host with process isolation, set a local drop-in for the observer to use the reporting `mojatinysec-engine` account with `DynamicUser=no` and `User=mojatinysec-engine`. Stop the observer before changing its service identity and check its state directory and read access on the first run. If you reset `StateDirectory=` to supply a new path, explicitly set `StateDirectoryMode=0700` after that reset. A group-readable or public directory fails the privacy check. For a manually scheduled observer, use `--state` and `--snapshot` with separate files in the same private directory. Keep both paths protected from untrusted writers.

On **Exposure watchdog**, check the observation timestamp and each source independently of the probe heartbeat. Reports older than three minutes appear as stale. Reports are capability-negotiated and acknowledged independently of votes and quarantine decisions. Remove the optional `fleet.watchdog_snapshot` setting before rolling back a probe to a version that predates it.

## Connect a read-only MCP client

Export a redacted view on the coordinator before starting the local MCP client. Use an operator-owned directory whose group contains the intended readers. A setgid directory with mode `2750` keeps new exports in that group. The view file is written with mode `0640`.

```sh
mojatinysec fleet --state /path/to/fleet.sqlite3 watchdog-export --output /path/to/views/exposure.json
mojatinysec watchdog-mcp --view /path/to/views/exposure.json
```

Set the second command and its arguments in the client's local MCP configuration. The server uses stdio and reads only the redacted view. Its tools list probes and retrieve one probe's exposure findings. The view carries the Fleet heartbeat separately from exposure freshness. If the view export itself becomes stale, the tools report unknown connectivity and exposure. [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio)

For automatic refresh, add `--watchdog-view /path/to/views/exposure.json` after `fleet serve` in the coordinator's command. Give the coordinator write access to the view directory only, and the MCP client read access to that directory. A service sandbox or Compose profile must explicitly mount the selected view directory. The background exporter refreshes roughly every 15 seconds. Check `fleet_watchdog_view_unavailable` in the coordinator journal if this stops. Operators can also schedule the one-shot export with their existing service identity.

## Review changes in Shadow

Run Shadow from the same unprivileged account that can read the MCP view. Use a private state directory for review receipts.

```sh
mojatinysec watchdog-shadow --view /path/to/views/exposure.json --state /path/to/private/shadow.json
```

The runner groups up to eight changed, confirmed findings per evaluation. It skips past observations and sources whose view is incomplete. A continued opening keeps the same evidence identifier across fresh snapshots. When complete observation shows the opening has resolved, a later recurrence can be reviewed again. Shadow emits observations and recommendations as JSON.

Optionally pass `--model-socket /path/to/model.sock` to delegate reasoning through a Unix socket you operate. The socket must be owned by root or the Shadow account, and the connected peer must match that owner. The request contains `mode: "shadow"` and an `evidence` object keyed by evidence ID. A reply contains `recommendation` (`observe`, `review_exposure`, `need_evidence`, or `hold_port`), a short printable `reason`, and the selected `evidence` IDs. The socket uses four-byte big-endian length headers followed by UTF-8 JSON. Shadow caps replies at 8 KiB, applies a four-second deadline, and records the one-minute attempt budget before making a call. A `hold_port` recommendation can refer to only one supplied finding. Every recommendation stays in the review output. The endpoint can use a model of the operator's choosing.

## Preview a response policy

An authorized operator can prepare a host's response policy inside its existing MojaTinySec JSON. This namespace describes exact eligible targets independently of the observer baseline. Install a build that supports the new fields on both services before enabling it on an isolated probe.

```json
{
  "protected": {"tcp": [22, 2022], "udp": [51820]},
  "targets": [
    {"name": "development", "ingress": "host", "interface": "ens3", "address": "192.0.2.10",
     "protocol": "tcp", "port": 5173}
  ]
}
```

Put this object in `watchdog_response`. Include all local management, recovery and essential service ports in `protected`. Each target uses a named ingress interface and one literal IP, protocol and port. For Docker, use `ingress: "docker"` and one exact `bridge` name. Review the policy with `mojatinysec watchdog-preview development --seconds 60`. The output describes policy admission, the revision and the intended effect on new connections. Kernel verification and the application path are separate.

## Test a local ingress hold

Add the absolute path of the local observer's protected snapshot as `watchdog_response.snapshot` on a test host. The active firewall service must be able to read it under its own identity. The policy revision includes the source path. A hold requires a recent, current, confirmed unexpected finding from a complete inventory and a destination currently assigned to the named interface.

Use the revision printed by a successful preview. The optional `--kernel-check` runs nftables validation before the request. The authorized root operator can issue a named hold using the installed service's control socket.

```sh
sudo mojatinysec watchdog-preview development --seconds 60 --kernel-check
sudo mojatinysec watchdog-hold development --seconds 60 --revision POLICY_REVISION
sudo mojatinysec watchdog-status
sudo mojatinysec watchdog-cancel REQUEST_ID
```

The first response profile permits one hold per host, with a fifteen-minute local cooldown and a duration between five seconds and five minutes. The rule matches one ingress, destination address, protocol and original port. It drops TCP connection attempts and UDP packets classified as new by conntrack. Established tracked flows and existing MojaTinySec source allowlists are exempt. The kernel expires the port set even if the service or coordinator stops. The receipt survives a firewall daemon restart. The runtime treats that receipt as history and leaves replay to the protocol's idempotent retry path. A timed policy trial and an active hold are mutually excluded.

The receipt is reserved before attempting the nftables transaction. Retry the same request ID to retrieve its recorded result. If nftables confirmation is unavailable, inspect the receipt before issuing another command. The cooldown applies even to a reserved but interrupted request. Use the recorded request ID to cancel the hold locally.

## Approve a Fleet hold

Fleet can deliver an operator-signed hold using the probe's existing authenticated sync. Upgrade the coordinator and both probe components before adding the optional grant. On an administration workstation with Python cryptography installed, use `mojatinysec watchdog-keygen /path/to/private/action-key` to create a dedicated signer. Keep the private key on the workstation. The command prints only the public key.

On the enrolled probe, add the following object under `watchdog_response.remote`.

```json
{"probe": "lab-node", "key": "PUBLIC_KEY_HEX", "targets": ["development"]}
```

For signed responses, `watchdog_response.snapshot` must point to a root-owned observation in a root-owned directory with no shared write access. Have the operator run the observer twice, or schedule a bounded root-owned observer job scoped to the required data. In installations with isolation, give Fleet a separate summary suitable for its unprivileged user. The Observer and the Fleet exporter can describe the same exposure while the firewall independently checks its trusted local copy.

Use the response revision from `watchdog-preview` and the matching evidence identifier from Shadow. Obtain both before signing, so the approval can reach the probe before its absolute deadline.

```sh
mojatinysec watchdog-sign --key /path/to/private/action-key --probe lab-node \
  --target development --revision POLICY_REVISION --evidence EVIDENCE_ID \
  --seconds 60 --output /path/to/private/hold.json
mojatinysec fleet --state /path/to/fleet.sqlite3 watchdog-schedule --file /path/to/private/hold.json
mojatinysec fleet --state /path/to/fleet.sqlite3 watchdog-action-status
```

Fleet retains the latest signed requests and receipts within a bounded set of slots. The default allows one scheduled action per fifteen minutes across the coordinator. Setting `FLEET_WATCHDOG_SLOTS` to 2, 3 or 4 allows that many different probes per fifteen minutes. Each probe retains its own cooldown even after withdrawal. Set the same value for the service and scheduling CLI. Use `fleet watchdog-action-status --probe NAME` to select a probe. The receiving firewall verifies the signature, local grant, policy revision, local evidence and assigned destination independently. Older nodes continue to use normal sync. The probe reserves its own budget before making any change. An applied receipt confirms the element in the kernel. A deadline without a fresh receipt is shown as `deadline_elapsed`. Clocks on the signing workstation, Fleet and the probe must agree during the approval window.

Use `fleet watchdog-withdraw REQUEST_ID` to stop delivery of a queued approval. If delivery may have happened already, use `sudo mojatinysec watchdog-cancel REQUEST_ID` on the probe. This command works with Fleet offline and removes only the Watchdog hold. Remove `watchdog_response.remote` locally and restart the appropriate probe services to disable future remote holds. The installed policy is also checked immediately before applying an approval.

## Enable a standing approval in an isolated pilot

After confirming the same scenario in Assisted mode, an operator can preapprove a specific observation with a dedicated signer. Create a private JSON file with up to eight grants. Pin the evidence's approved baseline revision as well as the response policy revision.

```json
[
  {
    "probe": "lab-node",
    "target": "development",
    "revision": "RESPONSE_POLICY_REVISION",
    "desired_revision": "DESIRED_BASELINE_REVISION",
    "binding": {"kind": "host", "protocol": "tcp", "port": 5173, "bind": "192.0.2.10"},
    "seconds": 60
  }
]
```

Run the signer periodically from its own unprivileged account. Use a private state file dedicated to the signer and a controlled output directory separate from the key and grants. Publish the approval file to a read-only mount for Fleet. An operator-owned setgid directory with mode `2750` gives the Fleet worker group read access when both run on the same host.

```sh
mojatinysec watchdog-auto-sign --view /path/to/views/exposure.json \
  --grants /path/to/private/grants.json --state /path/to/private/autonomous.json \
  --key /path/to/private/action-key --output /path/to/approvals/latest.json
```

Configure Fleet with `fleet serve --watchdog-approval /path/to/approvals/latest.json` in addition to its normal server flags. The coordinator reads the one signed artifact at its normal sync cadence. The signer waits fifteen minutes between attempts. With both `--watchdog-view` and `--watchdog-approval` enabled, Fleet includes hashes of recent queue admissions in the view. Upgrade view readers first. The signer may retry a still-confirmed finding once if a fresh view shows no admission after the cooldown and less than a day has elapsed. A queued or subsequently cancelled request stays consumed. Older views without receipts retain single-attempt behavior. A model decision of `observe` or `need_evidence` allows later review. The 24-entry per-probe tracking limit isolates partial reports. Changing the observed bind, probe, desired revision or local response revision requires a matching grant before enforcement can proceed. An optional `--model-socket` can require a valid `hold_port` recommendation on one already granted finding. The deterministic path uses the standing grant directly. Shadow remains a separate command with its own state.

Stop the signer and remove the coordinator's `--watchdog-approval` flag to disable automatic submission. To stop signed holds from any sender, revoke the local remote grant and cancel a current hold by ID. Rotate the dedicated signer and update the pin on the few nodes that need it if its key is lost.

## Temporarily block one public client

A root operator can opt into `watchdog-ban-ip` per response target by setting `"allow_ip_ban": true`. Supply a single public address in the target's address family and the revision returned by `watchdog-preview`. The client must be outside any applicable MojaTinySec allowlist. The ingress interface, destination and service port still limit the rule, and the same receipt, budget, cancellation and kernel timeout apply. A signed standing approval can request a port hold. Fleet's signed-quorum path remains the automated source for IP quarantines.

## Isolated pilot and rollback

See the [validation report](watchdog-validation.md) for the tested kernel paths, mixed versions and laboratory measurements.

Start with Observe and confirm that expected service bindings match before starting Shadow. Use a disposable service for the first hold. Verify reachability from the isolated client namespace, including the management port, an allowlisted client, an established TCP connection and the other address family. Test expiry while Fleet is offline and inspect both journals after reconnecting.

Keep the response signer separate from Fleet, MCP and the model. The MCP client reads a bounded file. The model receives only structured evidence and emits suggestions. A coordinator administrator can delay or discard a signed approval. A stolen signer can request only grants present locally, subject to complete recent evidence, exact scope and node budgets. Root on the probe retains control of all of these paths.

For rollback, record and cancel a current hold by ID. Stop and disable the observer timer. Remove the optional `watchdog_response` and `fleet.watchdog_snapshot` fields before installing older probe binaries. Remove the coordinator's optional `--watchdog-view` flag before downgrading it. Keep a normal Fleet database backup and restore the previous service configuration and signed release. Confirm that the normal firewall is loaded and that older and newer probes can still sync.
