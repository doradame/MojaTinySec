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

The report labels each source `complete`, `partial`, `unavailable`, or `disabled`. A partial inventory can show a positively observed binding. An expected binding is marked missing only when its source is complete. Compare separate runs before approving a baseline change.

## Schedule local observation

For native host exposure, opt in to the installed timer after verifying the baseline with the one-shot command.

```sh
sudo systemctl start mojatinysec-watchdog.service
sudo journalctl -u mojatinysec-watchdog.service -n 20
sudo systemctl enable --now mojatinysec-watchdog.timer
```

The timer runs as a dynamic unprivileged user and receives the baseline through systemd credentials. It writes reconciliation state in its own private state directory and emits structured journal events. Its stock profile observes host listeners and has no access to the Docker socket or the firewall control socket.

Two observations within three minutes confirm an unexpected or missing binding. Two confirming observations resolve the finding. Loss of visibility leaves open findings pending a conclusive observation. A baseline change resets reconciliation to the approved revision. The journal includes `watchdog_exposure_opened`, `watchdog_exposure_resolved`, and `watchdog_observation_health`. Stop and disable the timer before removing or rolling back its executable.

## Design record

The watchdog starts as a separate observer. It consumes local socket data and the existing explicit Docker discovery path. The observation command has a bounded output size and deadline. Running it from a timer gives it its own scheduling and state, independent of firewall and log processing.

The operator owns the desired state. The watchdog stores its revision with observations and reconciles transitions locally. It uses monotonic time for debounce and the kernel boot ID to identify a reboot. Scope, configured policy and observed bindings remain separate evidence. Docker inspection stays in the operator path until a narrower inventory source is available.

The observation surface can be extended to Fleet without delegating host privileges. The coordinator and any future MCP client should receive only typed, bounded observations. Any later response path requires its own authorization and local scope.

## Report a summary to Fleet

Upgrade the coordinator first. Install the same build on reporting probes before setting `fleet.watchdog_snapshot` to the absolute path of an observer snapshot. The bundled timer writes `/var/lib/mojatinysec-watchdog/snapshot.json`. This file contains the latest observation time, revision, source coverage and up to 24 confirmed findings. It omits the full listener inventory, process details and log paths.

A probe reads the file using its existing service identity. On a host with process isolation, set a local drop-in for the observer to use the reporting `mojatinysec-engine` account with `DynamicUser=no` and `User=mojatinysec-engine`. Stop the observer before changing its service identity and check its state directory and read access on the first run. For a manually scheduled observer, use `--state` and `--snapshot` with separate files in the same private directory. Keep both paths protected from untrusted writers.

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

The first response profile permits one hold per host, with a fifteen-minute local cooldown and a duration between five seconds and five minutes. It narrows the drop to new connections on the selected ingress, destination address, protocol and original port. The kernel expires the port set even if the service or coordinator stops. An action receipt survives a firewall daemon restart. It is never replayed into the kernel. A timed policy trial and an active hold are mutually excluded.

The receipt is reserved before attempting the nftables transaction. Retry the same request ID to retrieve its recorded result. If nftables confirmation is unavailable, inspect the receipt before issuing another command. The cooldown applies even to a reserved but interrupted request. Use the recorded request ID to cancel the hold locally.
