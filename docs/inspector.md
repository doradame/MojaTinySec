# Inspector in Fleet Guard

This optional pilot adds cases and follow-up checks to the existing English and Italian dashboard. It requires a compatible MojaAgent checkout and a coordinator with `fleet.inspector.compose.yml` or the two native Inspector environment settings. Existing probes continue their negotiated sync. Only enrolled probes that actually send Watchdog observations can supply exposure evidence.

## Prepare a private pilot

Start with one observing probe. Verify two fresh Watchdog samples and review what its [MCP view](watchdog.md#report-a-summary-to-fleet) contains. The collector, model and case store can be disabled independently of enforcement. The dashboard contacts only a local Unix socket. No new public listener is required.

The following example assumes the bundled Compose identities. Adapt the numeric owners for user namespaces or native services. Use a new directory outside both repositories. Run the filesystem commands from a trusted MojaTinySec checkout. Set `AGENT` to the verified MojaAgent source directory.

```sh
export INSPECTOR_ROOT=/srv/mojatinysec-inspector
AGENT=/opt/MojaAgent
sudo install -d -m 0750 "$INSPECTOR_ROOT"
sudo install -d -o 10004 -g 10004 -m 0700 "$INSPECTOR_ROOT/agent-state" "$INSPECTOR_ROOT/agent-config"
sudo install -d -o 10001 -g 10001 -m 0700 "$INSPECTOR_ROOT/fleet-config"
sudo install -d -o 10001 -g 10004 -m 2750 "$INSPECTOR_ROOT/views"
sudo install -d -o 10004 -g 10001 -m 2750 "$INSPECTOR_ROOT/ipc"
sudo install -d -o root -g 10004 -m 0750 "$INSPECTOR_ROOT/reader"
sudo install -m 0644 mojatinysec*.py "$INSPECTOR_ROOT/reader/"
sudo install -o 10004 -g 10004 -m 0600 "$AGENT/examples/agent.json" "$INSPECTOR_ROOT/agent-config/agent.json"
sudoedit "$INSPECTOR_ROOT/agent-config/agent.json"
```

Replace the example scope, probe names and operators before startup. Use exact SSO usernames. Give each user access only to the intended probes. The `write` flag allows conversation and scheduling, independently of `FLEET_DASHBOARD_OPERATORS`. Leave Fleet policy permissions unchanged. If using the shared Basic login, only the explicitly configured `basic-reader` identity can see cases, always read-only. Case timelines include common evidence and the current operator's own messages. All authenticated Fleet readers retain the normal dashboard view.

Generate the dedicated credential once for a fresh deployment. Keep it out of environment values, terminal output and source control. On upgrades preserve both copies.

```sh
sudo python3 - "$INSPECTOR_ROOT" <<'PY'
import os, pathlib, secrets, sys
root = pathlib.Path(sys.argv[1])
key = secrets.token_urlsafe(32).encode()
os.umask(0o077)
for folder, uid in (("agent-config", 10004), ("fleet-config", 10001)):
    with (root / folder / "service-token").open("xb") as file:
        file.write(key)
        os.fchown(file.fileno(), uid, uid)
PY
```

## Connect and verify

In the existing Fleet Compose invocation append `-f fleet.inspector.compose.yml` after the selected base profile and overrides. Keep the same deployment environment file, project, mounts and other options. Validate with `config --quiet`, rebuild the coordinator and recreate just that service. The override starts a 15-second export to a separate directory. Check for a fresh `views/exposure.json` and group-readable mode 0640 before starting Inspector. A dedicated reader directory avoids exposing credentials or other configuration to the reader.

```sh
docker compose -f "$AGENT/compose.yml" config --quiet
docker compose -f "$AGENT/compose.yml" up -d --build
```

For a native coordinator set `FLEET_INSPECTOR_SOCKET` and `FLEET_INSPECTOR_CREDENTIAL` to the private socket and token file paths. Set `FLEET_WATCHDOG_VIEW` or use the existing `--watchdog-view` option. Give the agent read-only access to the view directory. The credential copy used by Fleet must be readable by the service with mode 0600. A native DynamicUser deployment needs appropriately provisioned persistent identities or managed credentials.

Check the dashboard as the selected actor. Follow **Analyze** for the test probe. Select an existing case and expand the evidence. A shortened list, stale observation or changed baseline keeps a case open. With the default offline observer a question records evidence and reports that model analysis is unavailable. The agent's optional native local advisor adds interpretation. Schedule a ten-minute check, reload the page and verify the stored deadline. Cancel a separate pending check. Check an unauthorized identity independently. No dashboard refresh should schedule work.

If the panel is unavailable, inspect the IPC directory traversal permissions, socket group, token copies, allowed users and agent process. If observations are stale, check the exported timestamp, the mounted directory and the actual probe's Watchdog timer. Look for `fleet_watchdog_view_unavailable` and `fleet_inspector_request`. Never paste conversation text, credentials or raw view files into a public report.

## Roll back

Stop the separate agent. Recreate the existing Fleet coordinator without the Inspector override. Remove only the new native environment settings on native deployments. Keep any earlier MCP export that another service requires. Verify ordinary dashboard authentication and a fresh probe heartbeat. Preserve the private case store for a later upgrade. No probe policy changes are needed to disconnect Inspector.

For a synthetic integration check from a checkout, run `MOJAAGENT_DIR=/path/to/MojaAgent python3 -B -m unittest discover -s tests -p test_inspector.py` with Python 3.12 or later. This exercises the real socket API, CLI reader, coordinator and HTML forms with a simulated gateway identity. Test the deployed two-factor gateway separately.
