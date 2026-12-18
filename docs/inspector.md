# Inspector in Fleet Guard

This optional pilot adds cases and follow-up checks to the existing English and Italian dashboard. It requires a compatible MojaAgent checkout and a coordinator with `fleet.inspector.compose.yml` or the two native Inspector environment settings. Existing probes continue their negotiated sync. Only enrolled probes that actually send Watchdog observations can supply exposure evidence.

Once connected, a dedicated full-scope operator can use [Integrations](fleet-integrations.md#manage-mojaagent-through-fleet) for automatic investigation and model switches. This requires a compatible agent with explicit configuration rights. Existing viewers and reviewers keep their original permissions.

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

Check the dashboard as the selected actor. Follow **Analyze** for the test probe. Select an existing case and expand the evidence. A shortened list, stale observation or changed baseline keeps a case open. With the default offline observer a question records evidence and reports that model analysis is unavailable. A configured advisor can add interpretation. Schedule a ten-minute check, reload the page and verify the stored deadline. Cancel a separate pending check. Check an unauthorized identity independently. No dashboard refresh should schedule work.

If the panel is unavailable, inspect the IPC directory traversal permissions, socket group, token copies, allowed users and agent process. If observations are stale, check the exported timestamp, the mounted directory and the actual probe's Watchdog timer. Look for `fleet_watchdog_view_unavailable` and `fleet_inspector_request`. Never paste conversation text, credentials or raw view files into a public report.

## Add outbound evidence

The [outbound workflow](egress.md) requires its own access map and an upgraded reader. Keep the existing view and append the following steps on the coordinator host. This example assumes the same Compose identities as above.

```sh
sudo install -d -o root -g 10004 -m 0750 "$INSPECTOR_ROOT/reader/mojatinysec_egress"
sudo install -m 0644 mojatinysec_egress/__init__.py mojatinysec_egress/wire.py \
  mojatinysec_egress/baseline.py mojatinysec_egress/evidence.py \
  "$INSPECTOR_ROOT/reader/mojatinysec_egress/"
```

Append `"--egress-dir", "/views"` to the existing `mcp` argument array in the agent config. Add `FLEET_EGRESS_DIR=/views` to the private Fleet environment file. Use both overrides, `-f fleet.inspector.compose.yml -f fleet.egress.compose.yml`. Validate and recreate the affected services. The coordinator writes selected evidence beside `exposure.json` and removes expired snapshots there. Reserve this directory for these exports. In a native deployment substitute the actual shared directory in both arguments.

The actor needs the probe in the outbound access map, the Fleet operator role and MojaAgent write permission on that probe to request analysis. A Basic login can only view authorized data. The bundled offline agent can collect exposure cases. Outbound proposals additionally need an advisor. Choose an [approved LiteLLM gateway](#test-litellm-with-together-ai) or a native agent on the same host as a trusted loopback chat-completions server. An example configuration fragment follows.

```json
{"model":{"host":"127.0.0.1","port":8080,"model":"your-local-model","tokens":512}}
```

Verify the server's structured JSON support with synthetic data. A host loopback address is unreachable inside the offline Compose container. Preserve that isolation. Do not publish a model or Inspector listener to make the example work.

The agent reads only an immutable evidence page over MCP. The case and job store is private to the agent. Fleet owns approval, the study and the versioned policy. Review the [wire contract](egress-contract.md) and [pilot checks](pilot-validation.md) before enabling real data.

## Test LiteLLM with Together AI

Use a MojaAgent build that provides `check-model`. Consult `docs/litellm.md` in that checkout. No changes to the probes or Fleet credentials are needed. The route from Inspector to [LiteLLM](https://docs.litellm.ai/docs/proxy/user_keys) uses HTTPS. A dedicated alias on that gateway can point to [Together AI](https://docs.litellm.ai/docs/providers/togetherai). Keep the provider key exclusively on the gateway. Give Inspector a narrowly scoped virtual key in a separate protected file.

Use the agent's `examples/litellm-check.json` as a separate configuration. Preserve the active agent JSON. Configure the approved gateway hostname, port and model alias. For the standard Compose setup, follow the agent's Unix relay instructions first. The relay forwards TLS to that single gateway. Keep the agent's network disabled and the relay socket inside the existing private agent-config directory. From the directory containing the verified MojaAgent compose file run the synthetic check with the same project and environment as the pilot.

```sh
docker compose run --rm --no-deps inspector check-model --config /config/litellm-check.json
```

For native execution omit `relay_socket` and run `python3 -B -m mojaagent check-model --config /etc/mojaagent/litellm-check.json` under the service identity. Expect one exposure check and one outbound check. Both use synthetic data. Verify the route in the gateway and keep `allow_evidence` false for this test.

Operational disclosure is a separate choice. Enabling the gateway for real cases can send IPs, ports, workload names, operator questions and incident details from every configured probe to the gateway and upstream provider. It includes automatic new-case assessments. Check routing, budgets, logs, retention and authorization first. A failed gateway check does not require changing monitoring or enforcement. To roll back, restore the previous agent configuration and verify the evidence timeline, then retire only the dedicated relay and key.

## Roll back

Stop the separate agent. If retaining outbound collection, unset `FLEET_EGRESS_DIR` before removing the shared view mount. Recreate the existing Fleet coordinator without the Inspector override. Remove only the new native environment settings on native deployments. Keep any earlier MCP export that another service requires. Verify ordinary dashboard authentication and a fresh probe heartbeat. Preserve the private case store for a later upgrade. No probe policy changes are needed to disconnect Inspector.

For a synthetic integration check from a checkout, run `MOJAAGENT_DIR=/path/to/MojaAgent python3 -B -m unittest discover -s tests -p test_inspector.py` with Python 3.12 or later. This exercises the real socket API, CLI reader, coordinator and HTML forms with a simulated gateway identity. Test the deployed two-factor gateway separately.

## Use the dashboard

The overview shows the latest successful acquisition, current coverage, personal pending work and model state. Expand a recent case to ask a question or follow **Analyze** on the probe. A GET request does not enqueue a model call. The morning report counts case openings and resolutions in the previous completed interval from 08:00 to 08:00 Europe/Rome. It uses retained events and needs no model. Missing observations can hide transitions. The report is available on demand.

Open the case, select an evidence number and expand the Watchdog entry for the original source, time and baseline. Review a deadline using the form or send an explicit message such as “Check again in 10 minutes” or “Ricontrolla tra 10 minuti”. Scheduling is deterministic. Reload and verify the deadline. The original observation time is UTC. Deadlines use Europe/Rome with a time zone abbreviation when local zone data is installed. Other questions stay advisory. Conversations and personal deadlines remain scoped to the requester. The service can shorten private message retention separately using `conversation_days`.

## Read-only investigations

This feature is optional. Upgrade Fleet Guard and MojaAgent, keeping the scope, probe names, IPC token, views, roles and policies. Back up the entire stopped agent state privately. Set the top-level boolean `investigations` to `true` in the agent JSON and restart the agent. Leave the model disabled for the first check. Existing probes need no change. Older agents or coordinators can continue the basic case workflow without the new controls.

1. Open **Inspector** in the overview. **Needs attention** ranks up to five items. The full case list still includes quiet findings. A limited scan is labeled. This inbox updates on refresh and sends no external messages.
2. Select a case to see the last evidence and the planned checks at two and thirty minutes. Verify a new, complete Watchdog sample at or after the deadline. Missing or partial evidence cannot confirm persistence. Check for baseline changes, earlier resolutions, concurrent findings on the probe and similar findings on other authorized probes. A shared port number cannot establish that two services run the same application.
3. In **Private feedback**, a writer can watch a binding, mark an occurrence expected for seven days, acknowledge it for up to one day or remove the decision. A new occurrence requires review. Acknowledgment can end earlier when evidence changes. Give a short reason without secrets. For a deployment, update or backup only, enter a past UTC minute within one hour of the investigation sample. Operator notes stay in the private agent store. Confirm operational events against the source system.
4. When Outbound is enabled, the coordinator can show nearby outbound alerts for the same active probe. This requires independent Egress viewer rights. It displays up to five distinct flow keys from 25 candidate alerts within fifteen minutes either side of the sample, limited by available history. Counts of matching flows on other probes include only positive observations in the viewer's active Egress scope. An empty or incomplete interval cannot prove absence. A simultaneous flow and a binding can have different owners. No outbound evidence is sent to the agent by this display.
5. Check the same case as a viewer and verify that another operator's note and decision are absent. Review daily cleanup and private retention on the agent. To roll back, disable investigations and restart the agent. Before downgrading remove the key and follow the private agent's `docs/investigations.md` instructions for the extra tables. Confirm the original timeline, manual jobs and Fleet heartbeats.
