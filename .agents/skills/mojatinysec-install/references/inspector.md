# Assist with Inspector

Use this workflow for “connect Inspector”, “what happened on this VPS?”, “check again later”, access troubleshooting and assisted upgrades. Keep Fleet and MojaAgent on independent version tracks. Work through [the deployment guide](../../../../docs/inspector.md) for the actual paths and Compose identities.

## Choose a minimal deployment

- For changes in exposure, first verify [the coverage](coverage.md). A current Watchdog view and the separate Inspector Observer are sufficient for deterministic cases and scheduled rechecks. A single service question may need only the local CLI or existing dashboard.
- For explanations in natural language, identify the approved local model or LiteLLM route. The offline Compose example has no networking. Use the native agent's loopback adapter only if deliberately configured. Check model and collector status independently. Never fall back to a public API, grant shell access or copy full logs into the model.
- Establish the intended operator names, visible probes and scheduling rights. Leave Basic read-only. Distinguish Inspector write permission from Fleet vote and release privileges. Do not silently add an Inspector user to Fleet's operator list. Check the actual SSO username rather than relying on a display label.

## Test a LiteLLM route

For an offline rehearsal use a disposable Linux lab with outbound access disabled. Follow the MojaAgent `docs/litellm.md` procedure for `tests/litellm_lab.py` with a separate LiteLLM environment. This checks both structured calls through a real gateway and a local Together fixture. It needs no deployment keys. Report the simulated destination explicitly. For a live alias continue only with an approved budget and synthetic scope.

1. Check whether the operator already runs LiteLLM. Prefer that gateway. Do not install proxy dependencies on the probes or request a provider key in chat. Check `python3 -m mojaagent --help` for `check-model` or inspect the agent image. Preserve old loopback configs. Upgrade only the agent if it lacks support. See [Fleet instructions](../../../../docs/inspector.md#test-litellm-with-together-ai) and the matching MojaAgent `docs/litellm.md`.
2. Confirm the gateway hostname, port, approved alias, trusted CA and budget for up to two synthetic requests. For Together AI verify the structured-output model and upstream credential on LiteLLM. The agent gets only a separate virtual key restricted to this alias. Have the operator provision it as a mode 0600 service-owned file. Never print the key, reuse the IPC token or request a master key.
3. Stage the agent's separate `examples/litellm-check.json` outside Git. Keep `allow_evidence` false. For native use omit `relay_socket`. For offline Compose configure the private single-target relay in the agent examples and preserve `network_mode: none`. Verify mount paths and UID mapping. Never expose a public model listener or disable certificate checks.
4. Run the synthetic check under the actual agent identity when authorized. Verify both exposure and egress success and the intended upstream alias. Diagnose 401/403 as authorization problems, 429 as a budget or capacity issue, TLS errors as a trust or target issue and format failures against the selected model. Stop after the test unless sending real evidence was separately approved. No successful test implies permission to enable automatic assessments.
5. For operational use, explain that the entire Inspector scope, new-case assessments, pending work, destination IPs, workload labels and free-text questions can reach the provider. Confirm the approved scope and retention. Only then merge the model block with `allow_evidence` true. Verify one cited result and the continued availability of deterministic checks. Restore the previous configuration before downgrade, disable any dedicated relay and retire only the test key.

## Stage one probe

1. Inspect both installed versions, the active Compose projects and any existing MCP export. Check for the optional Inspector client and `watchdog-mcp`. Keep the old image, verified source and an offline backup of the agent's state before an upgrade. Never reinitialize Fleet or regenerate the token during an ordinary update.
2. Follow the [private integration procedure](../../../../docs/inspector.md). Verify the selected accounts and group access at each boundary. Mount only the redacted view directory read-only into the reader. Observe two different export timestamps through the reader's mount. A bind mount of one JSON file can keep showing the replaced inode.
3. Validate both Compose configurations without printing expanded values. Start the dashboard integration and verify the ordinary dashboard and sync with the agent stopped. Start Inspector. Verify visibility for an allowed probe, denial for an unrelated identity and read-only access for a viewer.
4. Use a pre-existing case or synthetic fixture for demonstration. Show the evidence ID, first observation, sample time, scope and missing details. Schedule a requested review only within authorized scope, check the saved job ID, deadline in UTC and the operator's local time zone and refresh the page. A duplicate request should reuse its ID. Cancel only the selected pending review. Never open a public port just to create a case.

## Explain a case

A missing detail in a 24-of-25 snapshot cannot prove that a port closed. Distinguish truncated detail from exhausted tracking. A new approved baseline can change interpretation without resolving a listener. A model recommendation is advisory. If the view is old, inspect the export and timer before discussing individual probes. If chat has no model answer, report the measured facts, verify the adapter and identify which interpretation remains unavailable.

To disconnect, remove only the optional integration and restore the prior coordinator invocation. Preserve any pre-existing MCP consumers. Verify one ordinary probe sync, login and local policy. Report the two versions, enabled capabilities, privacy scope, tests actually completed, remaining limitations and recovery procedure.

## Standalone reminders

Use the independent MojaAgent checkout and Python 3.12 or later. Run as the intended user with a private state directory. The profile works without a Fleet deployment, service token, model or MCP process. Confirm the time zone, compute the delay and keep personal reminder text out of public diagnostics. The CLI arguments can be visible in the local process list. Use neutral labels.

```sh
python3 -m mojaagent remind --state "$PRIVATE_STATE" --seconds 600 'Check backup result'
python3 -m mojaagent due --state "$PRIVATE_STATE"
python3 -m mojaagent snooze --state "$PRIVATE_STATE" --seconds 600 "$REMINDER_ID"
```

Record the ID returned by the first command. Read due work at the deadline. The CLI needs a caller or a separate authorized timer for regular delivery. Do not promise push notifications. For follow-up on a Fleet case use the case review feature instead. Its worker persists deadlines across a restart and records insufficient coverage when observations are stale.

## Upgrade independently

Check the installed MojaAgent version and state ownership before changing the reader. Back up the entire stopped agent state privately, then verify open cases and pending reviews after restart. An exposure-only reader can continue serving RC.1 cases. For outbound analysis use the [extended reader](../../../../docs/inspector.md#add-outbound-evidence) and the [outbound guide](egress.md). Remove unsupported MCP arguments before restoring an earlier reader. Leave the rest of the dashboard running if the separate agent fails.

## Review the morning summary

Open the overview as the intended actor. Compare retained case counts during the previous 08:00 to 08:00 Europe/Rome interval with missing probe observations. A DST boundary can change the elapsed hours. Check the earliest retained case and gaps before summarizing yesterday's activity. Verify the selected case, open the original evidence reference and give times with the displayed zone. A request such as “Ricontrolla tra 10 minuti” on that case schedules one deterministic review. Verify the saved deadline after refresh. Other users' review deadlines must stay private. Use `conversation_days` for completed private work and `retention_days` for the general history.

## Set up automatic investigations

Use [the Fleet walkthrough](../../../../docs/inspector.md#read-only-investigations) and the matching private MojaAgent checkout's `docs/investigations.md`. Answer in the operator's language. If access to the private repository is missing, keep the current service intact and identify the missing artifact. Never copy private code or notes into a public issue.

1. Check both versions, existing scope, authorized probe map, Watchdog freshness, clock skew and backup. Confirm that the agent supports the boolean `investigations` and the coordinator supports brief version 1. Treat activation as an independent choice. No model, provider key, new probe permission or outbound collection is required.
2. For an approved single-host trial preserve recovery state, set the flag in the existing agent JSON and restart only the changed services. Verify **Needs attention** / **Da verificare**. An existing case starts monitoring on fresh confirmation. Use synthetic fixtures for test cases. Do not expose a production service to generate an alert.
3. Follow a case through both scheduled checks. Confirm the sample timestamps and evidence numbers. Distinguish a missing sample, a revision change, a capacity warning and a recorded resolution. Explain the five-item list and show where to find all cases. Never equate quieting an item with changing its severity or modifying the firewall.
4. Help the operator compare a reported deployment, backup or update to a verified UTC timestamp. Explain the decision lifetime before saving private feedback. Let the operator choose what deserves attention. Check isolation as a reader. For outbound correlations verify the independent Egress viewer map and active probe before using any destination information. Timing cannot establish causation.
5. For a pilot review, use `tests/replay_investigations.py` and the Linux benchmark in a disposable agent environment. Keep real evaluation labels anonymous and local. Use `tests/score_investigations.py` after independent review of at least 100 decisions across seven actual observation days. Report denominators, safety failures and missing evidence separately. A lab pass cannot qualify a live deployment.
6. For rollback disable the flag first. Preserve the private state, verify older case and job access, remove the key for older agents and review retention of the additional tables. Never reset Fleet, roles or the IPC token for this change.

## Web settings

Check the [private settings contract](../../../../docs/fleet-integrations.md#manage-mojaagent-through-fleet) in both builds. A named integration admin also needs an explicit agent grant with `configure`, `write` and all probes. Preserve view-only and limited accounts. Do not expand an account's scope implicitly. Verify a saved choice after restart and test denial for a reader. Check effective local model approval before and after any downgrade. An old agent can keep serving cases without the settings API.
