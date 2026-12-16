# Assist with Inspector

Use this workflow for “connect Inspector”, “what happened on this VPS?”, “check again later”, access troubleshooting and assisted upgrades. Keep Fleet and MojaAgent on independent version tracks. Work through [the deployment guide](../../../../docs/inspector.md) for the actual paths and Compose identities.

## Choose a minimal deployment

- For changes in exposure, first verify [the coverage](coverage.md). A current Watchdog view and the separate Inspector Observer are sufficient for deterministic cases and scheduled rechecks. A single service question may need only the local CLI or existing dashboard.
- For explanations in natural language, identify the operator's approved local model and host. The offline Compose example has no networking. Use the native agent's loopback adapter only if deliberately configured. Check model and collector status independently. Never fall back to a public API, grant shell access or copy full logs into the model.
- Establish the intended operator names, visible probes and scheduling rights. Leave Basic read-only. Distinguish Inspector write permission from Fleet vote and release privileges. Do not silently add an Inspector user to Fleet's operator list. Check the actual SSO username rather than relying on a display label.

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
