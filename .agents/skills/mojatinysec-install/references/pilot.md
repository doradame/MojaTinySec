# Help an operator choose and verify a deployment

Work in the operator's language. Establish the target host, current role, decision owner, desired result and an independent management path. Inspect accessible configuration and running services before asking for information. Never ask an operator to paste a credential. Use a protected file path or a secret manager. Keep a private change record outside both checkouts. For a live fleet, take one canary through the entire process before changing other hosts.

## Choose the smallest profile

| Request | Proposed path | Evidence before expansion |
| --- | --- | --- |
| Protect a single site, API or mail port | Default `standalone` host profile, local observation, policy preview and guarded trial if approved | Correct client identity, original published port, test requests and new management login |
| See every VPS, service and TLS result | Existing Fleet plus [coverage](coverage.md) on selected probes | Fresh observed addresses, local bindings, effective controls and separately tested certificate names |
| Detect unexpected listeners or stressed systems | Watchdog and optionally Pulse | Two consecutive observer samples, explicit Docker coverage and known backup activity |
| Explain an exposure or schedule a recheck | [Inspector](inspector.md) with an exposure view and separate private store | Open a scoped case, check evidence, refresh the page, verify deadline, deny a second unauthorized actor |
| Learn what leaves the server | [Outbound observation](egress.md) on one host, private Fleet history and actor map | Controlled flows, coverage and gaps, queue acknowledgement, no change to ingress |
| Ask Inspector to propose outbound expectations | Add the extended MCP reader and approved advisor | Review a cited proposal, change one item as an authorized operator, verify revision and rollback |
| Centralize audit events | [Graylog](graylog.md) and optionally existing Wazuh collection | Correlated probe and coordinator records, no duplicate automatic response |

These roles can coexist. An operator who only asks for resource visibility does not need a model, outbound collection or control over firewall actions. Explain the cost and privacy implications of any optional addition.

## Run one canary

1. **Capture current state.** Record UTC, deployment channel, component versions, host and probe names, active trials, management paths, service status, enabled timers, current policy fingerprint, last heartbeat, inventory ages and collector visibility. Work from the running unit's actual arguments. Confirm the application owner and acceptable maintenance window for disruptive operations.
2. **Preserve recovery.** Apply [upgrade and restore checks](upgrade.md). Verify backup readability and modes under the intended identities. Keep a working management session. Record checkpoints before adding a feature or changing an ingress policy.
3. **Configure independently.** Install compatible binaries first. Preserve existing settings, ports, users and roles. Add one option at a time. Validate before restart. A downloaded package alone does not establish a running capability. If blocked by a missing permission, report the exact path and identity. Avoid broad access to logs, datasets and sockets.
4. **Verify the user journey.** Show where the operator will find the answer in their chosen dashboard language. Compare a current UTC timestamp with the local source. Follow one real record through the relevant boundaries. An empty table is inconclusive until the path has been tested. Stop the optional consumer in an authorized test window and verify the core service independently.
5. **Observe one operational cycle.** Include normal activity, a planned deployment, a backup and quiet time. Record CPU, peak RSS, free space and write rate, heartbeat lag, alerts, unknown ownership, incomplete windows and recovery. Use the [lab report](../../../../docs/pilot-validation.md) as a reference. Repeat the operator's own workload instead of running synthetic load on a live VPS.
6. **Decide.** Continue only if policy, client access, visibility, event delivery and recovery meet the agreed criteria. If a check fails, stop expanding, restore just the changed component and verify the earlier working state. Preserve observations and case history.

## Rehearse stability checks

Keep synthetic load on a disposable lab host. Read the [bounded checks](../../../../docs/pilot-validation.md#bounded-duration-and-resource-checks) and inspect free space, memory, process limits and CPU headroom. Start with the short sample. Use a dedicated temporary filesystem for an approved 24-hour or 72-hour run. Stop on missed markers, resource pressure, process failures or growing backlog. Distinguish probe cost from fixture, observer and coordinator cost. Record the actual elapsed time and the exit status.

For Docker use the [two-guest fixture](../../../../docs/pilot-validation.md#repeat-on-a-private-pair) only on the reserved isolated network. Verify the receiver and the observer independently. Do not equate this with a provider NAT test. For a live study use [cycle evidence](egress.md#assess-one-study). For a local gateway rehearsal use [the Inspector lab](inspector.md#test-a-litellm-route). Preserve evidence locally and report outstanding checks without exposing sensitive data.

## Explain the result

Return a small table with one row per host and service. Include protocol and original host port, configured scope, effective protections, observation time, unresolved gaps and the next check. Add the build channel, changes made, components deliberately left disabled, and a concise rollback path. For a certificate distinguish trust, expiry, leaf key and negotiated session group. For DNS or NAT, identify the observation point. Never infer public reachability from a local listener alone.
