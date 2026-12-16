# Install with an agent

MojaTinySec includes a repository-scoped [Agent Skill](../.agents/skills/mojatinysec-install/SKILL.md) that guides installation, upgrades, proxy log configuration, and policy rollout. It uses the existing installer and CLI. The same skill is available to all three supported harnesses through their project discovery paths.

Open a local checkout of [doradame/MojaTinySec](https://github.com/doradame/MojaTinySec) in the harness, then invoke the skill from the repository.

| Harness | Invoke it | Project location |
| --- | --- | --- |
| Codex | Select `mojatinysec-install` with `$` or `/skills`. | `.agents/skills/mojatinysec-install/` |
| Claude Code | `/mojatinysec-install` | `.claude/skills/mojatinysec-install/`, a symlink to the shared skill |
| Google Antigravity CLI (`agy`) | `/mojatinysec-install` | `.agents/skills/mojatinysec-install/` |

If a running session does not show the skill yet, start a new session from the checkout. If your Git client checked out the Claude Code symlink as a plain file, replace that file with a copy of the shared skill directory. For another Agent Skills-compatible harness, point it at the shared skill directory and open the MojaTinySec checkout so it can resolve the project guides. [Agent Skills specification](https://agentskills.io/specification) · [Codex](https://learn.chatgpt.com/docs/build-skills) · [Claude Code](https://code.claude.com/docs/en/skills) · [Antigravity](https://antigravity.google/docs/skills/)

## Example prompts

- “Inspect this Debian VPS and prepare an observation config for the Caddy container. Protect the public web ports and leave SSH outside the scope.”
- “Install MojaTinySec on this Ubuntu VPS and start it in observation mode. My Nginx container publishes HTTPS on host port 8443.”
- “Prepare and preview an enforcement candidate for my staging listener. Leave the installed policy running.”
- “Trial this candidate from my management machine. Check that I can still authenticate over a fresh SSH connection before confirming the change.”
- “Check the certificate for `admin.example.net:8443` from my management network. Show its expiry and explain the leaf key and negotiated TLS group separately.”
- “Set up ReportedIP and Spamhaus DROP in observation mode. Check the scheduled updates for both.”
- “Set up a Fleet Guard coordinator on this VPS with Authelia and Resend for the admin dashboard. Use my chosen bind IP, HTTPS port, and hostnames. Tell me where to enter the Resend key locally.”
- “Check for MojaTinySec and Fleet Guard updates on this VPS. Install any available updates using my current deployment settings, verify both services where present, and show me how to try the new features.”
- “Send audit events from these MojaTinySec instances and my Fleet Guard coordinator to Graylog. My GELF input is `graylog.example.net:12201` over TLS. Use these source names and verify that a test message arrives from each target.”

Start that update prompt from the deployment checkout. The agent checks what is installed, fetches the configured upstream, compares builds, and follows the [upgrade workflow](../.agents/skills/mojatinysec-install/references/upgrade.md) for the host service and coordinator. For an older checkout, ask the agent to read the updated skill from the fetched revision once it is available.

The agent needs shell access to the target to discover its interfaces, listeners, containers, and logs. With only a local checkout, it can draft a candidate and explain what to verify on the VPS. Package installation and systemd changes use the host's normal administrative permissions. Installing the skill itself does not install or start the service.

## Walk through an existing deployment

The [pilot checklist](../.agents/skills/mojatinysec-install/references/pilot.md) connects the workflows. An agent should discover installed roles, explain which features are optional, preserve the current profile and demonstrate one authorized path before expanding the rollout. Example requests follow.

> Check for compatible updates. Keep the enforced policy, signing keys and enrollment. Verify one older probe against the upgraded coordinator. Show me which features I can use on each host and how to roll back.

> Show me the addresses, host ports and protocols on this VPS. For each one tell me which controls are actually verified and which are configured. Check the certificate and negotiated TLS group for my approved hostnames. Include missing Docker coverage.

> Add only outbound observation to a test probe. Show me one known TCP and UDP exchange, unknown owners, data age and what leaves the VPS. Keep firewall actions unchanged. Explain who can see the map.

> Connect Inspector for this probe with a local advisor. Walk me through a seven-day study, review a proposal with me and explain how a decision affects the next observed change. Keep approval in Fleet.

> Diagnose missing Graylog events on the coordinator and one isolated probe. Use my existing GELF input and CA. Check delivery separately for each service identity.

For reminders unrelated to server protection, use the separate MojaAgent profile. Its state and delivery command are independent of Fleet. Keep personal notes outside the monitoring configuration.
