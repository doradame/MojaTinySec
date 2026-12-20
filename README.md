# MojaTinySec

**Web ingress filtering with policy previews, explainable decisions, and timed rollback.**

MojaTinySec is a host-side service for Debian and Ubuntu. It reads access logs from Apache HTTP Server, Caddy, Nginx, or a compatible JSON Lines source. It applies country rules, local IP reputation feeds, and temporary bans to selected ports through nftables. One instance covers services running on the host and services published through Docker bridge networking.

Start by observing your traffic. Preview a proposed policy against recent logs, try it for a limited time, and check why an IP was blocked before keeping the change.

**Publish Lock** is an opt-in default-deny policy for Docker bridge publications that use forwarded DNAT. Keep the host ports you approve and block new TCP or UDP publications in scope from their first packet. [Set up Publish Lock](docs/operations.md#publish-lock)

> **Early field testing.** We've run MojaTinySec on several VPSs with live traffic for a few days. So far, it appears to be working as expected in the setups we've tested. We're still testing other deployment configurations.

## Quick start

You need Python 3.10 or newer, nftables, systemd, and administrative access to the host. For a signed deployment, prepare the verified source before running the installer. To evaluate the development branch, run it from your checkout. [Release verification](docs/releases.md)

```sh
sudo apt install python3 nftables iproute2
sudo ./install.sh
mojatinysec --profile
```

On a fresh VPS this installs **standalone**. Log monitoring, port policies, country filtering, local reputation feeds, Graylog, Watchdog, Pulse and local service checks work without Fleet. The installer leaves services and timers stopped on a new host.

| What you need | Development checkout |
| --- | --- |
| Protect one VPS independently | `sudo ./install.sh` |
| Connect that VPS to Fleet Guard | `sudo ./install.sh --profile probe`, then [enroll](docs/fleet.md#enroll-one-probe) |
| Run a native Fleet Guard server | `sudo ./install.sh --profile coordinator`, then [configure Fleet](docs/fleet.md) |

Use the [signed installation procedure](docs/releases.md#native-host-profiles) for a release. Upgrades keep existing components. Older all-in-one installations retain the full package. The Compose coordinator already includes its server modules.

1. Set up a dedicated access log using the [proxy integration guide](docs/logging.md).
2. Run `mojatinysec setup` to see local listeners and Docker port mappings, select ports and interfaces, and add access logs. You can also edit `/etc/mojatinysec/config.json` directly. For a Docker mapping such as `8443:443`, configure `8443`.
3. Start in `observe`, validate the configuration, and start the service.

```sh
sudo mojatinysec setup
```

If you select reputation feeds in setup, [seed the ones you chose](docs/configuration.md#reputation) before validating the configuration.

```sh
sudo mojatinysec check
sudo mojatinysec doctor
sudo systemctl enable --now mojatinysec
sudo journalctl -fu mojatinysec
```

Look for `would_ban` and `would_block` events. The starter config ships with geography disabled and includes example rules for repeated authentication failures and a probe for a path your site is unlikely to serve. Review the sample rules against your application before enforcing them.

## Agent-assisted installation

1. **Prepare the source.** For a signed deployment, use the verified source directory. To evaluate the development branch, clone the repository. Work on the Debian or Ubuntu target, or give your agent an authorized SSH session to that host so it can inspect the actual listeners, Docker mappings, and proxy logs. [Release verification](docs/releases.md)

   ```sh
   git clone https://github.com/doradame/MojaTinySec.git
   cd MojaTinySec
   ```

2. **Open your agent from the checkout and invoke the bundled skill.** Start `codex`, `claude`, or `agy` as your normal user, then enter the corresponding invocation in the agent prompt.

   | Agent | Skill invocation |
   | --- | --- |
   | Codex | `$mojatinysec-install` or select it from `/skills` |
   | Claude Code | `/mojatinysec-install` |
   | Antigravity CLI | `/mojatinysec-install` |

3. **Tell the agent what to install and which services to cover.** Give it the proxy or container name if you know it, the intended host ports, and any services to leave outside the scope. You can also choose feeds here. ReportedIP and Spamhaus DROP need no credentials.

   > Inspect this VPS, identify the host ports published by my Caddy container, and install MojaTinySec in observation mode for those ports. Enable ReportedIP and Spamhaus DROP, keep SSH outside the scope, and verify that MojaTinySec can read the access log.

4. **Review the proposed configuration.** Check the interfaces, host ports, and log paths the agent found. If your site is behind a CDN or load balancer, tell the agent so it can configure the source as proxied. Approve package installation and systemd changes through the host's normal administrative prompts.

5. **Verify observation on the target.** Ask the agent to run the following checks, then send a normal request to the protected site and confirm that the configured access log receives it.

   ```sh
   sudo mojatinysec doctor
   systemctl is-active mojatinysec
   sudo journalctl -u mojatinysec.service -n 30 --no-pager
   ```

Ask the agent to prepare a separate policy candidate when you want to test enforcement. Review the [preview and trial workflow](#preview-and-apply-a-policy) before doing so. See the [agent setup guide](docs/agent-install.md) for skill discovery, additional prompts, and compatibility details.

On an existing VPS, ask the same skill to check for updates, install them with the current deployment settings, and demonstrate the features available on that host. [Agent-assisted upgrades](docs/agent-install.md#example-prompts)

## Preview and apply a policy

Copy the installed configuration. Edit the copy and set its `mode` to `enforce` when you are ready for a live trial.

```sh
sudo install -m 0600 /etc/mojatinysec/config.json /etc/mojatinysec/proposed.json
sudoedit /etc/mojatinysec/proposed.json
sudo mojatinysec preview /etc/mojatinysec/proposed.json --minutes 60
sudo mojatinysec trial /etc/mojatinysec/proposed.json --seconds 300
sudo mojatinysec explain 192.0.2.20
```

Use `sudo mojatinysec confirm` to keep the change or `sudo mojatinysec rollback` to restore the previous policy immediately. An unconfirmed trial rolls back when it expires. Substitute a real client IP for the documentation address in the example.

To protect remote management access during a policy change, use `ssh-trial` from your management machine. It confirms the candidate through a fresh authenticated SSH connection. [SSH trial](docs/operations.md#confirm-through-a-fresh-ssh-connection)

For HTTPS diagnostics, `mojatinysec tls-check HOST` verifies the certificate and shows the negotiated TLS group separately from the leaf certificate key. [TLS checks](docs/operations.md#check-a-tls-certificate-and-the-negotiated-group)

## Where it fits

MojaTinySec is designed for services with a known network audience, such as a staging deployment, a region-specific site, or an API called by known datacenter networks. Country rules can reduce scanning noise from traffic outside that audience. Use explicit CIDRs where you know the source networks and keep application authentication in place.

For visitors behind a CDN or an external proxy, apply visitor-level enforcement at the edge that sees their connection. MojaTinySec can still report decisions from trusted application logs in `proxied` mode. See [network scope and trust boundaries](docs/architecture.md).

## Documentation

| Guide | What it covers |
| --- | --- |
| [Configuration reference](docs/configuration.md) | JSON fields, policy precedence, GeoIP archives, and reputation feeds |
| [Proxy and application logs](docs/logging.md) | Apache HTTP Server, Caddy, Nginx, Docker volumes, and JSON Lines |
| [Operations](docs/operations.md) | Commands, trial workflow, Graylog, rollback, and troubleshooting |
| [Install with an agent](docs/agent-install.md) | Guided setup with Codex, Claude Code, or Antigravity |
| [Signed Fleet pilot](docs/rule-inventory.md#communication-boundaries) | Optional hybrid TLS and signed messages, summary-only operation, key checks and controlled probe key rotation. Start with one disposable identity. |
| [Experimental rule inventory](docs/rule-inventory.md) | Compare starter, optional and custom rules with the signed per-probe configuration, including rules with no vote. |
| [Fleet Guard](docs/fleet.md) | Private quarantines, probe enrollment, [English and Italian console](docs/fleet.md#fleet-console), and Wazuh coexistence |
| [Outbound observation](docs/egress.md) | Optional Linux collector, [process, DNS and TLS evidence](docs/flow-names.md), [short flow attribution](docs/egress.md#attribute-short-flows), local map, learning and human-approved monitoring expectations |
| [Fleet traffic and Control Room](docs/fleet.md#read-the-control-room) | Read coverage and [process evidence](docs/egress.md#identify-programs-and-traffic-directions). Test [manual network blocks](docs/egress.md#authorize-manual-peer-blocks) separately on one probe. They can enforce even in observe mode. |
| [Pilot results](docs/pilot-validation.md) | Development builds, lab checks, measured costs and outstanding checks |
| [Fleet integrations](docs/fleet-integrations.md) | Coordinator-only IPinfo, ReportedIP, Graylog and optional MojaAgent controls |
| [Fleet dashboard](docs/fleet.md) | Optional 30, 60 or 120 second refresh and [30-day remembered sign-in](docs/fleet-sso.md#fleet-guard-sign-in) |
| [MojaAgent Inspector](docs/inspector.md) | Optional private case history, questions and scheduled reviews |
| [VPS services and TLS](docs/fleet.md#vps-services-and-tls) | Opt-in address inventory, controls per ingress port and certificate checks |
| [Explain a ban](docs/fleet.md#explain-a-ban) | Read one probe’s conditions, local action, vote eligibility and related events in English or Italian. |
| [Invite someone by email](docs/fleet-invitations.md) | Send an English or Italian one-time link using Resend, track activation and revoke outstanding invitations. Optional Authelia overlay. |
| [Add an administrator](docs/fleet-sso.md#add-a-user-and-restrict-their-network) | Set allowed IPs and networks per person, provision a login on the SSO host and verify both allowed and denied access. |
| [Fleet Guard with Authelia and Resend](docs/fleet-sso.md) | Two-factor sign-in, email verification, and [optional console actions](docs/fleet-sso.md#optional-console-actions) |
| [Temporary HTTP guards](docs/http-guard.md) | Preview and pause one HTTP operation on Caddy, Nginx, or Apache until a UTC expiry |
| [Pulse](docs/pulse.md) | Spot sustained resource anomalies locally and optionally share aggregate readings with Fleet |
| [Exposure Watchdog](docs/watchdog.md) | Detect unexpected bindings, review Fleet evidence over MCP, and test temporary responses in a lab |
| [Architecture](docs/architecture.md) | Packet path, trust boundaries, and state ownership |
| [Process isolation](docs/privilege-separation.md) | Optional unprivileged policy engine and privileged firewall service |
| [Contributing and testing](CONTRIBUTING.md) | Local tests and the VPS verification checklist |
| [Release verification](docs/releases.md) | Verify a signed version before installing or upgrading |
| [Security reporting](SECURITY.md) | How to report a vulnerability privately |
| [Changelog](CHANGELOG.md) | Notable changes per release |

## License

MojaTinySec is available under the [MIT License](LICENSE). See [third-party software and data](THIRD_PARTY.md) for system dependencies, integrations, and GeoIP attribution.
