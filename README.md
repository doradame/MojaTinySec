# MojaTinySec

**Web ingress filtering with policy previews, explainable decisions, and timed rollback.**

MojaTinySec is a host-side service for Debian and Ubuntu. It reads access logs from Apache HTTP Server, Caddy, Nginx, or a compatible JSON Lines source. It applies country rules, local IP reputation feeds, and temporary bans to selected ports through nftables. One instance covers services running on the host and services published through Docker bridge networking.

Start by observing your traffic. Preview a proposed policy against recent logs, try it for a limited time, and check why an IP was blocked before keeping the change.

> **Status:** Early development. Local tests cover log parsing, policy decisions, GELF output, and trial recovery with a simulated firewall. End-to-end enforcement with nftables, systemd, and real Docker networking still needs verification on a VPS. Start in observation mode on a test host.

## Quick start

You need Python 3.10 or newer, nftables, systemd, and administrative access to the host. Run these commands from a checkout of this repository.

```sh
sudo apt install python3 nftables iproute2
sudo ./install.sh
```

1. Set up a dedicated access log using the [proxy integration guide](docs/logging.md).
2. Run `mojatinysec setup` to see local listeners and Docker port mappings, select ports and interfaces, and add access logs. You can also edit `/etc/mojatinysec/config.json` directly. For a Docker mapping such as `8443:443`, configure `8443`.
3. Start in `observe`, validate the configuration, and start the service.

```sh
sudo mojatinysec setup
sudo mojatinysec check
sudo mojatinysec doctor
sudo systemctl enable --now mojatinysec
sudo journalctl -fu mojatinysec
```

Look for `would_ban` and `would_block` events. The starter config ships with geography disabled and includes example rules for repeated authentication failures and a probe for a path your site is unlikely to serve. Review the sample rules against your application before enforcing them.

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
| [Architecture](docs/architecture.md) | Packet path, trust boundaries, and state ownership |
| [Contributing and testing](CONTRIBUTING.md) | Local tests and the VPS verification checklist |
| [Security reporting](SECURITY.md) | How to report a vulnerability privately |
