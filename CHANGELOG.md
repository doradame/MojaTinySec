# Changelog

Notable changes to MojaTinySec. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## 0.2.1-rc.1 — 2026-12-11

### Security
- Build the Fleet SSO Caddy and Authelia images with `github.com/klauspost/compress` v1.20.2 for CVE-2026-116591.
- Bound control-socket reads by a single deadline and validate complete requests before dispatch.
- Add feed permission diagnostics and an optional filesystem sandbox for managed updater directories.
- Reject duplicate Fleet dashboard authorization headers and aggregate repeated Basic authentication failures behind a gateway. Add a native Nginx gateway example.
- The control socket now verifies the connecting peer's uid with `SO_PEERCRED` and is created under a private umask.
- Feed readers open regular files with `O_NOFOLLOW` and allow one trusted archive link, including absolute links and links to a different directory.
- The Fleet coordinator reports `fleet_auth_denied` and `fleet_dashboard_auth_failed` audit events. Direct TLS backs off repeated failed Basic credentials from the same client network. Correct credentials remain usable.
- Feed updater units restrict address families, namespaces and executable memory. Managed ReportedIP, Spamhaus DROP and CrowdSec feeds retain support for custom output directories.

### Added
- Native Fleet Graylog configuration can reference TLS material supplied as systemd credentials.
- A hardened `mojatinysec-fleet.service` unit for the native coordinator behind an existing HTTPS reverse proxy, with bootstrap credentials stored separately.
- Ruff and mypy configuration (`pyproject.toml`), a coverage floor, and a Python 3.10–3.13 matrix. The required `tests` check verifies both the matrix and lint.

### Fixed
- Detect a feed replacement during policy loading and keep the last accepted live policy until a stable reload.
- Initialized the TLS Graylog reconnect deadline that was previously only assigned inside the connection path.
- Match HTTP paths consistently when access logs contain full request URLs. Wait for the coordinator clock to reach a future-dated signed Fleet vote before confirming its signature.
- Keep Fleet lease sync available when the optional ReportedIP snapshot is temporarily unreadable, including during a native coordinator refresh.
- Preserve the configured read group and per-file access ACL when bundled feed updaters replace a snapshot. Ignore non-public AbuseIPDB addresses and normalize IPv4-mapped hosts.
- Wake the isolated firewall service on socket activity, preserve accepted Fleet leases through trial recovery until their original expiry, and handle client disconnects during Fleet HTTP replies.
- Let operators remove log sources from guided setup and review any affected detection rules before saving.

## 0.2.0 — 2026-12-10

- Independent geographic policies for selected ports.
- Guarded SSH trials and TLS endpoint diagnostics confirmed from a management machine.
- Log monitoring recovery after a stalled rotation and updated Fleet runtime packages.

## 0.1.0 — 2026-12-06

- First tagged release: ingress filtering with policy previews, trials and rollback, reputation feeds, Publish Lock, Fleet Guard, HTTP guards, and the remediation work from the initial security review.
