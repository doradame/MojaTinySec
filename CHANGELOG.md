# Changelog

Notable changes to MojaTinySec. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Security
- The control socket now verifies the connecting peer's uid with `SO_PEERCRED` and is created under a private umask.
- Feed readers open regular files with `O_NOFOLLOW` and allow one trusted archive link, including absolute links and links to a different directory.
- The Fleet coordinator reports `fleet_auth_denied` and `fleet_dashboard_auth_failed` audit events. Direct TLS backs off repeated failed Basic credentials from the same client network. Correct credentials remain usable.
- Feed updater units restrict address families, namespaces and executable memory. Managed ReportedIP, Spamhaus DROP and CrowdSec feeds retain support for custom output directories.

### Added
- A hardened `mojatinysec-fleet.service` unit for the native coordinator behind an existing HTTPS reverse proxy, with bootstrap credentials stored separately.
- Ruff and mypy configuration (`pyproject.toml`), a coverage floor, and a Python 3.10–3.13 matrix. The required `tests` check verifies both the matrix and lint.

### Fixed
- Initialized the TLS Graylog reconnect deadline that was previously only assigned inside the connection path.

## 0.2.0 — 2026-12-10

- Independent geographic policies for selected ports.
- Guarded SSH trials and TLS endpoint diagnostics confirmed from a management machine.
- Log monitoring recovery after a stalled rotation and updated Fleet runtime packages.

## 0.1.0 — 2026-12-06

- First tagged release: ingress filtering with policy previews, trials and rollback, reputation feeds, Publish Lock, Fleet Guard, HTTP guards, and the remediation work from the initial security review.
