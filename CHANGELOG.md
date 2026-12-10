# Changelog

Notable changes to MojaTinySec. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Security
- The control socket now verifies the connecting peer's uid with `SO_PEERCRED` and is created under a private umask.
- Feed files are opened with `O_NOFOLLOW` and follow only a single symlink to a sibling file, matching the updaters' current-archive links while refusing redirection outside the feed directory.
- The Fleet coordinator reports `fleet_auth_denied` and `fleet_dashboard_auth_failed` audit events, and repeated Basic authentication failures from one network back off with HTTP 429.
- The reputation updater units gained the full sandbox set already used elsewhere (`ProtectSystem=strict`, address-family and namespace restrictions, `MemoryDenyWriteExecute`, and related directives).

### Added
- A hardened `mojatinysec-fleet.service` unit for the native coordinator behind an existing HTTPS reverse proxy.
- Ruff and mypy configuration (`pyproject.toml`), a CI lint job, a coverage floor, and a Python 3.10–3.13 test matrix.

### Fixed
- Initialized the TLS Graylog reconnect deadline that was previously only assigned inside the connection path.

## 0.2.0 — 2026-12-10

- Independent geographic policies for selected ports.
- Guarded SSH trials and TLS endpoint diagnostics confirmed from a management machine.
- Log monitoring recovery after a stalled rotation and updated Fleet runtime packages.

## 0.1.0 — 2026-12-06

- First tagged release: ingress filtering with policy previews, trials and rollback, reputation feeds, Publish Lock, Fleet Guard, HTTP guards, and the remediation work from the initial security review.
