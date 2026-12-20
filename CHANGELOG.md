# Changelog

Notable changes to MojaTinySec. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Fixed
- Check isolated firewall inputs separately from worker credentials and continue a ban batch when an address becomes exempt.
- Require complete dual-stack evidence for missing IPv4 host wildcards. Release the Fleet writer before peer firewall sync and recheck enrollment.
- Preserve private Authelia updates when the invitation worker cannot reuse the previous file group.
- Preserve IPv6 neighbor discovery during country filtering, handle interface-bound and dual-stack listeners, and isolate noisy log sources.
- Require the isolated engine to validate trials before confirmation. Deliver consecutive unbans without resetting detection history.
- Bound feed and signed HTTP transfers, preserve votes across clock errors and support authenticated optional-report retries.
- Remove per-probe access on revocation, protect recovery administrators and isolate the invitation service. Review [Fleet upgrade guidance](docs/fleet.md#revoke-and-replace-a-probe) before replacing devices.
- Add optional coordinator witness verification and bounded Watchdog admission retries. Keep receiver verification and single-slot defaults for existing deployments.
- Keep the native rule catalog readable by the coordinator while preserving private installation receipts. Show the summary if the catalog is unavailable.
- Separate permission to read detailed rules from outbound access. Load paths only for the selected probe and rule.
- Keep signed heartbeats running when optional service or Pulse samples expire. Reuse acknowledged summaries even with detailed reporting disabled.
- Ensure the firewall smoke test waits for the current daemon before checking per-port behavior after a policy change.
- Restore the branded Authelia frontend build and make the local invitation test deterministic when the server rejects an origin before reading the form.
- Allow a revoked name to enroll with a new credential. Bind manual peer rules and previews to enrollment and repair missing firewall tables on sync.
- Suppress uncertain process names and distinguish quiet, missing and incomplete traffic samples. Refresh the authorized dashboard scope after access changes.
- Retain isolated Egress receipts across worker restarts. Reject unsafe optional BPF objects while continuing standard observation with partial coverage.
- Separate isolated Egress receipts from the producer queue. Bound reads of local inputs and reject unsafe file types, permissions and ownership.
- Validate Inspector submissions and suppress form replay. Respect the remaining approval time for Watchdog holds and clear cached Fleet leases on ingress cleanup.
- Report optional components outside core release verification and make the sample Fleet TLS settings explicit.
- Accept a bare dashboard URL on Python 3.10 while retaining strict query validation.
- Keep newly observed, confirmed exposures visible when many expected services disappear. Preserve previous Shadow reviews across incomplete observations.
- Show IPv4, IPv6 and Docker coverage separately in Fleet, including historical data and summary limits.

### Added
- [Experimental signed rule inventory](docs/rule-inventory.md) adds opt-in hybrid TLS and ML-DSA-65 application signatures. Authorized readers can compare definitions on demand. Fleet shows the last verified request and sharing state separately. The local utility supports fingerprint checks and planned probe key rotation. Detailed reporting stays off by default.
- New starter policies cover backup artifacts, deployment configuration and developer credential files in observe mode. The Git example logs aggregate first matches and now requires three matching events in one minute and sets a 15-minute ban. Existing policies are unchanged.

- Fleet Guard can [invite a user by email](docs/fleet-invitations.md) through an optional isolated SSO service. A saved language selects English or Italian for the invitation, activation and initial dashboard view. Resending or revoking invalidates the previous link.

- Fleet Guard adds bilingual contextual help, a compact mobile menu and [per-probe rule explanations](docs/fleet.md#explain-a-ban). Older probes can continue sending names only.
- [Named Authelia profiles](docs/fleet-sso.md#add-a-user-and-restrict-their-network) support IPv4 and IPv6 restrictions, optional mandatory profiles and a separate local helper for provisioning logins.
- [Hide IPs](docs/egress.md#read-the-map-and-investigate-a-change) masks map peer labels for the current browser tab. Other views, exports and underlying data stay unchanged.
- Bilingual Fleet Control Room, per-probe access, optional process and inbound context, and separately authorized peer blocks with preflight and a signed review. See the [operator guide](docs/egress.md#authorize-manual-peer-blocks) before enabling enforcement.
- Optional timed dashboard refresh with pauses during interaction and a bilingual 30-day remember-me option for the bundled Authelia portal.
- Separate SSO administration of [Fleet integrations](docs/fleet-integrations.md), including offline IPinfo Lite, deliberate online checks, ReportedIP refresh, approved Graylog receivers and optional MojaAgent settings.
- Split native installations into standalone, Fleet probe and coordinator profiles. Preserve existing installs, verify each signed profile and support recovery after a failed promotion. Use `mojatinysec --profile` to inspect the installed components.
- Show optional Inspector investigations, personal feedback and authorized outbound context in both dashboard languages.
- Add bounded Linux rotation and load tests, a two-guest Docker NAT exercise and visible host package headroom.
- Show bilingual study readiness, coverage, ownership, new destinations and operator-confirmed cycles in Fleet Outbound.
- [Outbound observation](docs/egress.md) with a separately installed Linux collector, negotiated transport, bounded history, local map, scoped access and independent change and reputation alerts.
- Optional [short flow attribution](docs/egress.md#attribute-short-flows) for outbound TCP and UDP uses a bounded eBPF map. It keeps existing Fleet payloads and falls back to live sockets if the hook is unavailable.
- Inspector can propose exact outbound expectations. Fleet records human decisions, retains previous deferrals and restores approved revisions. The default installation leaves collection, transmission and inference off.
- The installation skill covers deployment profiles, mixed upgrades, canary checks and recovery across the optional services.
- Optional [Inspector](docs/inspector.md) panel for private evidence review and durable follow-ups.
- Opt-in VPS services and TLS inventory shows local IP addresses, bindings, applicable ingress controls, verification state and negotiated cryptography in Fleet.
- Italian and English Fleet console and Authelia controls, filtered event exports and opt-in SSO operator actions.

## 0.3.0-rc.1 — 2026-12-14

### Added
- [Exposure Watchdog](docs/watchdog.md) compares IPv4, IPv6 and Docker bindings with an approved baseline. Fleet Guard can display confirmed changes and probe health.
- A read-only MCP interface presents a redacted Fleet view. Optional Shadow reviews produce suggestions only.
- Opt-in temporary ingress holds require a local grant and matching evidence. Fleet accepts separately signed approvals. Local budgets, receipts, cancellation and kernel expiry limit each response.
- [Pulse](docs/pulse.md) detects sustained resource pressure and unusual traffic on a node. Workload attribution stays local. Aggregate reporting to Fleet is optional.
- The [Linux footprint benchmark](tests/benchmark_pulse.py) checks installation size, probe resource use and collector overhead on pull requests, main and version tags.
- Enrolled probes can report confirmed local bans to the coordinator for review in the dashboard history.

### Changed
- The bundled [Authelia sign-in portal](docs/fleet-sso.md) uses Fleet Guard branding and responsive layouts. The authentication requirements are unchanged.
- The installation skill covers new monitoring options, staged upgrades and rollback.

### Fixed
- Refresh Spamhaus snapshots independently and serialize reconciliation. Isolated probes report only firewall-confirmed bans.

### Pilot upgrades
- Back up Fleet state and configuration. Upgrade the coordinator first and test one probe, including both components of an isolated installation. Existing policies keep new monitoring and response features off.
- Follow the [upgrade guide](.agents/skills/mojatinysec-install/references/upgrade.md) and [Watchdog rollback steps](docs/watchdog.md#isolated-pilot-and-rollback) before enabling new options. Older hosts require their previous configuration when rolling back.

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
