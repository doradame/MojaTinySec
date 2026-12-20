# Contributing

Use a disposable Debian or Ubuntu host for firewall changes. Most development and all unit tests can run as a regular user without modifying the firewall.

## Local verification

From the repository root, run the unit tests and validate the starter configuration.

```sh
python3 -m unittest discover -s tests -v
python3 mojatinysec.py -c examples/config.json check
sh -n install.sh
sh -n tests/firewall-smoke.sh
```

For traffic changes, run `PYTHONPATH=. python3 tests/benchmark_egress_sync.py` with and without `--context` for the TLS replay. With Playwright and its Chromium browser installed in a development environment, run `PYTHONPATH=. python3 tests/traffic-browser.py` to exercise the bilingual Control Room against loopback fixtures. No production service or external IP lookup is required.

To inspect the guided workflows, set `MTS_BROWSER_PREVIEWS` to an existing private directory for synthetic screenshots. Check the rules-to-evidence path, map masking and network change review in both languages and on a narrow screen. With PyYAML and argon2-cffi installed, run `python3 -I tests/sso-user.py` and `python3 -I tests/fleet-invitations.py` from the checkout. The tests use temporary accounts, Unix sockets and a loopback SMTP TLS fixture. OpenSSL is required. Never send test mail to real recipients.

Only inside a disposable Linux guest with nftables, iproute2, util-linux and iputils-ping, run `sudo unshare -n env PYTHONPATH=. python3 -B tests/peer-firewall.py`. The test requires an empty namespace and creates a second one for its peer. It never needs a route to the Internet.

Run `PYTHONPATH=. python3 tests/benchmark_pulse.py` on Linux before tagging a release. The [footprint check](docs/pulse.md#release-budget) runs on pull requests, main and version tags. Record the JSON for comparison and investigate a failed budget before publishing.

CI also lints and type-checks every change. To run the same checks locally, `pip install ruff mypy coverage` and run:

```sh
python3 -m ruff check .
python3 -m mypy mojatinysec.py mojatinysec_pq.py mojatinysec_rules.py mojatinysec_common.py mojatinysec_coordinator.py mojatinysec_fleet.py mojatinysec_http.py mojatinysec_engine.py mojatinysec_files.py mojatinysec_watchdog.py mojatinysec_mcp.py mojatinysec_shadow.py mojatinysec_response.py mojatinysec_pulse.py mojatinysec_console.py mojatinysec_guide.py mojatinysec_access.py mojatinysec_invites.py mojatinysec_services.py mojatinysec_inspector.py mojatinysec_integrations.py mojatinysec_ipinfo.py
python3 -m coverage run -m unittest discover -s tests && python3 -m coverage report --include='mojatinysec*'
```

Python 3.10 or newer is required. Install `python3-cryptography` for the optional signed Fleet quorum tests, `git` and `openssh-client` for the signed release tests, and `openssl` for the GELF/TLS test. Tests use documentation IP ranges and model nftables calls where kernel privileges are unavailable.

When changing policy or log parsing, include a sample that shows what should match, what should pass, and how a decision appears in the audit output. Test changes to the trial lifecycle against confirmation, expiry, explicit rollback, and service interruption.

## Verify the real firewall

The [isolated smoke test](tests/firewall-smoke.sh) requires `iproute2`, `nftables`, `procps`, `curl`, and permission to create network and mount namespaces. It exercises local IPv4 and IPv6 services and a forwarded backend with DNAT on the host-facing port. Its geographic and reputation data are synthetic.

```sh
sudo ./tests/firewall-smoke.sh
```

For a release candidate, also verify the following on a disposable host. Record the distribution and version, kernel, nftables version, Docker firewall backend, network mode, and proxy version so someone else can reproduce the result.

1. Start the installed systemd service in `observe`. Generate a normal request and a request that matches an explicit rule such as a harmless test path. Check the access log and the expected `would_ban` audit event.
2. Start an enforcement trial against a dedicated test port. Verify a native service and a real Docker bridge published port from a separate client. Check that a temporary ban blocks subsequent in-scope traffic, a trusted client still reaches the service, and the banned client can reconnect after expiry.
3. Verify expiry rollback, explicit rollback, and service interruption on separate trials, then confirm a trial and check that it survives a service restart. Check that the installed JSON changes only on confirmation.
4. Verify IPv6 where exposed. Verify against the intended Docker firewall backend. Collect packet-counter and audit evidence for both allowed and blocked requests.
5. With a Graylog GELF UDP input, compare a ban decision in Graylog with the local journal. Use the local audit record to diagnose delivery failures.
6. With Publish Lock active, publish a new TCP or UDP port on a real Docker bridge. Verify from an external test client that the new mapping is blocked and the approved mapping remains reachable. Exercise both address families in use and test a native host listener outside the approval list.
7. With the optional Publish Lock bootstrap enabled, probe those same endpoints during reboot, Docker restart, daemon failure, package update, and coordinated nftables reload. Open fresh, authenticated SSH connections from the management network during the running-host transitions and after reboot. Record the bootstrap exit time and Docker start time for the same boot. Verify that the approved publication recovers.
8. For the isolated systemd profile, verify the policy engine's empty effective capability set and access to its selected inputs. Exercise a real temporary ban and rollback of an interrupted trial while both units are in use. [Process isolation](docs/privilege-separation.md)

### Reference security run

The `7de2d34` build and its preceding firewall changes were exercised in a disposable Debian 13.8 VM using Linux 6.12.118, nftables 1.1.3, systemd 257, and Docker 26.1.5 with `iptables-nft`. IPv6 Docker forwarding was enabled explicitly. The kernel smoke test covered native and forwarded IPv4 and IPv6, timed bans, allowlist precedence, and table recovery. The Docker and systemd integration also covered the split engine, real ban and unban decisions, rule and set reconciliation, and rollback after the service exited during a trial.

The unapproved Docker HTTP port stayed blocked in 560 external samples across reboot, Docker restart, daemon failure, package upgrade, and a full atomic nftables reload that included Publish Lock. The approved endpoint recovered after the transitions, the installed policy was preserved during upgrade, and the boot journal placed the Publish Lock bootstrap exit before Docker's start. These are isolated verification results for that build and profile.

A separate Ubuntu 24.04 run used Linux 6.8.0-147, nftables 1.0.9, systemd 255, and Docker 29.1.3. The kernel smoke test passed for both IP families. With Docker's native nftables backend, checks before and after a Docker restart confirmed that the approved bridge publication was reachable and the unapproved publication was blocked over IPv4 and IPv6. [Docker native nftables backend](https://docs.docker.com/engine/network/firewall-nftables/)

See the [security review verification record](docs/security-verification.md) for the controls checked, the test evidence, and the remaining release and deployment checks.

## Reports and pull requests

Include the commit, environment, a minimal redacted configuration, expected behavior, and test results. Use synthetic IPs and hostnames when possible. Remove tokens, credentials, customer IPs, and unrelated logs from any public report. For a suspected vulnerability, follow [the private reporting instructions](SECURITY.md).
