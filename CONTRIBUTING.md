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

Python 3.10 or newer is required. Install `python3-cryptography` to run the optional signed Fleet quorum tests. The standard library covers the other runtime and test dependencies. Tests use documentation IP ranges and model nftables calls where kernel privileges are unavailable.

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

## Reports and pull requests

Include the commit, environment, a minimal redacted configuration, expected behavior, and test results. Use synthetic IPs and hostnames when possible. Remove tokens, credentials, customer IPs, and unrelated logs from any public report. For a suspected vulnerability, follow [the private reporting instructions](SECURITY.md).
