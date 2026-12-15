# Security reporting

If you believe you have found a vulnerability in MojaTinySec, use the repository's **Security** tab and choose **Report a vulnerability** when private reporting is enabled. If the private form is unavailable, open a public issue asking for a private reporting channel and keep the vulnerability details out of that issue. [GitHub's private reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected commit, operating system, kernel and nftables versions, and the ingress topology if it matters. A minimal configuration and a description of the expected and observed behavior help us understand the impact. Remove credentials, customer IPs, and unrelated production logs. Prefer reproduction on a system you control.

MojaTinySec's main security boundaries are firewall enforcement, trusted client-IP attribution, privileged configuration and feed handling, and rollback of a policy trial. For deployment guidance, see [Architecture and network scope](docs/architecture.md).

Fleet Guard trusts the private Authelia gateway to authenticate administrators and replace browser-supplied identity headers. [Optional console operators](docs/fleet-sso.md#optional-console-actions) can withdraw shared quarantines and change voting permissions. Protect the gateway, coordinator network namespace and operator list accordingly. Treat dashboard exports as sensitive operational data.
