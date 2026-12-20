# Security reporting

If you believe you have found a vulnerability in MojaTinySec, use the repository's **Security** tab and choose **Report a vulnerability** when private reporting is enabled. If the private form is unavailable, open a public issue asking for a private reporting channel and keep the vulnerability details out of that issue. [GitHub's private reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected commit, operating system, kernel and nftables versions, and the ingress topology if it matters. A minimal configuration and a description of the expected and observed behavior help us understand the impact. Remove credentials, customer IPs, and unrelated production logs. Prefer reproduction on a system you control.

MojaTinySec's main security boundaries are firewall enforcement, trusted client-IP attribution, privileged configuration and feed handling, and rollback of a policy trial. For deployment guidance, see [Architecture and network scope](docs/architecture.md).

Fleet Guard trusts the private Authelia gateway to authenticate administrators and replace browser-supplied identity headers. [Optional console operators](docs/fleet-sso.md#optional-console-actions) can withdraw shared quarantines and change voting permissions. Protect the gateway, coordinator network namespace and operator list accordingly. Treat dashboard exports as sensitive operational data.

[Per-user network restrictions](docs/fleet-sso.md#add-a-user-and-restrict-their-network) depend on the exact authenticated username and the socket peer supplied by the trusted loopback gateway. Verify the gateway replaces incoming headers and receives a meaningful peer. The IPv6 rate-limit bucket remains separate from address matching. A blank network list permits any origin after SSO. Enable mandatory profiles to deny unlisted users. Shared Basic credentials cannot enforce individual restrictions. The local user helper belongs on the SSO host. The coordinator must never have write access to the identity database.

Treat profile history, rule summaries and filtered URLs as private operational data. Hiding map addresses changes presentation only. Authorized browsers still receive the original addresses.

The optional [invitation service](docs/fleet-invitations.md#security-and-recovery) adds an unauthenticated password setup endpoint on the login hostname. Treat its worker, accounts directory, private sockets, mail provider and invited mailbox as part of the authentication boundary. A valid invitation can provision one new account. It cannot change an existing password. Disable link tracking and keep activation URLs and request bodies out of logs. Protect the current identity file on downgrade. The coordinator receives neither the token nor the password.

## Optional traffic visibility and manual blocks

Treat endpoint history, process basenames, deployment labels and reasons as private operational data. Grant map access per probe. Search filters narrow the display after data reaches the authorized browser. A suspended viewer may retain a previously delivered page or export. Protect the private coordinator listener even when the authenticated gateway is public.

The [optional firewall helper](docs/egress.md#authorize-manual-peer-blocks) delegates high-impact authority to the coordinator. It runs separately from observation. One authorized request can interrupt every port in a direction on the configured uplink, including forwarded workloads. Limit operators, keep management exemptions current and retain independent recovery access. Removing a role or revoking a probe cannot recall rules already installed. An acknowledgement is a local report from a trusted probe. Verify packet behavior separately. Use the [local recovery procedure](docs/egress.md#recover-a-peer-firewall) if contact is lost.

## Fleet integration administration

Treat a remembered session on an unlocked device as access to the operator's privileges. Disable the option on shared consoles. Automatic refresh can count as ongoing activity. Keep the dashboard behind the trusted gateway and restrict the cookie domain. A separate integration administrator can change coordinator forwarding, submit a replacement IPinfo token and enable explicit public IP disclosures. Only allow trusted receivers. Protect the private settings file and backups as credentials and avoid request-body or download query logging. The agent independently authorizes its own settings on a private socket. See [Fleet integrations](docs/fleet-integrations.md) for rollback and data handling.
