# Fleet Guard integrations

Use **Integrations** in English or **Integrazioni** in Italian. The page manages one coordinator. A standalone VPS needs no new package, token, outbound connection or configuration. Existing probes continue using their current protocol.

## Enable the page

1. Start with the [SSO deployment](fleet-sso.md). Keep the coordinator on private loopback behind the bundled gateway. Check the public HTTPS origin including the port, the Authelia group and two-factor sign-in.
2. In the existing private Compose environment file, name the Authelia logins allowed to configure services. Use commas without spaces. Optionally authorize specific GELF receivers. Substitute your own names and addresses.

   ```dotenv
   FLEET_INTEGRATION_ADMINS=alice
   FLEET_GRAYLOG_TARGETS=tls://logs.example.net:12201
   ```

3. Keep the same Compose project, state, secrets and override files. With the helper from the SSO guide, run `fleet_sso config --quiet`, then `fleet_sso build coordinator` and `fleet_sso up -d --no-deps coordinator` while the gateway is running. For a full upgrade follow the [SSO guide](fleet-sso.md), including Authelia. Never initialize existing state again.
4. Sign in, open **Integrations** and save one change at a time. Return to the page and verify the result. Test an ordinary dashboard user too. That account should have no settings tab. Dashboard operators and integration admins are independent roles. The Basic profile cannot enable this page.

Fleet binds each form to the operator, intended action, revision and a three-minute deadline. A stale form, replay, origin mismatch or restart can require a refresh. Check current state before retrying. Requests use the existing authenticated gateway. Retain the configured public origin when using a nonstandard port. Keep HTTP body logging disabled throughout the request path.

## Identify an address with IPinfo Lite

Enter the token in the password field. A blank field preserves the current token. The two checkboxes are independent and initially off.

| Option | Data sent to IPinfo | What to check |
| --- | --- | --- |
| Daily database | Token on HTTPS download and checksum requests. No observed addresses. | Allow outbound download access. Wait for **Ready**, then expand a public IP on a Fleet page. |
| Check now | One displayed public IP after an integration admin selects **Check now**. Authentication uses a Bearer token. | Check the disclosure next to the button. A result opens separately with the query time in UTC. |

Local queries use the latest valid database. A missing match, an expired database and dashboard refreshes never trigger online lookups. The local badge can include country, ASN, operator, domain and matching prefix. Some addresses have a country only. The result describes network registration or location. It supplies no reputation score, ban vote or proof of the user's location.

New Internet rows in [Outbound](egress.md) can fill missing country and ASN fields. Operator data takes precedence. Risk still comes from the operator dataset. Historical map values stay as recorded. Expand the destination to compare the current network. Local labels follow existing page permissions. Online checks require integration admin rights and the original Outbound scope. They are limited to six per admin and twenty total per minute, with at most two in progress. A check does not rewrite evidence.

The coordinator image includes the MMDB reader on amd64 and arm64. For other native environments install a compatible `maxminddb` Python reader in the coordinator interpreter before using local mode. The online option works independently. Fleet checks SHA-256, metadata, size and sample coverage before replacing `ipinfo_lite.mmdb`. It retries failures hourly and stops using data older than eight days. Check `fleet_ipinfo_updated`, `fleet_ipinfo_update_failed` and `fleet_ipinfo_lookup`. Keep download query strings out of proxy logs. Attribute [IPinfo Lite](https://ipinfo.io/developers/ipinfo-lite-database) and preserve [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) when sharing adapted data. See [third-party notices](../THIRD_PARTY.md).

## ReportedIP and Graylog

**ReportedIP** controls daily refresh of the shared snapshot. Deployment default follows the existing coordinator setting. Enabling this does not enroll probes in the feed. Turning refresh off leaves the last snapshot and accepted entries subject to their own expiry.

**Graylog** controls the running coordinator's audit destination. Deployment default keeps the existing audit settings, including any client certificate and custom CA. A selected destination uses system trust for TLS or unencrypted UDP for an expressly approved private receiver. Use the default for mutual TLS. Choose a source name if needed, save, reopen the page and send a marker. Search Graylog for `event:graylog_test` and the displayed `verification_id`. The marker confirms delivery only when found at the receiver. Local logs remain active. CLI commands, separate background exporters and individual probes retain their [own settings](fleet.md). Return to deployment default before removing an active destination from the allowlist.

## Manage MojaAgent through Fleet

Connect [Inspector](inspector.md) first. Use a compatible agent and configure the same operator on both sides. On the agent, grant `configure: true` only to a named writer with access to every probe in its scope. The service validates these rights independently. A missing agent requires no setup. A version or permission warning leaves other services available.

The private Unix socket carries GET and POST requests to `/v1/inspector/settings`. The web UI controls automatic read-only investigations and use of an already approved model. Settings are revisioned and persist in agent state. Work already in progress may complete. Disabling model advice leaves deterministic evidence available. Fleet cannot add model endpoints, approve evidence disclosure, read keys, extend ACLs or run commands. Keep the socket and its credential private. No separate public admin endpoint is needed.

## Secrets, recovery and rollback

Fleet writes `fleet-integrations.json` atomically next to its database with mode 0600. It contains the IPinfo token **in plaintext**. Keep the state directory private and encrypt backups. Never paste tokens into chat, Git, screenshots or shell commands. To rotate, supply a replacement. To remove, turn both options off and select **Forget token**, then revoke the old key with the provider. The database file remains on disk.

For a normal rollback, restore deployment defaults, disable IPinfo and forget its token, then remove the admin list and recreate the coordinator. With no admins, the coordinator ignores saved overrides. Re-enabling the list reactivates valid saved settings. For invalid state check `fleet_integrations_invalid`, file permissions and allowed targets. With the service stopped, move the settings file to private backup or restore a known-good copy. Restore the previous images and environment if needed. Agent settings persist independently. Reset them before an agent downgrade and check its local model policy. Keep Authelia, SMTP credentials, certificate paths and initial operator grants under separate host administration.
