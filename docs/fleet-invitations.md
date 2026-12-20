# Invite a Fleet Guard user by email

Use this optional Compose overlay with the [bundled Authelia deployment](fleet-sso.md). It adds one isolated service on the SSO host. The standard SSO stack, Basic dashboard and probes do not require it. These invitations are for people. [Probe enrollment](fleet.md#enroll-one-probe) uses a separate protocol.

## Send an invitation

1. Open **Access → Add user** or **Accessi → Aggiungi utente**. Use a fresh login of up to 64 ASCII letters, digits, dots, underscores or dashes. Start with a letter, digit or underscore. Avoid previously used usernames, including disabled accounts and retained second-factor records. Deployment-managed identities are reserved.
2. Select **Preferred language / Lingua preferita**, allowed networks and the least privileges needed. Review and confirm the profile. This step sends no mail. The user can switch the display language later using the console language links. An access administrator can change the stored preference.
3. In the saved profile, enter the intended recipient's individual mailbox. Choose **Review invitation / Rivedi invito**. Check spelling, saved language, roles, allowed networks and probe permissions again. Confirm **Send invitation / Invia invito** within three minutes. The recipient can create a login with those privileges. Never use a shared mailbox for an individual login.
4. Choose **Refresh status / Aggiorna stato**. An accepted SMTP submission does not prove delivery. Only the recipient should open the message. Keep the link out of chat, issue trackers, analytics and screenshots.
5. The recipient follows **Choose password / Scegli la password** on the login hostname. They set a unique password of at least 15 characters, then sign in on an allowed network and enroll their second factor. Verify [both allowed and denied access](fleet-sso.md#3-verify-both-outcomes). An existing Authelia user only needs a Fleet profile.

The saved language controls the invitation, activation page and Fleet default. A URL with an explicit language takes precedence. Existing profiles without a preference continue using the browser language. Select Italian or English before sending an email. Authelia's own portal and verification messages keep their separate language settings.

| Status | Meaning and next action |
| --- | --- |
| Queued | The worker has stored the request. Refresh after a few seconds. |
| Awaiting activation | SMTP accepted the message. Check the recipient and expiry. Resending replaces the link. |
| Email not confirmed | Check sender verification, key, time, DNS and TLS. No link from the failed attempt can be used. Retry explicitly. |
| Expired | The 24-hour window elapsed. Review permissions before sending a fresh invitation. |
| Revoked | The link is invalid. The profile remains. You may correct the mailbox and start again. |
| Login created | The account was written to the Authelia database. Verify sign-in and second-factor enrollment separately. Use the identity provider for account recovery. |

Wait at least 60 seconds between sends for one login. The worker accepts at most 30 sends per rolling hour. Saving changes to an invited profile revokes outstanding links. Revoke before changing a mailbox. A message already in transit can still arrive with an invalid link. Suspending a Fleet profile denies subsequent dashboard requests even during an invitation service outage. If the service was unreachable, check for `fleet_invitation_invalidation_failed` and revoke any outstanding invitation when service returns. A suspension does not disable an existing Authelia account.

## Enable on the SSO host

Start from a working, backed-up SSO deployment with an independent recovery login and host access. Use the same Compose project name, file order, environment file and existing overrides, including Egress or Inspector. Recreating the gateway and coordinator can briefly interrupt the dashboard and sync. Use a maintenance window.

1. Verify [access administration](fleet.md#manage-access-from-the-console) and the existing [Resend SMTP setup](https://resend.com/docs/send-with-smtp). Use a bare sender mailbox in `FLEET_MAIL_FROM`. Disable link rewriting, click and open tracking for the sending domain. Confirm HTTPS on both hostnames and the configured public port. Never point activation traffic at the coordinator.
2. Add the following values to the private Compose environment file, replacing the example usernames with existing, authorized logins. Preserve any configured lists. Assess `FLEET_REQUIRE_PROFILE` independently before changing it.

```dotenv
FLEET_ACCESS_ADMINS=owner
FLEET_DASHBOARD_OPERATORS=owner
FLEET_INVITE_DIR=/srv/mojatinysec-fleet/invitations
```

3. Prepare the private directories. Adjust both paths for the installation. The existing `users.yml` must be a regular file in the documented block format with at least one administrator. Stop concurrent edits. The initial copy runs once. If a target already exists, confirm that it belongs to this deployment before proceeding.

```sh
root=/srv/mojatinysec-fleet/invitations
private=/srv/mojatinysec-fleet/authelia-private
sudo install -d -o root -g root -m 0700 "$root"
sudo install -d -o 10003 -g 10003 -m 0700 "$root/accounts" "$root/state"
sudo install -d -o 10003 -g 10001 -m 2750 "$root/public" "$root/control"
if ! sudo test -e "$root/accounts/users.yml"; then
  sudo install -o 10003 -g 10003 -m 0600 "$private/users.yml" "$root/accounts/users.yml"
fi
```

4. Validate and deploy from a verified checkout. Adapt this wrapper to preserve your existing project options. The worker takes the existing Resend key through a read-only file mount. Recreate it when replacing that file. No extra public port is needed.

```sh
fleet_invites() {
  sudo docker compose --env-file /srv/mojatinysec-fleet/fleet-sso.env \
    -f fleet.sso.compose.yml -f fleet.invitations.compose.yml "$@"
}
fleet_invites config --quiet
fleet_invites build coordinator invitations
fleet_invites up -d
fleet_invites ps
```

5. Check the recovery account first. Verify both sockets exist under `public` and `control` with owner 10003, group 10001 and mode 0660. Check the public activation page on the login hostname at `/fleet-activate/en`. Without a valid fragment it should prompt for a complete link. Test with one explicitly approved mailbox, including expiry or revocation and denial from an excluded network. Verify an existing probe still syncs.

**The active identity file is now `$root/accounts/users.yml`.** Include it in backups and use it for all subsequent account changes. Authelia reads the directory read-only and [watches for changes](https://www.authelia.com/configuration/first-factor/file/#watch). Check its logs if a new login is unavailable. The original private copy becomes stale. Never overwrite the active copy on upgrade.

## Security and recovery

- Caddy exposes only the two activation paths on the login hostname. It strips cookies and authorization and forwards requests to a Unix socket. A separate control socket is mounted only in the coordinator and worker. Keep the socket directories separate. Access administrators can issue real SSO logins. Protect those roles accordingly.
- The worker writes the accounts file and stores the invitation queue privately. Only the activation service handles the initial password. The mailer uses [Resend SMTP](https://resend.com/docs/send-with-smtp) with certificate verification. HTML and plain text use the same action and contain no external images. The shared layout and transport can also support future notifications. No alerts are subscribed or sent by this overlay.
- The link carries a random single-use value after `#`. A GET cannot create an account. JavaScript removes the fragment from the address bar and submits the value with the password via a same-origin POST. The database keeps only a digest of the token. Never enable body logging. Anyone with the full link can choose the initial password before expiry. The Fleet network check applies to dashboard requests after SSO, independently of activation. See [OWASP guidance on recovery links](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
- Protect the private SQLite state, Authelia storage and account file together. Avoid restoring old pending invitations. After a restore keep the activation route offline until obsolete invitations have been invalidated. Review worker events in `fleet_invites logs invitations` and the coordinator's `fleet_invitation_requested`. They omit links, passwords and recipient mailbox fields.
- To disable, revoke outstanding links, stop and remove only the invitations service, then synchronize the current, verified accounts file back to the original private directory with owner 10003 and mode 0600. Recreate the gateway, coordinator and Authelia with the original overlay list. Verify recovery, new logins, denied access and sync. Before downgrading to a build without per-user languages, reset saved preferences to **Browser default** and follow [network rollback](fleet.md#manage-access-from-the-console).

## Upgrade the invitation service

Rebuild the invitation image and recreate the gateway and worker together. The public route uses a Unix socket. The worker uses a separate network for outbound mail. Caddy replaces the peer header. The worker allows a burst of 12 activation submissions per IPv4 address or IPv6 /48 and restores one credit every five seconds. The older gateway shares a single fallback budget. Invalid tokens are checked before taking a database write lock.

Use the exact SSO username. New profiles cannot duplicate another name by changing its case. `system` and `basic-reader` are reserved identities. A recovery administrator can edit only their own network restrictions. Existing pending invitations can be revoked even after adding a user to the deployment defaults. After suspension, check the invitation status. If the private socket was unavailable, restore the worker and revoke any remaining link before reactivation.
