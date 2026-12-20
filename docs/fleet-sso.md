# Fleet Guard with Authelia and Resend

Use [the SSO Compose stack](../fleet.sso.compose.yml) to put the Fleet Guard admin dashboard behind Authelia. Dashboard users belong to `fleet-admins` and sign in with two factors. Authelia sends its identity verification email through Resend when enrolling a second factor. The regular second factor can be an authenticator app or security key. [Authelia identity verification](https://www.authelia.com/configuration/identity-validation/elevated-session/) · [Resend SMTP](https://resend.com/docs/send-with-smtp)

Caddy exposes a single HTTPS port. It checks dashboard sessions with Authelia before forwarding a verified identity. It strips identity headers supplied by the browser. The coordinator listens on loopback inside Caddy's network namespace, and Authelia has no published backend port. Probes use their original HTTPS paths and Fleet Guard's own one-use invites and individual tokens.

## Prepare DNS and TLS

Choose two hostnames for the same gateway. This example keeps the session cookie under `fleet.example.net` by using that name for the dashboard and `login.fleet.example.net` for the portal. Point both DNS records at the selected gateway and obtain a certificate valid for both names. When port 80 is available for ACME, Certbot can request both in one certificate with `sudo certbot certonly --standalone --cert-name fleet.example.net -d fleet.example.net -d login.fleet.example.net`. DNS-01 works for a private HTTPS listener. [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/)

Create the writable state directories and the private mounts.

```sh
sudo install -d -o 10001 -g 10001 -m 0700 \
  /srv/mojatinysec-fleet/state /srv/mojatinysec-fleet/tls
sudo install -d -o 10003 -g 10003 -m 0700 \
  /srv/mojatinysec-fleet/authelia-state /srv/mojatinysec-fleet/authelia-private
sudo install -o 10001 -g 10001 -m 0644 \
  /etc/letsencrypt/live/fleet.example.net/fullchain.pem /srv/mojatinysec-fleet/tls/fullchain.pem
sudo install -o 10001 -g 10001 -m 0600 \
  /etc/letsencrypt/live/fleet.example.net/privkey.pem /srv/mojatinysec-fleet/tls/privkey.pem
```

In `/srv/mojatinysec-fleet/fleet-sso.env`, set the deployment's hostnames, IP, port, and sender. The bind IP must be assigned to the gateway host. Both HTTPS names use the same chosen port.

```dotenv
FLEET_FQDN=fleet.example.net
FLEET_AUTH_FQDN=login.fleet.example.net
FLEET_COOKIE_DOMAIN=fleet.example.net
FLEET_BIND_IP=192.0.2.20
FLEET_HTTPS_PORT=8443
FLEET_MAIL_FROM=fleet-verify@example.net
FLEET_STATE_DIR=/srv/mojatinysec-fleet/state
FLEET_CERT_DIR=/srv/mojatinysec-fleet/tls
FLEET_AUTH_STATE_DIR=/srv/mojatinysec-fleet/authelia-state
FLEET_AUTH_SECRET_DIR=/srv/mojatinysec-fleet/authelia-private
FLEET_REPORTEDIP=1
```

## Add the admin and the Resend key

Verify the sender domain in Resend and create a **Sending access** key scoped to that domain. Paste the key in the local editor, on one line. The key is the SMTP password and Authelia reads it from a private file. [Resend key permissions](https://resend.com/docs/dashboard/api-keys/introduction) · [Authelia secret files](https://www.authelia.com/configuration/methods/secrets/)

Use Docker Compose with a compatible Buildx plugin. The profile builds Caddy and Authelia from their pinned releases with security updates for the Go toolchain and dependencies. Build before the cutover. The first build needs access to the image, Go, and npm registries and can take several minutes. [Docker Buildx installation](https://github.com/docker/buildx#installing) · [Release build details](releases.md#maintain-the-release-checks)

```sh
fleet_sso() {
  sudo docker compose --env-file /srv/mojatinysec-fleet/fleet-sso.env -f fleet.sso.compose.yml "$@"
}

fleet_sso build
private=/srv/mojatinysec-fleet/authelia-private
sudo sh -c 'umask 077
for name in session-secret storage-key; do
  if [ ! -s "$1/$name" ]; then openssl rand -hex 32 > "$1/$name"; fi
done
touch "$1/resend-key" "$1/users.yml"' sh "$private"
sudo chmod 0600 "$private/session-secret" "$private/storage-key" "$private/resend-key" "$private/users.yml"
sudoedit "$private/resend-key"
fleet_sso run --rm --no-deps --entrypoint /app/authelia authelia crypto hash generate argon2
sudoedit "$private/users.yml"
sudo chown 10003:10003 "$private/session-secret" "$private/storage-key" "$private/resend-key" "$private/users.yml"
```

Put the Argon2 digest from Authelia in `users.yml`. Set `email` to the admin mailbox that should receive the verification code.

```yaml
users:
  admin:
    displayname: Fleet administrator
    password: "PASTE_THE_ARGON2_DIGEST_HERE"
    email: admin@example.net
    groups: [fleet-admins]
```

Store these files outside the checkout. Preserve the session secret and storage key across upgrades. Authelia connects to Resend using implicit TLS on `smtp.resend.com:465`. The startup SMTP check is disabled so existing admins can still sign in during an SMTP outage. Test verification delivery during first enrollment.

## Fleet Guard sign-in

The bundled portal offers **Remember me for 30 days** or **Ricordami per 30 giorni**. The box starts unchecked. Use it only on a trusted personal device. Complete both factors. With the box unchecked, the session uses 15 minutes of inactivity and a one-hour lifetime. A remembered session uses the longer lifetime and can survive closing the browser. Sign out explicitly. Clearing cookies, losing server-side session state or restarting the bundled in-memory session provider can require an earlier sign-in. [Authelia session settings](https://www.authelia.com/configuration/session/introduction/#remember_me)

Set `FLEET_REMEMBER_30D=0` in the deployment environment and recreate Authelia to remove this option. The default is `1`. Rebuild the branded image when upgrading to get the bilingual duration. Verify with a private browser, check the cookie expiry without copying the value and confirm the gateway still requires a second factor. Keep the cookie domain restricted to trusted hosts.

The [optional integrations page](fleet-integrations.md) has a separate admin list. Changing the authentication backend or its Resend key remains a deployment operation.

The bundled Authelia image includes a dark Fleet Guard sign-in page. The logo, background and styles ship with the frontend. The browser does not need a third-party font or image service. Choose **Italiano** or **English** at the top of the portal. The buttons use Authelia’s own translations and saved browser preference. Authelia still renders the password fields, verification prompts and account settings. The [Fleet console](fleet.md#fleet-console) has a separate selector on the dashboard hostname. The existing cookie scope, access policy and two-factor requirement are unchanged.

For an existing SSO stack, use the same Compose project, environment and mounts. To update only the portal, rebuild and recreate Authelia. To update the dashboard as well, use the full upgrade below. Restarting the old image keeps its old frontend.

```sh
fleet_sso build authelia
fleet_sso up -d --wait --no-deps authelia
```

Open the Fleet URL in a private window. Check the redirect to your configured login hostname, switch languages and use the keyboard to reach the username, password, visibility toggle and submit button. Complete the second factor and verify that the dashboard opens. Repeat on a narrow screen. Keep the previous image available for rollback and preserve the Authelia database and secrets. For a full upgrade follow the procedure below.

The [presentation files](../examples/fleet-sso/portal/) apply during the pinned frontend build. If the expected upstream layout changes, review the build-time edits before updating Authelia. A separately managed identity provider keeps its own appearance.

## Start and verify

Run from the root of the checkout. For migration from the standalone profile, preserve the coordinator's state directory and public URL. Stop its old listener before starting the gateway on the same IP and port. Initialize the Fleet Guard database only for a fresh installation.

```sh
fleet_sso run --rm --no-deps authelia authelia config validate
fleet_sso up -d --wait authelia
fleet_sso up -d gateway
fleet_sso run --rm coordinator init
fleet_sso up -d
```

Open the dashboard URL and sign in through the portal. Request the verification email to register your authenticator, then finish two-factor sign-in. Confirm that a browser with no session is redirected and that a probe still enrolls or syncs. Use `fleet_sso run --rm --no-deps coordinator invite vps-01 --output-file /var/lib/mojatinysec-fleet/vps-01.invite` and follow the [normal join procedure](fleet.md#enroll-one-probe).

For an existing SSO deployment, keep the same Compose project, certificate, published URL, storage directories, and secret files. Build all three services, wait for Authelia to become healthy, then recreate the gateway and coordinator together.

```sh
fleet_sso build
fleet_sso up -d --wait authelia
fleet_sso up -d gateway coordinator
```

Use a Certbot deploy hook to copy the renewed fullchain and private key with the same modes and owner and then restart `gateway` in this Compose project. [Certbot deploy hooks](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates)

## Add a user and restrict their network

For email invitations and user-selected passwords, follow [Invite a Fleet Guard user by email](fleet-invitations.md). With this overlay, save the profile with a preferred language and use the invitation card instead of the local helper in step 2. Existing SSO accounts need no invitation.

Keep a separate recovery login and host access during setup. Start with one test account. The gateway authenticates the user and enforces the `fleet-admins` group and second factor. Fleet Guard applies a separate profile on each dashboard request. The profile does not grant an Authelia login.

### 1. Prepare the Fleet profile

1. Enable [console actions](#optional-console-actions) and set `FLEET_ACCESS_ADMINS` to the exact login of a trusted recovery administrator in the private environment file. Recreate the coordinator using the same Compose project and overrides. Assigning this role allows the user to grant global privileges.
2. Open **Access → Add user** (**Accessi → Aggiungi utente**). For someone already listed, select the existing profile. Use the exact username Authelia returns. Confirm the displayed peer matches the expected public or VPN exit address.
3. Enter up to 32 individual IPv4 or IPv6 addresses or aligned CIDRs, separated by commas or spaces. For example, `192.0.2.7, 2001:db8:42::/48` allows one IPv4 address and an entire IPv6 range. Replace both examples. A single IPv6 address authorizes only that address. An empty list allows **any network after SSO**. A restriction on your own account must include your current peer.
4. Set the preferred language for this user. An explicit console URL language overrides the saved default. **Browser default** preserves legacy language selection. Start with the [least privileges needed](fleet.md#manage-access-from-the-console). Review both the previous and proposed settings. Confirm within three minutes. The resulting profile shows **Set up or verify this login**. For an existing account, verify its group and continue to step 3 below.

The bundled gateway replaces `X-MojaTinySec-Edge-Peer` with the direct socket peer. Only the trusted loopback gateway may supply it. The coordinator ignores `X-Forwarded-For` for this check and denies a restricted user when the peer is missing. Keep the coordinator private. A CDN, proxy, Docker forwarder or NAT can make many users appear under the same address. Stop if the observed peer is unexpected. Never authorize a shared intermediary as a shortcut. See [Caddy upstream headers](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#headers).

### 2. Create a new login on the SSO host

For the bundled [Authelia file backend](https://www.authelia.com/configuration/first-factor/file/), run these commands from a trusted checkout on the SSO host. Use the actual private file path. The helper requires an existing administrator in the block-style file shown above. The Python packages are needed only on the host running this helper. Use your identity provider’s normal account process for other backends.

```sh
sudo apt install python3-yaml python3-argon2
users=/srv/mojatinysec-fleet/authelia-private/users.yml
backup=$(sudo mktemp /root/fleet-users.XXXXXXXX) &&
  sudo install -m 0600 "$users" "$backup" &&
  sudo python3 -I examples/fleet-sso/add-user.py -- "$users" lea
```

Replace `lea` with the exact profile name. Provide a unique mailbox and a long, unique password at the private terminal prompts. The helper adds a `fleet-admins` login with an Argon2id digest, preserves the existing entries and refuses duplicate names or mailboxes. Keep the backup path available privately. Never send the password, digest, mailbox verification code or file to an agent.

After successful creation, run `fleet_sso restart authelia` with the existing project settings. This briefly interrupts login. Check service health before testing. For a failed edit, stop concurrent changes, restore the known-good file using `sudo install -o 10003 -g 10003 -m 0600 "$backup" "$users"` for this deployment and restart Authelia. A restore replaces all later edits.

### 3. Verify both outcomes

- From an allowed network, sign in with a private browser window, complete mailbox verification and enroll the second factor as needed. Verify the visible probes, allowed actions and absence of unrelated privileges.
- From an excluded network, verify that Fleet denies the dashboard and JSON export after SSO. Check for `fleet_dashboard_access_denied`. An existing session must also pass the network check on its next request. Probe sync and the Authelia login page have separate policies.
- To restrict general read access to known profiles, inventory existing users first. Set `FLEET_REQUIRE_PROFILE=1` alongside `FLEET_ACCESS_ADMINS` and recreate the coordinator. Deployment defaults also count as profiles. Test an unlisted identity and recovery access. See [rollback guidance](fleet.md#manage-access-from-the-console).
- To revoke access, suspend the Fleet profile and disable the login and sessions at the identity provider. Keep a second recovery administrator while changing deployment-managed access administrators.

## Optional console actions

Leave `FLEET_DASHBOARD_OPERATORS` unset for read-only access. This is the default even for members of `fleet-admins`. Basic authentication is always read-only. For the bundled SSO stack, select individual users who should be able to change Fleet decisions. Add their exact, case-sensitive Authelia usernames to the existing private Compose environment file, separated by commas without spaces.

```dotenv
FLEET_DASHBOARD_OPERATORS=alice,bob
```

This list grants no login rights. The users must already pass the gateway policy and two-factor authentication. Keep the coordinator private on loopback behind the authenticated gateway. The coordinator checks the browser's HTTPS origin against the public URL stored at initialization, including a nonstandard port. Ensure that address matches the one operators visit.

After upgrading both images, apply an environment-only change with the same project and environment file.

```sh
fleet_sso config --quiet
fleet_sso up -d --no-deps --force-recreate coordinator
```

Check the **Operator** badge with a listed account and **Read only** with a different administrator. Use a disposable test probe for a full exercise. The review page shows the exact target and the consequences before confirmation.

- **Pause voting** discards the probe’s votes and withdraws every active quarantine that used its evidence. Review the affected count first. If the set changes before confirmation, the operation fails and you must review it again. Enrollment and synchronization continue.
- **Enable voting** accepts new votes after the grant. Previous decisions are not restored.
- **Release IP** removes the active Fleet quarantine and its votes. Probes pick up the change at sync. Local bans remain in place and new evidence can reach quorum again.

Each form expires after three minutes and is bound to the authenticated user. After any successful browser change or coordinator restart, refresh other open tabs before use. If a form is rejected, check current state before retrying. Look for `fleet_vote_permission_changed`, `fleet_quarantine_released`, `fleet_action_denied` and `fleet_dashboard_export` in the coordinator audit stream.

To disable actions, check [saved profiles and rollback](fleet.md#manage-access-from-the-console) first. Remove `FLEET_REQUIRE_PROFILE` and `FLEET_ACCESS_ADMINS` together if configured, then remove `FLEET_DASHBOARD_OPERATORS`, recreate the coordinator and verify **Read only**. This does not undo decisions already applied. Review voting permissions before leaving the deployment.
