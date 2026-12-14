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

The bundled Authelia image includes a dark Fleet Guard sign-in page. The logo, background and styles ship with the frontend. The browser does not need a third-party font or image service. Authelia still renders the password fields, localized text, language selector, verification prompts and account settings. The existing cookie scope, access policy and two-factor requirement are unchanged.

For an existing SSO stack, use the same Compose project, environment and mounts. Rebuild and recreate Authelia to pick up a presentation-only change. Restarting the old image keeps its old frontend.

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
