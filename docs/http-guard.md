# Temporary HTTP guards

Use an HTTP guard to pause one HTTP operation on one virtual host while you patch or investigate a service. Caddy, Nginx, and Apache HTTP Server can return `503` for the selected hostname, method, and path. Each proxy evaluates the UTC expiry on every matching request. Traffic resumes at expiry without a reload or a connection to Fleet Guard. The scope is a single route on the selected proxy. Alternate hostnames or separate ingress routes need their own coverage.

## Wire a target once

Run setup on the proxy host. Give each virtual host its own directory and target file. The target file defines the exact configuration check and reload commands and requires mode `0600`. Keep the directory writable only by the operator. The proxy must be able to read and traverse the directory, including from the Apache worker process when using `mod_lua`.

```sh
sudo install -d -m 0755 /etc/mojatinysec-http/api
sudo test -e /etc/mojatinysec/http-api.json ||
  sudo install -m 0600 /dev/null /etc/mojatinysec/http-api.json
sudoedit /etc/mojatinysec/http-api.json
```

An example for Caddy on a Debian or Ubuntu host follows.

```json
{
  "proxy": "caddy",
  "host": "api.example.net",
  "directory": "/etc/mojatinysec-http/api",
  "check": ["/usr/bin/caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"],
  "reload": ["/usr/bin/systemctl", "reload", "caddy"]
}
```

For Nginx, set `proxy` to `nginx` and use `["/usr/sbin/nginx", "-t"]` and `["/usr/bin/systemctl", "reload", "nginx"]`. For Apache, set `proxy` to `apache2` and use `["/usr/sbin/apache2ctl", "configtest"]` and `["/usr/bin/systemctl", "reload", "apache2"]`. Enable Apache's `mod_lua` first, for example with `sudo a2enmod lua` on Debian or Ubuntu.

For a containerized proxy, mount the **directory** into the container read-only. This lets the proxy see atomic replacement of the include and any Apache Lua assets. Set `proxy_directory` to the mount path in the container. Use the container's paths in its configuration and set the target commands to the appropriate `/usr/bin/docker exec` invocations for that container. Check that the selected commands validate and reload the running proxy instance.

Create the empty include. This command can be run again on the same target.

```sh
sudo mojatinysec http-guard init /etc/mojatinysec/http-api.json
```

Add the include before request rewriting and proxying for the chosen site. Then validate and reload the proxy.

- **Caddy.** Put `import /etc/mojatinysec-http/api/http-guard.conf` first in a `route` block inside the site. Keep the existing request handlers after it in that block. [Caddy route ordering](https://caddyserver.com/docs/caddyfile/directives/route)
- **Nginx.** Put `include /etc/mojatinysec-http/api/http-guard.conf;` inside the relevant `server` block, before any server-level `rewrite` or `return` directives. [Nginx rewrite processing](https://nginx.org/en/docs/http/ngx_http_rewrite_module.html)
- **Apache.** Put `Include "/etc/mojatinysec-http/api/http-guard.conf"` inside the relevant `VirtualHost`. The generated include references a small, versioned Lua hook. Keep the generated files in the included directory through graceful reloads. [Apache Lua translate hooks](https://httpd.apache.org/docs/2.4/mod/mod_lua.html#luahooktranslatename)

## Preview, apply, and roll back

Save a policy such as the following in a local JSON file. Set a real UTC expiry within the next 24 hours when applying. Use the lowercase DNS name from the target and one uppercase method. Paths use case-sensitive exact matching against the proxy's request path before routing. Matching ignores the query string. Review aliases, redirects, and any path transformations in the actual deployment.

```json
{
  "id": "pause-upload",
  "host": "api.example.net",
  "method": "POST",
  "path": "/upload",
  "expires_at": "2026-12-01T10:00:00Z"
}
```

```sh
sudo mojatinysec http-guard preview ./pause-upload.json --source api --minutes 60
sudo mojatinysec http-guard apply /etc/mojatinysec/http-api.json ./pause-upload.json
sudo mojatinysec http-guard status /etc/mojatinysec/http-api.json
```

The preview reports counts and prior HTTP statuses for matching requests in the selected log sample. Check unreadable and truncated sources before interpreting the counts. For Apache's supplied log format, the host column is the canonical virtual-host name. Select the corresponding log when evaluating an exact hostname.

### Request matching at the proxy

| Proxy | Request path used for enforcement |
| --- | --- |
| Caddy | The decoded URL path available to the route's `path_regexp` matcher. |
| Nginx | The current normalized `$uri` at the guard include in the selected server. |
| Apache | The URI available to the early Lua translate hook in the selected virtual host. Apache's URI and filesystem policies still apply. |

The three implementations have been checked with a local upstream for the exact route, an equivalent percent-encoded letter, query strings, and variants with a different host, method, case, or trailing slash. The checks also covered automatic expiry and manual rollback. The preview uses the path recorded by your access log. Treat it as a count for planning and verify the actual proxy's behavior separately.

Before relying on a guard, map the public routes that can invoke the operation. Check any configured aliases, redirects, rewrite rules, alternate virtual hosts, and method overrides. Test the intended route through the real ingress and verify that a neighboring route still works. If one operation is available through multiple entry points, add coverage at each entry point. Use an application-level control when the operation must be disabled across all routes.

`apply` updates the include atomically, runs the configured check, and asks the selected proxy to reload. A failed check, failed reload, or cancellation with SIGTERM triggers restoration of the previous include. If the reload had started, MojaTinySec also validates and reloads the restored configuration. An edit detected during the operation is preserved and logged as `http_guard_include_changed`. Review the include and verify the running proxy before resuming the change.

MojaTinySec serializes guard changes for the same proxy type and operating system account on the host. Commands run with `sudo` share the root lock. A proxy reload can read includes from several virtual hosts, so a change waits until the previous validation, reload, or restoration finishes. Use the same account for guard changes that share a proxy configuration, and schedule direct edits and manual reloads outside an active guard change.

A graceful reload can overlap worker generations. After the reload settles, verify from a client that the selected operation consistently returns `503` and an unaffected operation still works. Keep the first rollout on one proxy. Keep the proxy clock synchronized.

Use the following command to clear the guard before expiry. One policy can be configured per target. To replace it, apply a new policy for the same host.

```sh
sudo mojatinysec http-guard rollback /etc/mojatinysec/http-api.json
```

## Report to Fleet Guard

Use a coordinator that supports HTTP guard reports. On an enrolled probe, add the paths of its generated includes to the existing `fleet` object, then restart the probe with the validated configuration.

```json
{
  "http_guards": ["/etc/mojatinysec-http/api/http-guard.conf"]
}
```

The admin dashboard displays the reported guard, revision, request scope, and UTC expiry. The report represents the generated include on disk. A request check against the actual ingress verifies the runtime behavior. The coordinator receives status through the existing authenticated probe sync. Activation and rollback run on the chosen proxy host.
