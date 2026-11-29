# Proxy and application logs

Configure the internet-facing HTTP server to write a dedicated access log. MojaTinySec follows regular files on the host. Each configured source should point to a distinct file.

## Configure a source

| Server | Include or adapt | MojaTinySec format |
| --- | --- | --- |
| Apache HTTP Server | [Apache configuration](../examples/apache2.conf) in the server or relevant VirtualHost. | `apache` |
| Caddy | The `log` block in the [Caddyfile example](../examples/Caddyfile). Replace the example site and upstream if you use the full file. | `caddy` |
| Nginx | The [Nginx configuration](../examples/nginx.conf). Put `map` and `log_format` inside `http`. Put `access_log` in the corresponding `server` or `http` context. | `json` |
| Other HTTP servers and application producers | Emit structured JSON Lines using the contract below. | `json` |

The Nginx example uses `ngx_http_realip_module` to retain the connection peer. On a build without that module, use `$remote_addr` for both IP fields and limit the source to direct ingress. The Apache format uses seven tab-separated fields in a fixed order. The fields are epoch milliseconds, client IP, connection peer IP, server name, method, URL path, and final status.

Create the log directory and grant the HTTP server permission to write there. Verify that the configured log exists and grows after reloading the proxy. The provided systemd unit limits access to home and temporary directories, so prefer conventional paths such as `/var/log/mojatinysec/`.

### Docker log paths and rotation

If the proxy runs in Docker, bind-mount the **directory** holding the access log. For example, mount `/var/log/mojatinysec/site-a` on the host at `/var/log/mojatinysec` in the container, then configure the host source path as `/var/log/mojatinysec/site-a/access.jsonl`. Configure file ownership for the UID used by the container.

For Apache and Nginx, use rotation that renames the old file and asks the proxy to reopen its logs. MojaTinySec follows the old file to EOF and then opens its replacement. On startup it follows new entries in existing files. Use `replay` or `preview` to inspect historical records. Backlogged files are drained in bounded rounds, with each source and the control loop receiving time between rounds. Live processing counts and skips events over five minutes old or over 30 seconds ahead of the host clock. Keep producer and agent clocks synchronized.

## Set the client IP trust boundary

- **Direct ingress** uses `ingress: "direct"`. Log the client IP and the network peer IP from the server. MojaTinySec skips direct events where those fields differ. Caddy's direct format can use `remote_ip` as both fields when a legacy access log lacks `client_ip`.
- **Proxied ingress** uses `ingress: "proxied"` for visitors whose connections terminate at a CDN, a load balancer, or another proxy before reaching the host. Configure trusted upstream proxy addresses at the HTTP server. Caddy must log both `request.client_ip` and `request.remote_ip` in this mode. Nginx should log its resolved and original peer addresses. For Apache, use `mod_remoteip` with the trusted upstream CIDRs. Treat PROXY protocol listeners as proxied unless you have independently verified the packet source on the host.

Never map an unvalidated forwarding header directly to the client IP field. See the proxy's guidance on trusted peers. [Caddy](https://caddyserver.com/docs/caddyfile/options#trusted_proxies) · [Nginx](https://nginx.org/en/docs/http/ngx_http_realip_module.html) · [Apache](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html)

`doctor` samples recent direct log entries. It warns about private or shared-address clients and about clients that appear to have a host-local address. A Docker bridge gateway can appear as the client when Docker proxies IPv6 connections into an IPv4-only network. Host-local clients are skipped for log-based bans. Private or shared-address clients are also skipped by default, including RFC 1918, shared carrier-grade NAT, and IPv6 unique-local ranges. For a trusted direct source, set `allow_private_clients` to `true` to opt back in after verifying the actual connection source. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

## JSON Lines contract

Write one object per line, followed by a newline. Keep query strings, cookies, credentials, headers, and request bodies out of this log. Use the URL path only, and omit application identifiers in paths when the policy can use a named event.

```json
{"ts":1795900000.125,"ip":"192.0.2.20","peer_ip":"192.0.2.20","host":"api.example","method":"POST","path":"/login","status":401,"event":"login_failed"}
```

| Field | Meaning |
| --- | --- |
| `ts` | Positive Unix timestamp in seconds. A number or numeric string is accepted. |
| `ip` | Verified client IPv4 or IPv6 address. |
| `peer_ip` | Network peer IPv4 or IPv6 address seen at ingress. |
| `status` | HTTP status from 100 to 599. A number or numeric string is accepted. |
| `host`, `method`, `path` | Strings used for investigation and policy matching. Supply the fields referenced by your rules. |
| `event` | Optional application event name. The default is `access`. |

An application can emit an event such as `login_failed` when its HTTP status does not distinguish authentication failures. Make sure the application producer has a trusted way to preserve the client and peer fields from the actual ingress. Protect the log file and its parent directory from modification by unrelated users or workloads.
