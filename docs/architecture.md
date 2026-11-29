# Architecture and network scope

MojaTinySec runs one Python process on the host with a systemd unit. Access-log decisions and local policy updates run in userspace. nftables enforces the policy in the kernel. MojaTinySec communicates with nftables through the installed `nft` command and owns one table, `inet mojatinysec`.

```text
External connection
  -> MojaTinySec prerouting rules on the selected interface and host port
  -> native service, or Docker DNAT and forwarding to the container
  -> HTTP access log
  -> MojaTinySec event rules
  -> temporary source-IP set in nftables
```

## Packet path

The base chain uses the `prerouting` hook at priority -110, ahead of destination NAT at -100. An interface, a local destination, a protocol, and a host port must match before MojaTinySec evaluates a source IP. The shared policy covers IPv4 and IPv6. An exemption returns from the MojaTinySec chain, allowing the rest of the host firewall to make its own decision.

This layout targets direct ingress to host listeners and rootful Docker bridge published ports. A container listening on port 443 behind `8443:443` is scoped at host port 8443. MojaTinySec's table does not depend on Docker's internal chain names. Rootless networking, Swarm routing mesh, traffic generated locally on the host, and other packet paths require separate validation. [Docker firewall documentation](https://docs.docker.com/engine/network/firewall-nftables/) · [Netfilter hook priorities](https://wiki.netfilter.org/wiki-nftables/index.php/Netfilter_hooks)

Publish Lock uses a separate `forward` base chain at priority -10. It checks the ingress interface, the destination bridge, and conntrack's original direction and DNAT state. It then compares the original host port and optional original destination IP. This keeps the approval list independent of container port numbers and Docker's current inventory. Host-input traffic takes a different path. [nftables conntrack expressions](https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation)

## Ownership and state

- **Installed configuration** lives in `/etc/mojatinysec/config.json`. The optional GeoIP database, host reputation CSVs, and DROP snapshots are operator-owned inputs.
- **Runtime state** lives under `/run/mojatinysec`. The service uses a restricted Unix socket for trial and unban commands, a recovery record for an unconfirmed change, and a SQLite snapshot of installed bans.
- **Kernel state** includes interval sets for trusted and country CIDRs, expiring sets for reputation hosts, DROP prefixes and temporary bans, and packet counters. Runtime IPv6 bans mask the source to its `/64` before checking the set. The kernel enforces expiry. The daemon restores still-valid saved bans when it detects a missing table.
- **Audit history** is written as JSON to the service journal, with optional asynchronous GELF UDP forwarding. Request inspection and policy evaluation use local inputs.

## Trust boundaries

MojaTinySec can drop packets from the source IP the host actually sees. If an upstream CDN terminates client connections, packets received by the host carry the CDN peer's address. A proxied log can still identify the visitor for audit, but visitor enforcement belongs on the CDN or another edge that sees the visitor. On a shared public listener, keep trusted upstream networks reachable or separate direct and proxied traffic by destination address.

Country policy is a way to select which network audience can reach a listener and to reduce background traffic. Treat the result as a location inferred for an address. If an API is intended only for particular datacenter callers, enforce explicit source CIDRs at the firewall or edge, use private connectivity, or require mutual TLS. Keep the service's own authentication and authorization in place.

The systemd service requires privileges to update nftables and read host access logs. Limit write access to the config, imported feeds, and log files to their trusted producers and administrators. Followers accept regular files and refuse symlinks at the final path component.
