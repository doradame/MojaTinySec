# Third-party software and data

The MojaTinySec source and documentation are distributed under the [MIT License](LICENSE). The repository contains original integration examples and synthetic test fixtures. Runtime packages, proxy servers, Graylog, and IP data are obtained separately under their own terms.

## Host software

| Component | How MojaTinySec uses it | License information |
| --- | --- | --- |
| Python and its standard library | Runs the service, installer checks, and tests. | The [Python license stack](https://docs.python.org/3/license.html) includes the Python Software Foundation license and notices for earlier and incorporated components. |
| maxminddb | Optional Python MMDB reader included in the amd64 and arm64 Fleet images. | [Apache License 2.0](https://pypi.org/project/maxminddb/3.3.0/). Keep the upstream license and bundled library notices with the image. |
| SQLite | Stores unexpired bans through Python's `sqlite3` module. | [SQLite is dedicated to the public domain](https://www.sqlite.org/copyright.html). |
| PyCA cryptography | Supplies Ed25519 for Fleet votes, quorum verification and Watchdog approvals. The optional signed channel needs ML-DSA-65 support. The coordinator image includes the pinned provider and its dependencies from [fleet-requirements.txt](examples/fleet-requirements.txt). | [PyCA cryptography license](https://github.com/pyca/cryptography/blob/main/LICENSE) offers Apache-2.0 or BSD-3-Clause. See the system package's notices for bundled components. |
| cffi and pycparser | Dependencies of the coordinator’s pinned Python wheels. | Keep the [cffi](https://github.com/python-cffi/cffi/blob/main/LICENSE) and [pycparser](https://github.com/eliben/pycparser/blob/main/LICENSE) notices shipped in their distributions. |
| curl with OpenSSL | The optional signed probe uses the system HTTPS client. | See [curl](https://curl.se/docs/copyright.html), [OpenSSL](https://openssl-library.org/source/license/) and the system package notices. |
| nftables | Calls `nft` to inspect and update the host firewall. | GNU GPL version 2 is the main license for the [nftables tools](https://netfilter.org/projects/nftables/). Debian records individual exceptions in `/usr/share/doc/nftables/copyright`. |
| iproute2 | Uses `ip` and `ss` for local discovery and diagnostics. | GNU GPL version 2 is the main license for [iproute2](https://www.kernel.org/pub/linux/utils/net/iproute2/). See `/usr/share/doc/iproute2/copyright` for Debian's package notices. |
| systemd | Runs the service and provides the journal. | Mainly LGPL-2.1-or-later, with component-specific exceptions. [systemd license summary](https://github.com/systemd/systemd/blob/main/LICENSES/README.md) |
| libbpf | Optional runtime and headers for short flow attribution. | [LGPL-2.1-only or BSD-2-Clause](https://github.com/libbpf/libbpf/blob/master/LICENSE). |
| LLVM and Clang | Build the optional eBPF object separately. | [Apache-2.0 with LLVM exceptions](https://llvm.org/LICENSE.txt). |
| Docker CLI | Optionally inspects port mappings on a separate local Docker daemon. | [Apache License 2.0](https://github.com/docker/cli/blob/master/LICENSE). |

Optional integrations consume the access logs of [Apache HTTP Server](https://github.com/apache/httpd/blob/trunk/LICENSE), [Caddy](https://github.com/caddyserver/caddy/blob/master/LICENSE), or [Nginx](https://github.com/nginx/nginx/blob/master/LICENSE). Optional GELF forwarding sends records over UDP, TCP, or TLS to a separate receiver, such as Graylog. For Graylog server, see its [SSPL version 1 license](https://github.com/Graylog2/graylog2-server/blob/master/LICENSE).

The optional Fleet Guard SSO stack builds Caddy and Authelia from upstream releases. Both projects use the Apache License 2.0. The builds use Go and pnpm. Authelia sends verification emails through the Resend SMTP service. [Caddy license](https://github.com/caddyserver/caddy/blob/v2.11.9/LICENSE) · [Authelia license](https://github.com/authelia/authelia/blob/v4.39.28/LICENSE) · [Go license](https://go.dev/LICENSE) · [pnpm license](https://github.com/pnpm/pnpm/blob/main/LICENSE) · [Resend SMTP](https://resend.com/docs/send-with-smtp)

The Authelia image uses Ubuntu packages with their own terms and notices under `/usr/share/doc`. It includes the MIT-licensed `su-exec` launch helper from the upstream Authelia image. [Ubuntu package notices](https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/debian-directory/) · [su-exec license](examples/fleet-sso/su-exec.LICENSE)

The optional Authelia login helper and invitation service use [PyYAML](https://github.com/yaml/pyyaml/blob/main/LICENSE) and [argon2-cffi](https://github.com/hynek/argon2-cffi/blob/main/LICENSE), both MIT licensed. The invitation image installs distribution packages. For the manual helper, install both on the SSO host. Consult the distribution packages for their native dependencies and notices.

## IP geolocation and reputation data

- **IPinfo Lite.** Network and country data by [IPinfo](https://ipinfo.io/), licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The optional coordinator downloads the [database](https://ipinfo.io/developers/ipinfo-lite-database) separately or queries the [Lite API](https://ipinfo.io/developers/lite-api) on request. Fleet selects fields, normalizes AS numbers and can combine them with recorded observations. Credit IPinfo, indicate changes and apply the share-alike terms when distributing adapted data. [Provider FAQ](https://community.ipinfo.io/t/ipinfo-lite-faq/6768)
- **MaxMind GeoLite2 Country.** IP geolocation data created by [MaxMind](https://www.maxmind.com/). Your use of the data is subject to the [GeoLite End User License Agreement](https://www.maxmind.com/en/geolite/eula), which incorporates CC BY-SA 4.0 and includes additional terms.
- **DB-IP Country Lite.** IP geolocation data by [DB-IP](https://db-ip.com/), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See the provider's [Country Lite download and attribution terms](https://db-ip.com/db/download/ip-to-country-lite).
- **Reputation feeds.** Bring your own feed. The source provider's license and attribution requirements apply to its data.
- **ReportedIP / Patrick Schlesinger.** The optional updater adapts the public snapshot by filtering for recent web attacks and adding local expiry times. The generated CSV preserves the source, author, and [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) notice. [Source snapshot and license](https://github.com/reportedip/reportedip-blacklist)
- **Spamhaus DROP.** The optional updater fetches the IPv4 and IPv6 DROP data from The Spamhaus Project and preserves the source dates, copyright, and terms included in both snapshots. The data is obtained separately under the provider's terms. [DROP documentation](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) · [DROP terms](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)
- **CrowdSec.** The optional updater uses the authenticated Raw IP List integration. The feed is obtained separately and its use is subject to the applicable CrowdSec plan and terms. [Integration documentation](https://docs.crowdsec.net/u/integrations/rawiplist/) · [Plans and usage rights](https://app.crowdsec.net/pricing?product=stack)
- **AbuseIPDB.** The optional updater reads the AbuseIPDB API and writes a local reputation feed. The resulting data is subject to AbuseIPDB's terms, including its restrictions on use and redistribution. [API documentation](https://docs.abuseipdb.com/) · [Terms of use](https://www.abuseipdb.com/legal)

## Egress map

Optional offline city estimates use [DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite) by [DB-IP](https://db-ip.com/), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The coordinator projects coordinates for the map. The database is supplied by the operator. Keep the DB-IP link on pages using these results.

Made with Natural Earth. The local coordinator asset `mojatinysec_egress/world.json` contains simplified projected country outlines and labels derived from [Natural Earth 1:110m Admin 0 Countries v5.1.2](https://github.com/nvkelso/natural-earth-vector/blob/v5.1.2/geojson/ne_110m_admin_0_countries.geojson), [public domain](https://www.naturalearthdata.com/about/terms-of-use/). The input SHA-256 is `6866c877d39cba9c357620878839b336d569f8c662d3cfab4cb1dbe2d39c977f`. Small territories can be absent at this scale. The table retains country filters independently of map coverage.

## Optional Linux name sensor

On approved hosts the operator installs the distribution [libpcap](https://www.tcpdump.org/) shared library for capture filter compilation. Optional SSH session verification uses the host's [libsystemd](https://systemd.io/) login API. Both are loaded from the system. No library binaries or source are included in this repository. Refer to the installed package copyright files under `/usr/share/doc` for the applicable notices.
