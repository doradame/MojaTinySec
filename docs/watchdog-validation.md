# Watchdog validation

See the [current development validation report](pilot-validation.md) for the 24+1 regression, RC.1 upgrade and rollback, observer tests and outbound pilot. The results below describe earlier builds.

## Earlier development builds

The automated suite and Docker observation test ran against development build `0.3.0-dev+7990886febd3` at commit `ef5bd28222679503e0da05194bb8e3257d4991c7`. The signed delivery and packet-path lab ran on the preceding feature build `0.3.0-dev+4725aac42722` at commit `e75ab7a1eb9ad7f6244f0cc83cfa3136eb7baaec`. The kernel scenarios used disposable Debian and Ubuntu guests with isolated client namespaces. The default installation keeps the Watchdog timer, model and response grants disabled.

| Area | Result |
| --- | --- |
| Python compatibility | 243 tests passed on each of Python 3.10, 3.11, 3.12 and 3.13. Source coverage was 78%. Ruff, mypy and installer shell syntax passed. |
| Systemd observation | On Debian and Ubuntu, the installed `DynamicUser` service emitted one opening and one resolution after two samples in each direction. |
| Docker observation | With Docker Engine 28.1.1 on Debian, the observer confirmed a live bridge publication and retained the original host port and container port. Stopping the container resolved that finding after two complete samples. |
| Host packet path | A hold blocked new connections to its exact IPv4 service. An established TCP session, the protected management port, the exempt source and the IPv6 listener stayed reachable. Kernel expiry restored new traffic. |
| Forwarded packet path | On Debian and Ubuntu, a bridge and DNAT sent two published ports to the same backend. A hold dropped traffic to the selected original port over IPv4 and IPv6. The sibling port stayed reachable. Both exact-source ban transactions compiled. |
| TLS delivery and offline recovery | The Debian lab signed a standing grant, delivered it through authenticated Fleet sync and recorded the kernel receipt. The coordinator shut down before expiry. Traffic resumed at the deadline, and offline cancellation removed only the Watchdog table. |
| Fleet compatibility | Actual `v0.2.0`, `v0.2.1-rc.1` and current probe code exchanged leases over TLS. The older probes formed a quorum. A `v0.2.0` coordinator reopened the upgraded database and served the existing lease to the current probe. |
| Authorization and data boundaries | Tests cover protected ports, allowlists, wrong destinations, stale evidence, signature tampering, retry and budget limits, mismatched probe identity, and a model reply that references evidence outside its input. MCP was exercised as a subprocess over stdio. |
| Audit | The lab correlated the signed request, the probe's apply event and the coordinator receipt by ID. The suite also exercised instance and Fleet Graylog forwarding to local UDP and TLS test receivers. |

## Measured overhead

| Sample | Measurement |
| --- | --- |
| Native listener observation | One short-lived sample in a 2-vCPU, 1 GiB Debian guest under QEMU TCG took 2.82 s elapsed and 2.64 s CPU, with 49,476 KiB peak RSS. The timer exits between samples. |
| Oversized listener inventory | Parsing 1,000 synthetic listener rows took 8.59 ms median and 12.95 ms maximum over 31 runs on the development host. The observer capped output at 512 bindings and reported the family as partial. This sample excludes subprocess startup and kernel collection. |
| Fleet sync | Three individual loopback TLS exchanges in the mixed-version lab took 62–89 ms. The summary for one confirmed binding was 361 bytes before Fleet framing and TLS. |
| Inference | With no configured model, the observer, the Fleet transport and the deterministic signer make zero model calls. The tests verify that unchanged or unavailable evidence skips model calls. Shadow permits up to eight changed findings per request and at most one attempt per minute. |

These are laboratory measurements. VPS CPU and memory figures under representative log load, real network sync latency, and the receiving organization's Graylog configuration are pilot observations.

## Pilot acceptance

Begin with Observe. Check one native listener and one published service where applicable. Compare the desired endpoints with the local inventory, and confirm that log, feed and firewall state are marked unknown when verification is unavailable. Leave the stock clock and traffic filtering settings in place.

Run Shadow through an ordinary change window and a quiet period. Check whether each proposed hold corresponds to a current unexpected binding and whether Publish Lock already covers the path. Review MCP access under its own unprivileged user.

Proceed to Assisted only for a disposable port with an explicit management exclusion. Observe the target and a sibling service while the lease is active. Verify expiry with Fleet unavailable and confirm that cancellation by ID preserves the baseline rules. Use the same procedure with one standing grant before extending autonomy. [Setup and recovery](watchdog.md#isolated-pilot-and-rollback)
