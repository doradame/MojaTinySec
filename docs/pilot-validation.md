# Development pilot validation

**Recommendation** — Use one noncritical observing canary for the next authorized pilot. Keep the existing ingress policy, preserve a recovery path and measure at least one deployment, backup and quiet period. The tests below cover development revisions. They do not qualify a stable release or authorize production changes.

## Process map and manual firewall lab checks

These checks cover the development branch based on `4d0cc65`. Results use synthetic data. They do not establish production latency, classification accuracy or a safe deployment on a particular VPS.

| Exercise | Result |
| --- | --- |
| Upgrade compatibility | Local TLS with certificate validation enabled. Probes from v0.2.0, v0.2.1-rc.1, v0.3.0-rc.1 and v0.3.0-rc.2 each completed two authenticated exchanges with the development coordinator. No live credentials or pilot hosts were used. |
| Firewall | Disposable Debian 13 and Ubuntu 24.04 guests. Two isolated network namespaces exercised IPv4 and IPv6 directions, reply traffic, exemptions, chain repair, missing-table recovery, rule removal and country timeout. The control response was simulated. |
| Browser | Chromium with synthetic reports and offline locations. Checked 390, 768, 1280 and 1420 pixel widths, English and Italian, refresh during route selection, pausing, a 503 followed by recovery and loss of access. |
| Core footprint | The Linux Pulse smoke measured 431,702 installed bytes for standalone and 475,875 for the Fleet probe, excluding optional Egress files. Standalone peak RSS stayed below 45 MiB with Pulse off and on. Both runs passed the smoke budgets. |
| Egress transport | Four windows, 320 outbound rows, 13 loopback TLS exchanges including a duplicate. Unique serialized batches occupied 35,224 bytes without context and 41,720 with executable labels and 128 inbound peers. Retried data added 3,468 and 4,708 bytes respectively. Both runs recorded the original totals exactly once. These sizes exclude HTTP and TLS overhead. |
| Country policy generation | A local run generated an nftables script for eight countries from 65,536 interleaved synthetic ranges in 0.50 CPU seconds. Peak process RSS increased by about 10.4 MiB. This measures the Python generator alone and excludes kernel set storage. |

Before rollout, use one authorized canary with a recovery console. Test actual SSH and DNS exemptions, the public gateway and SSO, both Internet address families, forwarded and NATed Docker traffic and country database updates. Compare attribution, CPU, RSS, queue lag, event loss and disk growth over a full operational week. Verify a timed unblock and a return to the previous deployment before expanding.

## Revisions and environments

| Component | Revision and scope |
| --- | --- |
| Watchdog | `bd1d445` prioritized bounded summaries, Docker source status and Shadow review retention. `6bda4cc` tests the complete 24+1 path into the bilingual console and exported view. |
| Fleet and services | `6ee0c71` added the opt-in inventory, `8514e28` the private Inspector client. `06fedc9` fixed a Python 3.10 rejection of the bare dashboard URL. |
| Outbound | `da4b24e` and `d7638ad` provided collector, history and review. `5aa5a25` added isolated delivery and benchmarks. `6510a87` added subsequent comparisons, review history and calendar inputs. |
| Inspector | Separate MojaAgent development builds `fb67849` for the local advisory trial, `c20333d` for the daily report and `3db4584` for offline recovery and retention. |
| Guest systems | Disposable Linux guests under QEMU TCG, one emulated x86-64 CPU and 860 MiB RAM. Debian 13 with 6.12.118+deb13-cloud-amd64 and Ubuntu 24.04.5 with 6.8.0-147-generic. Networking restricted to the lab. Docker Engine 29.10.2 on Debian used the nftables backend and vfs storage. |

## Results

| Exercise | Evidence and limits |
| --- | --- |
| Summary boundary | With 24 expected listeners absent and one new TCP 5173 binding, the old summary lost the unexpected binding. The new one reports 25 confirmations and 24 displayed entries with TCP 5173 first. Repeated samples are stable. Regression cases cover below and above the limit, previous findings, incomplete sources and saturated tracking. The exported view and both dashboard languages retain the binding. |
| Compatibility | At `6bda4cc`, Python 3.10.20 and 3.11.15 each passed 293 tests and skipped two optional cross-project integrations. Python 3.12.13 and 3.13 each passed 295 tests with MojaAgent present. Source coverage on 3.13 was 80%. Ruff and mypy passed. MojaAgent passed 20 Python 3.12 tests against both the RC.1 and extended MCP readers. |
| Mixed versions | Loopback TLS exercised actual probe sources from v0.2.0, v0.2.1-rc.1, v0.3.0-rc.1 and the new development tree with Egress enabled at the coordinator. Old probes formed a synthetic quorum. A v0.2.0 coordinator reopened the upgraded lab state. RC.1 reopened a private SQLite backup with the enrolled identity and served two syncs to the new probe. The group-readable backup was rejected. Mode 0600 and integrity verification were required. |
| Native observation | With the host observer from `d7638ad`, each guest produced exactly one opening and one resolution after two samples each way. A manual Docker test on Debian confirmed the published host port and container target, then resolved after two complete observations. Source loss and Shadow deduplication were exercised with fixtures. The stock timer has no Docker socket. |
| Expiry and cancellation | In disposable namespaces on both guests, the test hold affected new connections to the selected IPv4 port. Existing traffic, the management path, an exempt source and IPv6 remained reachable. The kernel expired the hold offline. A separate live hold was cancelled by ID. The independent baseline table survived. These tests exercised the local gate. The earlier signed delivery test is documented [separately](watchdog-validation.md). |
| Isolated upgrade | Debian ran the RC.1 engine, the candidate worker and drop-ins captured in `5aa5a25`, then RC.1 again. The observe policy compared byte for byte. Both units were active, preflight reported zero errors and the worker had zero effective capabilities. A fresh service report, Watchdog summary and Egress queue were readable. A worker-owned summary failed the root-only trust check. The worker could acknowledge batches. A replacement observer state directory needed explicit mode 0700. This upgrade test used no live enrollment. |
| Collector | After confirming connection tracking in each family, both guests observed 30 of 30 controlled attempts across IPv4 and IPv6. All ten long-lived TCP sockets matched the expected service. Ten already closed TCP sockets and ten unconnected UDP senders stayed unknown. The first cold guest runs lacked tracking for one or both families. A disposable counter rule activated tracking for the lab. The product never installs such a rule. |
| Docker attribution | On Debian, one bridge workload and one host-network workload were identified by distinct configured aliases. The peers were the bridge gateway and loopback. Off-host SNAT, overlapping networks and a real Internet path were not exercised. |
| Dashboard | The real Coordinator, Unix API and MCP subprocess handled private messaging, replay, later review, cancellation, a rejected forged origin, Basic read-only access and agent shutdown. The SSO actor was supplied by a test gateway fixture. Chromium renders at 1440 and 390 CSS pixels fit the document width. |
| Retention and recovery | An offline copy passed SQLite integrity checks, retained an open case and scheduled work, and expired a completed private conversation independently. Simulated time tested a stale observation during a scheduled check, recovery after restart and the two Europe/Rome DST boundaries. |

## Resource measurements

The standard host benchmark uses the existing limits and 1,000 benign log events per second in observation mode. It includes a test detection to confirm the reader caught up. Its code inventory covers the host manifest. The five optional collector modules added 27,197 bytes separately at that revision.

| Host sample | Pulse off | Pulse on |
| --- | ---: | ---: |
| Probe peak RSS | 45,084 KiB | 44,900 KiB |
| Idle CPU at tick resolution | 0% | 0% |
| Loaded CPU | 2.094% | 2.095% |

The host manifest totaled 606,119 bytes against the existing 614,400-byte limit. Direct Pulse sampling used 86,660 peak traced bytes and about 0.00067% amortized CPU. With optional workload accounting it used 542,775 traced bytes and 0.0412% amortized CPU. Both samples recorded zero collector write bytes. The RSS difference is too small to infer an improvement.

A separate 150-second host check took six real Pulse samples during a controlled copy workload. The fixture copied, flushed and verified an 8 MiB file 45 times on a separate filesystem. Pulse opened one disk alert after three samples at 99% utilization on the root filesystem. That condition predated the copies. No CPU, RAM, swap, network, I/O or root-growth alert opened. Pulse currently measures root capacity. This short run cannot establish coverage of the separate backup volume or a production backup schedule.

### Paired outbound run

The Debian guest ran a probe with Pulse enabled, the Watchdog timer active and Fleet disconnected during both phases. Each workload used the same generator on loopback with different destination ports per phase. The run lasted 220.72 seconds including startup and a warm-up window. An earlier run checked too soon after startup and obtained zero files. The benchmark now waits for an actual completed window. Percentages below use one CPU and exclude the separately scheduled Watchdog process.

| Workload | Probe CPU off | Probe CPU on | Observer CPU | Driver CPU off / on |
| --- | ---: | ---: | ---: | ---: |
| Idle, 10 s | 0.498% | 0.899% | 0.300% | 0.299% / 0.100% |
| Ten held TCP sockets, 10 s | 0.596% | 0.497% | 0.597% | 0.696% / 0.497% |
| Eighty distinct UDP peers, 10 s | 1.094% | 0.497% | 0.795% | 0.497% / 0.497% |
| Thirty short TCP sockets, 10 s | 0.497% | 1.189% | 0.495% | 0.596% / 0.693% |
| Disconnected queue flush, 25 s | 0.680% | 0.719% | 0.360% | 0.040% / 0% |

The probe reached 51,252 KiB peak RSS. The separate observer reached 19,028 KiB. It wrote 12,288 bytes by process accounting. Three parts held 7,892 payload bytes. The measured p95 from the first observed second of each aggregate to file publication, weighted by flow count, was 50.36 seconds. This is a conservative approximation for grouped flows. All 120 attempts were observed. Ten of ten held TCP sockets were correctly attributed. The other 110 were left unknown. A separate Watchdog invocation under emulation consumed 4.39 CPU seconds and about 40.4 MiB of cgroup peak memory. Kernel connection tracking memory is shared. No incremental kernel memory claim is made.

The repeatable smoke budgets in `tests/benchmark_egress.py` require all generated flows, at least ten correct attributions and zero wrong attributions. Limits of 1.5% idle CPU, 5% busy CPU, 32 MiB RSS, eight parts, 64 KiB writes and payload and 75 seconds p95 leave room for emulation jitter and one full observation window. These are regression gates for the fixture. The installed service has separate 48 MiB and 10% hard limits. Extended load, kernel buffer pressure and real sync lag require independent measurements.

### Transport

A separate native loopback TLS benchmark used a temporary certificate and a real coordinator. Thirteen syncs delivered twelve unique parts and one replay. The 35,224 unique bytes and 3,468 retried bytes exclude TLS and heartbeat framing. The history contained exactly 320 observations. The p95 sync duration was 99.91 ms. Coordinator and driver used 0.118 CPU seconds together, and HTTPS subprocesses used 0.840 CPU seconds. These timings do not predict production network latency.

## Reproduce the checks

Use a verified checkout and Python 3.12 or later for the two-project tests. The standard test server binds only loopback. The TLS benchmark generates ephemeral credentials. The last command below requires OpenSSL.

```sh
export MOJAAGENT_DIR=/opt/MojaAgent
python3 -B -m unittest discover -s tests
PYTHONPATH=. python3 -B tests/benchmark_pulse.py
PYTHONPATH=. python3 -B tests/benchmark_egress_sync.py
```

For the systemd measurement use only a disposable guest with active connection tracking, the installed probe, a configured Watchdog timer, a valid observer settings file and an inactive Egress service. Leave normal probes stopped in that VM. This fixture starts and stops the optional observer, starts a local observe-mode probe and generates loopback traffic. Run from the checkout.

```sh
sudo systemd-run --collect --wait --pipe --unit=mts-bench \
  --working-directory="$PWD" --setenv=PYTHONPATH=. \
  /usr/bin/python3 -B tests/benchmark_egress.py --isolated-lab
```

## Short flow validation

The opt-in observer uses the existing Egress service and v1 payload. The earlier mixed fixture above held ten TCP sockets open and left all twenty short senders unknown. The additional test closes every client immediately. It generates twenty TCP and twenty unconnected UDP attempts per family. An unknown label counts against coverage. A single wrong label, missing attempt or duplicate fails the check. The lab target with the hook is at least 90% correct in **each** family. This threshold is specific to the controlled fixture.

Run with a verified checkout in a disposable dual-stack VM, an active Egress observer, working tracking for both families and no queue consumer. Wait for the observer to finish startup first. Compare the standard profile without `--expect-short` and the [optional profile](egress.md#attribute-short-flows) with that flag. No remote peer or firewall change is part of this fixture.

```sh
sudo systemd-run --collect --wait --pipe --unit=mts-short-test \
  --working-directory="$PWD" --setenv=PYTHONPATH=. \
  /usr/bin/python3 -B tests/benchmark_egress_short.py --isolated-lab --expect-short
```

| Guest and workload | TCP IPv4 | UDP IPv4 | TCP IPv6 | UDP IPv6 | Wrong owner |
| --- | ---: | ---: | ---: | ---: | ---: |
| Debian 13 system service | 20/20 | 20/20 | 20/20 | 20/20 | 0 |
| Ubuntu 24.04 system service | 20/20 | 20/20 | 20/20 | 20/20 | 0 |
| Debian Docker bridge to its gateway | 10/10 | 10/10 | — | — | 0 |
| Debian Docker host network to loopback | 10/10 | 10/10 | — | — | 0 |

On Ubuntu, restarting with the requested object deliberately absent produced `egress_short_unavailable` at attachment. The standard path still observed all 80 attempts in a repeat of the same fixture. All 80 remained unknown and the window carried `partial=1`. Its high-water RSS was 19,208 KiB. This comparison measures a fallback run with libbpf loaded.

In an additional Ubuntu check, two UDP sockets reused the same source and destination tuple in one second. The one tracked exchange stayed unknown. The table covers only the named fixtures. Other traffic in the same windows included unknown senders.

An early 250 ms cutoff rejected 15 of 80 valid service matches in a diagnostic run on the emulated CPU. The observed queue delay reached 516 ms under throttling. The final implementation accepts a matching first observation up to one sampling interval before receipt. A separate Docker fixture ran alongside the Debian service test. It used two distinct aliases and immediate client closes. No off-host NAT, Internet peer or IPv6 Docker path was exercised.

The observer reported a high-water RSS of 20,164 KiB on Debian and 19,360 KiB on Ubuntu. The kernel reported 557,984 bytes of map memlock and 4,096 bytes for the program. These figures describe a short smoke test. They exclude system-wide per-packet CPU costs. The running service had zero effective and permitted capabilities after initialization. Removing the optional drop-in restored the standard CAP_NET_ADMIN startup bound. Recheck CPU under sustained throughput and compare unknown and wrong-owner counts on the target deployment before expansion.

## Outbound review demonstration

The cross-project test in `tests/test_egress_desk.py` uses synthetic subjects and a simulated study period. It invokes the actual coordinator, API and MCP subprocess. By default it supplies deterministic local model responses. For the separate real inference run we used a verified Q4_K_M quantization of [Qwen2.5 0.5B Instruct](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) on CPU through a local llama.cpp adapter. No model weights are distributed.

A sparse week triggered a request for confirmation. An operator accepted one dependency on TCP 443. A concurrent stale decision failed. TCP 8443 to another test network produced both a reputation alert and a change against revision one. A filtered question cited exactly that second tuple. Restoring the empty policy created revision two. The two real responses were structured. A separate forced tool-format test emitted one valid empty-argument request. The runtime keeps tool selection in trusted code. A correctly formatted response cannot establish the quality of an assessment.

[Desktop example](images/egress-desktop.png) · [Mobile example](images/egress-mobile.png) · [Data contract](egress-contract.md)

## Before a stable release

Repeat the final signed artifacts on both target distributions. Include the real SSO gateway and MFA, the selected Graylog receiver, a production-like backup and deployment cycle, Docker traffic crossing the operator's Internet NAT path, a longer disconnected queue, an exhausted history volume and an agreed recovery window. Confirm the deployment's own model endpoint and memory budget if enabled. A GPU-backed vLLM service, separate-host relay and a real 7–30 day study were unavailable in this lab. Keep new capabilities opt-in and stop the pilot if access, ingress, accuracy or heartbeat cadence regresses.

## Isolated queue and Docker NAT follow-up

With the revised split profile on Debian, the unprivileged engine account could read the 0640 batch and could not write the 0750 producer queue. Staging a test receipt left the batch in place and suppressed repeat selection. The observer removed it on the next publish. This exercised the local handoff with a simulated receipt. Fleet digest handling is covered separately. The guest also accepted a 4950 ms nftables timeout in check mode.

Two bridge containers on Debian sent ten immediate-close TCP connections and ten unconnected UDP datagrams each to a separate Ubuntu guest. A private NIC connected the guests. The receiver counted ten per protocol on each of ports 43131 and 43132, all from the Debian host address. Docker's masquerade counter advanced by 40. With short attribution enabled the corresponding window contained four groups of ten with the correct container aliases, peer and ports. No loss, ambiguity, exclusion, partial data, eviction or unknown ownership was reported in that window. An earlier window reported 18 expired queue entries from the reused fixture. These results cover IPv4 across a real Docker bridge and a second guest. Public Internet routing, provider NAT and other network drivers remain pilot checks.

### Repeat on a private pair

1. Use two disposable guests on an isolated network with no public route. Assign 192.0.2.10 to the Docker host and 192.0.2.20 to the receiver. Confirm the Docker bridge uses source NAT on this path. Keep a separate management interface. Record the initial masquerade counter and receiver time.
2. On the receiver run `python3 tests/benchmark_egress_nat.py receive`. It waits at most three minutes for the first 40 arrivals on the two fixture ports. Restrict access to the private test interface.
3. Prepare two unprivileged bridge containers from a trusted local Python image with the script mounted read-only. Map their actual IDs to `nat.web` and `nat.worker` in the approved [short-flow profile](egress.md#attribute-short-flows). Confirm the hook is attached. Run the script in the first container with argument `nat.web` and in the second with `nat.worker`. Each waits 24 seconds, sends its fixed traffic and remains alive for 15 seconds. No Docker socket or added capabilities are needed in the containers.
4. Require the translated source 192.0.2.10 for all four receiver counts and confirm the host counter delta. Compare complete observer windows across the test, including adjacent minutes. Require ten TCP and ten UDP events per alias, only 43131 for `nat.web` and only 43132 for `nat.worker`, all to 192.0.2.20. Report misses, duplicates, unknown and wrong owners separately. Reject a degraded run. Stop the fixtures, restore the previous observer settings and verify the heartbeat.

The two-guest measurement used a small compiled sender. The portable Python version reproduced its four counts on loopback with shortened waits. Repeat the two-guest check on the candidate artifact before extrapolating to other deployments.

## Bounded duration and resource checks

Run in a disposable Linux workspace as an unprivileged user, from the checkout root. The following commands use local fixtures.

```sh
PYTHONPATH=. python3 tests/benchmark_pulse.py
PYTHONPATH=. python3 tests/benchmark_egress_sync.py
python3 tests/benchmark_soak.py --seconds 360 --rate 1000
```

The soak starts a single observe-mode process with Pulse and a synthetic Caddy log. It rotates at 4 MiB and retains one predecessor. Use a private temporary filesystem with sufficient free space. For longer trials choose a dedicated memory-backed `TMPDIR` to avoid writing many GiB of generated logs. Run 86,400 seconds first and 259,200 only after reviewing the first result. Each minute produces a progress record. Interrupt with Ctrl+C to stop the probe and clean up its temporary directory. The generator rejects root, durations above 72 hours and rates above 5,000 per second. It aborts on a stalled generator, a missing marker or a failed process. The default limits are 64 MiB peak RSS, 20% of a core and five seconds per marker.

| Measurement | Development result |
| --- | --- |
| Six-minute soak after queue hardening | 360,000 benign requests generated, 14 rotations, all 37 distinct rule markers detected, 300 ms p95 and maximum detection delay |
| Probe alone in that soak | 2.247% of one core, 51,128 KiB peak RSS, zero storage write bytes charged to the probe by Linux |
| Core manifest at `9dd7ed4` and `6beef25` | 609,424 bytes, 4,976 bytes left below the existing 614,400-byte ceiling |
| Core manifest at `046b124` | 613,246 bytes, 1,154 bytes left. The Inspector client added 3,822 bytes. |
| Native profiles after the split | 429,281 bytes standalone, 472,927 bytes probe, 621,082 bytes coordinator. Both probe profiles remain below 614,400 bytes. |
| Standalone smoke on Python 3.13 | 45,460 KiB peak RSS with Pulse, 1.98% of one core at 1,000 synthetic lines/s |
| Short smoke at `9dd7ed4` | Peak RSS 51,164 KiB with Pulse, loaded CPU 2.285% of one core. All budget checks passed |
| Loopback HTTPS at `9dd7ed4` | 13 syncs, 35,224 unique bytes and 3,468 retried bytes, p95 138.31 ms. The repeated receipt had no duplicate effect |

The marker verifies progress. It cannot establish that every benign line was processed. Process accounting excludes the generator, journald, external log storage, the optional observer, Fleet and kernel packet costs. The smoke benchmark stages the standalone inventory and measures the file budget separately for each probe profile. The native coordinator has a separate reported size. The six-minute sample cannot establish long-term memory stability. On a pilot record per-service CPU, peak RSS, free disk, write rate, sync lag, queue depth, missed attributions and coverage during normal and exceptional workflows.

## Study and gateway checks

Fleet tests seed 10,080 synthetic minute intervals for a seven-day study and exercise overlap, loss, gaps at job time, attribution, new destinations, retention, stale windows, authorization and form replay. They check both dashboard languages and keep policy unchanged. This is a deterministic clock fixture. The pilot still needs a real [study with operator evidence](egress.md#interpret-baseline-maturity).

MojaAgent `5012153` exercised a real LiteLLM 1.114.0 Proxy, its Together adapter, verified TLS and a Unix stream relay. A loopback fixture accepted one exposure and one outbound request with synthetic records. Neither fixture credential appeared in the captured gateway log. Reproduce from the separate MojaAgent checkout using `tests/litellm_lab.py`. No provider account, GPU, paid inference, real evidence or provider-side spending policy was exercised.

At `9dd7ed4` the MojaTinySec suite discovered 312 tests per Python version. Python 3.10 and 3.11 skipped the two optional agent integrations. Python 3.12 and 3.13 ran the entire suite. Coverage on 3.13 was 80%. MojaAgent passed 26 tests on Python 3.12. Ruff and mypy passed on the MojaTinySec tree.

## Receipt restart and rejected object checks

A disposable Debian 13.8 guest with systemd 257 exercised the isolated engine drop-in using a test process under the engine account. A synthetic receipt survived both a manual restart and an automatic restart after termination. A deliberate stop removed the runtime directory. This checks unit lifecycle independently of Fleet delivery.

The real observer in the same guest refused a 1,048,577-byte test object before loading it. It reported `egress_short_unavailable` at stage `object`, kept running with zero restarts and had empty permitted and effective capability sets. The first local UDP datagram produced no record with no active connection tracking. A temporary counting rule in the test guest established tracking for a second controlled datagram. The observer recorded that flow with unknown ownership and partial coverage. The fixture removed the rule before shutdown. Confirm actual kernel events during deployment. A running observer cannot establish coverage by itself.
