# Pulse

Pulse watches Linux resource pressure in the running probe. It samples every 30 seconds, keeps a small baseline in memory and emits transitions through the existing audit path. It has no enforcement privileges of its own. A busy host can be running a backup, serving legitimate traffic or experiencing a fault. Pulse cannot determine intent.

## Pilot and rollback

1. Upgrade the service and, on an isolated installation, its policy engine together. Keep a copy of the previous configuration. Start on one host. Add the following top-level key to the existing policy, leaving the ingress scope and firewall mode unchanged.

   ```json
   {
     "pulse": {"enabled": true}
   }
   ```

2. Check the configuration, apply it using the host's normal change procedure and inspect the service. In the example below the only change is enabling local monitoring.

   ```sh
   sudo mojatinysec check
   sudo systemctl restart mojatinysec
   sudo mojatinysec status --json
   sudo journalctl -u mojatinysec --since '5 minutes ago' -o cat
   ```

3. Check `pulse.sampled` again after 65 seconds. CPU, disk growth and traffic need two readings. Check `metrics`, `active` and `unknown` independently. An open alert can be unknown if the data source disappears. A sample older than 90 seconds is stale. Normal samples produce no audit entries.
4. To exercise alert delivery in a disposable lab, set `"limits": {"ram_pct": 1}` inside `pulse` on a host using at least 1% RAM. Expect one `pulse_opened` after three high samples. Verify the journal and the configured [Graylog destination](../.agents/skills/mojatinysec-install/references/graylog.md). Remove the test override. Restarting clears the in-memory baseline and open alerts without generating synthetic recoveries.
5. Roll back by restoring the previous policy, checking it and restarting the service. Remove the entire `pulse` key before installing an older host build. Check the firewall, log sources and the policy engine separately. Pulse does not change firewall status.

## Optional detail and sharing

This example adds two independent options and a fixed disk threshold.

```json
{
  "pulse": {
    "enabled": true,
    "limits": {"disk_pct": 90},
    "workloads": true,
    "report_to_fleet": true
  }
}
```

- **Workloads** adds local attribution to `status --json`. It reads process counters and common Docker cgroup v2 layouts under `system.slice/docker-*.scope` and `docker/<id>`. The output gives the busiest observed process and container for CPU and memory separately. CPU is expressed in percent of one core and may exceed 100. Process memory is RSS in KiB. Container memory is `memory.current` in KiB. Each identifier is a PID or a short container ID. No Docker socket, command line or container environment is needed.
- The scan checks up to 512 directory entries per location with a shared 12 ms time check between entries. Slow reads can exceed that target. Missing layouts, process exits, access restrictions and incomplete scans can hide consumers. Treat `partial` as a warning and missing entries as unavailable. This is a sample of the visible workloads. A top consumer does not establish cause.
- **Fleet reporting** requires an enrolled probe and a coordinator advertising `pulse-v1`. Only the latest timestamp, aggregate metrics, open alert keys and missing metric keys travel over the existing authenticated sync. Acknowledged samples are skipped. A full request can delay reporting. Older peers keep the base sync. The coordinator stores one row per reporting probe, hides stale readings after 90 seconds and deletes the row on revocation. Turning off sharing stops new samples. The last row remains until replaced or revoked.
- On isolated hosts the firewall service samples once and passes the optional aggregate to the engine. Workload details stay on the host. Normal Graylog audit forwarding applies to alert events even with Fleet sharing off. Pulse does not vote, create holds, restart services, block IPs or call a model.

## Interpreting a signal

| Metric | Absolute threshold | Adaptive floor | Minimum rise | Measurement |
| --- | ---: | ---: | ---: | --- |
| `cpu_pct` | 95 | 70 | 30 | Share of aggregate CPU ticks excluding idle and I/O wait, including steal |
| `ram_pct` | 95 | 80 | 15 | Share of total memory unavailable according to MemAvailable |
| `swap_pct` | 90 | 60 | 25 | Swap occupancy, zero if no swap is configured |
| `disk_pct` | 95 | 85 | 10 | Share of root filesystem blocks unavailable to unprivileged writers |
| `growth_kib_s` | 16384 | 1024 | 1024 | Positive net growth of allocated blocks on the root filesystem in KiB/s |
| `io_pct` | 30 | 10 | 10 | Linux I/O pressure, some avg10, in percent |
| `rx_kib_s`, `tx_kib_s` | 102400 | 10240 | 10240 | Aggregate receive and transmit KiB/s on scope.interfaces |

The root filesystem excludes separately mounted volumes. Growth can miss short writes followed by deletions. Network rates cover all traffic on the configured interfaces. Listing both sides of a bridge can count the same traffic twice. Empty scope, a missing interface, unavailable PSI and counter resets leave affected readings unknown. See the kernel guides to [procfs](https://docs.kernel.org/filesystems/proc.html), [pressure stall information](https://docs.kernel.org/accounting/psi.html) and [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html).

For each metric, Pulse learns from up to 20 recent below-threshold samples. After ten such samples, the threshold is the local median plus the larger of the minimum rise or six median absolute deviations, bounded by the floor and absolute threshold. A positive integer override in `limits` fixes the threshold for that metric. Percentage limits range from 1 to 100. Adjust rates to the host's normal workload.

Three consecutive readings at or above the threshold open one warning. Two readings at or below 95% of the opening threshold resolve it. Missing readings break streaks. A gap longer than 60 seconds also clears rate counters and learned history. The opening threshold stays fixed until recovery. The journal and GELF carry `pulse_opened` and `pulse_resolved` with metric, value and threshold. Changes in measurement coverage after warm-up generate `pulse_visibility` at most once per minute.

## Release budget

Run the following command as a regular user from the checkout on Linux.

```sh
PYTHONPATH=. python3 tests/benchmark_pulse.py
```

The [CI workflow](../.github/workflows/footprint.yml) checks pull requests, main and version tags. It fails at or above each ceiling.

| Scope | Ceiling |
| --- | --- |
| Pulse collector with and without workload attribution | 0.1% of one core, 2 MiB peak traced Python allocations, 100 KiB of process storage writes during the benchmark |
| Standalone and Fleet probe file inventories | 600 KiB each, including source, units, examples and licenses. The benchmark reports the separate coordinator size. |
| Single observe process, with and without Pulse | 64 MiB peak RSS, 1% of one core idle, 20% at 1,000 Caddy lines/s |

The collector test accelerates 32 samples for allocation tracing and 64 for CPU time projected onto a 30-second interval. The storage counter comes from Linux process I/O accounting. Pulse keeps no local history file. Audit storage, Fleet SQLite writes, Python caches, dependencies and kernel memory are separate costs.

The service test stages only the standalone files from the install manifest and runs two short observe sessions with a temporary access log, two rules and a final matching request to verify consumption. Five-second CPU windows have limited resolution. The result excludes feeds, Fleet TLS, enforcement, isolation and the exposure timer. Use a longer representative pilot to size a production deployment.

### Example development run

A Linux x86-64 run on Python 3.13 measured 529,066 bytes of installed files, including licenses and service units. The observe process peaked at 44,732 KiB RSS with Pulse off and 44,736 KiB with Pulse on. Both measured about 2.3% of one core under the synthetic load. Differences this small are within run-to-run noise.

| Collector | CPU projected at 30 s | Peak traced allocations | Storage writes |
| --- | ---: | ---: | ---: |
| Standard | 0.00062% | 86,708 bytes | 0 bytes |
| Including local attribution | 0.041% | 549,434 bytes | 0 bytes |

A separate disposable Debian guest used an enforcing firewall on a dummy interface with the isolated policy engine connected. All eight readings were available on the second sample. A deliberately low RAM threshold produced one warning on the third sample. Workload attribution reported partial coverage in the emulated guest.
