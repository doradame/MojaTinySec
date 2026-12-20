# Outbound evidence and decisions v1

The versioned interfaces have three owners. A probe reports observations, Inspector prepares advice and Fleet Guard records authenticated human decisions. Ingress filtering can run with all three outbound features disabled.

| Pair | Compatible behavior |
| --- | --- |
| Older probe and new coordinator | Existing sync contract, no inferred outbound visibility |
| New probe and older coordinator | No outbound field until the authenticated peer advertises `egress-v1` under Fleet protocol 1 |
| New coordinator and no Inspector | Ingestion, local enrichment, history, change detection and comparison with published revisions continue |
| Exposure-only MCP reader | Exposure cases only. An unavailable outbound tool leaves the request incomplete |
| MojaTinySec `6bda4cc` and MojaAgent `3db4584` | Read-only `egress_evidence`, private API under `/v1/inspector/`, profile `inspector/egress-v1` |

## Probe to Fleet

The optional `egress` field travels in the authenticated `POST /v1/sync` request after the higher-priority extensions fit. The whole request is bounded at 32 KiB. The original batch contains integer `v=1`, a random 24-digit lowercase hex `window`, UTC epoch seconds `start` and `end`, zero-based `part`, total `parts`, identical `quality` across parts and up to 32 `rows`. The window can have one to eight parts. A part may occupy up to 8192 encoded bytes.

Each row contains these values in order.

| Index | Content |
| --- | --- |
| 0–2 | Workload label, opaque instance ID, method of `unit`, `container` or `unknown` |
| 3–6 | Transport, normalized peer IP, destination port, network class |
| 7–9 | First and last observed Unix second and count of new tracked flows |

Coordinators advertising `flow-context-v2` alongside `egress-v1` accept version 2 parts. Index 10 optionally carries an executable basename. The probe derives a separate instance per executable, keeping the evidence key stable. Part zero can include `incoming`, a dictionary of positive flow totals by two-letter country code with at most 25 entries including the optional `-` remainder. Each part still fits 8192 bytes and uses the existing receipt and deduplication rules. A v1-only peer receives only the original ten fields and outbound data.

When the coordinator also advertises `flow-endpoints-v1`, probes opted into public inbound IP sharing can include a `sources` array on part zero alongside `incoming`. Each of up to 32 entries contains the canonical public source IP, protocol, destination port, country bucket and count. Triples of IP, protocol and destination port must be unique. For each country the sum must fit the corresponding `incoming` total. The store counts detailed peers separately and keeps only the remainder as country aggregates. Excess peer data is omitted to respect the part size limit. Without the capability, upgraded senders strip the array and keep the country totals for v2 receivers.

The separate authorized firewall helper polls the existing authenticated sync endpoint with a single `peer_blocks` field carrying the last applied rule digest. The server scopes the reply to the authenticated probe and includes server time and ordered rules with ID, direction, public address or network or country, and absolute expiry (zero for manual removal). The helper generates nftables instructions locally from validated fields. No script travels over this channel.

The empty string means the helper cannot confirm the previous state. Otherwise the receipt hashes the ordered active list, including absolute expiries. A successful poll can deliver new work while acknowledging only the last installation. Fleet accepts new requests only with an enrollment-bound report from the last 150 seconds. The helper checks the local policy and the terse [nftables](https://netfilter.org/projects/nftables/manpage.html) table representation without counters or individual elements. A receipt is a probe assertion. The coordinator cannot independently inspect packets. Rule reasons remain on Fleet. Enrollment changes invalidate signed previews and cached recovery. A pre-upgrade helper needs updating for local read-back.

An empty `incoming` object records a sampled zero. An absent key leaves the inbound count unknown. Complete minute totals combine deduplicated parts. Hourly history can contain incomplete windows, so the dashboard shows coverage alongside the totals. A program name is optional live evidence. Recovered short-flow labels alone never qualify.

Quality includes `records`, `lost`, `ambiguous`, `excluded`, `evicted`, `partial` and `unattributed`. Kernel activity counters for TCP and UDP per address family can include nonlocal initiators. Missing or zero activity cannot prove protocol coverage. Loss counters count detected problems and can understate actual loss. Unknown owners have workload `unknown` and instance `-`.

The receipt key is the authenticated probe, window and part. The coordinator returns `egress_ack` equal to SHA-256 of compact key-sorted JSON for that part. It verifies all rows before committing a receipt and its effects. A repeated identical receipt succeeds, conflicting content receives no acknowledgement. The sender removes only a matching acknowledged part. The coordinator accepts at most 16 new parts per probe in a rolling minute. Retention and queue limits are in the [operations guide](egress.md).

## Fleet to Inspector

Fleet creates a content-addressed, atomic, mode 0640 snapshot in the dedicated view directory. One snapshot selects one authorized probe, an interval, the current plan and base revision, relevant prior decisions and approved expectations, coverage, filters, role, time zone and up to 128 distinct subjects. An evidence key is the first 24 lowercase hex characters of SHA-256 over compact JSON of the workload, method, protocol, IP and port array. A changed instance remains visible in Fleet. The expectation applies across instances of the same stable workload label.

The reader accepts only `probe`, `snapshot` and an optional integer `offset` in the fixed tool `egress_evidence`. It checks the SHA-256 digest and a lifetime of 1800 seconds, then returns at most eight rows with `next` or null. A review scans up to 32768 matching hourly records, prioritizing flagged, conflicting and low-frequency observations. A cap produces a truncation flag. Time bands use the first timestamp of each hourly aggregate and a six-hour interval in the chosen zone. These are approximate around maintenance boundaries. Fleet includes only aggregates wholly inside the requested interval.

The Unix API uses a dedicated Bearer credential and the backend's verified `X-Operator`. The request to `POST /v1/inspector/egress` contains just `probe`, `snapshot`, `offset`, `language`, `mode`, `text` and a request `key`. An accepted request returns a job and case ID. The backend polls `GET /v1/inspector/jobs/{id}` as the same actor. Requests are idempotent per actor. The model cannot select another probe, amend the query, read files or invoke tools.

A plan response contains examined evidence keys, coverage, truncation, plan, base, offset, continuation, model name and items. Each item cites the observed tuple and one of `expected`, `alert`, `ask` or `investigate`, a controlled reason and an ordinal confidence label. A question selects one observation from the first page and a bounded suggested verification step. Narrow broad questions with filters. The backend compares returned evidence with the immutable page. Missing inputs or an invalid result leave analysis incomplete.

## Publication

Only an authorized Fleet operator can submit a signed form. Each change checks the current study ID, active revision, operator and scope, and validates the exact observed tuple. The operator chooses a single expectation or defers, rejects or removes a proposal and records a reason. Publication and the revision log share a SQLite transaction. Rejecting or deferring alone does not publish a revision. The history preserves an earlier deferral after a later decision.

A changed revision invalidates stale forms. Reload and request a new comparison of undecided entries. Reassessing the same study suppresses decisions already made, including rejections. An explicit new study starts a new decision scope. Rollback creates a new revision with the selected earlier policy. The role and private-only constraints belong to the current study. Review those separately when restoring a policy.

The observation, proposal and approval stages can be reused for a different domain by defining its own evidence selector, validator and publisher. This version only publishes monitoring expectations for outbound traffic.

## Local delivery

The isolated worker records confirmed batch names in `/run/mojatinysec-egress-ack/received`. The observer matches a bounded list against existing queue entries and removes matches on publish. Missing or invalid receipts leave the normal retry and retention limits in force. A compromised worker can suppress its own reporting. It has no write access to the producer directory. Classic single-user delivery still removes a confirmed file directly. Neither profile changes the v1 wire protocol.

## Optional connection names on the 0.3.0 RC

| Participants | Outcome |
| --- | --- |
| Legacy probe, upgraded Fleet | Unchanged IP history. No inferred historical names. |
| New probe, legacy Fleet | The projection omits names. User scopes contribute to the unknown base row. Existing v1 and v2 capability checks still apply. |
| Both upgraded | The authenticated sync reply carries `egress_features: ["flow-names-v1"]` separately from the capped protocol 1 identity. With local consent a version 2 part may include `names`. |
| Older Inspector | Existing IP review remains available. A requested v2 name review stays incomplete. |
| Both review peers upgraded | Explicit operator request, existing read-only tool, actor-bound v2 snapshot, 1,800 seconds, 128 groups, eight per page. |

The optional array contains up to 64 disjoint details within one existing part. Each entry uses the following order.

```text
row index, first, last, count, method, alias, process, login hint, multiplexer hint,
TLS state, SNI, DNS state, DNS scope, matching query, candidate count, minimum TTL left
```

Indices are local to the part. Each row count equals its detail counts plus an unclassified residual. Base records retain their historical key and byte limits. The sender chooses sparse details after the base split. Source tuples, UIDs, session IDs, PIDs and packet contents are excluded. The frozen projection marker contains a digest and a capability mask. If a capability disappears during delivery, the sender defers that part until the capability returns or the queue expires it. The isolated engine uses a separate persistent state directory. A receiver commits the authenticated receipt and details in one transaction. Duplicate delivery returns the same digest. A different digest for a received part is rejected.

The new SQLite table and indexes are additive and created idempotently. The evidence digest combines the legacy key, zone and stable detail fields through the candidate count. The selector digest covers `name-v1`, probe, workload, method, process, protocol, port and exact SNI. One policy value per selector records the DNS requirement and action. Revision lookup uses the observation timestamps. A range crossing a revision gets the ambiguous marker -1. Historical names are never reconstructed.

Inspector v2 groups all IP counts and references before pagination. Its record key covers the profile, probe and canonical grouped record excluding the key itself. Names stay in Fleet. Model output can only select numbered choices and fixed reasons. Fleet checks snapshot contents, actor, scope, revision and fresh evidence before recording the human decision. See [the operating guide](flow-names.md) for privacy, deployment and rollback.
