# Signed Fleet and rule visibility

Use the [signed inventory guide](../../../../docs/rule-inventory.md) for the commands and the [upgrade procedure](upgrade.md) for the deployment. Explain each step in the operator’s language. Keep identities, private paths, credentials, raw reports and activation links out of chat and repositories.

## Start with the requested outcome

- For “quali regole ha la sonda?”, open **Sonde → Regole di ban** or **Probes → Ban rules**. A standard probe can show up to 24 rule summaries. Explain thresholds, direct versus proxied sources, trial, local enforcement, voting and actual ban events separately. A configuration snapshot alone cannot establish that the firewall applied a ban.
- For “fammi vedere i percorsi”, first check that the owner consents to sending effective application paths and event names. On SSO open **Access → Read rule definitions** or **Accessi → Leggi definizioni delle regole**, select only approved probes, review the before and after values and confirm. Map and outbound rights confer no access here. Verify both a granted and an ungranted identity. Basic authentication shares one reader across the dashboard. Use SSO if users need different grants.
- For “confronta due sonde”, enter an exact rule name under **Ban rules** or select **Compare across probes** on a rule. The denominator counts only complete, current reports in scope. Open one probe for the catalog comparison. Missing data can mean the report is stale, incomplete, disabled or out of scope.
- For “proteggi il canale”, explain TLS termination and the distinction between signing and reporting. Offer signed summaries first. The optional channel is experimental. Use a disposable isolated pair for evaluation. An ordinary upgrade does not authorize pinning, changing the idle interval or enabling reports.

## One isolated identity

1. Inventory both builds, profile, HTTPS origin, service accounts, clock synchronization, actual Python environment, proxy limits and peer-block timer. Back up matched state and keys privately. Verify the coordinator and gateway before migrating the first probe. Do not modify a standalone VPS.
2. Follow [provisioning](../../../../docs/rule-inventory.md#provision-one-isolated-pilot). Generate independent keys at each endpoint. Transfer only public keys through an authenticated management channel. Use the local utility’s `check`, `fingerprint` and `status` as the actual service users. Compare fingerprints through an independent trusted path. A local check alone does not establish a successful network exchange.
3. For an existing identity preserve token, URL, policy, votes and local firewall. For a new one reserve the exact name and use the private invitation flow with `fleet join --pq`. Explain that `require` immediately ends legacy sync for that identity. Never remove a pin to recover connectivity.
4. Verify two fresh signed heartbeats, **Summary only**, and unchanged local protections. With explicit consent enable `fleet.report_rules`, verify the inventory, wait for the five-minute refresh and check a known rule. Test withdrawal by turning sharing off and confirming that paths disappear while the next heartbeats remain signed.
5. Keep five seconds for time-sensitive response. Explain the estimated signature traffic and extra command latency before trying ten or fifteen seconds. Confirm the separate Egress poll and table presence. Without a verified reply a signed probe cannot restore a missing peer-block table.
6. If a heartbeat fails, check time, service permissions, the provider, proxy and key fingerprints. If only reports fail, check the last report time and `fleet_snapshot_rejected` locally. Keep all other probes unchanged until the first identity passes.

For [planned rotation](../../../../docs/rule-inventory.md#planned-probe-key-rotation), confirm old and replacement fingerprints and the maintenance window. Keep the old profile until two successful syncs. For suspected compromise revoke and replace the identity. Never roll a pinned deployment back to software unaware of the signature requirement. Keep a matched offline recovery set.

## Verify voters and reputation trust

1. Confirm synchronization to within 30 seconds. Reserve a live invitation or confirm the active enrollment before pinning. An authenticated HTTP 400 can trigger a signed retry without optional reports. An unsigned failure requires checking both builds, the gateway and pins. Never drop signing to restore a dashboard.
2. Distinguish the ML-DSA channel identity from the Ed25519 voter identity. Inspect the receiver's `realm`, `minimum_votes` and `trusted_keys`. For coordinator checks use [the public registry](../../../../docs/fleet.md#verify-witnesses-before-storing-signed-votes). Compare public keys independently. Populate `FLEET_VOTER_KEYS` only with the approved realm and public keys. Verify all participating signers before enabling it. Check for `fleet_witness_verification_receiver_only` on a legacy relay.
3. Check `fleet.reportedip` separately. Explain `fleet_reportedip_outside_quorum` and offer local reputation feeds when the coordinator must lack unilateral feed authority. Preserve the existing choice until the operator approves a change.
4. Confirm two fresh syncs and verify one controlled vote against the intended receiver policy. Check `fleet_signal_ack_unconfirmed` and `fleet_optional_sync_rejected`. Report which data was accepted, which decisions remain local and whether a queue is retrying.
