# Monitoring

Metrics and alert rules of Paddock (plan M6a, architecture §19, A12). Observability is separate from the audit log.
Every role serves `/healthz`, `/readyz` and `/metrics` on its ops port 9090 on the internal network only.

## Prometheus

The Compose profile `observability` runs Prometheus (pinned `PROMETHEUS_IMAGE`) with the rules of
`deploy/compose/prometheus/alerts.yml`:

| Host | Service | Scrapes |
| --- | --- | --- |
| Control plane | `prometheus` (`compose.yaml`) | every Paddock role, RabbitMQ's queue metrics (plugin `rabbitmq_prometheus`, port 15692) — `prometheus/scrape/controlplane.yml` |
| Audit host | `prometheus-audit` (`compose.audit.prod.yaml`) | the audit writer — `prometheus/scrape/audit.yml` |
| Development | `prometheus`, published on `127.0.0.1:9091` | both |

```sh
./paddock up      # control plane and audit host: starts the profiles paddock and observability
                  # (docs/operations/install.md)
```

Prometheus is not published in production. Reach it through an SSH tunnel, for example
`ssh -L 9090:<container address>:9090 <host>`, or let your own Prometheus federate from it. Grafana is not bundled.

### Sending alerts

Alertmanager is not bundled. Point Prometheus at your existing Alertmanager: copy `prometheus/prometheus.yml`, add

```yaml
alerting:
  alertmanagers:
    - static_configs:
        - targets: ["alertmanager.example.org:9093"]
```

and mount the copy instead of the original (an override file for the `prometheus` service with
`volumes: - ./prometheus/prometheus.local.yml:/etc/prometheus/prometheus.yml:ro`). Without an Alertmanager the alerts
are visible in Prometheus' UI and API (`/api/v1/alerts`) only.

## Alerts

| Alert | Fires when | Severity |
| --- | --- | --- |
| `PaddockRoleDown` | a role (or RabbitMQ) cannot be scraped for 2 minutes | critical |
| `PaddockAuditDLQ` | `dlq.audit.writer` holds messages: audit events that are not in the audit log | critical |
| `PaddockDLQ` | any other `dlq.*` queue holds messages | warning |
| `PaddockAuditWriterLag` | `audit.writer` has not drained for 10 minutes (lag > 10 min) | critical |
| `PaddockAuditWriterNotConsuming` | `audit.writer` has no consumer for 5 minutes (visible on the control plane) | critical |
| `PaddockAuditChainBroken` | the last nightly chain verification found a broken or unreadable audit chain of at least one organization (`docs/operations/audit-bucket.md` section 3) | critical |
| `PaddockAuditEventAfterRetirement` | the audit writer recorded at least one event of a retired organization as `audit.event_after_retirement` in the last hour (`paddock_audit_events_after_retirement_total`). Rare during a deletion; otherwise the audit log of an organization that is still in use was closed, and its later events are kept without their params. Check in the platform audit log (param `organization_id`) whether the organization is really deleted. The SIEM content alerts on the code as well | warning |
| `PaddockAuditFinalVerificationFailed` | the final verification of a deleted organization's audit chain (step `audit_final`, ADR 0052 decision 6) failed in the last hour; the deletion went on, and the organization's detail and `organization.deleted` show `audit_final_outcome` `failed`. Run `paddock-server audit verify` for that organization's days and keep its evidence export with the result | critical |
| `PaddockAuditVerifyStale` | no nightly chain verification has finished for 36 hours, for one hour; selects the audit writer's targets (`role="paddock-audit-writer"`, the only role that exports the gauge) | warning |
| `PaddockAuditIndexPurgeStale` | no complete audit index purge (01:15 UTC) has finished for 48 hours, for one hour; a purge with a failed or timed-out partition is not complete (`docs/operations/audit-bucket.md` section 4); selects `role="paddock-audit-writer"` like `PaddockAuditVerifyStale` | warning |
| `PaddockAuditExportFailed` | an evidence export was marked failed in the last hour (the export's `error` and the audit writer's log name the cause; the requester requests again) | warning |
| `PaddockAuditExportStuck` | the oldest pending evidence export has waited more than an hour, for 10 minutes: no audit writer builds exports | warning |
| `PaddockAuditWriterTransactionSlow` | the audit writer's transaction p95 is above 5 s for 5 minutes (see [Attributing a slow audit writer](#attributing-a-slow-audit-writer)) | warning |
| `PaddockOrganizationDeletionStuck` | an organization deletion retries a failing step at the longest backoff (30 minutes); the job keeps retrying, and the organization shows the step and error code (`paddock_offboarding_step_failing`) | warning |
| `PaddockOrganizationDeletionRoundOverrun` | an organization deletion round took longer than 2 minutes in the last 30 minutes (`paddock_offboarding_round_overruns_total`). Every step whose work grows with the organization yields to the others after a 5-second slice (`paddock_offboarding_step_yields_total{step}` rises while a large organization is deleted), so a round lasts at most its 45-second budget plus one slice and one unit; an overrun means a step stopped yielding and delays the other organizations' deletions. The worker's log names the step | warning |
| `PaddockOrganizationDeletionIssueStuck` | the oldest pending organization deletion has been issuing the uninstalls of its devices for more than 30 minutes, for 10 minutes (`paddock_offboarding_uninstalls_issuing_oldest_seconds`); its grace period has not started. A failing page is retried every round and recorded once per error code as `organization.deletion_step_failed` with `step` `uninstalls`; see `paddock_offboarding_issue_failures_total` and the worker's log | warning |
| `PaddockWorkerOffboardingConsumerDisconnected` | the worker (target `role="paddock-worker"`, the only role that exports the gauge) has not consumed `worker.offboarding` for 15 minutes (`paddock_worker_offboarding_consumer_connected` is 0). The worker's readiness does not wait for this consumer, so its other work goes on; organization deletions wait in step `audit_final` until it reconnects (backoff up to 30 s). Usual cause: the broker refuses it because the upgrade's step `broker` did not run — `./paddock check --online` names missing permissions, `./paddock bootstrap broker` applies them | warning |
| `PaddockOffboardedDisarmFailing` | a device of a deleted organization reported a failed `delete_self_lock` in the last hour (`paddock_gateway_offboarded_command_failures_total{type="delete_self_lock"}`). The device retries at every check-in; while it fails it holds an armed self-lock token and no server renews its time tickets. See `docs/operations/organization-offboarding.md`, "Devices that refuse the removal" | warning |
| `PaddockCompileLatencyHigh` | bundle compilation p95 above 30 s for 10 minutes | warning |
| `PaddockBundlePruneFailing` | the compiler failed to delete objects of superseded bundle versions (`paddock_compiler_bundle_objects_pruned_total{result="failed"}` rose) in every hour for 2 hours, so they pile up in the bundles bucket again (RR-146). A missing delete grant (an upgrade that skipped the step `buckets`) refuses every key with `AccessDenied`: `./paddock bootstrap buckets --add-missing` restores it. The compiler's log names the organization, the count and the first error code (`deleting superseded bundle versions failed`); `./paddock bundles prune` (dry run) shows the backlog | warning |
| `PaddockGateway5xx` | more than 5 % of the device API's responses are 5xx for 10 minutes | warning |
| `PaddockOpenBaoSealed` | OpenBao is sealed (`docs/operations/openbao.md` section 2) | critical |
| `PaddockOpenBaoUnreachable` | the worker (`role="paddock-worker"`, the only role that exports `paddock_openbao_reachable`) cannot reach OpenBao for 5 minutes | critical |
| `PaddockAutoUnsealWithdrawn` | automatic unseal was disabled in the portal, but the unsealer has reported shares on the host for an hour (read from the worker's gauges, `role="paddock-worker"`): run `./paddock auto-unseal disable` there (`docs/operations/openbao.md` section 6) | warning |
| `PaddockAutoUnsealerDown` | automatic unseal is enabled, but the unsealer has not reported for 10 minutes: OpenBao stays sealed after the next restart until it runs or three custodians unseal it | warning |
| `PaddockOSVStale` | Ubuntu's vulnerability data has not been updated for 3 days (`docs/operations/vulnerability-data.md`) | warning |
| `PaddockFleetSilenceWatchSuppressed` | the fleetd silence watch has held back reports of silent fleetd for 15 minutes because no live device or fewer than half of them reach Fleet (`paddock_inventory_fleet_silent_suppressed`, `role="paddock-worker"`): devices cannot reach `fleet.<domain>`, or more than half of them were tampered with (`docs/operations/fleet.md`, *When the fleetd silence watch is suppressed*) | critical |
| `PaddockIPAllowlistBypassed` | an api runs with `PADDOCK_IP_ALLOWLIST_BYPASS=true` for 15 minutes: the application IP allow list is not enforced (`docs/operations/ip-allowlist.md`) | warning |
| `PaddockRateLimitStorm` | the api or the gateway refuses more than 50 requests per second with 429 in one rate limit class for 5 minutes (label `class`): an abusive client, or many administrators behind one NAT exhausting the per-address `auth` limit (raise `PADDOCK_RATELIMIT_AUTH`, `docs/operations/install.md` section 4) | warning |
| `PaddockRoleDirectoryRefused` | the admin-accounts round has refused one or more organizations, or the platform-admins round the platform, in every round for 15 minutes (two refusals five minutes apart do not fire it): every role group listing is empty and the Authentik service token cannot be shown to see the directory (a role group unreadable by name, or no user other than service accounts visible). Role changes are not recorded and administrators are not followed (on the platform: the sessions of platform administrators removed from `paddock.platform.admins` are not ended). The worker logs `the identity provider's directory looked empty to the service token in consecutive rounds` with the `organization_id` of each (the nil UUID for the platform); check the permissions of the `paddock-service` role in Authentik (`deploy/compose/authentik/blueprints/paddock-portal.yaml`) | warning |
| `PaddockBackupStale` | the newest backup of a kind (postgres, authentik, openbao, fleet) on the local repository or on a target is older than 26 hours; the escrow copy older than 3 hours (`docs/operations/backup.md`, `docs/operations/restore.md`) | critical |
| `PaddockWALArchiveLag` | the newest archived WAL segment of a database (stanza `paddock` or `authentik`) is older than 15 minutes for 10 minutes: the RPO of minutes no longer holds (check the `pgbackrest` containers and their spool volumes) | critical |
| `PaddockBackupKeyUnconfirmed` | no backup key is confirmed for an hour (`paddock_backup_key_confirmed` is 0): nothing is backed up; confirm or generate the key in the portal under *Platform* → *Backup* → *Key* (`docs/operations/backup.md`) | warning |
| `PaddockBackupTargetUnreachable` | the backup set has not reached a target for 30 minutes (share not mounted, endpoint down, credentials refused, `set_shrunk`); the local repository and the other targets still receive it (`./paddock backup status`) | warning |
| `PaddockBackupTargetHolding` | a target has kept objects the local repository lacks (`paddock_backup_target_held_files` above 0) for 7 days: a local loss nobody repaired (`docs/operations/restore.md`, "Lost local backup repository") | warning |
| `PaddockBackupEscrowListingSuspicious` | the escrow bucket listing lacks all, or more than 10 %, of the escrowed headers of the backup set without a Destroy behind them, for 5 minutes: a lost, re-created or wrong escrow bucket; every copy is held and nothing is deleted (`docs/operations/restore.md`) | critical |
| `PaddockBackupRepoFull` | the local backup repository has less than 10 % free space for 15 minutes; pgBackRest and the backup role stop writing when it is full (`docs/operations/backup.md`, "Sizing") | critical |
| `PaddockCertificateExpiry` | a public certificate expires within 14 days | warning |
| `PaddockCertificateProbeFailing` | the certificate of a public hostname cannot be read or does not verify (expired, untrusted, wrong name) for an hour | warning |
| `PaddockInventoryClaimWatchSuppressed` | more than half of the devices with inventory have had an open inventory host claim episode for 15 minutes, so no claim is reported; a Fleet database restore causes it for up to 60 minutes (`docs/operations/fleet.md`, "When the inventory claim watch is suppressed") | critical |
| `PaddockBackupAgeMissing` | the backup role exports the age of fewer kinds and targets than `paddock_backup_age_series` says it should for an hour (e.g. a target that never received the set) | critical |
| `PaddockWALArchiveLagMissing` | the backup role exports the WAL archive age of fewer stanzas than `paddock_backup_wal_stanzas` for 30 minutes | critical |
| `PaddockOpenBaoHealthMissing` | the worker is up but its target (`role="paddock-worker"`) exports no `paddock_openbao_reachable` for an hour | critical |
| `PaddockCertificateExpiryMissing` | fewer certificate expiries than `paddock_tls_probe_hosts` for an hour | warning |
| `PaddockRetentionPurgeStale` | the retention round has not purged a store (`device_login_event`, `device_user_seen`, `retired_inventory`) in every organization for 48 hours, for an hour: personal data is kept beyond its retention period (ADR 0032); the worker logs `retention round failed` with the failing organization and store | critical |
| `PaddockRetentionPurgeMissing` | the worker exports the last success of fewer stores than `paddock_retention_stores` for an hour (e.g. a pass fails from the start) | warning |
| `PaddockNotificationStalled` | a notification destination has been *Stalled* for 5 minutes: its deliveries have failed longer than `PADDOCK_NOTIFY_STALL_AFTER` (default 15 minutes). The notifier keeps retrying and loses nothing while the audit index still holds the events (`docs/operations/notifications.md`, *Limits and known limitations*), but the receiver sees no events meanwhile; the destination's `last_error` names the cause (`docs/operations/notifications.md`, *Troubleshooting*) | warning |

On a lab host (`docs/operations/lab-install.md`) the probe dials your TLS proxy (`PADDOCK_LAB_PROXY_ADDR:443`), so
`PaddockCertificateExpiry` and `PaddockCertificateProbeFailing` watch the proxy's certificate.

`make lint-prometheus` checks the configuration and the rules with `promtool` and runs the rule tests of
`prometheus/alerts_test.yml`.

## Metrics Paddock adds for the alerts

| Metric | Exported by |
| --- | --- |
| `paddock_backup_last_success_timestamp_seconds{kind,target}`, `paddock_backup_age_series` | backup role: time of the newest backup of each kind in the local repository (target `repo`) and on each target after its last successful mirror, 0 before the first; `paddock_backup_age_series` counts the series it exports (0 without a confirmed key) |
| `paddock_backup_wal_last_archived_timestamp_seconds{stanza}`, `paddock_backup_wal_stanzas` | backup role: modification time of the newest archived WAL segment of each pgBackRest stanza in the local repository, 0 before the first. The alert assumes a database that writes continuously (PostgreSQL switches the segment every 60 s only after activity) |
| `paddock_backup_target_reachable{target}`, `paddock_backup_target_held_files{target}` | backup role: 1 when the last mirror to an enabled target succeeded, and the objects the target keeps although the local set lacks them |
| `paddock_backup_key_confirmed`, `paddock_backup_runs_total{kind,outcome}`, `paddock_backup_repo_bytes{what}` | backup role: 1 while a confirmed key exists (0 means no backup runs), runs by kind and outcome, bytes used and free on the local repository's file system |
| `paddock_backup_target_mirror_started_timestamp_seconds{target}` | backup role: when the mirror to a target that is still running started; absent while no mirror to the target runs. A value hours old means the target's copy has been running that long (for example a slow listing of a versioned S3 bucket, RR-132) |
| `paddock_backup_leader`, `paddock_backup_leader_lost_total` | backup role: 1 while this process holds the leader lock and runs rounds and mirrors (0 on a standby), and the leaderships lost because the lock's database connection stopped answering or another leader fenced this process |
| `paddock_backup_escrow_unevidenced_missing`, `paddock_backup_escrow_listing_suspicious` | backup role: escrowed headers the last escrow listing lacks without Destroy evidence, and 1 while that listing is suspicious |
| `paddock_compiler_bundle_objects_pruned_total{result}` | compiler (plan M17 amendment w): objects of superseded bundle versions it deleted (`deleted`, a key already missing included) or failed to delete (`failed`). A key refused on its own is retried after an hour; a refused request or a page on which every key failed with one code ends the round and counts the page as `failed` without deferring it. Each round logs one line `bundle versions pruned` per organization with work (`organization`, `deleted`, `failed`, `backlog`, `duration`); the deletions are not audited |
| `paddock_openbao_sealed`, `paddock_openbao_reachable` | worker: OpenBao's `sys/health` every 30 s |
| `paddock_auto_unseal_enabled`, `paddock_auto_unseal_shares_present`, `paddock_auto_unseal_unsealer_up` | worker, every 30 s (ADR 0035): the automatic-unseal setting, whether a running unsealer (reported within the last 60 s) reports shares on the host, and whether it reported within the last 60 s |
| `paddock_unsealer_shares_present`, `paddock_unsealer_setting_enabled`, `paddock_unsealer_unseals_total{result}` | unsealer (only where automatic unseal is enabled; job `paddock-unsealer`): the shares file holds three valid lines, the setting it last read, and its unseal attempts by `success` and `failure` |
| `paddock_tls_certificate_expiry_timestamp_seconds{host}`, `paddock_tls_probe_success{host}`, `paddock_tls_probe_hosts` | worker: TLS handshake with Caddy for each name of `PADDOCK_TLS_PROBE_HOSTS` every 15 minutes, verified against the system trust store like a client (production; Caddy exports no certificate metrics). An expired, untrusted or wrong-name certificate reads `paddock_tls_probe_success` 0 |
| `paddock_osv_stale`, `paddock_osv_last_success_timestamp_seconds` | worker (M5c) |
| `paddock_inventory_policy_unanswered_hosts{policy}` | worker, every full inventory sync round (ADR 0056): mapped hosts that evaluated the current definition of a Paddock policy (`policy` is one of Paddock's fixed policy keys) and returned no answer. A value above 0 for more than one full round means a Paddock policy query fails on those hosts; detection by that policy stops there. The worker logs one warning per such policy and round (`docs/operations/fleet.md`) |
| `paddock_inventory_host_bindings_total{result}` | worker, every inventory sync round (ADR 0057): decisions on the device tokens that devices reported to name their inventory host. `result` is `bound`, `rebound`, `current`, `expired`, `unknown_token`, `uuid_mismatch`, `host_in_use` or `unavailable`. `host_in_use` means a device named a host that another device already uses (retire the previous record of a re-enrolled machine); A rising `uuid_mismatch` means a device named a host that reports another hardware UUID; `unavailable` means Fleet's device endpoint failed, and the token is tried again next round |
| `paddock_inventory_claim_watch_suppressed{binding}` | worker, every inventory sync round (ADR 0057): re-enrollment claims that were due but not reported because more than half of the watched devices of the binding mode (`device` or `first`) re-enrolled (`claim_majority`); claims of another host are never held; 0 otherwise and on a worker that did not run the round. Alert `PaddockInventoryClaimWatchSuppressed` |
| `paddock_inventory_fleet_silent_suppressed` | worker, every inventory round of the leader (plan M5a amendment 2026-11-16 c): devices whose silent fleetd the watch held back in the last round; 0 on a replica that did not run the round |
| `paddock_inventory_hardware_uuid_shared_devices` | worker, every inventory round of the leader (plan M5a amendment 2026-12-08 g): devices in an open episode of sharing their hardware UUID with another device without having named their inventory host; their inventory is paused and each gets a tamper finding after 60 minutes; 0 on a replica that did not run the round |
| `paddock_inventory_bindings_suspended` | worker, every inventory sync round (ADR 0057): bindings whose bound host Fleet does not list with the device's hardware UUID; nothing is stored for such a device until it names its new host. 0 on a worker that did not run the round |
| `paddock_inventory_previous_hosts_total{result}` | worker, every inventory sync round (ADR 0057): hosts that devices no longer speak from, handled by `result`: `removed` (deleted from Fleet, or Fleet no longer knew it), `in_use` (another device uses it; only the reservation ends), `failed` (Fleet refused it; retried after an hour) and `unavailable` (Fleet failed; retried next round). A rising `failed` count means Fleet refuses deletions; check the Fleet API user's role |
| `paddock_inventory_hosts_skipped_total{reason}` | worker, every inventory sync round (PDK-1122k): mapped hosts the round skipped without failing, by `reason`: `fetch_refused` (Fleet no longer knows the host or refuses it) and `store_refused` (PostgreSQL refused the host's data). The worker logs `inventory host skipped` with the device ID and records `device.tamper_inventory_rejected` for the device in its organization, once until the device's inventory is stored again; the host is read again when it changes and in the next full round. A count that keeps rising for the same device means its inventory stays stale; a failure of Fleet or the database as a whole still fails the round (`inventory sync round failed`) |
| `paddock_retention_last_success_timestamp_seconds{store}`, `paddock_retention_deleted_total{store}`, `paddock_retention_stores` | worker (M10), every `PADDOCK_RETENTION_INTERVAL` (Go duration, default `6h`, between `1m` and `24h` unless `PADDOCK_ENV=development`; `paddock prodcheck` fails on any other value): end of the last retention round in which the store's pass succeeded in every organization (not exported before the first), the rows deleted per store (including the committed batches of a failed pass; for `retired_inventory` the retired devices whose inventory rows or Fleet host were deleted; a device that failed, was skipped, or keeps its Fleet host with nothing but its host reference left to delete does not count), and the number of stores the round purges (14: `device_login_event`, `device_user_seen`, `retired_inventory`, `read_audit_window`, `device_command`, `device_alert`, `device_event_gap`, `action`, `change_set_before`, `change_request`, `device_diagnostics`, `user_offboarding`, `compliance_snapshot`, `offboarded_device`) |
| `paddock_notify_deliveries_total{type,result}`, `paddock_notify_destination_stalled{destination_id,type}`, `paddock_notify_lag_seconds{destination_id}`, `paddock_notify_round_seconds` | notifier (M9; `role="paddock-notifier"`): deliveries attempted (events, heartbeats and tests) by destination `type` (`webhook`, `email`) and `result` (`success`, `failure`); 1 while a destination is stalled, else 0; the age in seconds of the oldest audit event a destination has not received yet, 0 when caught up (not the portal's *Lag*, which counts from the first failed delivery); the duration of one round over every organization and the platform (histogram, buckets 50 ms to about 100 s). The gauges carry the destination ID, never its name or URL, and no organization label |
| `paddock_identity_directory_refusals_total` | worker: organization rounds of admin-accounts and rounds of platform-admins refused because every role group listing was empty and the directory probe did not show that the service token sees the directory (PDK-424, PDK-534); counted once per refused organization or platform round |
| `paddock_ip_allowlist_entries`, `paddock_ip_allowlist_enabled`, `paddock_ip_allowlist_bypass`, `paddock_ip_allowlist_denied_total`, `paddock_ip_allowlist_reload_errors_total`, `paddock_ip_allowlist_last_reload_timestamp_seconds` | api (M7a): the cached IP allow list of each replica, the break-glass bypass, denied requests (exact count; the audit log aggregates them) and the reloads from PostgreSQL |
| `paddock_ratelimit_rejected_total{class}`, `paddock_ratelimit_errors_total` | api and gateway (M12h, ADR 0051 decision 3): requests refused with 429 `rate_limited` per class (`auth`, `admin_read`, `admin_write`, `platform_upload`, `bundles_apt`, `device`, `device_key`), and limiter decisions Valkey could not answer. The api lets such a request through (fail-open: a Valkey outage never locks administrators out); the gateway answers it 503 as before, since the device request needs Valkey for its key and nonce anyway |
| `paddock_offboarding_step_failing{step,error_code}`, `paddock_offboarding_retry_capped`, `paddock_offboarding_retry_cap_reached_total`, `paddock_offboarding_finalize_busy_total` | worker, every minute (M17, PDK-1015): deleting organizations whose current step failed, by step and stored error code (the audit log records `organization.deletion_step_failed` once per code, this gauge shows it for as long as it lasts); deletions retried at the longest backoff of 30 minutes, and how often a step reached it; rounds in which the step `devices` or the tombstone waited for older organization transactions, counted once per organization and round, and the step is asked again every 2 s (`finalize_waiting` is recorded after one hour of waiting) |
| `paddock_offboarding_uninstalls_issuing`, `paddock_offboarding_uninstalls_issuing_oldest_seconds`, `paddock_offboarding_issue_failures_total` | worker, every minute (M17 amendment x, PDK-1101): pending organization deletions whose uninstalls the worker still issues, the age of the oldest of those requests (0 when none), and the organizations whose issue of uninstalls failed in a round; the gauges are 0 on a worker that is not the leader |
| `paddock_gateway_offboarded_command_failures_total{type,reason}` | gateway (M17 amendment y, PDK-1147): failed results of the removal (`uninstall`) or the disarm (`delete_self_lock`) that devices of deleted organizations reported; `reason` is `revocation_pending`, `conversion_pending`, `helper_failed`, `invalid_params`, `remove_failed` or `other`. Such a device retries at every check-in, so a refusing device raises the count once per check-in. Alert `PaddockOffboardedDisarmFailing` |
| `paddock_org_gate_refresh_failures_total` | api, worker, compiler, notifier, escrow reader, revocation issuer (M17 amendment j, PDK-1038): failed refreshes of the organization gate's status cache, logged once per failure streak. The gate stays fail-closed (every organization transaction reads the status itself), but a rate that keeps rising means each transaction pays that extra read: check the `EXECUTE` grant on `paddock_inactive_organizations()` and the database connection |
| `paddock_audit_writer_transaction_seconds{result}` | audit writer: duration of each writer transaction, one per organization of a batch, from acquiring the connection to commit (`committed`) or rollback (`rolled_back`, e.g. a failed put or `transaction_timeout`); it includes the WORM put of the transaction |
| `paddock_audit_worm_put_seconds{object,result}` | audit writer: duration of each WORM put (`PutLocked`) to the audit bucket; `object` is `events` (inside the writer transaction) or `manifest` (the daily seal), `result` is `ok` or `error` |
| `paddock_audit_verify_runs_total{trigger,result}` | audit writer: chain verification runs by `trigger` (`nightly`, `sample`, `cli`) and `result`. `ok` and `failed` are read from `audit_verification_run` at every scrape, so they count the runs of every process, `paddock-server audit verify` included, and survive restarts; they are omitted while the audit database cannot be read. `error` (the verification could not run) and `record_error` (the run could not be recorded) count this process's runs only |
| `paddock_audit_verify_failed_organizations` | audit writer: organizations whose nightly verification (window or sample day) failed or could not run in the last cycle |
| `paddock_audit_verify_last_run_timestamp_seconds` | audit writer: end of the last nightly cycle; at start the end of the last recorded nightly run, or the start time |
| `paddock_audit_index_purge_last_success_timestamp_seconds` | audit writer: end of the last index purge in which no partition failed or hit the lock timeout; at start the start time |
| `paddock_audit_export_total{result}`, `paddock_audit_export_pending_age_seconds`, `paddock_audit_export_build_seconds` | audit writer (M10): evidence exports of this process by `result` (`ready`, `failed`, `expired`), the age of the oldest pending export in seconds after every poll (0 when none is pending), and the duration of each successful build (buckets 0.1 s to about 55 min) |
| `paddock_audit_index_partitions_dropped_total` | audit writer: monthly audit index partitions dropped by the nightly purge of this process |

Both histograms use the buckets 5 ms to 41 s and carry no organization or other identifying labels.

### Attributing a slow audit writer

A writer transaction is the database work plus one WORM put of `object="events"`. When transactions are slow
(`PaddockAuditWriterTransactionSlow`, or messages sit unacked in `audit.writer`), compare the two on the audit host's
Prometheus over the same window:

```promql
histogram_quantile(0.95, sum by (le) (rate(paddock_audit_writer_transaction_seconds_bucket[5m])))
histogram_quantile(0.95, sum by (le) (rate(paddock_audit_worm_put_seconds_bucket{object="events"}[5m])))
```

If the put accounts for most of the transaction, the WORM store (audit-rustfs) is slow; if the transaction is slow
while the put stays fast, the time is spent in audit-postgres (connection, partition DDL, index inserts, commit).
A `result="rolled_back"` transaction near `transaction_timeout` (5 minutes) is a stall the writer gave up on.
