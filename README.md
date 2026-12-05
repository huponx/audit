# audit

The audit trail of the system: who did what, when, from where and with what result. It records the actions of users,
workspaces, billing, finance and the dictionary (and the sign-ins of identity), keeps them for a retention an
administrator sets, lets each kind of reader see only their part, and exports them.

Two processes share one module:

| Process | What it does | Port |
| --- | --- | --- |
| `cmd/audit` | the gRPC API (`protos/audit/v1`): ingest, read, retention, exports, alert rules, verify, anonymize | 9090 (local 9098), metrics `METRICS_ADDR` |
| `cmd/audit-worker` | the Redis Stream consumer (`audit:events`, group `audit`, dead stream), the purge by retention, partitions, the export jobs, the alert evaluator, the hash chain check | health `HEALTH_ADDR` (local 8085) |

Configuration: `.env.example` (every variable, with the defaults). Local stack: `make up` in the workspace root starts
both (`WITH_AUDIT=0` skips them; the services then run without an audit trail).

## Recording

A service records an event with `gocommon/auditclient`:

- **gRPC interceptor**: `grpcserver.WithAfterAuthUnary(auditclient.Interceptor{Rules: audit.Rules, Emitter: em}.Unary())`.
  `<service>/internal/audit/rules.go` maps each RPC to an action (`category.verb`), the target, the workspace, the
  severity and the visibility. It runs after authentication and before the permission check, so a denied call is
  recorded too (`result = denied`). `auditclient.Validate` (a unit test of each service) checks every rule against the
  proto.
- **Direct emit**: identity records the sign-ins, failures, two-step checks and resets from the account service (they are
  HTTP flows, not gRPC).
- **Best effort**: `Emit` never blocks or fails the request. Events go through a bounded queue to `RecordEvents`; when
  the audit service is unreachable they go to the Redis Stream, and when that fails they are counted as dropped
  (`audit_client_events_total{outcome="dropped"}`).
- **Outbox for critical events**: with `ConnectConfig.Pool` set, an event of severity `critical` is first written to the
  `audit_outbox` table of the service's own database and a relay sends it, so it survives an audit outage and a restart.
- The same `(service, idempotency_key)` is stored once, so a retry or a replay never duplicates an event.

Event fields: `service, category, action, severity (info|warn|critical), visibility (internal|workspace|self),
result (success|failure|denied), actor, workspace_id, target, ip, user_agent, request_id, metadata`. The service removes
sensitive keys from `metadata` (passwords, tokens, secrets) before storing; metadata holds ids and old/new values, never
free text.

## Action names

The name of every action ("Transaction created", "Đã tạo giao dịch") is defined once, in
`internal/catalog/actions.json` (one name per language). Everything reads it from there:

- the admin app and the portal ask `GET /api/audit/actions` (`GetActionNames`, any signed-in user) and show the name
  in the language of the page; they hold no names of their own;
- the PDF export prints the name in the language of the export (CSV and JSONL keep the code, they are for machines).

A service that records a new action adds it to `actions.json`, in `en` and `vi`. `go test ./internal/catalog` reads the
`rules.go` of the services next to this module and fails for an action with no name. An action with no name still shows
its code, so nothing breaks in the meantime.

## Who sees what

| Reader | Call | Sees |
| --- | --- | --- |
| Administrator (`audit:event:read`) | `ListEvents`, `GetEvent` | everything |
| Any user | `ListMyEvents` | own events of visibility `self` (sign-ins, password and two-step changes) with the ip and device |
| Owner or admin of a workspace | `ListWorkspaceEvents` | events of visibility `self` and `workspace` of that workspace, without ip and device; `NOT_FOUND` for anyone else |

Exports use the same views (scope `admin` needs `audit:event:export`, `workspace` the owner or admin role, `me` nothing).

### Where the files are kept

`AUDIT_EXPORT_STORAGE` (on both `audit`, which serves the download, and `audit-worker`, which writes):

| Value | Where | Notes |
|---|---|---|
| `db` (default) | rows of `audit_export_chunks`, 1 MiB each | nothing to run; fine for files of a few MB. Every replica serves it |
| `fs` | `AUDIT_EXPORT_DIR`, one file per export | both pods need the same volume (ReadWriteMany) |
| `s3` | `AUDIT_EXPORT_S3_BUCKET` + `AUDIT_EXPORT_S3_PREFIX` | credentials from the AWS chain (role of the pod, env, files). MinIO: set `AUDIT_EXPORT_S3_ENDPOINT` and `AUDIT_EXPORT_S3_PATH_STYLE=true`. Encrypt with `AUDIT_EXPORT_S3_SSE` (`AES256` or `aws:kms`, + `AUDIT_EXPORT_S3_KMS_KEY_ID`) |

The code only knows three calls (`internal/blob`: Create, Open, Delete), so switching is a setting. A file appears only
when its writer closed without error (fs: rename; s3: the multipart upload completes), and a failed attempt leaves
nothing. When an export expires, its file is deleted first and the export is marked `expired` only after that, so a
storage that was down is retried at the next run (every 10 minutes). Files already written are not moved when the
setting changes: they stay where they were and expire there, so switch with no export in progress and let the old ones
expire (24h by default). For S3, also put a lifecycle rule on the prefix (expire after a few days) as a second net.

## Retention

`workspace` override > `category` override > global. `0` means for ever when `allow_forever` is on. Bounds:
`AUDIT_RETENTION_MIN_DAYS` / `AUDIT_RETENTION_MAX_DAYS`. Events are in monthly partitions; the worker deletes expired
events in batches every `AUDIT_PURGE_EVERY` (hard delete: there is no archive) and creates `AUDIT_PARTITIONS_AHEAD`
partitions in advance. An administrator can ask for a purge at once (`RunPurgeNow`, "Delete expired events now"). Changing
a retention is itself recorded as a critical event.

## Exports

`StartExport` queues a job (`audit_exports`) and returns at once; the worker builds the file (CSV, JSON lines, PDF; PDFs are
capped by `AUDIT_EXPORT_PDF_MAX_ROWS`, every export by `AUDIT_EXPORT_MAX_ROWS` and `AUDIT_EXPORT_MAX_RANGE`), courier
tells the user when it is ready, and `DownloadExport` streams it until `AUDIT_EXPORT_TTL` has passed. A job can be
cancelled while queued or running. Files carry a SHA-256.

## Integrity and privacy

Every event is chained to the previous one with a hash (`hash`); the worker verifies the chain every
`AUDIT_CHAIN_VERIFY_EVERY` and exposes `audit_chain_ok`. `VerifyChain` does it on demand (admin app: Audit > Integrity).
`AnonymizeUser` (called by identity when a user is deleted) replaces the user id, ip and device of their events with an
HMAC pseudonym (`AUDIT_PSEUDONYM_KEY`) and keeps the chain valid.

### Rotating the pseudonym key

The pseudonym (`actor_ref`) of an event is part of its hash, so events are never re-keyed (that would rewrite the chain).
A rotation keeps the old key for verification only:

1. Make a new key (`openssl rand -base64 32`).
2. Set `AUDIT_PSEUDONYM_KEY` to the new key and `AUDIT_PSEUDONYM_KEY_PREVIOUS` to the old one (several old keys: separated by
   commas). Restart `audit` and `audit-worker`.
3. New events use the new key; `VerifyChain` accepts an event made with any listed key. A user then has one pseudonym per
   key, so the alert rules that group by user count them apart across the rotation.
4. An old key can be dropped from the list only when no event made with it is left that still has its `actor_id` (the
   events were purged or the users anonymized); otherwise Verify fails on them.

If the key leaked, rotate as above, then check who could write to `audit_events` (with the key, an attacker who writes to the
database can forge a chain that verifies). Run Verify first and keep the result with a backup, as the proof of the state
before the rotation.

## Alerts

Alert rules (admin app: Audit > Alert rules) fire when at least `threshold` events that match are seen within a window,
grouped by actor, ip, workspace or all together; the recipients get a courier notification, and a cooldown stops
repeats. Deployment alerts and the dashboard are in `mm-monitoring` (`rules/audit.yaml`, `dashboards/audit.json`).

## Limits

`AUDIT_RATE_PER_SECOND` / `AUDIT_RATE_BURST` rate-limit the ingest per caller (the answer is `RESOURCE_EXHAUSTED`; the client
retries and falls back to the stream). `AUDIT_MAX_BATCH` caps `RecordEvents`; an event more than `AUDIT_MAX_FUTURE` ahead is
rejected.

## Runbook

| Symptom | Alert | Do |
| --- | --- | --- |
| The chain check fails | `AuditChainBroken` | Run Verify for the first broken event id. An event was changed or removed in the database: treat as a security incident, compare with a backup, find who has write access. Do not delete the event to make the check pass. |
| Services drop events | `AuditClientDroppingEvents` | Check the audit pods, then the permission `audit:event:write` of the client of that service (role `audit_recorder`) and the rate limit. Critical events wait in the outbox of the service; the others sent while it was down and could not reach the stream are lost. |
| The stream grows | `AuditStreamBacklog` | The worker is slow or down. Scale `audit-worker` or look at its database errors. |
| Dead stream entries | `AuditStreamDeadLetters` | `XRANGE audit:events:dead - +` in Redis: the entry has the reason. Fix the producer or the schema, then `XADD` the entries back to `audit:events` if they are still wanted. |
| Exports do not start | `AuditExportsStuck` | The worker is down, or every slot is busy. Check `audit_exports_running`. |
| Old events are not purged | `AuditPurgeStalled` | Look at the worker log of the purge job and at `GetPurgeStatus`. A partition that cannot be dropped usually has a long-running transaction on it. |
| Disk grows | - | Lower the retention (global or by category or workspace) and purge now; categories with high volume (`finance`) are worth their own shorter retention. |

## Tests

`make test` runs the unit tests; with `AUDIT_TEST_POSTGRES_URL` and `AUDIT_TEST_REDIS_URL` set (a throwaway database and a
Redis db) the store, ingest, retention, export and stream tests run too.
