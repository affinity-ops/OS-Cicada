# Saga Executor

The Saga Executor is a Python worker that handles compensating transactions (rollbacks) for the Cicada platform. When an agent action needs to be reversed — due to policy violation, failed verification, or operator denial — the Saga Executor processes the rollback job from the Redis queue.

## Architecture

```
Sentry Gateway ──▶ Redis Queue ──▶ Saga Executor
      │                                  │
      ▼                                  ▼
  Action Ledger ◀────────── Rollback recorded
```

## Run

```bash
cd Saga_Executor
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python saga_worker.py
```

Or via the fleet startup script:

```bash
./start_fleet.sh
```

## Logs

When run via `start_fleet.sh`, logs are written to `logs/saga.log`.

## Fail-closed behaviour

* `saga_worker.py` refuses to sign or dispatch webhooks when `CICADA_WEBHOOK_SECRET` is empty (the job is routed to the DLQ) and passes an explicit `(connect, read)` timeout (`CICADA_SAGA_HTTP_CONNECT_TIMEOUT` / `CICADA_SAGA_HTTP_READ_TIMEOUT`) on every outbound request.
* `archival_worker.py` only `DROP`s an audit-ledger partition after the Parquet archive is **confirmed durable in S3** (upload + `HEAD` size match). If `AWS_BUCKET` is unset or archival fails, the partition is kept.
