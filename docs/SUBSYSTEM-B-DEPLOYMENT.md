# Subsystem B development release candidate

Branch task-b2/system-consolidation. Do not merge before runtime evidence. Source: partner baseline plus Lab 1–7 reference (logshipper, detection functions, Grafana deployment). No lab secrets imported. Device schema is provisional until hardware team confirms it.

## First launch (Windows Docker Desktop, Linux containers)
From repo root:
1. cd subsystem-b
2. python -m venv .venv
3. .\.venv\Scripts\python.exe -m pip install -r scripts/requirements.txt
4. .\.venv\Scripts\python.exe scripts/bootstrap.py init
5. .\.venv\Scripts\python.exe scripts/start.py
6. docker compose ps
7. .\.venv\Scripts\python.exe scripts/deploy_grafana.py deploy
8. .\.venv\Scripts\python.exe scripts/deploy_plant_dashboard.py
9. docker compose --profile simulator up -d --build simulator
10. Wait for actual telemetry logs, then from subsystem-b run:
    .\.venv\Scripts\python.exe ..\tests\run_validation.py --runtime
11. In the isolated simulator environment only:
    .\.venv\Scripts\python.exe ..\tests\run_validation.py --runtime --negative

Use generated Node-RED login in local/node-red-login.txt; Grafana user secadmin and password in local .env. Never paste or screenshot secrets. Host ports default to MQTT 18883, Node-RED 11880, InfluxDB 18086, Grafana 13001 to avoid previous lab ports. Edit .env before starting if needed. Internal service ports unchanged. Plant UI: http://localhost:11880/dashboard/plant; Grafana: http://localhost:13001. Bind localhost until physical integration. No volume deletion commands. Do not run bootstrap twice on existing state. If any step fails stop and inspect that service. Do not rerun first-time bootstrap to fix a runtime error. Windows file ACLs and Linux container UID read permissions must be checked; Linux bind-mount owners may require explicit ACL/group setup. The local CA key must never be shared with containers.

## Gate evidence (all pending until tested)
V1 health: compose status, health checks, sanitized startup logs.
V2 connectivity: mTLS client, internal DNS, certificate identity, scoped tokens.
V3 function: compare same recent timestamp and values across simulator, Mobius and Influx; manually compare plant UI. Verify UI history and dashboard datasource queries.
V4: valid/invalid cert, ACL denial, origin mismatch, forbidden gateway operation, oneM2M ACP denial, external database isolation, anonymous UI denial, token read/write scope. Provision script checks direct ACP denial; other checks may require manual probes.
V5: real broker and gateway events in secevents, alerts in alerts, rate in rates. Use approved tests only. Statistical baseline needs five 30-second windows; then inject a controlled changed rate; measure from onset to alert persistence and report actual TTD (target <60 seconds). Invalid payload runner measures time to observed alert (includes polling). Verify normal traffic does not produce false alarms. Record separate gateway-layer alert and real statistical results.
V6: controlled certificate revocation only, see below.
V7: restart stack without deleting volumes, re-run validation; deploy on second laptop with separate secrets and fresh volumes. On POSIX fix service-specific filesystem permissions, never make keys world-readable. Record actual outcomes.
No gates are claimed PASS until executed.

## Revocation rehearsal (simulator only, explicit approval)
Record current test certificate serial and positive MQTT connection result without revealing keys. Stop simulator. Run bootstrap.py revoke plant01. Restart mosquitto and gateway (disconnects active sessions); verify old leaf cannot connect while valid Node-RED and logshipper recover. Use a local MQTT client with old leaf and CA; capture failure and timestamps. Run bootstrap.py reissue plant01, restart broker/gateway and simulator; verify new leaf connects and telemetry resumes. Record alert, action, old/new serials (public), recovery and residual risks. Refresh CRLs before expiry; CRL validity is 30 days. Never use real hardware keys during rehearsal.

## Physical integration
Stop simulator before connecting ESP32. Agree payload schema, moisture unit, pump boolean, timestamp and 10 s interval with team. Use unique device cert and key via secure handoff (never git). Broker SAN must include intended LAN IP/DNS; generate for target host during clean provisioning (bootstrap.py init --broker-host <IP-or-DNS>). Configure PMS_MQTT_BIND to host LAN IP and host port 8883 if available; restrict firewall. ESP32 verifies CA and broker hostname, and uses plant01 identity. Maintain local pump safety independent of network.

## Known limitations
No live Docker test performed by authoring agent. Image pulls/builds, FlowFuse loading, MySQL boot, ACP registration, certificate file permissions, dashboard authentication (including socket/API endpoints), actual TTD, revocation and second host need testing. M1–M12 full brief not available; rubric coverage is provisional. ACP change monitoring from Lab 7 is not fully migrated: no unauthenticated notification endpoint imported. Platform admin changes must be monitored through an authenticated audit path in a later iteration. Gateway logs capture denied requests, not every internal admin action. Influx transport is HTTP on segmented internal network; host monitoring UI is loopback HTTP. Grafana version retained from tested lab baseline; dependency and image CVE scanning still required. Bootstrap uses temporary permissive default CSE policy during isolated provisioning; lock-platform and restart before starting application. No claims of compliance or test success until evidence. Do not merge until test and secret review. The reference repo's exposed credentials require separate rotation/history remediation. This branch does not change that repo.

## Recovery from initial G5 origin-length failure
The bootstrap superuser origin is 46 characters, but the original SQL schema used VARCHAR(45) for creator and audit origin fields. The migration extends the twelve applicable columns to VARCHAR(200), aligned with AE-ID capacity, without changing collation or nullability. The startup runner applies it to existing volumes before provisioning; fresh schema files are also updated. Pull the updated development branch and rerun scripts/start.py; do not regenerate .env, certificates, or delete volumes. A previously missed ACP audit record cannot be reconstructed as original evidence. Capture the initial failure and new real test results separately. Migration is idempotent at the expected schema widths. If a partial container remains or provisioning still fails, stop and inspect logs before any further changes. Runtime confirmation is required.

## G5 ACP readback compatibility
Mobius returns short resource identifiers in API ri fields, while validate_acpi stores structured paths. Provisioning now accepts only the exact expected policy in either representation, verifies one persisted attachment and the intended creator, checks the full expected privileges, and performs authorized/unauthorized reads. Existing resources are preserved; unexpected policies fail closed. A successful read test is not a substitute for later create/update/delete and gateway tests. Pull the branch and resume start.py without resetting volumes or credentials.

## G5 Node-RED startup flow selection
The default image entrypoint selected /data/flows.json despite settings.js. Compose now explicitly sets FLOWS=/opt/pms/flows.json to select the committed read-only application. Recreate only nodered after pulling: docker compose up -d --no-deps --force-recreate nodered. Verify logs show /opt/pms/flows.json, flows started and MQTT connection. If unknown nodes or TLS errors appear, diagnose before proceeding. This release uses repository-managed flows; changes should be made in Git rather than deploying edits onto the read-only mount.

## G5 Node-RED config node and tail fixes
Use unique opaque IDs rather than IDs identical to node types, avoiding config dependency self-references. All wiring, link, catch scope and config references are remapped. The gateway tail node uses the original Lab 7 string delimiter `[\\r]{0,1}\\n` instead of a boolean. Pull then recreate only nodered. Confirm no circular dependency, group or tail errors; verify MQTT and real log events before proceeding.

## G9 validation diagnostics
The validation runner reads Python sources as bytes (preserves encoding declarations/BOM), separates latest CIN retrieval from cross-store correlation, handles object or JSON string content, and queries Influx field types separately. Writer denial requires exact active bucket-write authorization and a nonempty admin positive control; unexpected responses or readable protected rows fail. Missing-cert check uses TLS 1.2 handshake with a valid-cert positive control; no timeout is accepted as denial. Output now includes sanitized failure details. Retest locally; earlier results remain evidence and are not rewritten.
