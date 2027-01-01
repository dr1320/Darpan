# HTTP API and storage

All endpoints except `/darpan/healthz` and the abuse-list feed need a session (cookie from `/login`); state-changing requests need the CSRF token. Responses are JSON.
Scope parameters (most GET endpoints): `site`, `range` (15m…30d) or `from`/`to`, `cc`, `host`, `asn`, `port`, `rip`.

| Method | Path | Purpose |
|---|---|---|
| GET | /darpan/healthz | liveness (no auth) |
| GET | /darpan/feed/abuse/{token} | abuse list as plain text for firewall aliases; no session, the secret token is the credential (404 when wrong or revoked) — [abuse-list.md](abuse-list.md) |
| GET | /darpan/feed/abuse/{token}/high | high-threat feed (same token): attackers from inbound IDS / failed-login findings at or above the configured severity, read as they are raised — [abuse-list.md](abuse-list.md) |
| GET | /darpan/abuse/ca.crt | viewer: public certificate of the monitor's own certificate authority (when `feed_ca_file` is present), for the firewall's trust store |
| GET | /darpan/abuse/export.csv, /abuse/export.txt | abuse list export (viewer; limited to the user's firewalls) |
| GET | /auth/verify | session check used by Caddy forward_auth for the Akvorado console |
| GET | /darpan/api/overview, /api/live | overview tiles, live bandwidth/freshness |
| GET | /darpan/api/servers, /api/server | per-server bandwidth (incl. NAT attribution) |
| GET | /darpan/api/connections | conversations; `dir=in|out|unknown`, `proto`, `port`, `rip` |
| GET | /darpan/api/countries, /api/country, /api/country/{cc}/blocks | traffic and logged blocks by country, policy per site |
| GET | /darpan/api/firewall, /api/ids, /api/sources | firewall events, IDS alerts, telemetry source state |
| GET | /darpan/api/onboarding?site= | onboarding test for one firewall: source states, quality rows, NAT tiers (15 min), current guided validation (404 for a firewall the user may not see) |
| GET | /darpan/api/alert/{id}/traffic | traffic behind a finding |
| GET | /darpan/api/search, /api/name | search (partial IPs/CIDRs), name lookup |
| POST | /darpan/api/geocode | site location lookup |
| GET/POST | /darpan/api/wallboards/{id} | wallboard layout |
| GET | /darpan/api/wallboards/{id}/export | wallboard as a JSON file (import it on the Wallboards page) |
| GET | /darpan/api/changes/top | "Important changes today" for the Overview (computed in the background, cached) |
| GET | /darpan/api/attention | open incidents, unassigned incidents, ungrouped high-severity findings, health and WAN quality problems |
| GET | /darpan/api/hunt/{id} | progress and matches of a threat hunt run |
| GET | /darpan/api/detections/test/replay/{id} | progress of a rule-change replay (admin) |
| GET | /darpan/api/ai/preview | build the exact pseudonymized payload (analyst) |
| POST | /darpan/api/ai/send | send a previewed payload (analyst, daily cap) |

## ClickHouse
- `default.flows*` — owned by Akvorado (raw + aggregated resolutions).
- `darpan.*` — owned by darpan, created by `python -m darpan.schema` (see `app/darpan/schema.py` for columns and TTLs):
  fw_events (+ fw_hourly rollup), ids_events, sys_events, dns_events, zeek_conn/tls/http/notice/stats, auth_events.

## SQLite (`/data/darpan.db`)
alerts, exceptions (suppressions), maintenance, blocks, response_log, investigations (saved AI analyses), channels and
deliveries (notifications), counters, wallboards, users, sessions, mfa_pending, login_failures, audit, settings (JSON per
key; secrets are never stored here — key files only), state.
Investigation (schema versions 7–13, added by backward-compatible migrations; `PRAGMA user_version` is the schema
version): identities, identity_events, identity_evidence, identity_suggestions; incidents, incident_alerts,
incident_events; indicator_lists, indicators, hunt_runs, hunt_matches; seg_groups, seg_policies; apps, app_members,
app_deps; probes, probe_results; saved_searches.

Most investigation pages are HTML forms rather than JSON endpoints (`/darpan/incidents`, `/darpan/changes`,
`/darpan/hunt`, `/darpan/segments`, `/darpan/apps`, `/darpan/quality`, `/darpan/search/flows`,
`/darpan/detections/test`); their POST actions need the CSRF token and the role named in
[investigation.md](investigation.md). For example, `POST /darpan/incidents/{id}/dismiss` and `/reopen` (analyst).
