# ISP Bandwidth Collector — Vendor Portal API → Elasticsearch

Collects per-interface bandwidth/utilization metrics from an ISP **customer portal
that exposes no SNMP**, by calling the portal's own internal JSON API (the same
calls the browser makes), and ships them into **Elasticsearch** for visualization
and alerting in **Kibana**.

> **Sanitized showcase.** This is a public, de-identified copy of a production tool.
> All customer IDs, circuit names, IP addresses, and credentials have been replaced
> with placeholders (`203.0.113.x`, `EXAMPLESVCID`, `000000`, env vars). The live
> deployment runs in a private repo.

---

## The problem
A NOC needed to monitor a primary Internet link's bandwidth utilization against
alert thresholds, but had **no SNMP access** to the circuit — only a login to the
ISP's web portal. The portal is a single-page app behind **Keycloak OAuth2 login**.

## The approach
1. **Reverse-engineered the portal's internal API** from browser DevTools — found
   the `chartdata` endpoint that returns per-interface metrics (bits/sec,
   utilization, availability, discards) at 5-minute resolution.
2. **Handled the OAuth2 / PKCE auth** — the portal uses `authorization_code`+PKCE,
   so the tool runs on a `refresh_token` and renews access tokens headlessly via the
   `refresh_token` grant (no browser needed for steady-state polling).
3. **Normalized + shipped to Elasticsearch** — one document per interface per
   5-minute sample, using a **deterministic `_id`** so re-polling is idempotent
   (no duplicates).
4. **Packaged as a `systemd` service** with health checks and a troubleshooting
   runbook.

## Architecture
```
 systemd service (poll every 5 min)
        │
        ▼
 get_access_token()  ── refresh_token grant ──►  Keycloak IdP  (OAuth2 / PKCE)
        │ Bearer token
        ▼
 fetch_chartdata() per interface  ── POST /api/chartdata ──►  ISP customer portal
        │ raw JSON
        ▼
 parse_chartdata()  → 1 doc per (interface, 5-min sample), + util_%_of_CIR
        │ bulk NDJSON
        ▼
 ship_to_es()  ── POST /_bulk (TLS + auth) ──►  Elasticsearch index
                                                     │
                                                     ▼
                                          Kibana  (dashboards + alert rules)
```

## Technical highlights
- **API reverse-engineering** from DevTools (auth flow, payloads, response shape).
- **OAuth2 + PKCE** token lifecycle with self-refresh.
- **Idempotent bulk indexing** via deterministic document IDs.
- **Timezone-correct** epoch handling (UTC storage, local display).
- **Resilient service** — health-check commands + symptom→cause→fix runbook.
- Real-world adaptability: when the vendor later added **reCAPTCHA + OTP** to the
  portal login, the tool was switched to a manual token-bootstrap model and the
  recommended long-term fix documented (poll the circuit via **SNMP on the
  customer's own edge router**, removing the portal dependency entirely).

## Files
| File | Purpose |
|---|---|
| `tata_collector.py` | the collector (auth, fetch, parse, ship) |
| `tata-collector.service` | systemd unit (24×7 polling) |
| `example.env` | environment template (copy → real values, never commit) |
| `requirements.txt` | Python deps |

## Run (with real values)
```bash
pip install -r requirements.txt
cp example.env /etc/tata-collector.env   # fill in real values
python3 tata_collector.py --dump         # inspect raw API response
python3 tata_collector.py                # one poll → Elasticsearch
```

## Stack
Python (`requests`) · Elasticsearch · Kibana · systemd · OAuth2/Keycloak.
