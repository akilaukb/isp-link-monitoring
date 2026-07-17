# Cacti Bandwidth Collector — RRD/Graph Export → Elasticsearch

Collects interface bandwidth from a **Cacti** monitoring portal (an ISP's
customer-facing Cacti instance) and ships it into **Elasticsearch** for
visualization and alerting in **Kibana** — again, with **no SNMP access**, only a
web login.

> **Sanitized showcase.** Public, de-identified copy of a production tool. Usernames,
> graph IDs, IPs, and credentials are placeholders. The live deployment is private.

---

## The problem
Monitor a **standby/redundancy** Internet link's utilization. The only access is a
login to the ISP's **Cacti** web portal (Cacti polls the router by SNMP on *their*
side; the customer sees only graphs).

## The approach
1. **Reverse-engineered Cacti's data export** from DevTools — the
   `graph_xport.php` endpoint returns a graph's underlying values (in/out bits/sec)
   at 5-minute resolution.
2. **Session-cookie login** — Cacti uses a simple form login with a CSRF token
   (`__csrf_magic`) scraped from the login page; a `requests.Session()` handles it
   (no browser needed).
3. **Format-tolerant parsing** — this Cacti version returns the export as an **HTML
   table** (not CSV); the parser reads both, converts local timestamps → UTC, and
   handles incomplete samples.
4. **Idempotent bulk indexing** into Elasticsearch (deterministic `_id`), packaged
   as a `systemd` service with health checks and a runbook.

## Architecture
```
 systemd service (poll every 5 min)
        │
        ▼
 _login()  ── scrape __csrf_magic, POST form ──►  Cacti portal (session cookie)
        │ authenticated session
        ▼
 fetch_xport() per graph  ── GET graph_xport.php ──►  Cacti (HTML/CSV export)
        │ table of Date, Inbound, Outbound (bits/sec, local tz)
        ▼
 parse_xport()  → 1 doc per 5-min row (local→UTC), + util_%_of_CIR
        │ bulk NDJSON
        ▼
 ship_to_es()  ── POST /_bulk (TLS + auth) ──►  Elasticsearch index
                                                     │
                                                     ▼
                                          Kibana (dashboards + alert rules)
```

## Technical highlights
- **Cacti auth** via CSRF-token scraping + session cookie (no browser).
- **`graph_xport.php`** data extraction — exact RRD-backed values, not screen-scraping.
- **Format-tolerant parser** (HTML table *or* CSV) with NaN/incomplete-row handling.
- **Timezone conversion** (portal-local → UTC) and idempotent indexing.
- Recognizes a standby link's signature (near-0 baseline) so a **jump from ~0**
  becomes a failover signal.

## Files
| File | Purpose |
|---|---|
| `slt_cacti_collector.py` | the collector (login, fetch, parse, ship) |
| `slt-collector.service` | systemd unit (24×7 polling) |
| `example.env` | environment template (copy → real values, never commit) |
| `requirements.txt` | Python deps |

## Run (with real values)
```bash
pip install -r requirements.txt
cp example.env /etc/slt-collector.env    # fill in real values
python3 slt_cacti_collector.py --dump    # inspect raw export
python3 slt_cacti_collector.py           # one poll → Elasticsearch
```

## Stack
Python (`requests`) · Cacti · Elasticsearch · Kibana · systemd.
