# ISP Link Monitoring — Bandwidth Collectors → Elasticsearch/Kibana

Two lightweight Python collectors that pull **Internet-link bandwidth/utilization**
from ISP customer portals that expose **no SNMP**, normalize the data, and ship it
into **Elasticsearch** for dashboards and threshold alerting in **Kibana**.

> **Sanitized showcase.** Public, de-identified copy of a production system. All
> customer IDs, circuit names, IPs, usernames and credentials are placeholders
> (`203.0.113.x`, `EXAMPLESVCID`, `000000`, env vars). Live deployment is private.

---

## The challenge
A NOC had to monitor a **primary** and a **standby** Internet link against alert
thresholds — but had **no SNMP access**, only web logins to two *completely
different* ISP portals:

| | Primary link | Standby link |
|---|---|---|
| Portal | vendor SPA (Keycloak **OAuth2 + PKCE**) | **Cacti** graphing portal |
| Data path | internal JSON API (`chartdata`) | `graph_xport.php` (HTML/CSV export) |
| Auth | refresh-token / OAuth flow | form login + CSRF session cookie |

The solution reverse-engineers each portal's own data calls and unifies both into
one Elastic pipeline.

## Architecture
```
   Primary ISP portal  (OAuth2/PKCE, JSON API)
        │  tata_collector.py  ── every 5 min ─┐
        ▼                                      │
   refresh-token auth → chartdata → parse      │
                                               ├─► Elasticsearch ─► Kibana
   Standby ISP portal  (Cacti, graph export)   │    (indexes)       (dashboards
        │  slt_cacti_collector.py ─ every 5 min┘                     + alerts)
        ▼
   session login → graph_xport → parse (HTML/CSV, local→UTC)
```
Both write **one document per interface per 5-minute sample** with a deterministic
`_id`, so re-polling is idempotent (no duplicates). Each runs as a `systemd` service.

## What's inside
| Folder | What it does |
|---|---|
| [`tata-bandwidth-collector/`](tata-bandwidth-collector/) | Primary link — OAuth2/PKCE portal API → Elasticsearch |
| [`slt-cacti-collector/`](slt-cacti-collector/) | Standby link — Cacti `graph_xport` → Elasticsearch |

Each folder has its own README, `example.env`, `requirements.txt`, and service unit.

## Technical highlights
- **API reverse-engineering** from browser DevTools (auth flows, payloads, response shapes).
- **OAuth2 + PKCE** token lifecycle with headless refresh; **Cacti** CSRF/session login.
- **Format-tolerant parsing** (JSON; HTML-table *or* CSV) with timezone (local→UTC) and gap handling.
- **Idempotent bulk indexing** into Elasticsearch via deterministic document IDs.
- **Operational**: `systemd` services, health-check commands, symptom→cause→fix runbooks.
- **Real-world adaptation**: handled a vendor adding **reCAPTCHA/OTP** by switching to a
  manual token model and recommending SNMP-from-own-edge as the long-term fix.

## Stack
Python (`requests`, Playwright) · Elasticsearch · Kibana · Cacti · systemd · OAuth2/Keycloak.
