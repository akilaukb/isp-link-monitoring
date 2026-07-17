#!/usr/bin/env python3
"""
SLT Cacti Bandwidth Collector  ->  Elasticsearch (Kibana)
=========================================================

Pulls the SLT redundancy-link traffic from SLT's Cacti portal
(https://bilsight.slt.lk/cacti/) and ships it to Elasticsearch, the same way
tata_collector.py does for TATA.

How it gets the data (verified from DevTools capture)
-----------------------------------------------------
- Login: POST /cacti/index.php  (form login; needs the __csrf_magic token that is
  embedded in the login page, plus a BilSight session cookie). Cacti 1.1.38.
- Data:  GET  /cacti/graph_xport.php?local_graph_id=NN&rra_id=0&format=table
              &graph_start=<epoch>&graph_end=<epoch>
         -> returns CSV: metadata lines, then a "Date,Inbound,Outbound" table at
            5-minute (Step 300) resolution. Values are BITS PER SECOND.
         Timestamps in the CSV are LOCAL (Asia/Colombo, +05:30); we convert to UTC.

No browser needed (unlike TATA) — plain requests session login.

Requires: pip install requests
"""

import argparse
import csv
import datetime as dt
import io
import json
import os
import re
import sys
import time

import requests

# ---------------------------------------------------------------------------
# CONFIG  — edit these
# ---------------------------------------------------------------------------
CACTI_BASE = "https://bilsight.slt.lk/cacti"
CACTI_USER = os.environ.get("CACTI_USER")          # e.g. EXAMPLEUSER
CACTI_PASS = os.environ.get("CACTI_PASS")

# The Cacti graphs to collect. local_graph_id comes from the graph URL /
# Utility View ("Graph ID"). Add more dicts here if SLT gives you more links.
GRAPHS = [
    {
        "label": "SLT-Redundancy-ge-2/1/3.506",
        "local_graph_id": 1234,
        "rra_id": 0,                 # 0 = the finest/most-recent RRA (5-min steps)
        "cir_mbps": 20,              # requirement says 20 Mbps; graph is labelled 350M — confirm with lead
        "wan_ip": "198.51.100.21",
    },
]

# Elasticsearch — same TLS stack as the TATA collector.
ES_URL   = os.environ.get("ES_URL", "https://localhost:9200")
ES_INDEX = "slt-bandwidth"
ES_USER  = os.environ.get("ES_USER", "elastic")
ES_PASS  = os.environ.get("ES_PASS")
ES_CA    = os.environ.get("ES_CA", "/etc/elasticsearch/certs/http_ca.crt")

LOOKBACK_MIN   = 60         # pull the last hour each poll (overlap is de-duped by _id)
POLL_EVERY_SEC = 300        # 5 min (matches Cacti's step)

COLOMBO = dt.timezone(dt.timedelta(hours=5, minutes=30))   # Cacti server local tz

_session = None   # cached authenticated requests.Session


# ---------------------------------------------------------------------------
# AUTH (Cacti form login + csrf-magic)
# ---------------------------------------------------------------------------
def _extract_csrf(html: str):
    m = (re.search(r'csrfMagicToken\s*=\s*"([^"]+)"', html)
         or re.search(r"name=['\"]__csrf_magic['\"]\s+value=\"([^\"]+)\"", html))
    return m.group(1) if m else None


def _has_login_form(text: str) -> bool:
    """True if the page still shows the Cacti login form (single OR double quotes)."""
    return bool(re.search(r"name=['\"]login_password['\"]", text))


def _login() -> requests.Session:
    if not (CACTI_USER and CACTI_PASS):
        sys.exit("[FATAL] CACTI_USER / CACTI_PASS env vars are required.")
    s = requests.Session()
    s.headers.update({"User-Agent": "Mozilla/5.0 (compatible; orel-cnoc-collector)"})

    # 1) GET the login page -> sets BilSight cookie + gives us the csrf token
    r = s.get(f"{CACTI_BASE}/index.php", timeout=30)
    token = _extract_csrf(r.text)
    if not token:
        sys.exit("[FATAL] could not find __csrf_magic on the Cacti login page.")

    # 2) POST credentials
    r2 = s.post(f"{CACTI_BASE}/index.php", data={
        "__csrf_magic": token,
        "action": "login",
        "login_username": CACTI_USER,
        "login_password": CACTI_PASS,
        "remember_me": "on",
    }, timeout=30)

    # 3) verify: a still-showing login form means bad credentials
    if _has_login_form(r2.text):
        sys.exit("[FATAL] Cacti login failed — check CACTI_USER / CACTI_PASS.")
    print("[auth] Cacti login OK")
    return s


def get_session() -> requests.Session:
    global _session
    if _session is None:
        _session = _login()
    return _session


def _looks_like_login(text: str) -> bool:
    return _has_login_form(text)


# ---------------------------------------------------------------------------
# FETCH + PARSE
# ---------------------------------------------------------------------------
def fetch_xport(graph: dict, start: int, end: int) -> str:
    s = get_session()
    params = {
        "local_graph_id": graph["local_graph_id"],
        "rra_id": graph.get("rra_id", 0),
        "format": "table",
        "graph_start": start,
        "graph_end": end,
    }
    r = s.get(f"{CACTI_BASE}/graph_xport.php", params=params, timeout=60)
    if _looks_like_login(r.text):        # session expired -> re-login once
        print("[auth] session expired, re-logging in")
        global _session
        _session = _login()
        r = get_session().get(f"{CACTI_BASE}/graph_xport.php", params=params, timeout=60)
    r.raise_for_status()
    return r.text


def _map_metric(name: str) -> str:
    n = name.strip().lower()
    if "in" in n and "out" not in n:
        return "bits_per_second_in"
    if "out" in n:
        return "bits_per_second_out"
    return "bps_" + re.sub(r"[^a-z0-9]+", "_", n).strip("_")


def _to_num(cell):
    cell = (cell or "").strip()
    if cell == "" or cell in ("-",) or cell.lower() in ("nan", "null", "u"):
        return None
    try:
        return float(cell)
    except ValueError:
        return None


def _rows_from_text(text: str):
    """
    Return a list of cell-lists from the graph_xport response.
    This Cacti (1.1.38) with format=table returns an HTML <table> (not real CSV),
    so parse the HTML rows; otherwise fall back to CSV parsing.
    """
    low = text.lower()
    if "csvexport" in low or ("<table" in low and "<td" in low):
        rows = []
        for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", text, re.S | re.I):
            cells = [re.sub(r"<[^>]+>", "", c).strip()
                     for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", tr, re.S | re.I)]
            if cells:
                rows.append(cells)
        return rows
    return list(csv.reader(io.StringIO(text)))


def _local_to_iso(ts_local: str):
    """CSV timestamps are Asia/Colombo local time -> return UTC ISO."""
    try:
        naive = dt.datetime.strptime(ts_local.strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return naive.replace(tzinfo=COLOMBO).astimezone(dt.timezone.utc).isoformat()


def parse_xport(graph: dict, text: str):
    """Parse graph_xport CSV -> one ES doc per 5-min row."""
    docs = []
    rows = _rows_from_text(text)
    hdr_idx, metrics = None, []
    for i, row in enumerate(rows):
        if row and row[0].strip().lower() == "date":
            hdr_idx = i
            metrics = [c for c in row[1:]]
            break
    if hdr_idx is None:
        return docs  # unexpected payload (not logged in, or empty)

    for row in rows[hdr_idx + 1:]:
        if not row or len(row) < 2:
            continue
        ts_iso = _local_to_iso(row[0])
        if ts_iso is None:
            continue
        vals = {}
        for name, cell in zip(metrics, row[1:]):
            v = _to_num(cell)
            if v is not None:
                vals[_map_metric(name)] = v
        if vals:
            docs.append(_doc(graph, ts_iso, vals))
    return docs


def _doc(graph: dict, ts_iso: str, metrics: dict) -> dict:
    doc = {
        "@timestamp": ts_iso,
        "provider": "SLT",
        "role": "standby",
        "interface_label": graph["label"],
        "local_graph_id": graph["local_graph_id"],
        "wan_ip": graph.get("wan_ip"),
        "cir_mbps": graph.get("cir_mbps"),
        **metrics,
    }
    bps_in = metrics.get("bits_per_second_in")
    bps_out = metrics.get("bits_per_second_out")
    if isinstance(bps_in, (int, float)) and isinstance(bps_out, (int, float)):
        doc["bits_per_second"] = bps_in + bps_out
    if graph.get("cir_mbps"):
        cir_bps = graph["cir_mbps"] * 1_000_000
        if isinstance(bps_in, (int, float)):
            doc["util_in_pct_of_cir"] = round(bps_in / cir_bps * 100, 4)
        if isinstance(bps_out, (int, float)):
            doc["util_out_pct_of_cir"] = round(bps_out / cir_bps * 100, 4)
    return doc


def _doc_id(doc) -> str:
    return f"{doc['interface_label']}|{doc['@timestamp']}"


# ---------------------------------------------------------------------------
# ELASTICSEARCH
# ---------------------------------------------------------------------------
def ship_to_es(docs):
    if not docs:
        return
    lines = []
    for d in docs:
        lines.append(json.dumps({"index": {"_index": ES_INDEX, "_id": _doc_id(d)}}))
        lines.append(json.dumps(d))
    body = "\n".join(lines) + "\n"
    auth = (ES_USER, ES_PASS) if ES_USER and ES_PASS else None
    verify = ES_CA if (ES_URL.startswith("https") and ES_CA) else (not ES_URL.startswith("https"))
    r = requests.post(f"{ES_URL}/_bulk", data=body, auth=auth, verify=verify,
                      headers={"Content-Type": "application/x-ndjson"}, timeout=60)
    if r.status_code >= 300 or r.json().get("errors"):
        print(f"[ES] warning: {r.status_code} {r.text[:300]}")
    else:
        print(f"[ES] indexed {len(docs)} docs into {ES_INDEX}")


# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------
def run_once(dump=False):
    now = int(time.time())
    start = now - LOOKBACK_MIN * 60
    all_docs = []
    for g in GRAPHS:
        try:
            text = fetch_xport(g, start, now)
        except Exception as e:
            print(f"[{g['label']}] fetch failed: {e}")
            continue
        if dump:
            print(f"\n===== RAW graph_xport CSV for {g['label']} =====")
            print(text[:4000])
            continue
        docs = parse_xport(g, text)
        all_docs.extend(docs)
        print(f"[{g['label']}] parsed {len(docs)} docs")
    if not dump:
        ship_to_es(all_docs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", action="store_true", help="print raw CSV and exit")
    ap.add_argument("--loop", action="store_true", help="poll forever every POLL_EVERY_SEC")
    args = ap.parse_args()

    if args.loop:
        while True:
            try:
                run_once()
            except Exception as e:
                print(f"[loop] error: {e}")
            time.sleep(POLL_EVERY_SEC)
    else:
        run_once(dump=args.dump)


if __name__ == "__main__":
    main()
