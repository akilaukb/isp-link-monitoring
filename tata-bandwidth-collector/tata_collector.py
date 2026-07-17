#!/usr/bin/env python3
"""
TATA UFA/PMS Bandwidth Collector  ->  Elasticsearch (Kibana)
============================================================

What it does
------------
1. Uses a Keycloak refresh_token (bootstrapped once from a browser login) to get
   a short-lived access_token, and auto-refreshes it when it expires.
2. Polls the TATA customer portal internal API (/ufa-pms/api/chartdata) for the
   "At a Glance" report -> gives 9 metrics per interface in one call
   (bps in/out, utilization in/out/combined, availability, discards in/out).
3. Normalises every data point into one JSON document per (interface, timestamp,
   metric-set) and bulk-ships them to Elasticsearch so you can chart + alert in
   Kibana against your lead's thresholds.

IMPORTANT — before this runs for real
--------------------------------------
The exact shape of the chartdata JSON *response* is not yet known. Run:

    python tata_collector.py --dump

...once, paste me the printed JSON, and I'll lock the parser to the real shape.
Until then `parse_chartdata()` is defensive and will fall back to storing the
raw response so nothing is lost.

Auth bootstrap (one time)
-------------------------
Option A (manual, fastest to get going):
  1. Log in to https://customer.tatacommunications.com/ufa/#/dashboard in Chrome.
  2. DevTools > Network > click the `token` request (openid-connect/token).
  3. In its JSON *response*, copy "refresh_token".
  4. Put it in tokens.json:  {"refresh_token": "<paste>"}
Option B (automated): use browser_login() below (needs `pip install playwright`
  and `playwright install chromium`) + real portal username/password.

Requires: pip install requests
"""

import argparse
import datetime as dt
import json
import os
import sys
import time
from pathlib import Path

import requests

# ---------------------------------------------------------------------------
# CONFIG  — edit these
# ---------------------------------------------------------------------------
BASE      = "https://customer.tatacommunications.com"
IDP_TOKEN = "https://idp.tatacommunications.com/auth/realms/master/protocol/openid-connect/token"
CLIENT_ID = "optimus"
CUID      = ["000000"]                 # your customer id (constant)
TECHNOLOGY = "LAN/WAN"

# The interfaces you care about (aliasName from the Inventory > Interfaces tab).
# label = friendly name that lands in Elasticsearch so Kibana rules are readable.
INTERFACES = [
    {
        "label": "TATA-130Mb-Gi2/1/0.1560",
        "aliasName": "ExampleOrg-Colombo-130Mb-EXAMPLESVCID-ILL-SIN-PE-Gi2/1/0.1560",
        "wan_ip": "203.0.113.13",
        "cir_mbps": 130,
    },
    {
        "label": "TATA-50Mb-Gi2/1/1.110",
        "aliasName": "ExampleOrg-Colombo-50Mb-EXAMPLESVCID-ILL-SIN-PE-Gi2/1/1.110",
        "wan_ip": "203.0.113.12",
        "cir_mbps": 50,
    },
    {
        "label": "TATA-50Mb-Gi2/1/1.111",
        "aliasName": "ExampleOrg-Colombo-50Mb-EXAMPLESVCID-ILL-SIN-PE-Gi2/1/1.111",
        "wan_ip": "203.0.113.12",
        "cir_mbps": 50,
    },
    {
        "label": "TATA-50Mb-Gi0/0/3.723",
        "aliasName": "ExampleOrg-Colombo-50Mb-EXAMPLESVCID-ILL-SIN-PE-Gi0/0/3.723",
        "wan_ip": "203.0.113.14",
        "cir_mbps": 50,
    },
]

METRICS_AT_A_GLANCE = [
    "Bits Per Second Out", "Bits Per Second In", "Bits Per Second",
    "Utilization Out", "Utilization In", "Utilization",
    "Availability", "Discards Out", "Discards In",
]

# Elasticsearch  — matches the TLS-secured stack your 01-install-stack.sh built.
# ES listens on HTTPS with the 'elastic' user + a self-signed CA.
ES_URL   = os.environ.get("ES_URL", "https://localhost:9200")
ES_INDEX = "tata-bandwidth"
ES_USER  = os.environ.get("ES_USER", "elastic")
ES_PASS  = os.environ.get("ES_PASS")                       # export ES_PASS=... (from /root/orel-siem-credentials.txt)
ES_CA    = os.environ.get("ES_CA", "/etc/elasticsearch/certs/http_ca.crt")  # CA cert; set "" to skip TLS verify

# How far back to pull each poll (minutes). 15 gives overlap so we never miss a
# 5-min sample; duplicates are de-duped by the deterministic _id.
LOOKBACK_MIN = 15
POLL_EVERY_SEC = 300                    # 5 min (matches TATA's polling)

TOKENS_FILE = Path(__file__).with_name("tokens.json")
IST = dt.timezone(dt.timedelta(hours=5, minutes=30))

# --- Automated browser login (Playwright) ---------------------------------
# Only used to LOG IN and capture a fresh refresh_token when the session hits
# its hard cap. Data collection itself never uses the browser.
PORTAL_URL = "https://customer.tatacommunications.com/ufa/#/dashboard"
TATA_USER  = os.environ.get("TATA_USER")           # portal username (email)
TATA_PASS  = os.environ.get("TATA_PASS")           # portal password
# Headless by default; set TATA_HEADLESS=0 to WATCH it the first time (debugging).
HEADLESS   = os.environ.get("TATA_HEADLESS", "1") != "0"
# Text on the "use password" button (adjust if the portal wording differs).
PASSWORD_OPTION_TEXTS = ["Sign in with password", "Sign in with Password",
                         "Login with password", "Use password", "Password"]

# ---------------------------------------------------------------------------
# TOKEN MANAGEMENT
# ---------------------------------------------------------------------------
_token_cache = {"access_token": None, "exp": 0}


def _load_tokens() -> dict:
    if not TOKENS_FILE.exists():
        return {}
    try:
        return json.loads(TOKENS_FILE.read_text())
    except Exception:
        return {}


def _save_tokens(data: dict) -> None:
    TOKENS_FILE.write_text(json.dumps(data, indent=2))


def _try_refresh(refresh: str):
    """Attempt the refresh_token grant. Return token body on success, None on failure."""
    if not refresh:
        return None
    resp = requests.post(IDP_TOKEN, data={
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "refresh_token": refresh,
    }, headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=30)
    if resp.status_code != 200:
        print(f"[auth] refresh failed ({resp.status_code}): {resp.text[:150]}")
        return None
    return resp.json()


def get_access_token() -> str:
    """
    Return a valid access_token. Strategy:
      1. cached token still good?           -> use it
      2. refresh_token grant works?         -> use it (cheap, no browser)
      3. Playwright browser login (if creds)-> self-heal, capture new refresh_token
    """
    now = time.time()
    if _token_cache["access_token"] and now < _token_cache["exp"] - 30:
        return _token_cache["access_token"]

    tokens = _load_tokens()
    body = _try_refresh(tokens.get("refresh_token"))

    if body is None:
        # Session expired (or no token yet). Self-heal with an automated login.
        if TATA_USER and TATA_PASS:
            print("[auth] refresh unavailable — logging in via browser (Playwright)...")
            new_refresh = browser_login()
            body = _try_refresh(new_refresh)
        if body is None:
            sys.exit("[FATAL] Could not obtain a token. Either set TATA_USER/TATA_PASS "
                     "for automated login, or put a fresh refresh_token in tokens.json.")

    _token_cache["access_token"] = body["access_token"]
    _token_cache["exp"] = now + int(body.get("expires_in", 600))
    if body.get("refresh_token"):     # Keycloak rotates the refresh token — persist it
        tokens["refresh_token"] = body["refresh_token"]
        _save_tokens(tokens)
    return _token_cache["access_token"]


def _fill_first(page, selectors, value) -> bool:
    for sel in selectors:
        try:
            loc = page.locator(sel)
            if loc.count() > 0:
                loc.first.fill(value, timeout=8000)
                return True
        except Exception:
            continue
    return False


def _fill_login(page, placeholder, value, css_fallbacks) -> bool:
    """Fill a field by its placeholder text first, then fall back to CSS selectors."""
    try:
        loc = page.get_by_placeholder(placeholder)
        if loc.count() > 0:
            loc.first.fill(value, timeout=8000)
            return True
    except Exception:
        pass
    return _fill_first(page, css_fallbacks, value)


def browser_login() -> str:
    """
    Drive a real (headless) browser through the portal's password login, let the
    SPA complete the PKCE flow, and capture the refresh_token from the token
    response. Returns the new refresh_token (also written to tokens.json).
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        sys.exit("[FATAL] Playwright not installed. Run:\n"
                 "  pip3 install playwright && python3 -m playwright install chromium")
    if not (TATA_USER and TATA_PASS):
        sys.exit("[FATAL] TATA_USER / TATA_PASS env vars are required for automated login.")

    captured = {}

    def on_response(resp):
        try:
            if "openid-connect/token" in resp.url and resp.request.method == "POST":
                data = resp.json()
                if data.get("refresh_token"):
                    captured.update(data)
        except Exception:
            pass

    with sync_playwright() as p:
        # --no-sandbox: Chromium won't run as root (systemd) without it.
        # --disable-dev-shm-usage: avoids crashes when /dev/shm is small.
        browser = p.chromium.launch(
            headless=HEADLESS,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        page = browser.new_context().new_page()
        page.on("response", on_response)

        page.goto(PORTAL_URL, wait_until="domcontentloaded", timeout=60000)

        # 1) The portal opens in OTP mode. Switch to the "Use password" tab.
        try:
            page.get_by_role("button", name="Use password").click(timeout=30000)
        except Exception:
            try:
                page.get_by_text("Use password", exact=False).first.click(timeout=10000)
            except Exception:
                print("[auth] could not find the 'Use password' tab")
        page.wait_for_timeout(800)   # let the password field render

        # 2) Fill Email + Password. Placeholder text is the reliable handle here.
        _fill_login(page, "Email", TATA_USER,
                    ["input[type='email']", "input[name='username']",
                     "input[name='email']", "input#email", "input#username"])
        _fill_login(page, "Password", TATA_PASS,
                    ["input[type='password']", "input[name='password']", "input#password"])

        # 3) Click "Sign In".
        try:
            page.get_by_role("button", name="Sign In").click(timeout=10000)
        except Exception:
            try:
                page.get_by_text("Sign In", exact=True).first.click(timeout=5000)
            except Exception:
                page.keyboard.press("Enter")

        # 4) wait (up to ~90s, portal can be slow) for the token to appear
        for _ in range(90):
            if captured.get("refresh_token"):
                break
            page.wait_for_timeout(1000)

        # On failure, save a screenshot + the HTML so we can see what the page
        # looked like (useful when running headless over SSH — you can't watch).
        if not captured.get("refresh_token"):
            try:
                shot = Path(__file__).with_name("login_debug.png")
                page.screenshot(path=str(shot), full_page=True)
                Path(__file__).with_name("login_debug.html").write_text(page.content())
                print(f"[auth] login failed — saved {shot} and login_debug.html for debugging")
            except Exception:
                pass
        browser.close()

    if not captured.get("refresh_token"):
        sys.exit("[FATAL] automated login did not capture a token.\n"
                 "  Debug by watching it:  TATA_HEADLESS=0 python3 tata_collector.py --login\n"
                 "  If the login form looks different than expected, send me a screenshot.")

    _save_tokens({"refresh_token": captured["refresh_token"]})
    if captured.get("access_token"):
        _token_cache["access_token"] = captured["access_token"]
        _token_cache["exp"] = time.time() + int(captured.get("expires_in", 600))
    print("[auth] browser login OK — fresh refresh_token saved to tokens.json")
    return captured["refresh_token"]


def _headers() -> dict:
    return {
        "Authorization": f"Bearer {get_access_token()}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain, */*",
        "Origin": BASE,
        "Referer": f"{BASE}/ufa/",
    }


# ---------------------------------------------------------------------------
# API CALLS
# ---------------------------------------------------------------------------
def _date_window(lookback_min: int):
    to_ist = dt.datetime.now(IST)
    from_ist = to_ist - dt.timedelta(minutes=lookback_min)
    to_utc = to_ist.astimezone(dt.timezone.utc)
    from_utc = from_ist.astimezone(dt.timezone.utc)
    fmt = "%Y-%m-%d %H:%M:%S"
    return {
        "fromDate": from_ist.strftime(fmt),
        "toDate": to_ist.strftime(fmt),
        "orgFromDate": from_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "orgToDate": to_utc.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    }


def fetch_chartdata(iface: dict, lookback_min: int = LOOKBACK_MIN) -> dict:
    win = _date_window(lookback_min)
    payload = {
        "aliasName": iface["aliasName"],
        "cuid": CUID,
        "graphType": "CHART",
        "group": [],
        "metricNames": METRICS_AT_A_GLANCE,
        "newResponseType": True,
        "reportName": "At a Glance",
        "sampleSize": "AS POLLED",
        "technology": TECHNOLOGY,
        **win,
    }
    r = requests.post(f"{BASE}/ufa-pms/api/chartdata", headers=_headers(),
                      json=payload, timeout=60)
    r.raise_for_status()
    return r.json()


# ---------------------------------------------------------------------------
# PARSING  — matches the real TATA chartdata response shape
# ---------------------------------------------------------------------------
# Real response (At a Glance):
#   { "status":"SUCCESS", "data": {
#       "metricData": [
#         { "metricNameAndUnit": {"metricName":"Bits Per Second Out","metricUnit":"bps"},
#           "alias": { "<aliasName>": [ {"time":"1783019700","mean":"6487...","min":..,"max":..}, ... ] },
#           "name":"metrictype_Interface_Outbound_Bandwidth", "noOfSamples":"12" },
#         ... more metrics ...
#       ] } }
# When there is nothing for the window, "data" is the string "No data available".
def parse_chartdata(iface: dict, raw: dict):
    """Return one ES doc per 5-min timestamp, with all metrics merged onto it."""
    docs = []
    data = raw.get("data") if isinstance(raw, dict) else None
    if not isinstance(data, dict):
        # "No data available" (string) or an error — nothing to store, not fatal.
        return docs

    by_ts = {}  # ts_iso -> {metric_field: value}
    for block in data.get("metricData") or []:
        if not isinstance(block, dict):
            continue
        mnu = block.get("metricNameAndUnit") or {}
        field = _norm(mnu.get("metricName"))
        for _alias_key, points in (block.get("alias") or {}).items():
            for p in points or []:
                if not isinstance(p, dict):
                    continue
                ts_iso = _to_iso(p.get("time"))
                if ts_iso is None:
                    continue
                # min == max == mean for "AS POLLED"; mean is the natural value.
                val = p.get("mean")
                if val is None:
                    val = p.get("max", p.get("min"))
                by_ts.setdefault(ts_iso, {})[field] = _to_num(val)

    for ts, metrics in sorted(by_ts.items()):
        docs.append(_doc(iface, ts, metrics))
    return docs


def _to_iso(ts):
    """TATA 'time' is unix epoch SECONDS as a string, e.g. '1783019700'."""
    if ts is None:
        return None
    try:
        secs = float(ts)
    except (TypeError, ValueError):
        return str(ts)
    if secs > 1e12:          # tolerate milliseconds just in case
        secs /= 1000
    return dt.datetime.fromtimestamp(secs, dt.timezone.utc).isoformat()


def _to_num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return v


def _norm(metric: str) -> str:
    if not metric:
        return "unknown"
    return (metric.lower()
            .replace(" ", "_")
            .replace("(", "").replace(")", "").replace("%", "pct").replace("/", "_"))


def _doc(iface, ts, metrics: dict, raw_response=None, needs_parser=False):
    doc = {
        "@timestamp": ts,
        "provider": "TATA",
        "interface_label": iface["label"],
        "alias_name": iface["aliasName"],
        "wan_ip": iface.get("wan_ip"),
        "cir_mbps": iface.get("cir_mbps"),
        **metrics,
    }
    # Convenience: utilization as % of THIS interface's CIR, if we have bps.
    bps_in = metrics.get("bits_per_second_in")
    bps_out = metrics.get("bits_per_second_out")
    if iface.get("cir_mbps"):
        cir_bps = iface["cir_mbps"] * 1_000_000
        if isinstance(bps_in, (int, float)):
            doc["util_in_pct_of_cir"] = round(bps_in / cir_bps * 100, 2)
        if isinstance(bps_out, (int, float)):
            doc["util_out_pct_of_cir"] = round(bps_out / cir_bps * 100, 2)
    if needs_parser:
        doc["_needs_parser"] = True
        doc["_raw_response"] = json.dumps(raw_response)[:30000]
    return doc


def _doc_id(doc) -> str:
    # Deterministic id => re-polling the same 5-min sample overwrites, not dupes.
    return f"{doc['interface_label']}|{doc['@timestamp']}"


# ---------------------------------------------------------------------------
# ELASTICSEARCH SHIPPING (bulk API via plain requests — no es client needed)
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
    verify = ES_CA if (ES_URL.startswith("https") and ES_CA) else (ES_URL.startswith("https") is False)
    # verify: path to CA cert -> verify against it; False -> skip verify (self-signed, no CA on hand)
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
    all_docs = []
    for iface in INTERFACES:
        try:
            raw = fetch_chartdata(iface)
        except Exception as e:
            print(f"[{iface['label']}] fetch failed: {e}")
            continue
        if dump:
            print(f"\n===== RAW chartdata for {iface['label']} =====")
            print(json.dumps(raw, indent=2)[:8000])
            continue
        docs = parse_chartdata(iface, raw)
        all_docs.extend(docs)
        print(f"[{iface['label']}] parsed {len(docs)} docs")
    if not dump:
        ship_to_es(all_docs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", action="store_true",
                    help="print raw chartdata JSON responses and exit (send these to finalize the parser)")
    ap.add_argument("--loop", action="store_true",
                    help="poll forever every POLL_EVERY_SEC seconds")
    ap.add_argument("--login", action="store_true",
                    help="run the Playwright browser login now and save tokens.json (test with TATA_HEADLESS=0)")
    args = ap.parse_args()

    if args.login:
        browser_login()
        return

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
