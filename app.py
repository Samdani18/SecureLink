import base64
import ipaddress
import json
import os
import re
import secrets
import sqlite3

from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request, session


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

load_dotenv(dotenv_path=os.path.join(os.path.dirname(__file__), ".env"))

app = Flask(__name__)

app.secret_key = (
    os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.getenv("RENDER", "").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax"
)

DB_PATH = os.path.join(os.path.dirname(__file__), "securelink.db")

VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
GSB_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()

TIMEOUT = 12


# --------------------------------------------------
# VISITOR SESSION
# --------------------------------------------------

def get_visitor_id():
    if "visitor_id" not in session:
        session["visitor_id"] = secrets.token_urlsafe(32)

    return session["visitor_id"]


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT NOT NULL,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                data TEXT NOT NULL,
                visitor_id TEXT
            )
        """)

        # Migrate existing databases safely.
        columns = [
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(scans)"
            ).fetchall()
        ]

        if "visitor_id" not in columns:
            conn.execute(
                "ALTER TABLE scans ADD COLUMN visitor_id TEXT"
            )

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_visitor
            ON scans(visitor_id)
        """)


# --------------------------------------------------
# URL VALIDATION
# --------------------------------------------------

def normalize_url(raw):

    raw = (raw or "").strip()

    if not raw or len(raw) > 2048 or re.search(r"[\s\\]", raw):
        raise ValueError(
            "Enter one URL without spaces (up to 2048 characters)."
        )

    candidate = raw if "://" in raw else "https://" + raw

    try:
        p = urlsplit(candidate)
        port = p.port

    except ValueError:
        raise ValueError("That is not a valid URL.")

    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        raise ValueError(
            "Only public http and https URLs can be scanned."
        )

    if p.username or p.password:
        raise ValueError(
            "URLs containing embedded usernames or passwords are not accepted."
        )

    host = p.hostname.rstrip(".").lower()

    if (
        host in ("localhost", "localhost.localdomain")
        or host.endswith((".local", ".internal", ".localhost"))
    ):
        raise ValueError(
            "Enter a public domain, not a local network address."
        )

    try:
        ip = ipaddress.ip_address(host)

        if not ip.is_global:
            raise ValueError(
                "Private and non-public IP addresses cannot be scanned."
            )

    except ValueError as e:

        if str(e).startswith("Private and"):
            raise

    if "." not in host and ":" not in host:
        raise ValueError(
            "Enter a public domain such as example.com."
        )

    netloc = host + (f":{port}" if port else "")

    clean = urlunsplit((
        p.scheme.lower(),
        netloc,
        p.path or "/",
        p.query,
        ""
    ))

    return clean, host


# --------------------------------------------------
# LOCAL SECURITY INDICATORS
# --------------------------------------------------

def local_indicators(url, host):

    found = []

    points = {
        "phishing": 0,
        "malware": 0
    }

    def add(kind, score, message):
        found.append(message)
        points[kind] += score

    brands = {
        "paypal": "paypal.com",
        "google": "google.com",
        "microsoft": "microsoft.com",
        "apple": "apple.com",
        "amazon": "amazon.com",
        "netflix": "netflix.com",
        "facebook": "facebook.com",
        "instagram": "instagram.com",
        "whatsapp": "whatsapp.com"
    }

    parsed = urlsplit(url)

    path_query = (
        parsed.path + "?" + parsed.query
    ).lower()

    host_labels = host.lower().split(".")

    if "xn--" in host.lower():
        add(
            "phishing",
            3,
            "Internationalised domain: check for look-alike characters"
        )

    for brand, legitimate in brands.items():

        brand_mentioned = any(
            re.search(
                rf"(^|[-_]){re.escape(brand)}($|[-_])",
                label
            )
            or label == brand
            for label in host_labels
        )

        legitimate_domain = (
            host == legitimate
            or host.endswith("." + legitimate)
        )

        if brand_mentioned and not legitimate_domain:
            add(
                "phishing",
                3,
                f"Brand '{brand}' appears in an unrelated domain"
            )

    auth_terms = [
        "login", "log-in", "signin", "sign-in",
        "verify", "account", "password", "secure",
        "update", "confirm", "credential"
    ]

    matched_terms = {
        term for term in auth_terms
        if term in path_query
    }

    if len(matched_terms) >= 2:
        add(
            "phishing",
            2,
            "Multiple login or account-related terms appear in the address"
        )

    path = parsed.path

    if re.search(
        r"\.(exe|scr|msi|bat|cmd|ps1|apk|jar|vbs|js|iso|dmg)$",
        path,
        re.I
    ):
        add(
            "malware",
            3,
            "URL points directly to an executable or script file"
        )

    if parsed.scheme.lower() != "https":
        found.append("Connection does not use HTTPS")

    if len(host_labels) >= 5:
        add(
            "phishing",
            1,
            "Unusually many subdomains"
        )

    if len(url) > 120:
        found.append("Unusually long URL")

    if host in {"bit.ly", "tinyurl.com", "t.co", "is.gd"}:
        found.append("Shortened link hides the destination")

    return found, points


# --------------------------------------------------
# GOOGLE SAFE BROWSING
# --------------------------------------------------

def check_google(url):

    if not GSB_KEY:
        return {
            "status": "not_configured",
            "threats": []
        }

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    )

    body = {
        "client": {
            "clientId": "securelink-student-project",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:

        r = requests.post(
            endpoint,
            params={"key": GSB_KEY},
            json=body,
            timeout=TIMEOUT
        )

        if r.status_code == 429:
            return {
                "status": "rate_limited",
                "threats": []
            }

        r.raise_for_status()

        matches = r.json().get("matches", [])

        return {
            "status": "ok",
            "threats": sorted({
                m.get("threatType", "Threat")
                for m in matches
            })
        }

    except requests.RequestException:

        return {
            "status": "error",
            "threats": []
        }


# --------------------------------------------------
# VIRUSTOTAL
# --------------------------------------------------

def check_virustotal(url, submit=False):

    if not VT_KEY:
        return {
            "status": "not_configured",
            "stats": {},
            "reputation": "Unknown",
            "malicious": 0,
            "suspicious": 0,
            "categories": []
        }

    headers = {
        "x-apikey": VT_KEY
    }

    url_id = (
        base64.urlsafe_b64encode(url.encode())
        .decode()
        .rstrip("=")
    )

    try:

        r = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=TIMEOUT
        )

        if r.status_code == 404 and submit:

            r = requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=TIMEOUT
            )

            if r.status_code in (200, 201):
                return {
                    "status": "submitted",
                    "stats": {},
                    "reputation": "Pending",
                    "malicious": 0,
                    "suspicious": 0,
                    "categories": []
                }

        if r.status_code == 404:
            return {
                "status": "not_found",
                "stats": {},
                "reputation": "Unknown",
                "malicious": 0,
                "suspicious": 0,
                "categories": []
            }

        if r.status_code == 429:
            return {
                "status": "rate_limited",
                "stats": {},
                "reputation": "Unavailable",
                "malicious": 0,
                "suspicious": 0,
                "categories": []
            }

        r.raise_for_status()

        data = r.json().get(
            "data", {}
        ).get("attributes", {})

        stats = data.get("last_analysis_stats", {})

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))

        cats = []

        for item in data.get(
            "last_analysis_results", {}
        ).values():

            text_result = str(
                item.get("result") or ""
            ).lower()

            if text_result and any(
                word in text_result
                for word in (
                    "phish",
                    "malware",
                    "trojan",
                    "virus",
                    "credential"
                )
            ):
                cats.append(text_result[:100])

        reputation = data.get(
            "reputation", "Unknown"
        )

        return {
            "status": "ok",
            "stats": stats,
            "reputation": reputation,
            "malicious": malicious,
            "suspicious": suspicious,
            "categories": cats
        }

    except requests.RequestException:

        return {
            "status": "error",
            "stats": {},
            "reputation": "Unavailable",
            "malicious": 0,
            "suspicious": 0,
            "categories": []
        }


# --------------------------------------------------
# MAIN SCAN ENGINE
# --------------------------------------------------

def make_scan(raw, submit=False):

    url, domain = normalize_url(raw)

    indicators, points = local_indicators(
        url, domain
    )

    google = check_google(url)
    vt = check_virustotal(url, submit)

    google_hit = (
        bool(google["threats"])
        if google["status"] == "ok"
        else False
    )

    vt_bad = vt["malicious"] > 0
    vt_suspicious = vt["suspicious"] > 0

    sources = [google, vt]

    configured = [
        s for s in sources
        if s["status"] != "not_configured"
    ]

    clean_sources = [
        s for s in configured
        if s["status"] == "ok"
        and not (
            s is google and s["threats"]
        )
        and not (
            s is vt
            and (s["malicious"] or s["suspicious"])
        )
    ]

    source_problem = any(
        s["status"] not in ("ok", "not_configured")
        for s in sources
    )

    phishing_hit = (
        google_hit
        and any(
            "SOCIAL_ENGINEERING" in t
            for t in google["threats"]
        )
    )

    malware_hit = (
        google_hit
        and any(
            t in (
                "MALWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
                "UNWANTED_SOFTWARE"
            )
            for t in google["threats"]
        )
    )

    if any(
        "phish" in c or "credential" in c
        for c in vt["categories"]
    ):
        phishing_hit = True

    if any(
        any(
            w in c
            for w in ("malware", "trojan", "virus")
        )
        for c in vt["categories"]
    ):
        malware_hit = True

    phishing_sus = (
        points["phishing"] >= 2
        or (vt_suspicious and not phishing_hit)
    )

    malware_sus = points["malware"] >= 3

    if google_hit or vt_bad:
        verdict = "MALICIOUS"

    elif vt_suspicious or phishing_sus or malware_sus:
        verdict = "SUSPICIOUS"

    elif (
        configured
        and len(clean_sources) == len(configured)
        and not source_problem
    ):
        verdict = "SAFE"

    else:
        verdict = "INCONCLUSIVE"

    def category(hit, sus, label):

        status = (
            "Detected"
            if hit
            else (
                "Suspicious"
                if sus
                else (
                    "Not detected"
                    if verdict == "SAFE"
                    else "Inconclusive"
                )
            )
        )

        risk = (
            "High"
            if hit
            else (
                "Medium"
                if sus
                else (
                    "Low"
                    if verdict == "SAFE"
                    else "Unknown"
                )
            )
        )

        return {
            "status": status,
            "risk": risk,
            "engines": vt["malicious"] + vt["suspicious"],
            "indicators": [
                x for x in indicators
                if (
                    label == "phishing"
                    and (
                        "domain" in x.lower()
                        or "login" in x.lower()
                        or "subdomain" in x.lower()
                    )
                )
                or (
                    label == "malware"
                    and (
                        "executable" in x.lower()
                        or "script" in x.lower()
                    )
                )
            ]
        }

    risk = {
        "MALICIOUS": "High",
        "SUSPICIOUS": "Medium",
        "SAFE": "Low",
        "INCONCLUSIVE": "Unknown"
    }[verdict]

    advice = {
        "MALICIOUS": (
            "Do not open this URL. "
            "A threat-intelligence source reported a known threat."
        ),
        "SUSPICIOUS": (
            "Avoid opening this URL until you verify it "
            "through a trusted channel."
        ),
        "SAFE": (
            "No known threats were reported by the configured "
            "threat sources. This is not a guarantee of safety."
        ),
        "INCONCLUSIVE": (
            "The available threat sources could not verify this URL. "
            "Treat it as unverified."
        )
    }[verdict]

    return {
        "time": datetime.now(timezone.utc).isoformat(),
        "url": url,
        "domain": domain,
        "verdict": verdict,
        "risk": risk,
        "advice": advice,

        "phishing": category(
            phishing_hit,
            phishing_sus,
            "phishing"
        ),

        "malware": category(
            malware_hit,
            malware_sus,
            "malware"
        ),

        "indicators": indicators,
        "google": google,

        "virustotal": {
            "status": vt["status"],
            "stats": vt["stats"],
            "reputation": vt["reputation"]
        }
    }


# --------------------------------------------------
# ROUTES
# --------------------------------------------------

@app.get("/")
def home():
    return render_template("index.html")


@app.get("/api/status")
def status():
    return jsonify({
        "virustotal": bool(VT_KEY),
        "google": bool(GSB_KEY)
    })


# --------------------------------------------------
# PRIVATE VISITOR HISTORY
# --------------------------------------------------

@app.get("/api/history")
def history():

    visitor_id = session.get("visitor_id")

    # New visitors have no history yet.
    if not visitor_id:
        return jsonify([])

    with db() as conn:

        rows = conn.execute(
            """
            SELECT id, data
            FROM scans
            WHERE visitor_id = ?
            ORDER BY id DESC
            LIMIT 100
            """,
            (visitor_id,)
        ).fetchall()

    return jsonify([
        dict(
            json.loads(row["data"]),
            id=row["id"]
        )
        for row in rows
    ])


# --------------------------------------------------
# SCAN ROUTE
# --------------------------------------------------

@app.post("/api/scan")
def scan():

    payload = request.get_json(silent=True) or {}

    try:

        submit = payload.get("submit") is True

        result = make_scan(
            payload.get("url", ""),
            submit
        )

    except ValueError as e:

        return jsonify({
            "error": str(e)
        }), 400

    # Get this browser's visitor ID.
    visitor_id = get_visitor_id()

    with db() as conn:

        cur = conn.execute(
            """
            INSERT INTO scans (
                time,
                url,
                verdict,
                data,
                visitor_id
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                result["time"],
                result["url"],
                result["verdict"],
                json.dumps(result),
                visitor_id
            )
        )

        result["id"] = cur.lastrowid

    return jsonify(result)


# --------------------------------------------------
# ERROR HANDLER
# --------------------------------------------------

@app.errorhandler(500)
def server_error(_error):

    return jsonify({
        "error": "The server encountered an unexpected error."
    }), 500


# --------------------------------------------------
# START APPLICATION
# --------------------------------------------------

init_db()

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5001)),
        debug=False
    )