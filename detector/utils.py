import os
import time
import requests
from urllib.parse import urlparse
from django.conf import settings
from openai import OpenAI

# ---------------- CONFIG ----------------
# Read your VT API key from settings or env
VT_API_KEY = getattr(settings, "VT_API_KEY", os.getenv("VT_API_KEY", ""))

VT_URL_SUBMIT = "https://www.virustotal.com/api/v3/urls"    # submit URL for analysis
VT_BASE_URL   = "https://www.virustotal.com/api/v3"         # base for all v3 endpoints
VT_FILE_URL = "https://www.virustotal.com/api/v3/files"

COMMON_HEADERS = {"x-apikey": VT_API_KEY}
EMPTY_STATS = {"harmless": 0, "malicious": 0, "suspicious": 0, "undetected": 0}

# ---------------- Heuristic fallback ----------------
def heuristic_check(url: str):
    """Very simple heuristic fallback when VT errors out."""
    signals = []
    risk_level = "low"

    parsed = urlparse(url or "")
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    ul = (url or "").lower()

    # Suspicious keywords
    for kw in ["login", "update", "secure", "account", "bank", "free", "verify"]:
        if kw in ul:
            signals.append(f"Contains keyword '{kw}'")

    # Many subdomains
    if hostname.count(".") >= 3:
        signals.append("Many subdomains detected")

    # Excessive hyphens
    if hostname.count("-") >= 2:
        signals.append("Excessive hyphens in domain")

    # IP address instead of domain
    if hostname and hostname.replace(".", "").isdigit():
        signals.append("Uses IP address instead of domain")

    # Special characters (lightweight hints only)
    specials = {
        "@": "Contains '@' (possible redirection)",
        "?": "Contains '?' (query params)",
        "%": "Contains '%' (encoding)",
        "=": "Contains '=' (query key=value)",
    }
    for ch, desc in specials.items():
        if ch in ul:
            signals.append(desc)

    # Length-based hints
    if len(url) > 75:
        signals.append("URL length unusually long")
    if len(path) > 50:
        signals.append("Path length unusually long")

    if len(signals) >= 4:
        risk_level = "high"
    elif len(signals) >= 2:
        risk_level = "medium"

    if signals:
        return {"verdict": "suspicious", "risk_level": risk_level, "signals": signals}
    return {"verdict": "unknown", "risk_level": "low", "signals": []}

# ---------------- VirusTotal URL scan ----------------
def check_url_with_virustotal(url: str):
    """
    Submits a URL for scanning, polls the analysis, then returns a normalized result:
    {
      url, verdict (safe/phishing/suspicious/unknown), source, reason,
      stats: {harmless, malicious, suspicious, undetected},
      status, error?
    }
    """
    try:
        # 1) Submit URL
        submit = requests.post(VT_URL_SUBMIT, headers=COMMON_HEADERS, data={"url": url}, timeout=15)
        if submit.status_code != 200:
            # API error → fallback
            h = heuristic_check(url)
            return {
                "url": url,
                "verdict": h["verdict"],
                "source": f"Heuristic (submission failed {submit.status_code})",
                "reason": "VirusTotal submission error",
                "stats": EMPTY_STATS,
                "status": "error",
                "error": submit.text,
            }

        analysis_id = submit.json().get("data", {}).get("id")
        if not analysis_id:
            h = heuristic_check(url)
            return {
                "url": url,
                "verdict": h["verdict"],
                "source": "Heuristic (missing VT analysis id)",
                "reason": "No analysis id in VT response",
                "stats": EMPTY_STATS,
                "status": "error",
            }

        # 2) Poll analysis up to ~60s
        stats = {}
        status = "queued"
        for _ in range(12):  # 12 * 5s = 60s
            report_url = f"{VT_BASE_URL}/analyses/{analysis_id}"
            r = requests.get(report_url, headers=COMMON_HEADERS, timeout=15)
            if r.status_code == 200:
                payload = r.json()
                attr = payload.get("data", {}).get("attributes", {})
                status = attr.get("status", "unknown")
                stats = attr.get("stats", {})
                if status == "completed":
                    break
            else:
                # VT report error → fallback
                h = heuristic_check(url)
                return {
                    "url": url,
                    "verdict": h["verdict"],
                    "source": f"Heuristic (VT report error {r.status_code})",
                    "reason": "Error fetching VT analysis",
                    "stats": EMPTY_STATS,
                    "status": "error",
                    "error": r.text,
                }
            time.sleep(5)

        # 3) Decision
        if status == "completed" and stats:
            malicious  = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless   = int(stats.get("harmless", 0))

            if malicious > 0 or suspicious > 0:
                return {
                    "url": url, "verdict": "phishing", "source": "VirusTotal",
                    "reason": f"{malicious} malicious / {suspicious} suspicious vendors",
                    "stats": stats, "status": "success"
                }
            if harmless > 0 and malicious == 0 and suspicious == 0:
                return {
                    "url": url, "verdict": "safe", "source": "VirusTotal",
                    "reason": "All vendors marked harmless",
                    "stats": stats, "status": "success"
                }
            return {
                "url": url, "verdict": "suspicious", "source": "VirusTotal",
                "reason": "No clear agreement among vendors",
                "stats": stats, "status": "success"
            }

        # Still queued
        return {
            "url": url, "verdict": "suspicious", "source": "VirusTotal",
            "reason": "Analysis still queued after 60s",
            "stats": stats or EMPTY_STATS, "status": "pending"
        }

    except Exception as e:
        # Network/API failure → heuristic fallback
        h = heuristic_check(url)
        return {
            "url": url, "verdict": h["verdict"], "source": "Heuristic (exception)",
            "reason": "; ".join(h.get("signals", [])[:2]) or "Heuristic fallback",
            "stats": EMPTY_STATS, "status": "error", "error": str(e)
        }

# ---------------- VirusTotal IP reputation ----------------
def check_ip_with_virustotal(ip: str):
    """
    Queries VT ip_addresses/{ip} and returns normalized result:
    {
      ip, verdict (safe/malicious/suspicious/unknown), source, reason,
      stats: {harmless, malicious, suspicious, undetected},
      status, error?
    }
    """
    try:
        url = f"{VT_BASE_URL}/ip_addresses/{ip}"
        r = requests.get(url, headers=COMMON_HEADERS, timeout=15)

        if r.status_code != 200:
            return {
                "ip": ip, "verdict": "unknown", "source": f"VirusTotal ({r.status_code})",
                "reason": "API error", "stats": EMPTY_STATS, "status": "error", "error": r.text
            }

        data = r.json().get("data", {})
        attr = data.get("attributes", {}) if isinstance(data, dict) else {}
        stats = attr.get("last_analysis_stats", {}) if isinstance(attr, dict) else {}
        malicious  = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless   = int(stats.get("harmless", 0))

        if malicious > 0 or suspicious > 0:
            verdict = "malicious"
            reason = f"{malicious} malicious / {suspicious} suspicious vendors"
        elif harmless > 0 and malicious == 0 and suspicious == 0:
            verdict = "safe"
            reason = "All vendors marked harmless"
        else:
            verdict = "unknown"
            reason = "No clear agreement among vendors"

        return {
            "ip": ip, "verdict": verdict, "source": "VirusTotal", "reason": reason,
            "stats": {
                "harmless": harmless, "malicious": malicious,
                "suspicious": suspicious, "undetected": int(stats.get("undetected", 0))
            },
            "status": "success"
        }

    except Exception as e:
        return {
            "ip": ip, "verdict": "unknown", "source": "VirusTotal",
            "reason": "Exception during IP check",
            "stats": EMPTY_STATS, "status": "error", "error": str(e)
        }

def generate_ai_tips(verdict: str, item_type: str, item_value: str):
    """
    Uses OpenAI to generate 2–3 short security tips
    tailored to the verdict and the entity (URL/IP).
    """
    try:
        client = OpenAI(api_key=settings.OPENAI_API_KEY)
        prompt = f"""
        You are a cybersecurity assistant. The user checked a {item_type}: {item_value}.
        The scan verdict is: {verdict}.
        Provide 2–3 short, practical security tips for the user to stay safe.
        Keep it concise, clear, and non-technical.
        """
        resp = client.chat.completions.create(
            model="gpt-4o-mini",  # lightweight but good
            messages=[{"role": "user", "content": prompt}],
            max_tokens=120,
        )
        return resp.choices[0].message.content.strip()
    except Exception as e:
        return f"⚠️ Error fetching AI tips: {e}"
    

def scan_file_with_virustotal(file_obj, password=None):
    """
    Upload a file to VirusTotal for scanning.
    Handles password-protected ZIPs if password is provided.
    """
    headers = {"x-apikey": VT_API_KEY}
    files = {"file": (file_obj.name, file_obj.read())}
    data = {}

    # If password given → include in metadata
    if password:
        data["password"] = password  

    try:
        # Step 1: Upload file
        response = requests.post(VT_FILE_URL, headers=headers, files=files, data=data, timeout=60)
        if response.status_code != 200:
            return {"status": "error", "message": response.text}

        data = response.json()
        analysis_id = data["data"]["id"]

        # Step 2: Poll for analysis
        report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        for _ in range(12):  # wait up to 60s
            r = requests.get(report_url, headers=headers, timeout=15)
            if r.status_code == 200:
                result = r.json()
                status = result.get("data", {}).get("attributes", {}).get("status")
                stats = result.get("data", {}).get("attributes", {}).get("stats", {})
                if status == "completed":
                    return {
                        "status": "success",
                        "stats": stats,
                        "report": result
                    }
            time.sleep(5)

        return {"status": "pending", "message": "Scan not finished yet"}

    except Exception as e:
        return {"status": "error", "message": str(e)}
