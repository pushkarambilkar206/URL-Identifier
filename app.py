import os
import json
from urllib.parse import urlparse
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

# Gemini
import google.generativeai as genai
import requests  # <-- for VirusTotal helpers

# --- minimal new imports for feature extraction ---
import datetime
import whois
import tldextract
# --------------------------------------------------

load_dotenv()
GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY")

app = Flask(__name__)

if not GOOGLE_API_KEY:
    raise RuntimeError("Missing GOOGLE_API_KEY. Put it in .env or environment.")

genai.configure(api_key=GOOGLE_API_KEY)
# Choose a fast, inexpensive model for realtime-ish responses.
# Prefer a current model alias; older "gemini-1.5-*" IDs may be retired.
PREFERRED_MODEL = "gemini-2.5-flash-lite"

def find_working_model(preferred=PREFERRED_MODEL):
    """Return a working model name (fallback if preferred not available)."""
    try:
        genai.GenerativeModel(preferred)
        return preferred
    except Exception:
        try:
            available = []
            for md in genai.list_models():
                mid = None
                if isinstance(md, dict):
                    mid = md.get("name") or md.get("id")
                else:
                    mid = getattr(md, "name", None) or getattr(md, "id", None)
                if mid:
                    available.append(mid)

            # Prefer 2.5 flash models
            for c in available:
                low = c.lower()
                if "2.5" in low and "flash" in low:
                    return c

            # Any flash model
            for c in available:
                if "flash" in c.lower():
                    return c

            # Any pro model
            for c in available:
                if "pro" in c.lower():
                    return c

            # Last fallback: first available
            if available:
                return available[0]

        except Exception:
            pass

    return preferred  # If everything fails

MODEL_NAME = find_working_model()
print("Using model:", MODEL_NAME)


SYSTEM_PROMPT = """You are a cybersecurity assistant specializing in URL risk analysis.
Given a single URL, return STRICT JSON with the following fields:
{
  "verdict": "legitimate|fake|scam|phishing|unknown",
  "score": 0-100,
  "original_url": "string|null",
  "reasons": ["short bullet reasons explaining assessment"]
}
Output ONLY the JSON. No extra text.
"""

# ----------------- VIRUSTOTAL + SHORT URL HELPERS -----------------
VT_API_KEY = os.getenv("VT_API_KEY")

def check_virustotal_url(url):
    if not VT_API_KEY:
        return {"error": "VT_API_KEY not set"}
    try:
        # Send the URL for analysis to VirusTotal
        resp = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers={"x-apikey": VT_API_KEY},
            data={"url": url},
            timeout=15
        )
        if resp.status_code != 200:
            return {"error": f"submit_failed_{resp.status_code}"}
        data = resp.json()
        url_id = data.get("data", {}).get("id")
        if not url_id:
            return {"error": "no_analysis_id"}

        # Get the full analysis report using the URL analysis ID
        rep = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{url_id}",
            headers={"x-apikey": VT_API_KEY},
            timeout=15
        )
        if rep.status_code != 200:
            return {"error": f"report_failed_{rep.status_code}"}
        j = rep.json()
        attrs = (j.get("data") or {}).get("attributes") or {}
        engines = []
        results = attrs.get("results") or {}
        if isinstance(results, dict):
            for eng_name, det in results.items():
                cat = (det or {}).get("category")
                if cat in ("malicious", "suspicious"):
                    engines.append({
                        "engine": eng_name,
                        "category": cat,
                        "result": (det or {}).get("result")
                    })
                    if len(engines) >= 5:
                        break
        return {"stats": attrs.get("stats"), "flagged_by": engines}
    except Exception as e:
        return {"error": str(e)}

_SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly",
    "rebrand.ly", "cutt.ly", "shorte.st", "bl.ink", "t.ly", "lnkd.in",
    "shorturl.at", "s.id", "adf.ly", "rb.gy"
}

def detect_short_url(url):
    try:
        host = urlparse(url).netloc.lower().split(":")[0]
        provider = host if host in _SHORTENER_HOSTS else None
        return {"is_shortened": provider is not None, "provider": provider}
    except Exception:
        return {"is_shortened": False, "provider": None}
# -----------------------------------------------------------------

def normalize_url(raw):
    raw = raw.strip()
    if not raw:
        return None
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    try:
        parsed = urlparse(raw)
        if not parsed.netloc:
            return None
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path or ''}{('?'+parsed.query) if parsed.query else ''}"
    except Exception:
        return None

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "")
    url = normalize_url(raw_url)
    if not url:
        return jsonify({"error": "Please provide a valid URL."}), 400

    user_prompt = f"URL to analyze: {url}\nReturn strict JSON per the schema."

    try:
        model = genai.GenerativeModel(MODEL_NAME)
        resp = model.generate_content([SYSTEM_PROMPT, user_prompt])
        text = (resp.text or "").strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.lower().startswith("json"):
                text = text[4:].strip()
        result = json.loads(text)

        verdict = (result.get("verdict") or "unknown").lower()
        score = int(result.get("score") or 0)
        score = max(0, min(100, score))
        original_url = result.get("original_url") or None
        reasons = result.get("reasons") or []

        if verdict in ["fake", "scam", "phishing"] and score > 75:
            score = 30
        if verdict == "legitimate" and score < 25:
            score = 70

        # --- compute feature values ---
        try:
            url_len = len(url.strip())
        except Exception: url_len = 0

        try:
            dots = (urlparse(url).netloc or url).count(".")
        except Exception: dots = 0

        try:
            ext = tldextract.extract(url)
            reg_domain = ".".join(p for p in [ext.domain, ext.suffix] if p) if ext and ext.domain else None
        except Exception: reg_domain = None

        # --- robust domain age calculation ---
        from datetime import datetime, date, time, timezone
        try:
            from dateutil import parser as dateparser
        except Exception:
            dateparser = None

        def _to_datetime(val):
            if isinstance(val, datetime):
                return val
            if isinstance(val, date):
                return datetime.combine(val, time())
            if isinstance(val, str) and dateparser:
                try:
                    return dateparser.parse(val)
                except Exception:
                    return None
            return None

        age_days = None
        try:
            if reg_domain:
                w = whois.whois(reg_domain)
                created = w.creation_date
                if isinstance(created, list):
                    dt_candidates = []
                    for c in created:
                        dt = _to_datetime(c)
                        if dt:
                            dt_candidates.append(dt)
                    created_dt = min(dt_candidates) if dt_candidates else None
                else:
                    created_dt = _to_datetime(created)
                if created_dt:
                    if created_dt.tzinfo:
                        created_dt = created_dt.astimezone(timezone.utc).replace(tzinfo=None)
                    age_days = max((datetime.utcnow() - created_dt).days, 0)
        except Exception as e:
            # Handle error, including the error message for debugging
            age_days = None

        # Check for VirusTotal results
        virustotal_results = check_virustotal_url(url)
        # Check if the URL is a short URL
        short_url_info = detect_short_url(url)

        # --- Combine all the results ---
        combined_results = {
            "verdict": verdict,
            "score": score,
            "original_url": original_url,
            "reasons": reasons[:6],  # Limit reasons to 6 entries
            "features": {
                "url_length": url_len,
                "dot_count": dots,
                "registered_domain": reg_domain,
                "domain_age_days": age_days
            },
            "virustotal_results": virustotal_results,  # Ensure VirusTotal results are included
            "short_url_info": short_url_info  # Short URL information (if applicable)
        }

        # Return the combined results in JSON format
        return jsonify(combined_results)

    except Exception as e:
        # Handle errors, return a default response if an error occurs
        return jsonify({
            "verdict": "unknown",
            "score": 50,
            "original_url": None,
            "reasons": ["Analysis failed or response parsing error.", str(e)]
        }), 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
