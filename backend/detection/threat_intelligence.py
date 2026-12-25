"""Layer 2: Google Safe Browsing v4 lookup. Needs SAFE_BROWSING_API_KEY (environment only).

Only the URL string is sent to Google; the submitted site is never contacted.
A failure is reported as 'unavailable', never as safe. A negative lookup is not proof of safety.
"""
import json
import logging
import os
import urllib.error
import urllib.request

log = logging.getLogger("phishing.ti")
ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
NAME = "Threat Intelligence"


def _post(url, body, timeout=5):
    if not url.startswith("https://safebrowsing.googleapis.com/"):  # only ever talk to Google, over HTTPS
        raise ValueError("unexpected endpoint")
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    # Scheme and host are verified at the top of this function.
    with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310
        return json.loads(r.read().decode())


def unavailable(reason):
    return {"name": NAME, "status": "unavailable", "reason": reason}


def check(url, http_post=_post):
    return check_many([url], http_post)[url]


def check_many(urls, http_post=_post):
    """One Safe Browsing request for several URLs. Returns {url: result}. Failures are 'unavailable', never safe."""
    key = os.environ.get("SAFE_BROWSING_API_KEY", "").strip()
    if not key:
        res = unavailable("Safe Browsing API key is not configured.")
        return {u: res for u in urls}
    body = {"client": {"clientId": "phishing-platform", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                           "POTENTIALLY_HARMFUL_APPLICATION"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": u} for u in urls]}}
    try:
        data = http_post(f"{ENDPOINT}?key={key}", body)
    except urllib.error.HTTPError as e:
        log.warning("Safe Browsing HTTP %s", e.code)
        if e.code == 429:
            res = unavailable("Safe Browsing rate limit reached. Try again later.")
        elif e.code in (400, 401, 403):
            res = unavailable("Safe Browsing rejected the request (check the API key and that the API is enabled).")
        else:
            res = unavailable(f"Safe Browsing returned HTTP {e.code}.")
        return {u: res for u in urls}
    except Exception as e:
        log.warning("Safe Browsing failure: %s", type(e).__name__)
        res = unavailable("Safe Browsing could not be reached.")
        return {u: res for u in urls}
    matches = data.get("matches", []) if isinstance(data, dict) else []
    by_url, known = {}, set(urls)
    for m in matches:
        key = (m.get("threat") or {}).get("url")
        if key is None and len(urls) == 1:
            key = urls[0]
        if key not in known:  # a match we cannot tie to a link: never read the others as "not listed"
            res = unavailable("Safe Browsing returned a response that could not be matched to the links.")
            return {u: res for u in urls}
        by_url.setdefault(key, set()).add(m.get("threatType", "UNKNOWN"))
    out = {}
    for u in urls:
        types = sorted(by_url.get(u, ()))
        if types:
            out[u] = {"name": NAME, "status": "ok", "malicious": True, "threat_types": types,
                      "summary": "Listed by Google Safe Browsing as: " + ", ".join(types) + "."}
        else:
            out[u] = {"name": NAME, "status": "ok", "malicious": False, "threat_types": [],
                      "summary": "Not listed in Google Safe Browsing. This does not guarantee the site is safe."}
    return out
