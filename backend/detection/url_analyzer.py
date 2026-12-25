"""Layer 1: URL feature extraction. Used identically for training and prediction.

All analysis is string-only. The submitted site is never contacted.
"""
import ipaddress
import re
from urllib.parse import urlsplit

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
              "cutt.ly", "shorturl.at", "tiny.cc"}
KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "bank", "confirm", "password",
            "paypal", "wallet", "billing", "support", "webscr", "authenticate", "suspend")
RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "zip", "country", "loan", "icu", "buzz"}
MULTI_SLD = {"co.uk", "com.au", "co.in", "com.br", "co.jp", "org.uk", "gov.uk", "ac.uk", "com.cn", "co.za",
             "com.mx", "co.nz", "gov.in", "nic.in", "org.in", "ac.in", "net.in"}
SPECIAL = set("@?&=_~%")

FEATURE_NAMES = ["url_length", "domain_length", "num_subdomains", "num_dots", "num_hyphens", "has_ip",
                 "num_special_chars", "num_pct_encoded", "keyword_count", "is_shortener", "is_https",
                 "has_punycode", "has_at_symbol", "path_depth", "query_length",
                 "digit_ratio", "risky_tld", "nonstandard_port", "host_hyphens", "brand_impersonation"]

LABELS = {
    "url_length": "URL length", "domain_length": "Domain length", "num_subdomains": "Number of subdomains",
    "num_dots": "Number of dots", "num_hyphens": "Hyphens in URL", "has_ip": "IP address as host",
    "num_special_chars": "Special characters", "num_pct_encoded": "Percent-encoded characters",
    "keyword_count": "Sensitive keywords", "is_shortener": "URL shortener", "is_https": "Uses HTTPS",
    "has_punycode": "Punycode (xn--) domain",
    "has_at_symbol": "@ in URL", "path_depth": "Path depth", "query_length": "Query length",
    "digit_ratio": "Digit ratio", "risky_tld": "High-risk TLD", "nonstandard_port": "Non-standard port",
    "host_hyphens": "Hyphens in host", "brand_impersonation": "Imitates a known brand",
}


# ---------------------------------------------------------------- brand look-alike detection
# brand name -> official domains. A host that is not one of those, but contains the brand name or a close
# misspelling of it, is a classic phishing pattern (paypa1.com, paypal-secure-login.xyz).
BRANDS = {
    "paypal": ["paypal.com", "paypal.me"], "google": ["google.com", "google.co.in", "googleapis.com", "gstatic.com", "googleusercontent.com"],
    "gmail": ["gmail.com"], "youtube": ["youtube.com", "youtu.be"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "microsoftstore.com"],
    "outlook": ["outlook.com", "office.com", "live.com"], "apple": ["apple.com", "icloud.com"], "icloud": ["icloud.com", "apple.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"], "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"], "whatsapp": ["whatsapp.com", "whatsapp.net"], "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"], "twitter": ["twitter.com", "x.com"], "github": ["github.com", "github.io"],
    "dropbox": ["dropbox.com"], "adobe": ["adobe.com"], "spotify": ["spotify.com"], "telegram": ["telegram.org", "t.me"],
    "docusign": ["docusign.com", "docusign.net"], "coinbase": ["coinbase.com"], "binance": ["binance.com"],
    "metamask": ["metamask.io"], "walmart": ["walmart.com"], "ebay": ["ebay.com"], "fedex": ["fedex.com"],
    "paytm": ["paytm.com"], "phonepe": ["phonepe.com"], "flipkart": ["flipkart.com"], "irctc": ["irctc.co.in"],
    "hdfcbank": ["hdfcbank.com"], "icicibank": ["icicibank.com"], "axisbank": ["axisbank.com"], "kotak": ["kotak.com"],
    "incometax": ["incometax.gov.in"], "uidai": ["uidai.gov.in"], "chase": ["chase.com"], "citibank": ["citibank.com"],
    "wellsfargo": ["wellsfargo.com"], "bankofamerica": ["bankofamerica.com"], "barclays": ["barclays.co.uk", "barclays.com"],
    "santander": ["santander.com", "santander.co.uk"], "revolut": ["revolut.com"],
}
_HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})


def _lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _official(host):
    return any(host == d or host.endswith("." + d) for ds in BRANDS.values() for d in ds)


def brand_match(host):
    """Return (kind, brand) when the host imitates a known brand, else None. Official hosts never match."""
    if not host or _is_ip(host) or _official(host):
        return None
    tokens = [t for t in re.split(r"[^a-z0-9]+", host) if t]
    for brand in BRANDS:                                   # the brand name appears as its own word
        if brand in tokens:
            return ("impersonation", brand)
    for brand in BRANDS:                                   # inside a longer word (long brand names only)
        if len(brand) >= 6 and any(brand in t and t != brand for t in tokens):
            return ("embedded", brand)
    for t in tokens:                                       # look-alike spelling: paypa1, rnicrosoft, gooogle
        if len(t) < 5:
            continue
        norm = t.replace("rn", "m").replace("vv", "w").translate(_HOMOGLYPH)
        for brand in BRANDS:
            if t == brand:
                continue
            if norm == brand or (len(brand) >= 6 and abs(len(t) - len(brand)) <= 1 and _lev(t, brand) == 1):
                return ("lookalike", brand)
    return None


def _brand_message(hit):
    kind, brand = hit
    official = BRANDS[brand][0]
    if kind == "lookalike":
        return f"The domain looks like a misspelling of '{brand}' ({official})"
    return f"Uses the name '{brand}' but is not an official {brand} address ({official})"


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _subdomains(host):
    labels = host.split(".")
    base = 3 if ".".join(labels[-2:]) in MULTI_SLD else 2
    return max(len(labels) - base, 0)


def extract(url):
    """url must already be normalized (api.validation.normalize_url)."""
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    ip = _is_ip(host)
    low = url.lower()
    tld = host.rsplit(".", 1)[-1] if "." in host and not ip else ""
    f = {
        "url_length": len(url),
        "domain_length": len(host),
        "num_subdomains": 0 if ip else _subdomains(host),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "has_ip": int(ip),
        "num_special_chars": sum(c in SPECIAL for c in url),
        "num_pct_encoded": len(re.findall(r"%[0-9a-fA-F]{2}", url)),
        "keyword_count": sum(k in low for k in KEYWORDS),
        "is_shortener": int(host in SHORTENERS),
        "is_https": int(p.scheme == "https"),
        "has_punycode": int("xn--" in host),
        "has_at_symbol": int("@" in url),
        "path_depth": len([s for s in p.path.split("/") if s]),
        "query_length": len(p.query),
        "digit_ratio": round(sum(c.isdigit() for c in host) / len(host), 4) if host else 0.0,
        "risky_tld": int(tld in RISKY_TLDS),
        "nonstandard_port": int(p.port is not None),
        "host_hyphens": host.count("-"),
        "brand_impersonation": int(brand_match(host) is not None),
    }
    return {k: f[k] for k in FEATURE_NAMES}


def indicators(f, hit=None):
    """Human-readable suspicious patterns. No single indicator decides a verdict."""
    out = []

    def add(cond, msg, sev="medium"):
        if cond:
            out.append({"message": msg, "severity": sev})

    if f["brand_impersonation"]:
        add(True, _brand_message(hit) if hit else "Imitates a well-known brand", "high")
    add(f["has_ip"], "Host is an IP address instead of a domain name", "high")
    add(f["has_at_symbol"], "URL contains an @ symbol, which can hide the real destination", "high")
    add(f["is_shortener"], "URL shortener hides the final destination", "medium")
    add(f["has_punycode"], "Internationalized (punycode) domain, possible look-alike", "medium")
    add(f["keyword_count"] >= 2, "Several sensitive keywords (login, verify, account, ...)", "medium")
    add(f["num_subdomains"] >= 3, "Many subdomains", "medium")
    add(f["host_hyphens"] >= 2, "Several hyphens in the domain", "low")
    add(f["risky_tld"], "Top-level domain often abused (heuristic)", "low")
    add(f["url_length"] > 75, "Unusually long URL", "low")
    add(f["num_pct_encoded"] >= 3, "Heavy percent-encoding", "low")
    add(f["nonstandard_port"], "Non-standard port", "low")
    add(not f["is_https"], "No HTTPS (note: HTTPS alone never proves a site is safe)", "low")
    return out


def analyse(url):
    f = extract(url)
    hit = brand_match((urlsplit(url).hostname or "").lower())
    ind = indicators(f, hit)
    return {"name": "URL Feature Analysis", "status": "ok", "features": f, "indicators": ind,
            "brand_match": {"kind": hit[0], "brand": hit[1]} if hit else None,
            "suspicious": len(ind) >= 2,
            "summary": f"{len(ind)} suspicious indicator(s). A verdict needs several independent indicators."}
