"""Detection engine: runs the four layers and combines them into one risk assessment.

Risk method (no arbitrary weights): a threat-intelligence match is the strongest evidence; otherwise the model
probability is compared with thresholds learned on a validation split (train_model.py). Layer 1 indicators are not
added on top of the model because the model already uses those features. Missing layers are never treated as safe.
A failed layer is reported as unavailable.
"""
import logging
import os

from detection import explainable_ai as explain
from detection import message_ai
from detection import ml_detector as ml_model
from detection import threat_intelligence as threat_intel
from detection import url_analyzer as url_features

log = logging.getLogger("phishing.engine")

RECS = {
    "LOW": ["No significant threat indicators were found, but this is not a guarantee of safety.",
            "Still check the address bar and avoid entering credentials unless you trust the site."],
    "MODERATE": ["Be careful: some suspicious indicators were found.",
                 "Do not enter passwords or payment details until you verify the site another way."],
    "HIGH": ["Multiple significant indicators were found. Avoid this site.",
             "Open the real service by typing its address yourself instead of using this link."],
    "CRITICAL": ["Do not open this link or enter any information.",
                 "Report it to your IT/security team or the impersonated service."],
    "INCONCLUSIVE": ["There is not enough evidence to classify this URL. Do not treat it as safe.",
                     "Avoid entering credentials on sites you do not trust."],
}


def assess(l1, ti, ml):
    ti_ok, ml_ok = ti["status"] == "ok", ml["status"] == "ok"
    p = ml["probability"] if ml_ok else None
    th = ml.get("thresholds") if ml_ok else None
    missing = [x["name"] for x in (ti, ml) if x["status"] != "ok"]
    note = f" Unavailable: {', '.join(missing)}." if missing else ""
    score = None
    if ti_ok and ti["malicious"]:
        level = "CRITICAL"
        score = max(90, round(p * 100)) if p is not None else 90
        why = "A threat intelligence source lists this URL as malicious, which is strong evidence."
    elif ml_ok and th:
        score = round(p * 100)
        if th.get("critical") is not None and p >= th["critical"]:
            level, why = "CRITICAL", "The model's phishing probability is in the range it validated as very high precision."
        elif p >= th["high"]:
            level, why = "HIGH", "The model's phishing probability is above its validated decision threshold."
        elif p >= th["moderate"]:
            level, why = "MODERATE", "The model's phishing probability is above its validated high-recall threshold."
        elif ti_ok:
            level, why = "LOW", "The model sees no strong phishing indicators and the URL is not in the threat database."
        else:
            level = "INCONCLUSIVE"
            why = "The model sees no strong indicators, but threat intelligence is unavailable, so safety cannot be assumed."
    elif l1["suspicious"]:
        level, why = "MODERATE", "Several suspicious URL patterns were found, but no trained model or threat intelligence confirmed them."
    else:
        level, why = "INCONCLUSIVE", "Insufficient evidence: the detection services that could confirm or clear this URL are unavailable."
    return {"risk_level": level, "risk_score": score, "explanation": why + note, "recommendations": RECS[level],
            "method": "Evidence tiers: threat-intelligence match > validated ML thresholds > URL-pattern indicators."}


def _safe(fn, name, *a):
    try:
        return fn(*a)
    except Exception:
        log.exception("%s failed", name)
        return {"name": name, "status": "unavailable", "reason": f"{name} failed unexpectedly."}


def layer_status():
    try:
        has_model = ml_model.load_bundle() is not None
    except Exception:
        has_model = False
    return {"url_features": "ok",
            "threat_intel": "ok" if os.environ.get("SAFE_BROWSING_API_KEY") else "unavailable",
            "random_forest": "ok" if has_model else "unavailable",
            "shap": "ok" if has_model else "unavailable"}


def analyse(url, ti=None):
    l1 = _safe(url_features.analyse, "URL Feature Analysis", url)
    ti = ti or _safe(threat_intel.check, "Threat Intelligence", url)
    ml = _safe(ml_model.predict, "Random Forest", url)
    sh = _safe(explain.explain, "SHAP Explanation", url) if ml["status"] == "ok" else \
        {"name": "SHAP Explanation", "status": "unavailable", "reason": "Requires the trained Random Forest model."}
    if l1["status"] != "ok":
        l1 = {**l1, "suspicious": False}
    return {"url": url, "layers": {"url_features": l1, "threat_intel": ti, "random_forest": ml, "shap": sh},
            "assessment": assess(l1, ti, ml)}


LEVEL_ORDER = ["LOW", "INCONCLUSIVE", "MODERATE", "HIGH", "CRITICAL"]  # INCONCLUSIVE ranks above LOW: never assume safe
MAX_LINKS = 10


def analyse_message(text):
    """Check every link in a pasted message and the scam-style wording around it."""
    from utils.helpers import URLValidationError, normalize_url
    raw_urls, truncated = message_ai.extract_urls(text, MAX_LINKS)
    flags = message_ai.text_flags(text)
    links, pending = [], []
    for raw in raw_urls:
        try:
            pending.append((raw, normalize_url(raw)))
        except URLValidationError as ex:
            links.append({"input": raw, "error": str(ex)})
    try:  # ONE Safe Browsing request for every link (checking them one by one could time out the request)
        tis = threat_intel.check_many([n for _, n in pending])
    except Exception:
        log.exception("Threat intelligence batch failed")
        tis = {}
    links = [{"input": raw, "report": analyse(n, ti=tis.get(n))} for raw, n in pending] + links
    levels = [x["report"]["assessment"]["risk_level"] for x in links if "report" in x]
    cats = flags["categories"]
    worst = max(levels, key=LEVEL_ORDER.index) if levels else None
    if worst is None:
        level = "MODERATE" if len(cats) >= 2 else "INCONCLUSIVE"
        why = "No scannable link was found in the message."
    else:
        level = worst
        why = f"{len(levels)} link(s) checked; the highest level was {worst}."
    if cats:
        why += " The wording matches " + ", ".join(cats) + " patterns common in scams."
    if len(cats) >= 2 and LEVEL_ORDER.index(level) < LEVEL_ORDER.index("MODERATE"):
        level = "MODERATE"
        why += " Because several scam-style patterns appear together, the overall level is raised to MODERATE."
    if worst is None and level == "INCONCLUSIVE":
        why += " There is not enough evidence either way. Do not treat the message as safe."
    return {"overall": {"risk_level": level, "explanation": why}, "text_flags": flags, "links": links,
            "truncated": truncated}


def system_info():
    """Non-secret facts about how this server is configured (for the admin panel)."""
    info = {"safe_browsing_configured": bool(os.environ.get("SAFE_BROWSING_API_KEY")), "model": None}
    try:
        b = ml_model.load_bundle()
        if b:
            i = b.get("info", {})
            info["model"] = {"thresholds": b["thresholds"], "rows_used": i.get("rows_used"), "source": i.get("source"),
                             "licence": i.get("licence"), "test_metrics": i.get("test_metrics")}
    except Exception:
        info["model_error"] = True
    return info


