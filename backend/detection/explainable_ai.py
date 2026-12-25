"""Layer 4: SHAP explanation of the Random Forest prediction.

SHAP explains the MODEL. It does not verify whether a website is malicious.
"""
import threading

from detection import ml_detector as ml_model
from detection.url_analyzer import LABELS, extract

NAME = "SHAP Explanation"
_lock = threading.Lock()
_cache = {"id": None, "explainer": None}


def _explainer(bundle):
    import shap
    with _lock:
        if _cache["id"] != id(bundle):
            _cache.update(id=id(bundle), explainer=shap.TreeExplainer(bundle["model"]))
        return _cache["explainer"]


def explain(url, top=8):
    bundle = ml_model.load_bundle()
    if bundle is None:
        return {"name": NAME, "status": "unavailable", "reason": "Requires the trained Random Forest model."}
    try:
        import numpy as np
        f = extract(url)
        X = ml_model.frame(bundle, f)
        ex = _explainer(bundle)
        sv = ex.shap_values(X)
        if isinstance(sv, list):
            sv = sv[1]
        sv = np.asarray(sv)
        row = sv[0, :, 1] if sv.ndim == 3 else sv[0]
        base = ex.expected_value
        base = float(np.asarray(base).ravel()[-1])
        proba = float(bundle["model"].predict_proba(X)[0][1])
        total = base + float(row.sum())
        names = bundle["feature_names"]
        contribs = sorted(({"feature": n, "label": LABELS.get(n, n), "value": f[n], "shap": round(float(v), 4)}
                           for n, v in zip(names, row)), key=lambda c: abs(c["shap"]), reverse=True)[:top]
        return {"name": NAME, "status": "ok", "base_value": round(base, 4), "contributions": contribs,
                "additivity_ok": abs(total - proba) < 1e-3,
                "note": "Positive values push the model toward phishing, negative toward legitimate. "
                        "This explains the model's output only; it is not external evidence."}
    except Exception:
        import logging
        logging.getLogger("phishing.shap").exception("SHAP failed")
        return {"name": NAME, "status": "unavailable", "reason": "SHAP explanation failed."}
