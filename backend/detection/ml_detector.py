"""Layer 3: Random Forest inference. Loads the artifact written by train_model.py."""
import hashlib
import hmac
import os
import threading

import joblib
import pandas as pd

from config import Config
from detection.url_analyzer import extract

NAME = "Random Forest"
_lock = threading.Lock()
_cache = {"key": None, "bundle": None}


def model_path():
    return os.environ.get("MODEL_PATH") or Config.MODEL_PATH


def load_bundle():
    path = model_path()
    if not os.path.exists(path):
        return None
    key = (path, os.path.getmtime(path))
    with _lock:
        if _cache["key"] != key:
            expected = os.environ.get("MODEL_SHA256", "").strip().lower()
            if expected:
                with open(path, "rb") as fh:
                    actual = hashlib.sha256(fh.read()).hexdigest()
                if not hmac.compare_digest(actual, expected):
                    raise ValueError("Model file does not match MODEL_SHA256; refusing to load it.")
            _cache.update(key=key, bundle=joblib.load(path))
        return _cache["bundle"]


def frame(bundle, features):
    return pd.DataFrame([features])[bundle["feature_names"]]


def predict(url):
    bundle = load_bundle()
    if bundle is None:
        return {"name": NAME, "status": "unavailable",
                "reason": "No trained model found. Run train_model.py (see README)."}
    f = extract(url)
    p = float(bundle["model"].predict_proba(frame(bundle, f))[0][1])  # class 1 = phishing
    return {"name": NAME, "status": "ok", "probability": round(p, 4),
            "prediction": "phishing" if p >= bundle["thresholds"]["high"] else "legitimate",
            "thresholds": bundle["thresholds"], "model_info": bundle.get("info", {})}
