import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)


def _load_env_file(path):
    """Tiny .env loader (KEY=VALUE per line). Real environment variables win over the file."""
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8-sig") as fh:  # utf-8-sig: Windows Notepad adds a hidden BOM
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.split(" #")[0].strip().strip('"').strip("'")
            os.environ.setdefault(key.strip(), value)


_load_env_file(os.path.join(BASE_DIR, ".env"))


class Config:
    FRONTEND_DIR = os.path.join(ROOT_DIR, "frontend")
    DATASET_PATH = os.path.join(ROOT_DIR, "dataset", "phishing_dataset.csv")
    MODEL_PATH = os.environ.get("MODEL_PATH") or os.path.join(BASE_DIR, "models", "phishing_model.pkl")
    DATABASE_PATH = os.environ.get("DATABASE_PATH") or os.path.join(BASE_DIR, "data", "phishing.db")
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    CORS_ORIGINS = [o.strip() for o in os.environ.get("CORS_ORIGINS", "").split(",") if o.strip()]
    RATE_LIMIT_DEFAULT = os.environ.get("RATE_LIMIT_DEFAULT", "120 per minute")
    RATE_LIMIT_SCAN = os.environ.get("RATE_LIMIT_SCAN", "20 per minute")
    RATE_LIMIT_MESSAGE = os.environ.get("RATE_LIMIT_MESSAGE", "10 per minute")
    RATE_LIMIT_AUTH = os.environ.get("RATE_LIMIT_AUTH", "10 per minute")
    RATE_LIMIT_REGISTER = os.environ.get("RATE_LIMIT_REGISTER", "5 per hour")
    TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"  # set to 1 only when behind exactly one reverse proxy (Render, etc.)
    MAX_CONTENT_LENGTH = 32 * 1024  # request bodies are tiny; reject anything larger
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(days=7)


def new_dev_secret():
    return secrets.token_hex(32)
