"""Shared helpers: rate limiter, JSON errors, login guard and strict URL validation.

The platform analyses URLs as TEXT. It never fetches them, which is the main SSRF defence.
Literal non-public IPs are rejected so the API cannot be used to probe internal addresses.
"""
import ipaddress
import re
from functools import wraps
from urllib.parse import quote, urlsplit, urlunsplit

from flask import current_app, g, jsonify, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Memory storage is fine for one process; use Redis (storage_uri) with several workers.
limiter = Limiter(get_remote_address, storage_uri="memory://")


def err(status, message):
    return jsonify({"error": {"status": status, "message": message}}), status


def get_current_user():
    """The logged-in user row, re-read from the database on every request so that a disabled or deleted
    account loses access immediately (the session cookie alone is never trusted)."""
    if "_user" not in g:
        uid, user = session.get("uid"), None
        if uid is not None:
            user = current_app.extensions["repo"].get_user(uid)
            if user is None or not user["is_active"]:
                session.clear()
                user = None
        g._user = user
    return g._user


def current_user_id():
    u = get_current_user()
    return u["id"] if u else None


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        if current_user_id() is None:
            return err(401, "Please log in to use this feature.")
        return fn(*a, **k)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        u = get_current_user()
        if u is None:
            return err(401, "Please log in to use this feature.")
        if u["role"] != "admin":
            return err(403, "Administrator access is required.")
        return fn(*a, **k)
    return wrapper


MAX_URL_LENGTH = 2048
_CONTROL = re.compile(r"[\x00-\x20\x7f]")  # whitespace and control characters
_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


# Characters a browser percent-encodes in a URL (WHATWG), so the server and the in-browser fallback agree.
_PATH_ENCODE = set('"<>^`{}')
_QUERY_ENCODE = set("\"<>'")


def _encode(s, extra):
    return "".join(c if (ord(c) < 128 and c not in extra) else quote(c, safe="") for c in s)


class URLValidationError(ValueError):
    pass


def normalize_url(raw):
    if not isinstance(raw, str):
        raise URLValidationError("URL must be a string.")
    raw = raw.strip()
    if not raw:
        raise URLValidationError("Please enter a URL.")
    if len(raw) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL is too long (max {MAX_URL_LENGTH} characters).")
    if _CONTROL.search(raw):
        raise URLValidationError("URL must not contain spaces or control characters.")
    if not _SCHEME.match(raw):
        if "://" in raw or raw.lower().startswith(("javascript:", "data:", "file:", "mailto:")):
            raise URLValidationError("Only http and https URLs can be analysed.")
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port  # raises ValueError if invalid
    except ValueError:
        raise URLValidationError("This is not a valid URL.")
    if parts.scheme.lower() not in ("http", "https"):
        raise URLValidationError("Only http and https URLs can be analysed.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise URLValidationError("The URL needs a host name.")
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise URLValidationError("Private, loopback and reserved IP addresses cannot be scanned.")
    except URLValidationError:
        raise
    except ValueError:
        if "." not in host:
            raise URLValidationError("The URL needs a valid domain name.")
        try:
            host = host.encode("idna").decode("ascii")  # internationalized names become xn-- (punycode), like browsers do
        except UnicodeError:
            raise URLValidationError("The domain name is not valid.")
    netloc = host if ":" not in host else f"[{host}]"
    if "@" in parts.netloc:
        netloc = parts.netloc.rpartition("@")[0] + "@" + netloc  # kept: credentials in URLs are a phishing signal
    if port and not ((parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443)):
        netloc += f":{port}"
    path = _encode(parts.path or "/", _PATH_ENCODE)
    query = _encode(parts.query, _QUERY_ENCODE)
    return urlunsplit((parts.scheme.lower(), netloc, path, query, ""))
