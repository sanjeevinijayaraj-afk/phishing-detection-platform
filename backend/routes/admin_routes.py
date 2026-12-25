"""Admin panel API. Every route re-checks the admin role in the database on each request.

Privacy: an admin sees per-user counts and a simple exposure level. Opening one user's flagged links is written to the
audit log. Tell your users in a privacy notice that scans are stored. Admin accounts themselves are created and removed
only with manage.py on the server, so no web request can grant admin rights.
"""
import logging
from urllib.parse import urlsplit

from flask import Blueprint, current_app, jsonify, request

from detection import engine
from utils.helpers import admin_required, current_user_id, err

bp = Blueprint("admin", __name__, url_prefix="/api/admin")
log = logging.getLogger("phishing.admin")


def repo():
    return current_app.extensions["repo"]


def user_risk(total, crit, high, mod):
    """Simple, documented exposure level from the last 30 days of saved scans.

    It describes how many risky links this person ran into, NOT whether the person is malicious.
    HIGH: any critical link or 3+ critical/high links. ELEVATED: any high link or 3+ moderate links. Otherwise LOW.
    """
    if total == 0:
        return "NO DATA", "No saved scans in the last 30 days."
    parts = [f"{n} {name}" for n, name in ((crit, "critical"), (high, "high"), (mod, "moderate")) if n]
    detail = f"{', '.join(parts) if parts else 'none flagged'} out of {total} link(s) scanned in the last 30 days."
    if crit >= 1 or crit + high >= 3:
        return "HIGH", detail
    if high >= 1 or mod >= 3:
        return "ELEVATED", detail
    return "LOW", detail


def _mask(url):
    """Show where a link points but hide its query string, fragment and any user:password part (they can hold tokens)."""
    p = urlsplit(url)
    host = (p.hostname or "") + (f":{p.port}" if p.port else "")
    return f"{p.scheme}://{'***@' if '@' in p.netloc else ''}{host}{p.path}" + ("?..." if p.query else "")


def _row(r):
    n30, crit, high, mod = (r.get("n30") or 0), (r.get("crit30") or 0), (r.get("high30") or 0), (r.get("mod30") or 0)
    level, why = user_risk(n30, crit, high, mod)
    return {"id": r["id"], "email": r["email"], "role": r["role"], "is_active": bool(r["is_active"]),
            "created_at": r["created_at"], "last_login_at": r["last_login_at"], "last_scan_at": r.get("last_scan"),
            "scans_total": r.get("total") or 0, "scans_30d": n30, "risk_level": level, "risk_reason": why}


def _page():
    try:
        return min(max(int(request.args.get("limit", 50)), 1), 200), max(int(request.args.get("offset", 0)), 0), None
    except ValueError:
        return 0, 0, err(400, "limit and offset must be integers.")


def _target(uid):
    """The user an admin wants to change, or an error response. Admins cannot change themselves or other admins here."""
    u = repo().get_user(uid)
    if u is None:
        return None, err(404, "User not found.")
    if uid == current_user_id():
        return None, err(400, "You cannot change your own account here.")
    if u["role"] == "admin":
        return None, err(403, "Admin accounts are managed with manage.py on the server.")
    return u, None


@bp.get("/overview")
@admin_required
def overview():
    data = repo().overview()
    data["system"] = {"layers": engine.layer_status(), **engine.system_info()}
    return jsonify(data)


@bp.get("/users")
@admin_required
def users():
    limit, offset, bad = _page()
    if bad:
        return bad
    rows = repo().users_overview(q=request.args.get("q", "")[:100], limit=limit, offset=offset)
    return jsonify({"items": [_row(r) for r in rows], "limit": limit, "offset": offset})


@bp.get("/users/<int:uid>")
@admin_required
def user_detail(uid):
    d = repo().user_detail(uid)
    if d is None:
        return err(404, "User not found.")
    d30 = d["distribution_30d"]
    total = sum(d30.values())
    level, why = user_risk(total, d30["CRITICAL"], d30["HIGH"], d30["MODERATE"])
    repo().audit_add(current_user_id(), "view_user", uid, d["user"]["email"])  # opening a user's flagged links is logged
    d["flagged"] = [{**f, "url": _mask(f["url"])} for f in d["flagged"]]
    return jsonify({**d, "risk_level": level, "risk_reason": why})


@bp.post("/users/<int:uid>/disable")
@admin_required
def disable_user(uid):
    u, bad = _target(uid)
    if bad:
        return bad
    repo().set_active(uid, False)
    repo().audit_add(current_user_id(), "disable_user", uid, u["email"])
    return jsonify({"ok": True})


@bp.post("/users/<int:uid>/enable")
@admin_required
def enable_user(uid):
    u, bad = _target(uid)
    if bad:
        return bad
    repo().set_active(uid, True)
    repo().audit_add(current_user_id(), "enable_user", uid, u["email"])
    return jsonify({"ok": True})


@bp.delete("/users/<int:uid>")
@admin_required
def delete_user(uid):
    u, bad = _target(uid)
    if bad:
        return bad
    repo().delete_user(uid)  # removes the account and all of its saved scans
    repo().audit_add(current_user_id(), "delete_user", None, u["email"])
    return ("", 204)


@bp.get("/audit")
@admin_required
def audit():
    limit, offset, bad = _page()
    if bad:
        return bad
    return jsonify({"items": repo().audit_list(limit, offset), "limit": limit, "offset": offset})
