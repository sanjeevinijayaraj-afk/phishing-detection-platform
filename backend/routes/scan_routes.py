import logging

from flask import Blueprint, current_app, jsonify, request

from database import RISK_LEVELS
from detection import engine as pipeline
from utils.helpers import URLValidationError, current_user_id, err, limiter, login_required, normalize_url

bp = Blueprint("api", __name__, url_prefix="/api")
log = logging.getLogger("phishing.api")


def repo():
    return current_app.extensions["repo"]


@bp.post("/scan")
@limiter.limit(lambda: current_app.config["RATE_LIMIT_SCAN"])
def scan():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "url" not in data:
        return err(400, "Request body must be JSON with a 'url' field.")
    try:
        normalized = normalize_url(data["url"])
    except URLValidationError as e:
        return err(422, str(e))
    report = pipeline.analyse(normalized)
    a = report["assessment"]
    uid = current_user_id()
    if uid is not None:  # only logged-in users get saved history
        report["id"] = repo().add(str(data["url"])[:2048], normalized, a["risk_level"], a["risk_score"], report, user_id=uid)
        report["saved"] = True
    else:
        report["id"], report["saved"] = None, False
    return jsonify(report), 201


@bp.post("/scan/message")
@limiter.limit(lambda: current_app.config["RATE_LIMIT_MESSAGE"])
def scan_message():
    data = request.get_json(silent=True)
    text = data.get("text") if isinstance(data, dict) else None
    if not isinstance(text, str) or not text.strip():
        return err(400, "Request body must be JSON with a non-empty 'text' field.")
    if len(text) > 5000:
        return err(422, "The message is too long (max 5000 characters).")
    result = pipeline.analyse_message(text)  # the message text itself is never stored
    uid = current_user_id()
    for item in result["links"]:
        rep = item.get("report")
        if rep is not None:
            a = rep["assessment"]
            rep["saved"] = uid is not None
            rep["id"] = repo().add(item["input"][:2048], rep["url"], a["risk_level"], a["risk_score"], rep, user_id=uid) if uid is not None else None
    return jsonify(result), 201


@bp.get("/scan/history")
@login_required
def history():
    risk = request.args.get("risk")
    if risk and risk.upper() not in RISK_LEVELS:
        return err(400, "Invalid risk filter.")
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 200)
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        return err(400, "limit and offset must be integers.")
    items = repo().list(q=request.args.get("q", "")[:200], risk=risk.upper() if risk else None,
                        limit=limit, offset=offset, user_id=current_user_id())
    return jsonify({"items": items, "limit": limit, "offset": offset})


@bp.get("/scan/<int:scan_id>")
@login_required
def get_scan(scan_id):
    s = repo().get(scan_id, user_id=current_user_id())  # another user's scan looks the same as a missing one
    return jsonify(s) if s else err(404, "Scan not found.")


@bp.delete("/scan/<int:scan_id>")
@login_required
def delete_scan(scan_id):
    return ("", 204) if repo().delete(scan_id, user_id=current_user_id()) else err(404, "Scan not found.")


@bp.get("/dashboard")
@login_required
def dashboard():
    dist, recent = repo().stats(user_id=current_user_id())
    total = sum(dist.values())
    return jsonify({
        "total_scanned": total,
        "phishing_detected": dist["CRITICAL"],
        "suspicious": dist["MODERATE"] + dist["HIGH"],
        "legitimate": dist["LOW"],
        "inconclusive": dist["INCONCLUSIVE"],
        "risk_distribution": dist,
        "recent": recent,
        "layers": pipeline.layer_status(),
    })


@bp.get("/health")
def health():
    try:
        repo().ping()
        db = "ok"
    except Exception:
        log.exception("health: database check failed")
        db = "error"
    code = 200 if db == "ok" else 503
    return jsonify({"status": "ok" if db == "ok" else "degraded", "database": db,
                    "layers": pipeline.layer_status()}), code
