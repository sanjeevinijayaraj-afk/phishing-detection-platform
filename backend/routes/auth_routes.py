"""Accounts: registration, login, logout. Passwords are hashed with scrypt (werkzeug); never stored or logged in plain text."""
import logging
import re

from flask import Blueprint, current_app, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from utils.helpers import err, get_current_user, limiter

bp = Blueprint("auth", __name__, url_prefix="/api/auth")
log = logging.getLogger("phishing.auth")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,185}\.[^@\s]{2,}$")
DUMMY_HASH = generate_password_hash("not-a-real-password")  # equalises timing for unknown emails


def repo():
    return current_app.extensions["repo"]


def _creds():
    d = request.get_json(silent=True)
    if not isinstance(d, dict) or not isinstance(d.get("email"), str) or not isinstance(d.get("password"), str):
        return None, None, err(400, "Send JSON with 'email' and 'password'.")
    return d["email"].strip().lower(), d["password"], None


def _start_session(uid):
    session.clear()  # prevents session fixation
    session["uid"] = uid
    session.permanent = True


@bp.post("/register")
@limiter.limit(lambda: current_app.config["RATE_LIMIT_REGISTER"])
def register():
    email, pw, bad = _creds()
    if bad:
        return bad
    if len(email) > 254 or not EMAIL.match(email):
        return err(422, "Enter a valid email address.")
    if not 10 <= len(pw) <= 128:
        return err(422, "Password must be 10 to 128 characters.")
    try:
        uid = repo().create_user(email, generate_password_hash(pw))
    except ValueError:
        return err(409, "An account with this email already exists.")
    _start_session(uid)
    return jsonify({"user": {"id": uid, "email": email, "role": "user"}}), 201


@bp.post("/login")
@limiter.limit(lambda: current_app.config["RATE_LIMIT_AUTH"])
def login():
    email, pw, bad = _creds()
    if bad:
        return bad
    user = repo().get_user_by_email(email) if len(email) <= 254 else None
    ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH, pw[:128])
    if not (user and ok):
        log.warning("failed login attempt")
        return err(401, "Invalid email or password.")
    if not user["is_active"]:
        return err(403, "This account has been disabled. Please contact the administrator.")
    repo().touch_login(user["id"])
    _start_session(user["id"])
    return jsonify({"user": {"id": user["id"], "email": user["email"], "role": user["role"]}})


@bp.post("/logout")
def logout():
    session.clear()
    return ("", 204)


@bp.get("/me")
def me():
    u = get_current_user()
    return jsonify({"user": {"id": u["id"], "email": u["email"], "role": u["role"]} if u else None})
