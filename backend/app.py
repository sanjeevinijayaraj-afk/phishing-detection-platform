import logging
import os

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config, new_dev_secret
from database import ScanRepository
from routes.admin_routes import bp as admin_bp
from routes.auth_routes import bp as auth_bp
from routes.scan_routes import bp as scan_bp
from utils.helpers import limiter

CSRF_HEADER, CSRF_VALUE = "X-Requested-With", "PHISHING"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")


def create_app(overrides=None):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # No generic static folder: only the explicit routes below serve files, so stray files
    # (.env, database, models, source) can never be downloaded by URL.
    app = Flask(__name__, static_folder=None)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)

    production = not (app.config.get("TESTING") or os.environ.get("FLASK_ENV") == "development")
    app.config["PRODUCTION"] = production
    if production:
        key = app.config.get("SECRET_KEY") or ""
        if len(key) < 32 or key.startswith("dev-only"):
            raise RuntimeError("Set SECRET_KEY to a random value of at least 32 characters (production mode). "
                               "For local development put FLASK_ENV=development in backend/.env instead.")
    elif not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = new_dev_secret()
    app.config["SESSION_COOKIE_SECURE"] = production
    app.debug = False  # never enabled by the factory
    app.json.sort_keys = False  # keep risk levels in LOW to CRITICAL order in API responses

    origins = app.config["CORS_ORIGINS"]
    if "*" in origins:
        raise RuntimeError("CORS_ORIGINS must list explicit origins; '*' is not allowed.")
    if app.config.get("TRUST_PROXY"):  # behind a proxy every visitor would otherwise share the proxy's IP for rate limits
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config.setdefault("RATELIMIT_DEFAULT", app.config["RATE_LIMIT_DEFAULT"])
    app.extensions["repo"] = ScanRepository(app.config["DATABASE_PATH"])
    limiter.init_app(app)
    app.register_blueprint(scan_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    if origins:  # credentials are never shared cross-origin, so a foreign site cannot use a user's session
        CORS(app, resources={r"/api/*": {"origins": origins}}, supports_credentials=False,
             allow_headers=["Content-Type", CSRF_HEADER], methods=["GET", "POST", "DELETE", "OPTIONS"])

    frontend = app.config["FRONTEND_DIR"]
    assets = os.path.join(frontend, "assets")

    @app.before_request
    def csrf_guard():
        # A custom header cannot be sent cross-site without a CORS preflight, which blocks CSRF on cookie sessions.
        if request.path.startswith("/api/") and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
                return jsonify({"error": {"status": 403, "message": "Missing request header."}}), 403

    @app.after_request
    def security_headers(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        r.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        r.headers["Content-Security-Policy"] = CSP
        if request.path.startswith("/api/"):
            r.headers["Cache-Control"] = "no-store"
        if app.config["PRODUCTION"]:
            r.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return r

    def json_err(code, msg):
        return jsonify({"error": {"status": code, "message": msg}}), code

    @app.errorhandler(Exception)
    def handle_error(e):
        if isinstance(e, HTTPException):
            return json_err(e.code, e.name)
        logging.getLogger("phishing").exception("Unhandled error")  # details stay in logs only
        return json_err(500, "Internal server error.")

    @app.get("/")
    @limiter.exempt
    def index():
        return send_from_directory(frontend, "index.html")

    @app.get("/style.css")
    @limiter.exempt
    def style():
        return send_from_directory(frontend, "style.css")

    @app.get("/script.js")
    @limiter.exempt
    def script():
        return send_from_directory(frontend, "script.js")

    @app.get("/assets/<path:filename>")
    @limiter.exempt
    def asset(filename):
        if any(part.startswith(".") for part in filename.split("/")):
            return json_err(404, "Not Found")
        return send_from_directory(assets, filename)  # path traversal is rejected by send_from_directory

    return app


if __name__ == "__main__":
    # Local development only. Production uses gunicorn (see README) and never runs the debugger.
    create_app().run(host="127.0.0.1", debug=False)
