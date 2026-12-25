"""SQLite access behind a small repository class so another database can replace it later."""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    submitted_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    created_at TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_score REAL,                       -- NULL when inconclusive
    report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    last_login_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    admin_id INTEGER,
    action TEXT NOT NULL,
    target_user_id INTEGER,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_risk ON scans(risk_level);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id);
"""
RISK_LEVELS = ("LOW", "MODERATE", "HIGH", "CRITICAL", "INCONCLUSIVE")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ago(**kw):
    return (datetime.now(timezone.utc) - timedelta(**kw)).isoformat(timespec="seconds")


def _like(q):
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class ScanRepository:
    def __init__(self, path):
        self.path = path
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, mode=0o700, exist_ok=True)
        with self._db() as c:
            c.executescript(SCHEMA)
            cols = {r["name"] for r in c.execute("PRAGMA table_info(users)")}  # migrate databases from older versions
            if "role" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
            if "is_active" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
            if "last_login_at" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")
        try:
            os.chmod(path, 0o600)  # database readable by the app user only
        except OSError:
            pass

    @contextmanager
    def _db(self):
        """Commit on success, roll back on error, and ALWAYS close (an unclosed SQLite connection keeps the file locked on Windows)."""
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()

    # ---------------- scans
    @staticmethod
    def _row(r, full=False):
        d = {"id": r["id"], "url": r["normalized_url"], "created_at": r["created_at"],
             "risk_level": r["risk_level"], "risk_score": r["risk_score"]}
        if full:
            d["submitted_url"] = r["submitted_url"]
            d["report"] = json.loads(r["report_json"])
        return d

    def add(self, submitted, normalized, risk_level, risk_score, report, user_id=None):
        with self._db() as c:
            cur = c.execute(
                "INSERT INTO scans(user_id,submitted_url,normalized_url,created_at,risk_level,risk_score,report_json)"
                " VALUES(?,?,?,?,?,?,?)",
                (user_id, submitted, normalized, _now(), risk_level, risk_score, json.dumps(report)))
            return cur.lastrowid

    def get(self, scan_id, user_id=None):
        with self._db() as c:
            r = c.execute("SELECT * FROM scans WHERE id=? AND user_id IS ?", (scan_id, user_id)).fetchone()
        return self._row(r, full=True) if r else None

    def list(self, q="", risk=None, limit=50, offset=0, user_id=None):
        sql, args = "SELECT * FROM scans WHERE user_id IS ?", [user_id]
        if q:
            sql += " AND normalized_url LIKE ? ESCAPE '\\'"
            args.append(_like(q))
        if risk:
            sql += " AND risk_level=?"
            args.append(risk)
        sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
        args += [limit, offset]
        with self._db() as c:
            return [self._row(r) for r in c.execute(sql, args).fetchall()]

    def delete(self, scan_id, user_id=None):
        with self._db() as c:
            return c.execute("DELETE FROM scans WHERE id=? AND user_id IS ?", (scan_id, user_id)).rowcount > 0

    def stats(self, user_id=None):
        with self._db() as c:
            rows = c.execute("SELECT risk_level, COUNT(*) n FROM scans WHERE user_id IS ? GROUP BY risk_level",
                             (user_id,)).fetchall()
            recent = c.execute("SELECT * FROM scans WHERE user_id IS ? ORDER BY id DESC LIMIT 5", (user_id,)).fetchall()
        dist = {k: 0 for k in RISK_LEVELS}
        dist.update({r["risk_level"]: r["n"] for r in rows})
        return dist, [self._row(r) for r in recent]

    # ---------------- users
    def create_user(self, email, password_hash):
        try:
            with self._db() as c:
                return c.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",
                                 (email, password_hash, _now())).lastrowid
        except sqlite3.IntegrityError:
            raise ValueError("email exists")

    def get_user_by_email(self, email):
        with self._db() as c:
            return c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    def get_user(self, user_id):
        with self._db() as c:
            return c.execute("SELECT id,email,role,is_active FROM users WHERE id=?", (user_id,)).fetchone()

    def touch_login(self, user_id):
        with self._db() as c:
            c.execute("UPDATE users SET last_login_at=? WHERE id=?", (_now(), user_id))

    def set_role(self, email, role):
        with self._db() as c:
            return c.execute("UPDATE users SET role=? WHERE email=?", (role, email)).rowcount > 0

    def set_active(self, user_id, active):
        with self._db() as c:
            return c.execute("UPDATE users SET is_active=? WHERE id=?", (1 if active else 0, user_id)).rowcount > 0

    def delete_user(self, user_id):
        with self._db() as c:
            c.execute("DELETE FROM scans WHERE user_id=?", (user_id,))
            return c.execute("DELETE FROM users WHERE id=?", (user_id,)).rowcount > 0

    def all_users(self):
        with self._db() as c:
            return c.execute("SELECT id,email,role,is_active,created_at,last_login_at FROM users ORDER BY id").fetchall()

    # ---------------- admin views
    def users_overview(self, q="", limit=50, offset=0):
        since = _ago(days=30)
        sql = """SELECT u.id,u.email,u.role,u.is_active,u.created_at,u.last_login_at,
                 COUNT(s.id) AS total,
                 SUM(CASE WHEN s.created_at>=? THEN 1 ELSE 0 END) AS n30,
                 SUM(CASE WHEN s.created_at>=? AND s.risk_level='CRITICAL' THEN 1 ELSE 0 END) AS crit30,
                 SUM(CASE WHEN s.created_at>=? AND s.risk_level='HIGH' THEN 1 ELSE 0 END) AS high30,
                 SUM(CASE WHEN s.created_at>=? AND s.risk_level='MODERATE' THEN 1 ELSE 0 END) AS mod30,
                 MAX(s.created_at) AS last_scan
                 FROM users u LEFT JOIN scans s ON s.user_id=u.id"""
        args = [since] * 4
        if q:
            sql += " WHERE u.email LIKE ? ESCAPE '\\'"
            args.append(_like(q))
        sql += " GROUP BY u.id ORDER BY u.id DESC LIMIT ? OFFSET ?"
        args += [limit, offset]
        with self._db() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]

    def user_detail(self, user_id):
        since = _ago(days=30)
        with self._db() as c:
            u = c.execute("SELECT id,email,role,is_active,created_at,last_login_at FROM users WHERE id=?",
                          (user_id,)).fetchone()
            if not u:
                return None
            dist = {k: 0 for k in RISK_LEVELS}
            for r in c.execute("SELECT risk_level, COUNT(*) n FROM scans WHERE user_id=? GROUP BY risk_level", (user_id,)):
                dist[r["risk_level"]] = r["n"]
            d30 = {k: 0 for k in RISK_LEVELS}
            for r in c.execute("SELECT risk_level, COUNT(*) n FROM scans WHERE user_id=? AND created_at>=? GROUP BY risk_level",
                               (user_id, since)):
                d30[r["risk_level"]] = r["n"]
            flagged = c.execute("SELECT * FROM scans WHERE user_id=? AND risk_level IN ('MODERATE','HIGH','CRITICAL') "
                                "ORDER BY id DESC LIMIT 10", (user_id,)).fetchall()
        return {"user": dict(u), "distribution": dist, "distribution_30d": d30,
                "flagged": [self._row(r) for r in flagged]}

    def overview(self):
        with self._db() as c:
            one = lambda sql, *a: c.execute(sql, a).fetchone()[0]
            dist = {k: 0 for k in RISK_LEVELS}
            for r in c.execute("SELECT risk_level, COUNT(*) n FROM scans GROUP BY risk_level"):
                dist[r["risk_level"]] = r["n"]
            hosts = {}
            for r in c.execute("SELECT normalized_url, user_id FROM scans WHERE risk_level IN ('MODERATE','HIGH','CRITICAL') "
                               "AND created_at>=? ORDER BY id DESC LIMIT 5000", (_ago(days=30),)):
                h = urlsplit(r["normalized_url"]).hostname or ""
                if h:
                    e = hosts.setdefault(h, [0, set()])
                    e[0] += 1
                    e[1].add(r["user_id"])
            top = sorted(hosts.items(), key=lambda kv: (-kv[1][0], kv[0]))[:8]
            return {
                "top_domains": [{"host": h, "scans": v[0], "users": len(v[1])} for h, v in top],
                "users_total": one("SELECT COUNT(*) FROM users"),
                "users_active": one("SELECT COUNT(*) FROM users WHERE is_active=1"),
                "users_disabled": one("SELECT COUNT(*) FROM users WHERE is_active=0"),
                "admins": one("SELECT COUNT(*) FROM users WHERE role='admin'"),
                "new_users_7d": one("SELECT COUNT(*) FROM users WHERE created_at>=?", _ago(days=7)),
                "scans_total": one("SELECT COUNT(*) FROM scans"),
                "scans_24h": one("SELECT COUNT(*) FROM scans WHERE created_at>=?", _ago(hours=24)),
                "risk_distribution": dist,
            }

    # ---------------- audit log
    def audit_add(self, admin_id, action, target_user_id=None, detail=None):
        with self._db() as c:
            c.execute("INSERT INTO audit_log(created_at,admin_id,action,target_user_id,detail) VALUES(?,?,?,?,?)",
                      (_now(), admin_id, action, target_user_id, detail))

    def audit_list(self, limit=50, offset=0):
        with self._db() as c:
            rows = c.execute("SELECT a.id,a.created_at,a.action,a.detail,adm.email AS admin_email "
                             "FROM audit_log a LEFT JOIN users adm ON adm.id=a.admin_id "
                             "ORDER BY a.id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def ping(self):
        with self._db() as c:
            c.execute("SELECT 1")
