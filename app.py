import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import sqlite3
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import click
from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.datastructures import CallbackDict
from werkzeug.wrappers import Response
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


SCHEMA = """
CREATE TABLE IF NOT EXISTS server_sessions (
    session_id TEXT PRIMARY KEY,
    session_data TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    original_name TEXT NOT NULL,
    storage_name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE TABLE IF NOT EXISTS shares (
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id),
    permission TEXT NOT NULL CHECK (permission IN ('view', 'download')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (document_id, user_id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER REFERENCES users(id),
    actor_label TEXT NOT NULL,
    action TEXT NOT NULL,
    document_id TEXT,
    occurred_at TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_key TEXT PRIMARY KEY,
    failed_count INTEGER NOT NULL DEFAULT 0,
    window_started_at TEXT NOT NULL,
    blocked_until TEXT
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;
"""


class ServerSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None, new=False):
        def on_update(_session):
            self.modified = True

        super().__init__(initial, on_update)
        self.sid = sid
        self.new = new
        self.modified = False
        self.previous_sid = None

    def regenerate(self):
        self.previous_sid = self.sid
        self.sid = secrets.token_urlsafe(32)
        self.new = True


class SQLiteSessionInterface(SessionInterface):
    session_lifetime_seconds = 8 * 60 * 60

    def _connect(self, app):
        connection = sqlite3.connect(app.config["DATABASE"])
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def open_session(self, app, request):
        sid = request.cookies.get(self.get_cookie_name(app))
        if sid:
            connection = self._connect(app)
            try:
                row = connection.execute(
                    "SELECT session_data, expires_at FROM server_sessions WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                if row and row[1] > _now():
                    try:
                        return ServerSession(json.loads(row[0]), sid=sid)
                    except (json.JSONDecodeError, TypeError):
                        connection.execute(
                            "DELETE FROM server_sessions WHERE session_id = ?", (sid,)
                        )
                        connection.commit()
                elif row:
                    connection.execute(
                        "DELETE FROM server_sessions WHERE session_id = ?", (sid,)
                    )
                    connection.commit()
            finally:
                connection.close()
        return ServerSession(sid=secrets.token_urlsafe(32), new=True)

    def save_session(self, app, session, response: Response):
        cookie_name = self.get_cookie_name(app)
        connection = self._connect(app)
        try:
            if not session:
                connection.execute(
                    "DELETE FROM server_sessions WHERE session_id = ?", (session.sid,)
                )
                if session.previous_sid:
                    connection.execute(
                        "DELETE FROM server_sessions WHERE session_id = ?",
                        (session.previous_sid,),
                    )
                connection.commit()
                response.delete_cookie(
                    cookie_name,
                    domain=self.get_cookie_domain(app),
                    path=self.get_cookie_path(app),
                    secure=app.config["SESSION_COOKIE_SECURE"],
                    httponly=app.config["SESSION_COOKIE_HTTPONLY"],
                    samesite=app.config["SESSION_COOKIE_SAMESITE"],
                )
                return
            expires_at = datetime.fromtimestamp(
                datetime.now(timezone.utc).timestamp()
                + self.session_lifetime_seconds,
                timezone.utc,
            ).isoformat(timespec="microseconds")
            connection.execute(
                """INSERT INTO server_sessions (session_id, session_data, expires_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(session_id) DO UPDATE SET
                   session_data = excluded.session_data,
                   expires_at = excluded.expires_at""",
                (
                    session.sid,
                    json.dumps(dict(session), separators=(",", ":")),
                    expires_at,
                ),
            )
            if session.previous_sid:
                connection.execute(
                    "DELETE FROM server_sessions WHERE session_id = ?",
                    (session.previous_sid,),
                )
            connection.commit()
            response.set_cookie(
                cookie_name,
                session.sid,
                max_age=self.session_lifetime_seconds,
                httponly=app.config["SESSION_COOKIE_HTTPONLY"],
                secure=app.config["SESSION_COOKIE_SECURE"],
                samesite=app.config["SESSION_COOKIE_SAMESITE"],
                domain=self.get_cookie_domain(app),
                path=self.get_cookie_path(app),
            )
        finally:
            connection.close()


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


LOGIN_RATE_LIMIT = 5
LOGIN_RATE_WINDOW_SECONDS = 900
LOGIN_RATE_BLOCK_SECONDS = 900


def _login_attempt_key(identifier):
    return hashlib.sha256(identifier.encode("utf-8")).hexdigest()


def _login_is_blocked(identifier):
    key = _login_attempt_key(identifier)
    now = datetime.now(timezone.utc)

    row = get_db().execute(
        "SELECT blocked_until FROM login_attempts WHERE attempt_key = ?",
        (key,),
    ).fetchone()

    if not row or not row["blocked_until"]:
        return False

    blocked_until = datetime.fromisoformat(row["blocked_until"])

    if now >= blocked_until:
        get_db().execute(
            "DELETE FROM login_attempts WHERE attempt_key = ?",
            (key,),
        )
        get_db().commit()
        return False

    return True


def _record_login_failure(identifier):
    db = get_db()
    key = _login_attempt_key(identifier)
    now = datetime.now(timezone.utc)

    db.execute("BEGIN IMMEDIATE")

    try:
        row = db.execute(
            "SELECT * FROM login_attempts WHERE attempt_key = ?",
            (key,),
        ).fetchone()

        if row:
            started = datetime.fromisoformat(row["window_started_at"])

            if (now - started).total_seconds() >= LOGIN_RATE_WINDOW_SECONDS:
                count = 1
                started = now
            else:
                count = row["failed_count"] + 1
        else:
            count = 1
            started = now

        blocked_until = None

        if count >= LOGIN_RATE_LIMIT:
            blocked_until = (
            now + timedelta(seconds=LOGIN_RATE_BLOCK_SECONDS)
            ).isoformat()

        db.execute(
            """
            INSERT INTO login_attempts
                (attempt_key, failed_count, window_started_at, blocked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(attempt_key) DO UPDATE SET
                failed_count = excluded.failed_count,
                window_started_at = excluded.window_started_at,
                blocked_until = excluded.blocked_until
            """,
            (key, count, started.isoformat(), blocked_until),
        )

        db.commit()

    except Exception:
        db.rollback()
        raise


def _clear_login_failures(identifier):
    key = _login_attempt_key(identifier)

    get_db().execute(
        "DELETE FROM login_attempts WHERE attempt_key = ?",
        (key,),
    )
    get_db().commit()


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 5000")
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    document_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(documents)")
    }
    if "deleted_at" not in document_columns:
        db.execute("ALTER TABLE documents ADD COLUMN deleted_at TEXT")
    db.commit()


def _audit_digest(
    previous_hash, actor_id, actor_label, action, document_id, occurred_at
):
    payload = json.dumps(
        [previous_hash, actor_id, actor_label, action, document_id, occurred_at],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(
        current_app.config["AUDIT_HMAC_KEY"].encode("utf-8"),
        payload,
        hashlib.sha256,
    ).hexdigest()


def record_audit(action, document_id=None, actor_id=None, actor_label=None):
    db = get_db()
    # Never extend a chain that already fails verification. This makes a detected
    # integrity failure fail closed instead of treating a corrupt tail as trusted.
    if not verify_audit_chain():
        raise RuntimeError("Audit log integrity check failed; refusing to append.")
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")
    if actor_label is None:
        actor_label = g.user["email"] if g.get("user") else "anonymous"
        if actor_id is None and g.get("user"):
            actor_id = g.user["id"]
    occurred_at = _now()
    previous = db.execute(
        "SELECT entry_hash FROM audit_log ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    previous_hash = previous["entry_hash"] if previous else "0" * 64
    effective_actor_id = actor_id
    digest = _audit_digest(
        previous_hash,
        effective_actor_id,
        actor_label,
        action,
        document_id,
        occurred_at,
    )
    db.execute(
        """INSERT INTO audit_log
           (actor_id, actor_label, action, document_id, occurred_at,
            previous_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            effective_actor_id,
            actor_label,
            action,
            document_id,
            occurred_at,
            previous_hash,
            digest,
        ),
    )


def verify_audit_chain():
    previous_hash = "0" * 64
    for row in get_db().execute("SELECT * FROM audit_log ORDER BY sequence"):
        expected = _audit_digest(
            previous_hash,
            row["actor_id"],
            row["actor_label"],
            row["action"],
            row["document_id"],
            row["occurred_at"],
        )
        if (
            not hmac.compare_digest(row["previous_hash"], previous_hash)
            or not hmac.compare_digest(row["entry_hash"], expected)
        ):
            return False
        previous_hash = row["entry_hash"]
    return True


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def _require_csrf():
    token = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not hmac.compare_digest(token, expected):
        abort(400, description="Invalid or missing CSRF token.")


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    is_production = os.environ.get("TRUSTVAULT_ENV") == "production"
    secret_key = os.environ.get("TRUSTVAULT_SECRET_KEY")
    audit_key = os.environ.get("TRUSTVAULT_AUDIT_KEY")
    if is_production and (not secret_key or not audit_key):
        raise RuntimeError(
            "TRUSTVAULT_SECRET_KEY and TRUSTVAULT_AUDIT_KEY are required in production."
        )
    app.config.from_mapping(
        SECRET_KEY=secret_key or "local-development-key-change-me",
        AUDIT_HMAC_KEY=audit_key or secret_key or "local-development-audit-key",
        DATABASE=os.environ.get(
            "TRUSTVAULT_DATABASE", str(Path(app.instance_path) / "trustvault.sqlite")
        ),
        UPLOAD_FOLDER=os.environ.get(
            "TRUSTVAULT_UPLOADS", str(Path(app.instance_path) / "uploads")
        ),
        MAX_CONTENT_LENGTH=21 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=is_production,
    )
    if test_config:
        app.config.update(test_config)
    if app.config["SECRET_KEY"] == "local-development-key-change-me":
        app.logger.warning("Using the development session key; configure a secret before deployment.")
    if app.config["AUDIT_HMAC_KEY"] == "local-development-audit-key":
        app.logger.warning("Using the development audit key; configure a secret before deployment.")

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    if not app.config.get("DATABASE") == ":memory:":
        Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)

    app.teardown_appcontext(close_db)
    app.session_interface = SQLiteSessionInterface()
    with app.app_context():
        init_db()

    @app.before_request
    def load_user_and_check_csrf():
        g.user = None
        user_id = session.get("user_id")
        if user_id is not None:
            g.user = get_db().execute(
                "SELECT id, email, role FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if g.user is None:
                session.clear()
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            _require_csrf()

    @app.context_processor
    def template_context():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf_token"], "current_user": g.get("user")}

    @app.after_request
    def security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        if g.get("user"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if len(email) > 254 or "@" not in email:
                flash("Enter a valid email address.", "error")
            elif len(password) < 12:
                flash("Use a password with at least 12 characters.", "error")
            else:
                try:
                    db = get_db()
                    db.execute(
                        "INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)",
                        (email, generate_password_hash(password), _now()),
                    )
                    db.commit()
                    flash("Account created. You can now sign in.", "success")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    get_db().rollback()
                    flash("An account with that email already exists.", "error")
        return render_template("signup.html")

   
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
    
            # Block login attempts when this email is locked.
            if _login_is_blocked(email.lower()):
                flash("Email or password is incorrect.", "error")
                return render_template("login.html")
    
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ? COLLATE NOCASE",
                (email,),
            ).fetchone()
    
            if user and check_password_hash(user["password_hash"], password):
                _clear_login_failures(email.lower())
    
                session.clear()
                session.regenerate()
                session["user_id"] = user["id"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                g.user = user
    
                record_audit(
                    "login",
                    actor_id=user["id"],
                    actor_label=user["email"],
                )
                get_db().commit()
                return redirect(url_for("dashboard"))
    
            _record_login_failure(email.lower())
    
            record_audit(
                "login_failed",
                actor_label=email[:254] if email else "unknown",
                actor_id=None,
            )
            get_db().commit()
    
            flash("Email or password is incorrect.", "error")
    
        return render_template("login.html")


    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/documents")
    @login_required
    def dashboard():
        db = get_db()
        owned = db.execute(
            """SELECT d.*, NULL AS permission FROM documents d
               WHERE d.owner_id = ? AND d.deleted_at IS NULL
               ORDER BY d.created_at DESC""",
            (g.user["id"],),
        ).fetchall()
        shared = db.execute(
            """SELECT d.*, s.permission FROM documents d
               JOIN shares s ON s.document_id = d.id
               WHERE s.user_id = ? ORDER BY d.created_at DESC""",
            (g.user["id"],),
        ).fetchall()
        shares_by_document = {}
        for document in owned:
            shares_by_document[document["id"]] = db.execute(
                """SELECT s.user_id, u.email, s.permission FROM shares s
                   JOIN users u ON u.id = s.user_id
                   WHERE s.document_id = ? ORDER BY u.email""",
                (document["id"],),
            ).fetchall()
        return render_template(
            "dashboard.html",
            owned=owned,
            shared=shared,
            shares_by_document=shares_by_document,
        )

    @app.post("/documents/upload")
    @login_required
    def upload():
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            flash("Choose a file to upload.", "error")
            return redirect(url_for("dashboard"))
        original_name = secure_filename(uploaded.filename)
        if not original_name:
            flash("That filename is not supported.", "error")
            return redirect(url_for("dashboard"))
        document_id = str(uuid.uuid4())
        storage_name = str(uuid.uuid4())
        upload_path = Path(current_app.config["UPLOAD_FOLDER"]) / storage_name
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=current_app.config["UPLOAD_FOLDER"], delete=False
            ) as temporary:
                temporary_path = Path(temporary.name)
                uploaded.save(temporary)
            os.replace(temporary_path, upload_path)
            db = get_db()
            db.execute(
                """INSERT INTO documents
                   (id, owner_id, original_name, storage_name, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (document_id, g.user["id"], original_name, storage_name, _now()),
            )
            record_audit("upload", document_id)
            db.commit()
        except Exception:
            get_db().rollback()
            upload_path.unlink(missing_ok=True)
            if temporary_path:
                temporary_path.unlink(missing_ok=True)
            raise
        flash("Document uploaded privately.", "success")
        return redirect(url_for("dashboard"))

    def document_access(document_id, download=False):
        db = get_db()
        document = db.execute(
            "SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL",
            (document_id,),
        ).fetchone()
        if document is None:
            abort(404)
        # Admin status grants audit visibility, never document-content access.
        # A non-owner must have an explicit row in shares.
        if document["owner_id"] == g.user["id"]:
            return document
        share = db.execute(
            "SELECT permission FROM shares WHERE document_id = ? AND user_id = ?",
            (document_id, g.user["id"]),
        ).fetchone()
        if share is None or (download and share["permission"] != "download"):
            abort(404)
        return document

    @app.get("/documents/<document_id>/view")
    @login_required
    def view_document(document_id):
        document = document_access(document_id)
        path = Path(current_app.config["UPLOAD_FOLDER"]) / document["storage_name"]
        if not path.is_file():
            abort(404)
        record_audit("view", document_id)
        get_db().commit()
        response = send_file(
            path,
            mimetype=mimetypes.guess_type(document["original_name"])[0] or "application/octet-stream",
            as_attachment=False,
            download_name=document["original_name"],
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; sandbox; style-src 'unsafe-inline'; "
            "img-src data:; frame-ancestors 'none'"
        )
        return response

    @app.get("/documents/<document_id>/download")
    @login_required
    def download_document(document_id):
        document = document_access(document_id, download=True)
        path = Path(current_app.config["UPLOAD_FOLDER"]) / document["storage_name"]
        if not path.is_file():
            abort(404)
        record_audit("download", document_id)
        get_db().commit()
        response = send_file(
            path,
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=document["original_name"],
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/documents/<document_id>/share")
    @login_required
    def share_document(document_id):
        db = get_db()
        document = db.execute(
            """SELECT id FROM documents
               WHERE id = ? AND owner_id = ? AND deleted_at IS NULL""",
            (document_id, g.user["id"]),
        ).fetchone()
        # Only the recorded owner may change sharing permissions.
        if document is None:
            abort(404)
        email = request.form.get("email", "").strip()
        permission = request.form.get("permission", "")
        recipient = db.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE", (email,)
        ).fetchone()
        if recipient is None or permission not in {"view", "download"}:
            flash("Choose an existing user and a valid permission.", "error")
            return redirect(url_for("dashboard"))
        if recipient["id"] == g.user["id"]:
            flash("You already own this document.", "error")
            return redirect(url_for("dashboard"))
        db.execute(
            """INSERT INTO shares (document_id, user_id, permission, created_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(document_id, user_id) DO UPDATE SET
               permission = excluded.permission, created_at = excluded.created_at""",
            (document_id, recipient["id"], permission, _now()),
        )
        record_audit("share", document_id)
        db.commit()
        flash("Access granted.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/documents/<document_id>/revoke/<int:user_id>")
    @login_required
    def revoke_document(document_id, user_id):
        db = get_db()
        document = db.execute(
            """SELECT id FROM documents
               WHERE id = ? AND owner_id = ? AND deleted_at IS NULL""",
            (document_id, g.user["id"]),
        ).fetchone()
        # Only the recorded owner may revoke a grant.
        if document is None:
            abort(404)
        result = db.execute(
            "DELETE FROM shares WHERE document_id = ? AND user_id = ?",
            (document_id, user_id),
        )
        if result.rowcount:
            record_audit("revoke", document_id)
            db.commit()
        else:
            db.rollback()
            abort(404)
        flash("Access revoked immediately.", "success")
        return redirect(url_for("dashboard"))

    @app.post("/documents/<document_id>/delete")
    @login_required
    def delete_document(document_id):
        db = get_db()
        document = db.execute(
            """SELECT * FROM documents
               WHERE id = ? AND owner_id = ? AND deleted_at IS NULL""",
            (document_id, g.user["id"]),
        ).fetchone()
        # Only the recorded owner may delete a document.
        if document is None:
            abort(404)
        record_audit("delete", document_id)
        db.execute("DELETE FROM shares WHERE document_id = ?", (document_id,))
        db.execute(
            "UPDATE documents SET deleted_at = ? WHERE id = ?",
            (_now(), document_id),
        )
        db.commit()
        (Path(current_app.config["UPLOAD_FOLDER"]) / document["storage_name"]).unlink(
            missing_ok=True
        )
        flash("Document deleted.", "success")
        return redirect(url_for("dashboard"))

    @app.get("/documents/<document_id>/audit")
    @login_required
    def document_audit(document_id):
        db = get_db()
        document = db.execute(
            "SELECT id, original_name FROM documents WHERE id = ?", (document_id,)
        ).fetchone()
        if document is None:
            abort(404)
        if g.user["role"] != "admin":
            owner = db.execute(
                "SELECT 1 FROM documents WHERE id = ? AND owner_id = ?",
                (document_id, g.user["id"]),
            ).fetchone()
            if owner is None:
                abort(404)
        entries = db.execute(
            "SELECT * FROM audit_log WHERE document_id = ? ORDER BY sequence DESC",
            (document_id,),
        ).fetchall()
        return render_template(
            "audit.html",
            document=document,
            entries=entries,
            chain_valid=verify_audit_chain(),
        )

    @app.get("/admin/audit")
    @login_required
    def admin_audit_index():
        if g.user["role"] != "admin":
            abort(403)
        documents = get_db().execute(
            """SELECT d.id, d.original_name, d.deleted_at, u.email AS owner_email
               FROM documents d JOIN users u ON u.id = d.owner_id
               ORDER BY d.created_at DESC"""
        ).fetchall()
        return render_template("admin_audit.html", documents=documents)

    @app.cli.command("make-admin")
    @click.argument("email")
    def make_admin(email):
        """Promote an existing account to administrator from a trusted shell."""
        db = get_db()
        result = db.execute(
            "UPDATE users SET role = 'admin' WHERE email = ? COLLATE NOCASE",
            (email,),
        )
        if result.rowcount != 1:
            db.rollback()
            raise click.ClickException("No account found for that email.")
        db.commit()
        click.echo("Administrator role granted.")

    return app


app = create_app()


if __name__ == "__main__":
    app.run()
