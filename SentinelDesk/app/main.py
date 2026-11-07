import os, re, hmac, hashlib, secrets, logging, uuid, json, time
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from sqlalchemy import create_engine, String, Integer, Boolean, DateTime, ForeignKey, Text, select, func, and_, delete
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, relationship
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(message)s")
log = logging.getLogger("sentineldesk")

DATABASE_URL = os.environ["DATABASE_URL"]
IP_PEPPER = os.environ["IP_PEPPER"].encode()
TRUST_TAILSCALE_IDENTITY = os.getenv("TRUST_TAILSCALE_IDENTITY", "true").lower() == "true"
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "8"))
APP_ENV = os.getenv("APP_ENV", "production")
ALLOWED_HOSTS = [x.strip() for x in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if x.strip()]

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_size=5, max_overflow=2)
DB = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
# Constant-cost verification for unknown usernames.
DUMMY_HASH = ph.hash(secrets.token_urlsafe(32))

class Base(DeclarativeBase): pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(48), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="analyst")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class WebSession(Base):
    __tablename__ = "web_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username_hash: Mapped[str] = mapped_column(String(64), index=True)
    ip_hash: Mapped[str] = mapped_column(String(64), index=True)
    attempted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    succeeded: Mapped[bool] = mapped_column(Boolean, default=False)

class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(12), default="medium")
    status: Mapped[str] = mapped_column(String(16), default="open")
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    event: Mapped[str] = mapped_column(String(64), index=True)
    target_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ip_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

def utcnow():
    return datetime.now(timezone.utc)

def keyed_hash(value: str) -> str:
    return hmac.new(IP_PEPPER, value.encode(), hashlib.sha256).hexdigest()

def client_ip(request: Request) -> str:
    # Tailscale Serve injects this identity header and strips any client-supplied
    # version of it. The app port is published on host loopback only, so requests
    # cannot bypass Serve from the LAN. Use the authenticated tailnet login as a
    # pseudonymous rate-limit/audit key; keyed_hash() prevents storing it in clear.
    if TRUST_TAILSCALE_IDENTITY:
        identity = request.headers.get("tailscale-user-login", "").strip().lower()
        if re.fullmatch(r"[a-z0-9.!#$%&'*+/=?^_`{|}~@-]{1,254}", identity):
            return "tailscale-user:" + identity
    # Local health checks and requests without a user identity fall back to peer IP.
    peer = request.client.host if request.client else ""
    return peer or "unknown"

def audit(db, actor_id, event, target_id, ip):
    ip_hash = keyed_hash(ip)

    db.add(AuditEvent(
        actor_id=actor_id,
        event=event,
        target_id=target_id,
        ip_hash=ip_hash
    ))

    log.info(json.dumps({
        "event": "security_audit",
        "audit_event": event,
        "actor_id": actor_id,
        "target_id": target_id,
        "ip_hash": ip_hash
    }, separators=(",", ":")))

def session_context(request: Request, db):
    raw = request.cookies.get("__Host-sd_session", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,100}", raw):
        return None, None
    row = db.scalar(select(WebSession).where(
        WebSession.token_hash == hashlib.sha256(raw.encode()).hexdigest(),
        WebSession.expires_at > utcnow()
    ))
    if not row:
        return None, None
    user = db.get(User, row.user_id)
    if not user or not user.active:
        db.delete(row)
        db.commit()
        return None, None
    return user, row

def page(title, body, user=None):
    nav = (f'<span class="muted">Signed in as {html_escape(user.username)} ({html_escape(user.role)})</span>'
           '<form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf}"><button>Sign out</button></form>') if user else '<a href="/login">Sign in</a>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html_escape(title)} · SentinelDesk</title>
<style>
:root{{color-scheme:dark;font-family:system-ui,sans-serif;background:#101827;color:#e8eef7}}
body{{max-width:980px;margin:0 auto;padding:24px}}header{{display:flex;justify-content:space-between;gap:16px;align-items:center;border-bottom:1px solid #334155;padding-bottom:16px}}
a{{color:#8ec5ff}}.card{{background:#172338;border:1px solid #334155;border-radius:12px;padding:18px;margin:16px 0}}
input,textarea,select{{display:block;width:100%;box-sizing:border-box;margin:8px 0 14px;padding:11px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#fff}}
button{{padding:10px 15px;border:0;border-radius:8px;background:#2563eb;color:white;cursor:pointer}}
.muted{{color:#aab8cc;font-size:.9rem}}.error{{color:#fca5a5}}.ok{{color:#86efac}}table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:10px;border-bottom:1px solid #334155}}
</style></head><body><header><div><strong>◈ SentinelDesk</strong><div class="muted">Incident response workspace</div></div><nav>{nav}</nav></header>{body}</body></html>"""

def html_escape(s):
    import html
    return html.escape(str(s), quote=True)

def csrf_form(row):
    return f'<input type="hidden" name="csrf" value="{html_escape(row.csrf_token)}">'

def require_csrf(form_token, row):
    if not form_token or not hmac.compare_digest(form_token, row.csrf_token):
        raise HTTPException(403, "CSRF validation failed")

def login_limits(db, username, ip):
    since = utcnow() - timedelta(minutes=15)
    uh, ih = keyed_hash(username.strip().lower()), keyed_hash(ip)
    acct_ip = db.scalar(select(func.count(LoginAttempt.id)).where(
        LoginAttempt.username_hash == uh, LoginAttempt.ip_hash == ih,
        LoginAttempt.attempted_at >= since, LoginAttempt.succeeded.is_(False)
    )) or 0
    ip_count = db.scalar(select(func.count(LoginAttempt.id)).where(
        LoginAttempt.ip_hash == ih, LoginAttempt.attempted_at >= since,
        LoginAttempt.succeeded.is_(False)
    )) or 0
    return acct_ip >= 5 or ip_count >= 20, uh, ih

@app.middleware("http")
async def access_log(request: Request, call_next):
    started = time.perf_counter()
    status_code = 500

    try:
        response = await call_next(request)
        status_code = response.status_code
        return response

    except Exception as exc:
        log.error(json.dumps({
            "event": "http_request_exception",
            "method": request.method,
            "path": request.url.path,
            "exception_type": type(exc).__name__
        }, separators=(",", ":")))
        raise

    finally:
        log.info(json.dumps({
            "event": "http_request",
            "method": request.method,
            "path": request.url.path,
            "status": status_code,
            "duration_ms": round(
                (time.perf_counter() - started) * 1000, 2
            ),
            "ip_hash": keyed_hash(client_ip(request))
        }, separators=(",", ":")))

async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    return response

@app.on_event("startup")
def startup():
    Base.metadata.create_all(engine)
    # Bound transient authentication/session tables; audit history is retained separately.
    with DB() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.attempted_at < utcnow() - timedelta(days=7)))
        db.execute(delete(WebSession).where(WebSession.expires_at < utcnow()))
        db.commit()
    log.info("event=app_started")

@app.get("/healthz", response_class=PlainTextResponse)
def health():
    return "ok"

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user:
            return RedirectResponse("/login", status_code=303)
        rows = db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(50)).all()
        body = f'<h1>Incident queue</h1><p><a href="/incidents/new">Create incident</a></p><div class="card"><table><tr><th>Title</th><th>Severity</th><th>Status</th></tr>'
        for x in rows:
            body += f'<tr><td><a href="/incidents/{x.id}">{html_escape(x.title)}</a></td><td>{html_escape(x.severity)}</td><td>{html_escape(x.status)}</td></tr>'
        body += '</table></div>'
        html = page("Incident queue", body, user).replace('value="{csrf}"', f'value="{html_escape(sess.csrf_token)}"')
        return HTMLResponse(html)

@app.get("/login", response_class=HTMLResponse)
def login_form():
    body = '<h1>Sign in</h1><div class="card"><form method="post" action="/login"><label>Username</label><input name="username" maxlength="48" required autocomplete="username"><label>Password</label><input type="password" name="password" maxlength="1024" required autocomplete="current-password"><button>Sign in</button></form><p class="muted">Accounts are provisioned by an administrator. Public registration is disabled.</p></div>'
    return HTMLResponse(page("Sign in", body))

@app.post("/login", response_class=HTMLResponse)
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    username = username.strip()
    ip = client_ip(request)
    if len(username) > 48 or len(password) > 1024:
        raise HTTPException(400, "Invalid request")
    with DB() as db:
        limited, uh, ih = login_limits(db, username, ip)
        user = db.scalar(select(User).where(User.username == username))
        valid = False
        try:
            valid = ph.verify(user.password_hash if user else DUMMY_HASH, password)
        except (VerifyMismatchError, VerificationError):
            valid = False
        if limited:
            audit(db, user.id if user else None, "login_rate_limited", None, ip)
            db.commit()
            return HTMLResponse(page("Sign in", '<h1>Sign in</h1><p class="error">Too many attempts. Try again later.</p><p><a href="/login">Return</a></p>'), status_code=429, headers={"Retry-After":"900"})
        success = bool(user and user.active and valid)
        db.add(LoginAttempt(username_hash=uh, ip_hash=ih, attempted_at=utcnow(), succeeded=success))
        if not success:
            audit(db, user.id if user else None, "login_failed", None, ip)
            db.commit()
            return HTMLResponse(page("Sign in", '<h1>Sign in</h1><p class="error">Invalid username or password.</p><p><a href="/login">Try again</a></p>'), status_code=200)
        raw = secrets.token_urlsafe(48)
        csrf = secrets.token_urlsafe(32)
        db.add(WebSession(token_hash=hashlib.sha256(raw.encode()).hexdigest(), csrf_token=csrf,
                          user_id=user.id, expires_at=utcnow()+timedelta(hours=SESSION_HOURS)))
        audit(db, user.id, "login_success", None, ip)
        db.commit()
        response = RedirectResponse("/", status_code=303)
        response.set_cookie("__Host-sd_session", raw, max_age=SESSION_HOURS*3600,
            httponly=True, secure=True, samesite="strict", path="/")
        return response

@app.post("/logout")
def logout(request: Request, csrf: str = Form(...)):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user:
            return RedirectResponse("/login", status_code=303)
        require_csrf(csrf, sess)
        db.delete(sess)
        audit(db, user.id, "logout", None, client_ip(request))
        db.commit()
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie("__Host-sd_session", path="/", secure=True, httponly=True, samesite="strict")
    return response

@app.get("/incidents/new", response_class=HTMLResponse)
def new_incident(request: Request):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user: return RedirectResponse("/login", status_code=303)
        body = f'<h1>New incident</h1><div class="card"><form method="post"><input type="hidden" name="csrf" value="{html_escape(sess.csrf_token)}"><label>Title</label><input name="title" maxlength="120" required><label>Description</label><textarea name="description" maxlength="5000" rows="7" required></textarea><label>Severity</label><select name="severity"><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select><button>Create</button></form></div>'
        return HTMLResponse(page("New incident", body, user).replace('value="{csrf}"', f'value="{html_escape(sess.csrf_token)}"'))

@app.post("/incidents/new")
def create_incident(request: Request, csrf: str = Form(...), title: str = Form(...), description: str = Form(...), severity: str = Form("medium")):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user: return RedirectResponse("/login", status_code=303)
        require_csrf(csrf, sess)
        title, description = title.strip(), description.strip()
        if not title or len(title) > 120 or not description or len(description) > 5000 or severity not in {"low","medium","high","critical"}:
            raise HTTPException(400, "Invalid incident data")
        incident = Incident(title=title, description=description, severity=severity, created_by=user.id)
        db.add(incident)
        db.flush()
        audit(db, user.id, "incident_created", incident.id, client_ip(request))
        db.commit()
        return RedirectResponse(f"/incidents/{incident.id}", status_code=303)

@app.get("/incidents/{incident_id}", response_class=HTMLResponse)
def incident_detail(request: Request, incident_id: str):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user: return RedirectResponse("/login", status_code=303)
        incident = db.get(Incident, incident_id)
        if not incident: raise HTTPException(404, "Not found")
        body = f'<h1>{html_escape(incident.title)}</h1><div class="card"><p><b>Severity:</b> {html_escape(incident.severity)} · <b>Status:</b> {html_escape(incident.status)}</p><p>{html_escape(incident.description)}</p><p class="muted">Created {html_escape(incident.created_at)}</p></div>'
        if user.role in {"analyst","admin"}:
            body += f'<div class="card"><form method="post" action="/incidents/{incident.id}/status"><input type="hidden" name="csrf" value="{html_escape(sess.csrf_token)}"><label>Update status</label><select name="status"><option>open</option><option>investigating</option><option>contained</option><option>resolved</option></select><button>Save status</button></form></div>'
        body += '<p><a href="/">← Back to queue</a></p>'
        return HTMLResponse(page("Incident", body, user).replace('value="{csrf}"', f'value="{html_escape(sess.csrf_token)}"'))

@app.post("/incidents/{incident_id}/status")
def update_status(request: Request, incident_id: str, csrf: str = Form(...), status: str = Form(...)):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user: return RedirectResponse("/login", status_code=303)
        require_csrf(csrf, sess)
        if user.role not in {"analyst","admin"}: raise HTTPException(403, "Forbidden")
        incident = db.get(Incident, incident_id)
        if not incident: raise HTTPException(404, "Not found")
        if status not in {"open","investigating","contained","resolved"}: raise HTTPException(400, "Invalid status")
        incident.status, incident.updated_at = status, utcnow()
        audit(db, user.id, "incident_status_changed", incident.id, client_ip(request))
        db.commit()
        return RedirectResponse(f"/incidents/{incident.id}", status_code=303)
