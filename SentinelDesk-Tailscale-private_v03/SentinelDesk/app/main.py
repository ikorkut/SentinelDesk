import os, re, hmac, hashlib, secrets, logging, uuid, json, time, ipaddress
from collections import Counter, defaultdict
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from html import escape as _esc
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from starlette.concurrency import run_in_threadpool
from sqlalchemy import (create_engine, inspect, text, String, Integer, Boolean, DateTime,
                        ForeignKey, Text, select, func, or_, delete)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(message)s")
log = logging.getLogger("sentineldesk")


def env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def parse_networks(value: str):
    nets = []
    for part in value.split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


DATABASE_URL = os.environ["DATABASE_URL"]
IP_PEPPER = os.environ["IP_PEPPER"].encode()
TRUST_TAILSCALE_IDENTITY = env_bool("TRUST_TAILSCALE_IDENTITY", True)
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "8"))
APP_ENV = os.getenv("APP_ENV", "production").strip().lower()
DEV = APP_ENV in {"dev", "development", "local"}
ALLOWED_HOSTS = [x.strip() for x in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if x.strip()]

# Session cookie: __Host- + Secure in production; plain cookie only in development
# so the app can be tested over http://localhost.
COOKIE_NAME = "sd_session" if DEV else "__Host-sd_session"
COOKIE_SECURE = not DEV

# v0.3 options
CONTENT_PROTECTION = env_bool("CONTENT_PROTECTION", True)        # watermark + copy/screenshot deterrents
PROTECT_HIDE_ON_BLUR = env_bool("PROTECT_HIDE_ON_BLUR", True)    # hide content when window loses focus
TRUST_FORWARDED_FOR = env_bool("TRUST_FORWARDED_FOR", False)     # use rightmost X-Forwarded-For as client IP
AUDIT_CLEAR_CLIENT = env_bool("AUDIT_CLEAR_CLIENT", True)        # store readable client (login/IP) in audit
AUDIT_ATTEMPTED_USERNAME = env_bool("AUDIT_ATTEMPTED_USERNAME", True)
AUTO_BAN_MINUTES = int(os.getenv("AUTO_BAN_MINUTES", "30"))      # 0 disables auto-ban
# Ranges that can never be blocked (loopback + default Docker bridge ranges: behind
# Docker/Serve every request can appear to come from the bridge gateway).
BLOCK_EXEMPT = parse_networks(os.getenv("BLOCK_EXEMPT", "127.0.0.0/8,::1/128,172.16.0.0/12"))

engine = create_engine(DATABASE_URL, pool_pre_ping=True, pool_size=5, max_overflow=2)
DB = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
# Constant-cost verification for unknown usernames.
DUMMY_HASH = ph.hash(secrets.token_urlsafe(32))

PROTECT_JS = (Path(__file__).parent / "assets" / "protect.js").read_text(encoding="utf-8")
CLIENT_LABEL: ContextVar[str] = ContextVar("client_label", default="")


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
    # v0.3: readable client (tailnet login or IP) and a short detail string.
    client_label: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(String(96), nullable=True)

class BlockRule(Base):
    __tablename__ = "block_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(12))            # "ip" (address or CIDR) | "identity" (Tailscale login)
    value: Mapped[str] = mapped_column(String(255), index=True)
    reason: Mapped[str] = mapped_column(String(120), default="")
    created_by: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)   # NULL = system (auto-ban)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

def utcnow():
    return datetime.now(timezone.utc)

def aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

def keyed_hash(value: str) -> str:
    return hmac.new(IP_PEPPER, value.encode(), hashlib.sha256).hexdigest()

def html_escape(s):
    return _esc(str(s), quote=True)

# ---------------------------------------------------------------- client identity

IDENT_RE = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~@-]{1,254}")

def ts_identity(request: Request) -> Optional[str]:
    # Tailscale Serve injects this header and strips client-supplied copies. That is
    # only true while the app port is loopback-only. Never trust it on a LAN-exposed port.
    if not TRUST_TAILSCALE_IDENTITY:
        return None
    ident = request.headers.get("tailscale-user-login", "").strip().lower()
    return ident if IDENT_RE.fullmatch(ident) else None

def real_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    if TRUST_FORWARDED_FOR:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            cand = xff.split(",")[-1].strip()   # rightmost = entry added by our own proxy
            try:
                return str(ipaddress.ip_address(cand))
            except ValueError:
                pass
    return peer or "unknown"

def client_ip(request: Request) -> str:
    """Rate-limit / audit key: tailnet login if present, otherwise the IP."""
    ident = ts_identity(request)
    if ident:
        return "tailscale-user:" + ident
    return real_ip(request)

def client_label(request: Request) -> str:
    return ts_identity(request) or real_ip(request)

def audit(db, actor_id, event, target_id, ip, detail=None):
    ip_hash = keyed_hash(ip)
    label = ip.removeprefix("tailscale-user:")[:255] if AUDIT_CLEAR_CLIENT else None
    detail = detail[:96] if detail else None
    db.add(AuditEvent(
        actor_id=actor_id,
        event=event,
        target_id=target_id,
        ip_hash=ip_hash,
        client_label=label,
        detail=detail,
    ))
    entry = {
        "event": "security_audit",
        "audit_event": event,
        "actor_id": actor_id,
        "target_id": target_id,
        "ip_hash": ip_hash,
    }
    if label:
        entry["client"] = label
    if detail:
        entry["detail"] = detail
    log.info(json.dumps(entry, separators=(",", ":")))

# ---------------------------------------------------------------- block list

_block_cache = {"at": 0.0, "ips": [], "idents": set()}
_blocked_seen: dict = {}

def invalidate_blocks():
    _block_cache["at"] = 0.0

def load_blocks():
    now = time.monotonic()
    if now - _block_cache["at"] < 5:
        return _block_cache
    try:
        with DB() as db:
            rows = db.scalars(select(BlockRule).where(
                BlockRule.active.is_(True),
                or_(BlockRule.expires_at.is_(None), BlockRule.expires_at > utcnow())
            )).all()
        ips, idents = [], set()
        for r in rows:
            if r.kind == "ip":
                try:
                    ips.append(ipaddress.ip_network(r.value, strict=False))
                except ValueError:
                    continue
            elif r.kind == "identity":
                idents.add(r.value)
        _block_cache.update(at=now, ips=ips, idents=idents)
    except Exception as exc:  # keep the last known list if the DB hiccups
        log.error(json.dumps({"event": "blocklist_reload_failed", "exception_type": type(exc).__name__},
                             separators=(",", ":")))
        _block_cache["at"] = now
    return _block_cache

def overlaps_exempt(net) -> bool:
    return any(e.version == net.version and net.overlaps(e) for e in BLOCK_EXEMPT)

def parse_block_target(raw: str):
    """Return (kind, normalized value) or raise ValueError(code)."""
    v = (raw or "").strip().lower()
    if not v or len(v) > 255:
        raise ValueError("invalid")
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        if "@" in v and IDENT_RE.fullmatch(v):
            return "identity", v
        raise ValueError("invalid")
    if net.prefixlen < (16 if net.version == 4 else 48):
        raise ValueError("wide")
    if overlaps_exempt(net):
        raise ValueError("exempt")
    return "ip", str(net)

def would_block_self(request: Request, kind: str, value: str) -> bool:
    if kind == "identity":
        return value == ts_identity(request)
    try:
        addr = ipaddress.ip_address(real_ip(request))
    except ValueError:
        return False
    return addr in ipaddress.ip_network(value)

def check_block(request: Request):
    ident = ts_identity(request)
    blocks = load_blocks()
    if ident and ident in blocks["idents"]:
        return "identity", ident
    try:
        addr = ipaddress.ip_address(real_ip(request))
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if any(e.version == addr.version and addr in e for e in BLOCK_EXEMPT):
        return None
    for net in blocks["ips"]:
        if net.version == addr.version and addr in net:
            return "ip", str(net)
    return None

def note_blocked(request: Request, kind: str, value: str):
    key = (kind, value, client_label(request))
    now = time.monotonic()
    if now - _blocked_seen.get(key, -1e9) < 60:     # at most one audit row / minute / client / rule
        return
    if len(_blocked_seen) > 2000:
        _blocked_seen.clear()
    _blocked_seen[key] = now
    try:
        with DB() as db:
            audit(db, None, "request_blocked", None, client_ip(request), detail=f"{kind}:{value}")
            db.commit()
    except Exception as exc:
        log.error(json.dumps({"event": "blocked_audit_failed", "exception_type": type(exc).__name__},
                             separators=(",", ":")))

def add_block(db, kind, value, reason, minutes, created_by):
    now = utcnow()
    expires = now + timedelta(minutes=minutes) if minutes and minutes > 0 else None
    rule = db.scalar(select(BlockRule).where(
        BlockRule.kind == kind, BlockRule.value == value, BlockRule.active.is_(True)))
    if rule:
        rule.expires_at = expires
        if reason:
            rule.reason = reason[:120]
    else:
        rule = BlockRule(kind=kind, value=value, reason=(reason or "")[:120], created_by=created_by,
                         created_at=now, expires_at=expires, active=True)
        db.add(rule)
    db.flush()
    return rule

def auto_ban(db, request: Request, ip_key: str):
    if AUTO_BAN_MINUTES <= 0:
        return
    ident = ts_identity(request)
    if ident:
        kind, value = "identity", ident
    else:
        try:
            net = ipaddress.ip_network(real_ip(request))
        except ValueError:
            return
        if overlaps_exempt(net):
            return
        kind, value = "ip", str(net)
    rule = add_block(db, kind, value, "auto-ban: repeated failed logins", AUTO_BAN_MINUTES, None)
    audit(db, None, "auto_ban", str(rule.id), ip_key, detail=f"{kind}:{value}")

# ---------------------------------------------------------------- sessions / pages

def session_context(request: Request, db):
    raw = request.cookies.get(COOKIE_NAME, "")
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

BASE_CSS = """
:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#101827;color:#e8eef7}
body{max-width:1100px;margin:0 auto;padding:24px}header{display:flex;justify-content:space-between;gap:16px;align-items:center;border-bottom:1px solid #334155;padding-bottom:16px}
nav{display:flex;gap:14px;align-items:center;flex-wrap:wrap}
a{color:#8ec5ff}.card{background:#172338;border:1px solid #334155;border-radius:12px;padding:18px;margin:16px 0}
input,textarea,select{display:block;width:100%;box-sizing:border-box;margin:8px 0 14px;padding:11px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#fff}
button{padding:10px 15px;border:0;border-radius:8px;background:#2563eb;color:white;cursor:pointer}
.muted{color:#aab8cc;font-size:.9rem}.error{color:#fca5a5}.ok{color:#86efac}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #334155;word-break:break-word;font-size:.92rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.stat{background:#172338;border:1px solid #334155;border-radius:12px;padding:14px}
.stat b{display:block;font-size:1.7rem}
.legend span{margin-right:14px;font-size:.85rem}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
form.inline{display:inline}
form.inline input,form.inline select{display:inline-block;width:auto;margin:0 6px 0 0}
button.danger{background:#b91c1c}button.small{padding:5px 10px;font-size:.8rem}
.chart svg{width:100%;height:auto;background:#0f172a;border-radius:8px}
.chart text{fill:#aab8cc;font-size:10px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.row label{flex:1 1 160px}
.tablewrap{overflow-x:auto}
"""

PROTECT_CSS = """
body.protect{-webkit-user-select:none;user-select:none;-webkit-touch-callout:none}
body.protect input,body.protect textarea{-webkit-user-select:text;user-select:text}
#wm{position:fixed;inset:-20%;pointer-events:none;z-index:9998;display:flex;flex-wrap:wrap;align-content:space-around;justify-content:space-around;transform:rotate(-24deg);opacity:.11;color:#fff;font-size:13px;overflow:hidden;-webkit-user-select:none;user-select:none}
#wm span{padding:30px 40px;white-space:nowrap}
#shield{display:none;position:fixed;inset:0;z-index:9999;background:#0b1220;color:#e8eef7;align-items:center;justify-content:center;font-size:1.2rem;text-align:center;padding:24px}
body.blurred #shield{display:flex}
body.blurred main,body.blurred header,body.blurred #wm{visibility:hidden}
@media print{body.protect{display:none!important}}
"""

def watermark(user) -> str:
    label = CLIENT_LABEL.get() or "-"
    stamp = utcnow().strftime("%Y-%m-%d %H:%M UTC")
    txt = html_escape(f"{user.username} · {label} · {stamp}")
    return '<div id="wm" aria-hidden="true">' + "".join(f"<span>{txt}</span>" for _ in range(48)) + "</div>"

def page(title, body, user=None, csrf="", refresh=0):
    protect = bool(user) and CONTENT_PROTECTION
    if user:
        links = '<a href="/">Incidents</a>'
        if user.role in {"admin", "analyst"}:
            links += '<a href="/admin">Dashboard</a>'
        nav = (f'{links}<span class="muted">Signed in as {html_escape(user.username)} ({html_escape(user.role)})</span>'
               f'<form method="post" action="/logout" class="inline"><input type="hidden" name="csrf" value="{html_escape(csrf)}"><button>Sign out</button></form>')
    else:
        nav = '<a href="/login">Sign in</a>'
    head_extra = ""
    body_attrs = ""
    tail = ""
    if refresh:
        head_extra += f'<meta http-equiv="refresh" content="{int(refresh)}">'
    if protect:
        head_extra += ('<noscript><style>main,header{display:none!important}</style></noscript>'
                       f'<style>{PROTECT_CSS}</style>')
        hide = "1" if PROTECT_HIDE_ON_BLUR else "0"
        body_attrs = f' class="protect" data-hide="{hide}" data-csrf="{html_escape(csrf)}"'
        tail = (watermark(user) + '<div id="shield" role="alert">Content hidden.</div>'
                '<noscript><p class="error" style="position:fixed;top:40%;width:100%;text-align:center">JavaScript is required.</p></noscript>'
                '<script src="/assets/protect.js" defer></script>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html_escape(title)} · SentinelDesk</title>
<style>{BASE_CSS}</style>{head_extra}</head><body{body_attrs}><header><div><strong>◈ SentinelDesk</strong><div class="muted">Incident response workspace</div></div><nav>{nav}</nav></header><main id="app">{body}</main>{tail}</body></html>"""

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
    hard = ip_count >= 20
    return (acct_ip >= 5 or hard), hard, uh, ih

# ---------------------------------------------------------------- middleware
# Starlette runs the LAST registered middleware first (outermost):
#   security_headers -> access_log -> block_guard -> routes

@app.middleware("http")
async def block_guard(request: Request, call_next):
    if request.url.path == "/healthz":
        return await call_next(request)
    CLIENT_LABEL.set(client_label(request))
    hit = await run_in_threadpool(check_block, request)
    if hit:
        await run_in_threadpool(note_blocked, request, hit[0], hit[1])
        return PlainTextResponse("Forbidden", status_code=403)
    return await call_next(request)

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

CSP = ("default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h["Cache-Control"] = "no-store"
    h["Pragma"] = "no-cache"
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    h["X-Frame-Options"] = "DENY"
    h["Content-Security-Policy"] = CSP
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), display-capture=()"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    if not DEV:
        h["Strict-Transport-Security"] = "max-age=31536000"
    return response

# ---------------------------------------------------------------- startup

def ensure_columns():
    """Tiny forward-only migration: add v0.3 columns to an existing audit_events table."""
    cols = {c["name"] for c in inspect(engine).get_columns("audit_events")}
    wanted = (("client_label", "VARCHAR(255)"), ("detail", "VARCHAR(96)"))
    with engine.begin() as conn:
        for name, ddl in wanted:
            if name not in cols:
                conn.execute(text(f"ALTER TABLE audit_events ADD COLUMN {name} {ddl}"))

@app.on_event("startup")
def startup():
    Base.metadata.create_all(engine)
    ensure_columns()
    # Bound transient authentication/session tables; audit history is retained separately.
    with DB() as db:
        db.execute(delete(LoginAttempt).where(LoginAttempt.attempted_at < utcnow() - timedelta(days=7)))
        db.execute(delete(WebSession).where(WebSession.expires_at < utcnow()))
        db.commit()
    log.info("event=app_started")

@app.get("/healthz", response_class=PlainTextResponse)
def health():
    return "ok"

@app.get("/assets/protect.js")
def protect_js():
    return Response(PROTECT_JS, media_type="text/javascript")

# ---------------------------------------------------------------- incidents / auth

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
        return HTMLResponse(page("Incident queue", body, user, sess.csrf_token))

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
    attempted = username[:48] if AUDIT_ATTEMPTED_USERNAME else None
    with DB() as db:
        limited, hard, uh, ih = login_limits(db, username, ip)
        user = db.scalar(select(User).where(User.username == username))
        if limited:
            # Checked BEFORE the expensive Argon2 verification.
            # Auto-ban on a broad spray (20 failures) OR on someone who keeps hammering
            # while already rate limited (10 limited requests in 15 minutes).
            prior_limited = db.scalar(select(func.count(AuditEvent.id)).where(
                AuditEvent.event == "login_rate_limited", AuditEvent.ip_hash == ih,
                AuditEvent.created_at >= utcnow() - timedelta(minutes=15))) or 0
            audit(db, user.id if user else None, "login_rate_limited", None, ip, detail=attempted)
            if hard or prior_limited >= 9:
                auto_ban(db, request, ip)
            db.commit()
            invalidate_blocks()
            return HTMLResponse(page("Sign in", '<h1>Sign in</h1><p class="error">Too many attempts. Try again later.</p><p><a href="/login">Return</a></p>'), status_code=429, headers={"Retry-After": "900"})
        valid = False
        try:
            valid = ph.verify(user.password_hash if user else DUMMY_HASH, password)
        except (VerifyMismatchError, VerificationError):
            valid = False
        success = bool(user and user.active and valid)
        db.add(LoginAttempt(username_hash=uh, ip_hash=ih, attempted_at=utcnow(), succeeded=success))
        if not success:
            audit(db, user.id if user else None, "login_failed", None, ip, detail=attempted)
            db.commit()
            return HTMLResponse(page("Sign in", '<h1>Sign in</h1><p class="error">Invalid username or password.</p><p><a href="/login">Try again</a></p>'), status_code=200)
        raw = secrets.token_urlsafe(48)
        csrf = secrets.token_urlsafe(32)
        db.add(WebSession(token_hash=hashlib.sha256(raw.encode()).hexdigest(), csrf_token=csrf,
                          user_id=user.id, expires_at=utcnow()+timedelta(hours=SESSION_HOURS)))
        audit(db, user.id, "login_success", None, ip)
        db.commit()
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(COOKIE_NAME, raw, max_age=SESSION_HOURS*3600,
            httponly=True, secure=COOKIE_SECURE, samesite="strict", path="/")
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
    response.delete_cookie(COOKIE_NAME, path="/", secure=COOKIE_SECURE, httponly=True, samesite="strict")
    return response

@app.get("/incidents/new", response_class=HTMLResponse)
def new_incident(request: Request):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user: return RedirectResponse("/login", status_code=303)
        body = f'<h1>New incident</h1><div class="card"><form method="post"><input type="hidden" name="csrf" value="{html_escape(sess.csrf_token)}"><label>Title</label><input name="title" maxlength="120" required><label>Description</label><textarea name="description" maxlength="5000" rows="7" required></textarea><label>Severity</label><select name="severity"><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select><button>Create</button></form></div>'
        return HTMLResponse(page("New incident", body, user, sess.csrf_token))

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
        return HTMLResponse(page("Incident", body, user, sess.csrf_token))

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

# ---------------------------------------------------------------- client-side protection reports

CLIENT_EVENTS = {
    "copy": "client_copy_attempt",
    "print": "client_print_attempt",
    "screenshot": "client_screenshot_key",
    "devtools": "client_devtools_key",
    "save": "client_save_attempt",
    "tamper": "client_watermark_tamper",
}
_client_event_seen: dict = {}

@app.post("/client-event")
def client_event(request: Request, csrf: str = Form(...), event: str = Form(...)):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user:
            return Response(status_code=401)
        require_csrf(csrf, sess)
        name = CLIENT_EVENTS.get(event)
        if not name:
            raise HTTPException(400, "Invalid event")
        key = (user.id, name)
        now = time.monotonic()
        if now - _client_event_seen.get(key, -1e9) < 5:     # server-side throttle
            return Response(status_code=204)
        if len(_client_event_seen) > 2000:
            _client_event_seen.clear()
        _client_event_seen[key] = now
        audit(db, user.id, name, None, client_ip(request))
        db.commit()
    return Response(status_code=204)

# ---------------------------------------------------------------- dashboard + block management

HOURS_CHOICES = (1, 6, 24, 72, 168)
REFRESH_CHOICES = (0, 10, 30, 60)
KNOWN_EVENTS = sorted({
    "login_success", "login_failed", "login_rate_limited", "logout", "incident_created",
    "incident_status_changed", "request_blocked", "auto_ban", "block_added", "block_removed",
    *CLIENT_EVENTS.values(),
})
HOSTILE_EVENTS = {"login_failed", "login_rate_limited", "request_blocked", "auto_ban", *CLIENT_EVENTS.values()}
MESSAGES = {
    "added": ("ok", "Block added."),
    "removed": ("ok", "Block removed."),
    "invalid": ("error", "Enter a valid IP/CIDR or a Tailscale login (user@domain)."),
    "wide": ("error", "Network too wide (minimum /16 for IPv4, /48 for IPv6)."),
    "exempt": ("error", "That range is exempt from blocking (loopback / Docker bridge)."),
    "self": ("error", "You cannot block your own current client."),
}
SERIES_COLORS = {
    "login_success": "#4ade80", "login_failed": "#f87171", "login_rate_limited": "#fbbf24",
    "request_blocked": "#c084fc", "client_events": "#38bdf8",
}
SERIES_LABELS = {
    "login_success": "Login success", "login_failed": "Login failed", "login_rate_limited": "Rate limited",
    "request_blocked": "Blocked request", "client_events": "Copy/screenshot/devtools attempts",
}

def fmt_ts(dt) -> str:
    return aware(dt).strftime("%Y-%m-%d %H:%M:%S")

def bucketize(rows, since, hours, n=24):
    width = hours * 3600 / n
    series = {k: [0] * n for k in SERIES_COLORS}
    client_names = set(CLIENT_EVENTS.values())
    for ev, ts, _label in rows:
        key = "client_events" if ev in client_names else ev
        if key not in series:
            continue
        i = int((aware(ts) - since).total_seconds() // width)
        if 0 <= i < n:
            series[key][i] += 1
    return series

def svg_stacked(series: dict, keys, since, hours) -> str:
    n = len(next(iter(series.values())))
    totals = [sum(series[k][i] for k in keys) for i in range(n)]
    peak = max(totals + [1])
    W, H, PAD = 720, 170, 26
    bw = (W - 2 * PAD) / n
    parts = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Event counts over time">',
             f'<line x1="{PAD}" y1="{H-PAD}" x2="{W-PAD}" y2="{H-PAD}" stroke="#334155"/>',
             f'<text x="{PAD}" y="12">max {peak} / bucket</text>',
             f'<text x="{PAD}" y="{H-8}">{since:%m-%d %H:%M} UTC</text>',
             f'<text x="{W-PAD}" y="{H-8}" text-anchor="end">now</text>']
    for i in range(n):
        y = H - PAD
        for k in keys:
            v = series[k][i]
            if not v:
                continue
            h = (H - 2 * PAD) * v / peak
            y -= h
            parts.append(
                f'<rect x="{PAD + i * bw + 1:.1f}" y="{y:.1f}" width="{bw - 2:.1f}" height="{h:.1f}" '
                f'fill="{SERIES_COLORS[k]}"><title>{html_escape(SERIES_LABELS[k])}: {v}</title></rect>')
    parts.append("</svg>")
    legend = '<div class="legend">' + "".join(
        f'<span><i style="background:{SERIES_COLORS[k]}"></i>{html_escape(SERIES_LABELS[k])} ({sum(series[k])})</span>'
        for k in keys) + "</div>"
    return f'<div class="chart">{"".join(parts)}{legend}</div>'

def norm_target(label: str):
    try:
        return parse_block_target(label)
    except ValueError:
        return None

@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard(request: Request, hours: int = 24, event: str = "", refresh: int = 0, msg: str = ""):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user:
            return RedirectResponse("/login", status_code=303)
        if user.role not in {"admin", "analyst"}:
            raise HTTPException(403, "Forbidden")
        hours = hours if hours in HOURS_CHOICES else 24
        refresh = refresh if refresh in REFRESH_CHOICES else 0
        event = event if event in KNOWN_EVENTS else ""
        is_admin = user.role == "admin"
        now = utcnow()
        since = now - timedelta(hours=hours)

        rows = db.execute(select(AuditEvent.event, AuditEvent.created_at, AuditEvent.client_label)
                          .where(AuditEvent.created_at >= since).limit(50000)).all()
        counts = Counter(r[0] for r in rows)
        client_total = sum(counts[v] for v in CLIENT_EVENTS.values())
        series = bucketize(rows, since, hours)

        per_client = defaultdict(Counter)
        for ev, _ts, label in rows:
            if label and ev in HOSTILE_EVENTS:
                per_client[label][ev] += 1
        top = sorted(per_client.items(), key=lambda kv: -sum(kv[1].values()))[:10]

        rules = db.scalars(select(BlockRule).where(
            BlockRule.active.is_(True),
            or_(BlockRule.expires_at.is_(None), BlockRule.expires_at > now)
        ).order_by(BlockRule.created_at.desc())).all()
        blocked_vals = {r.value for r in rules}

        q = select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(100)
        if event:
            q = q.where(AuditEvent.event == event)
        recent = db.scalars(q).all()
        ids = {e.actor_id for e in recent if e.actor_id} | {r.created_by for r in rules if r.created_by}
        names = {u.id: u.username for u in db.scalars(select(User).where(User.id.in_(list(ids)))).all()} if ids else {}

        csrf_field = csrf_form(sess)
        body = ['<h1>Security dashboard</h1>']
        if msg in MESSAGES:
            cls, txt = MESSAGES[msg]
            body.append(f'<p class="{cls}">{html_escape(txt)}</p>')

        hour_opts = "".join(f'<option value="{h}"{" selected" if h == hours else ""}>{h}h</option>' for h in HOURS_CHOICES)
        ev_opts = '<option value="">all events</option>' + "".join(
            f'<option value="{html_escape(e)}"{" selected" if e == event else ""}>{html_escape(e)}</option>' for e in KNOWN_EVENTS)
        ref_opts = "".join(f'<option value="{r}"{" selected" if r == refresh else ""}>{"off" if r == 0 else f"{r}s"}</option>' for r in REFRESH_CHOICES)
        body.append(f'<form method="get" action="/admin" class="inline"><span class="muted">Window</span> <select name="hours">{hour_opts}</select>'
                    f'<span class="muted">Event</span> <select name="event">{ev_opts}</select>'
                    f'<span class="muted">Auto-refresh</span> <select name="refresh">{ref_opts}</select><button class="small">Apply</button></form>')

        stats = [("Login success", counts["login_success"]), ("Login failed", counts["login_failed"]),
                 ("Rate limited", counts["login_rate_limited"]), ("Blocked requests", counts["request_blocked"]),
                 ("Auto-bans", counts["auto_ban"]), ("Client attempts", client_total), ("Active blocks", len(rules))]
        body.append('<div class="grid">' + "".join(
            f'<div class="stat"><span class="muted">{html_escape(k)}</span><b>{v}</b></div>' for k, v in stats) + "</div>")

        body.append('<div class="card"><h3>Logins</h3>' + svg_stacked(series, ["login_success", "login_failed"], since, hours) + "</div>")
        body.append('<div class="card"><h3>Threat signals</h3>' +
                    svg_stacked(series, ["login_rate_limited", "request_blocked", "client_events"], since, hours) + "</div>")

        # top clients
        t = ['<div class="card"><h3>Top suspicious clients</h3><div class="tablewrap"><table><tr><th>Client</th><th>Total</th><th>Failed</th><th>Rate limited</th><th>Blocked</th><th>Client attempts</th><th></th></tr>']
        if not top:
            t.append('<tr><td colspan="7" class="muted">No hostile events in this window.</td></tr>')
        for label, c in top:
            cl = sum(c[v] for v in CLIENT_EVENTS.values())
            target = norm_target(label)
            action = ""
            if target and target[1] in blocked_vals:
                action = '<span class="muted">blocked</span>'
            elif target and is_admin:
                action = (f'<form method="post" action="/admin/blocks" class="inline">{csrf_field}'
                          f'<input type="hidden" name="value" value="{html_escape(label)}">'
                          '<input type="hidden" name="reason" value="from dashboard"><input type="hidden" name="minutes" value="60">'
                          '<button class="small danger">Block 60 min</button></form>')
            t.append(f'<tr><td>{html_escape(label)}</td><td>{sum(c.values())}</td><td>{c["login_failed"]}</td>'
                     f'<td>{c["login_rate_limited"]}</td><td>{c["request_blocked"]}</td><td>{cl}</td><td>{action}</td></tr>')
        t.append("</table></div></div>")
        body.append("".join(t))

        # active blocks
        b = ['<div class="card"><h3>Active blocks</h3><div class="tablewrap"><table><tr><th>Type</th><th>Value</th><th>Reason</th><th>Added</th><th>Expires</th><th>By</th><th></th></tr>']
        if not rules:
            b.append('<tr><td colspan="7" class="muted">No active blocks.</td></tr>')
        for r in rules:
            by = names.get(r.created_by, "system") if r.created_by else "system"
            exp = fmt_ts(r.expires_at) if r.expires_at else "never"
            act = (f'<form method="post" action="/admin/blocks/{int(r.id)}/remove" class="inline">{csrf_field}'
                   '<button class="small">Unblock</button></form>') if is_admin else ""
            b.append(f'<tr><td>{html_escape(r.kind)}</td><td>{html_escape(r.value)}</td><td>{html_escape(r.reason)}</td>'
                     f'<td>{fmt_ts(r.created_at)}</td><td>{html_escape(exp)}</td><td>{html_escape(by)}</td><td>{act}</td></tr>')
        b.append("</table></div>")
        if is_admin:
            b.append(f'<form method="post" action="/admin/blocks" class="row">{csrf_field}'
                     '<label>IP, CIDR or Tailscale login<input name="value" maxlength="255" required placeholder="203.0.113.7 or red@example.com"></label>'
                     '<label>Reason<input name="reason" maxlength="120" placeholder="optional"></label>'
                     '<label>Duration<select name="minutes"><option value="15">15 min</option><option value="60" selected>1 hour</option>'
                     '<option value="240">4 hours</option><option value="1440">24 hours</option><option value="0">permanent</option></select></label>'
                     '<button class="danger">Block</button></form>')
        b.append("</div>")
        body.append("".join(b))

        # recent events
        e = ['<div class="card"><h3>Recent events</h3><p class="muted">Times are UTC. Showing the latest 100'
             + (f' for <b>{html_escape(event)}</b>' if event else "") + '.</p><div class="tablewrap"><table><tr><th>Time</th><th>Event</th><th>User</th><th>Client</th><th>Detail</th></tr>']
        for ev in recent:
            actor = names.get(ev.actor_id, "") if ev.actor_id else ""
            e.append(f'<tr><td>{fmt_ts(ev.created_at)}</td><td>{html_escape(ev.event)}</td><td>{html_escape(actor)}</td>'
                     f'<td>{html_escape(ev.client_label or ev.ip_hash[:10])}</td><td>{html_escape(ev.detail or "")}</td></tr>')
        if not recent:
            e.append('<tr><td colspan="5" class="muted">No events.</td></tr>')
        e.append("</table></div></div>")
        body.append("".join(e))

        return HTMLResponse(page("Dashboard", "".join(body), user, sess.csrf_token, refresh=refresh))

@app.post("/admin/blocks")
def admin_add_block(request: Request, csrf: str = Form(...), value: str = Form(...),
                    reason: str = Form(""), minutes: int = Form(60)):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user:
            return RedirectResponse("/login", status_code=303)
        require_csrf(csrf, sess)
        if user.role != "admin":
            raise HTTPException(403, "Forbidden")
        try:
            kind, val = parse_block_target(value)
        except ValueError as exc:
            code = exc.args[0] if exc.args and exc.args[0] in MESSAGES else "invalid"
            return RedirectResponse(f"/admin?msg={code}", status_code=303)
        if would_block_self(request, kind, val):
            return RedirectResponse("/admin?msg=self", status_code=303)
        minutes = max(0, min(int(minutes), 60 * 24 * 30))
        rule = add_block(db, kind, val, reason.strip(), minutes, user.id)
        audit(db, user.id, "block_added", str(rule.id), client_ip(request), detail=f"{kind}:{val}")
        db.commit()
    invalidate_blocks()
    return RedirectResponse("/admin?msg=added", status_code=303)

@app.post("/admin/blocks/{rule_id}/remove")
def admin_remove_block(request: Request, rule_id: int, csrf: str = Form(...)):
    with DB() as db:
        user, sess = session_context(request, db)
        if not user:
            return RedirectResponse("/login", status_code=303)
        require_csrf(csrf, sess)
        if user.role != "admin":
            raise HTTPException(403, "Forbidden")
        rule = db.get(BlockRule, rule_id)
        if not rule:
            raise HTTPException(404, "Not found")
        rule.active = False
        audit(db, user.id, "block_removed", str(rule.id), client_ip(request), detail=f"{rule.kind}:{rule.value}")
        db.commit()
    invalidate_blocks()
    return RedirectResponse("/admin?msg=removed", status_code=303)
