import uuid
import json
from typing import Literal
import os
import logging
import secrets
from datetime import datetime, timedelta, timezone
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Depends, Form, BackgroundTasks, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from pydantic import BaseModel, Field, model_validator
from dotenv import load_dotenv

from scanner.nmap_scanner import run_scan
from scanner.parser import parse_scan_result, detected_product_version
from scanner.web_scanner import run_web_scan
from scanner.web_checks import missing_header_names
from scanner.web_dependencies import LockedDependency, compare as compare_web_dependencies
from scanner.composer_review import ComposerEvidence, compare_composer
from scanner.capture_review import AccessReview, BrowserCoverage, CaptureReview, ContractReview, IntegrityReview, PhpSourceReview
from scanner.web_checks import parse_web_result, run_passive_checks, banner_to_targets, banner_version
from agent.llm_agent import analyze_vulnerabilities, analyze_web_vulnerabilities
from reports.formatter import format_report_data, format_web_report_data
from reports.pdf_report import build_pdf

from db.session import SessionLocal, init_db
from db.queries import find_cves, os_to_target
from db.models import SyncLog, User, DiscoveryRun, DeviceAudit, NetworkScanRun, ClientMembership, MembershipEvent
from db import store
from db import inventory
from db import website_history
from db.models import WebsiteMeasurement
from db.models import ReassessmentRequest
from db.models import Asset, AssetObservation, CVEContext
from sync.intelligence import contextualize, CVE_ID
from sync.nvd_sync import sync_cves

import auth
from auth import (
    current_user, require_user, require_admin_page,
    require_user_api, require_admin_api, require_pending, RedirectException,
    MIN_PASSWORD_LEN,
)

# override=True so the project's .env wins over any stale OS-level env vars.
load_dotenv(override=True)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    # Order matters: seed_admin() only fires when the users table is empty, so it
    # must run before seed_breakglass() adds a row.
    auth.seed_admin()
    auth.seed_breakglass()


    yield


app = FastAPI(title="SmartScan AI Vulnerability Scanner", lifespan=lifespan)
# https_only adds the cookie `Secure` flag. Env-gated: off for Phase 0 plain-HTTP
# (WSL2) so login works; set COOKIE_SECURE=1 in the server .env behind TLS (Phase 1).
app.add_middleware(
    SessionMiddleware,
    secret_key=auth.get_session_secret(),
    same_site="lax",
    https_only=os.getenv("COOKIE_SECURE") == "1",
)
app.mount("/static", StaticFiles(directory="static"), name="static")
def _csrf_context(request: Request) -> dict:
    return {"csrf_token": request.session.setdefault("csrf_token", secrets.token_urlsafe(32))}


templates = Jinja2Templates(directory="templates", context_processors=[_csrf_context])


@app.middleware("http")
async def private_console_responses(request: Request, call_next):
    response = await call_next(request)
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "private, no-store"
    return response


@app.exception_handler(RedirectException)
async def _redirect_handler(request: Request, exc: RedirectException):
    return RedirectResponse(exc.location, status_code=303)




class ScanRequest(BaseModel):
    target: str
    vendor: str
    product: str
    token: str = ""
    version: str | None = None


class WebScanRequest(BaseModel):
    browser_coverage: BrowserCoverage | None = None
    url: str
    capture_review: CaptureReview | None = None
    contract_review: ContractReview | None = None
    integrity_review: IntegrityReview | None = None
    access_review: AccessReview | None = None
    php_source_review: PhpSourceReview | None = None
    locked_dependencies: list[LockedDependency] = Field(default_factory=list,max_length=2)
    composer_evidence: ComposerEvidence | None = None
    pages: list[str] = Field(default_factory=list,max_length=3)
    token: str = ""

    @model_validator(mode="after")
    def same_evidence_release(self):
        if self.browser_coverage:
            from urllib.parse import urlsplit
            target = urlsplit(self.url if "://" in self.url else "https://"+self.url)
            scheme=target.scheme.lower()
            host=(target.hostname or "").lower()
            if ":" in host:
                host=f"[{host}]"
            port=target.port
            origin=f"{scheme}://{host}"
            if port and (scheme,port) not in {("http",80),("https",443)}:
                origin+=f":{port}"
            if scheme not in {"https","http"} or not host or self.browser_coverage.origin != origin:
                raise ValueError("Browser evidence must match the target origin")
        releases = {r.release for r in (self.browser_coverage,self.access_review,self.integrity_review)
                    if r and r.release}
        if len(releases)>1:
            raise ValueError("Browser, application test and integrity evidence must match one release")
        return self


class RiskStatusRequest(BaseModel):
    scan_type: Literal["pc", "web"]
    scan_id: str
    cve_id: str
    accepted: bool


def _page(request: Request, name: str, active: str, user, **extra):
    ctx = {"active": active, "user": user}
    ctx.update(extra)
    return templates.TemplateResponse(request=request, name=name, context=ctx)


def _check_csrf(request: Request, form_token: str = "") -> None:
    expected = request.session.get("csrf_token", "")
    supplied = form_token or request.headers.get("x-csrf-token", "")
    if not expected or not supplied.isascii() or not secrets.compare_digest(expected, supplied):
        raise HTTPException(status_code=403, detail="Reload the page and try again.")


def _recount(report: dict) -> None:
    """Recompute critical/high counts, excluding findings marked accepted."""
    crit = high = 0
    for f in report.get("findings", []):
        if str(f.get("status", "open")).lower() == "accepted":
            continue
        sev = str(f.get("severity", "")).lower()
        if sev == "critical":
            crit += 1
        elif sev == "high":
            high += 1
    report["critical_count"] = crit
    report["high_count"] = high


def _require_operator(user):
    if user.role not in {"admin", "analyst"}:
        raise HTTPException(403, "Operator access required.")


def _validate_token(token_value: str, user: User):
    """Fail fast before running a scan. Returns (client_id, client_name)."""
    db = SessionLocal()
    try:
        _require_operator(user)
        tok = store.token_query(db, user).filter_by(token=token_value.strip()).first()
        if tok is None:
            raise HTTPException(status_code=403, detail="Invalid scan token.")
        if not tok.is_spendable:
            raise HTTPException(
                status_code=403,
                detail=f"Token exhausted ({tok.uses}/{tok.scan_limit} scans used). "
                       f"Ask an admin to generate a new one.",
            )
        return tok.client_id, (tok.client.name if tok.client else None)
    finally:
        db.close()


def _finalize_scan(report: dict, scan_type: str, token_value: str, user: User) -> None:
    """Stamp client/operator metadata, spend the token, and persist the scan."""
    report["created_at"] = _now()
    report["operator"] = user.username if user else None
    target = report.get("host") or report.get("url")
    db = SessionLocal()
    try:
        tok = store.token_query(db, user).filter_by(token=token_value.strip()).with_for_update().first()
        if tok is None or not tok.is_spendable:
            raise HTTPException(403, "Scan authorization is no longer valid.")
        report["client_id"] = tok.client_id
        report["client_name"] = tok.client.name if tok.client else None
        store.consume_token(db, tok, user.id, target, report["scan_id"], scan_type)
        store.persist_scan(db, report, scan_type,
                           report.get("client_id"), user.id if user else None, target)
    finally:
        db.close()


# ===================== auth pages =====================

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str = "", next: str = "/"):
    if current_user(request):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(
        request=request, name="login.html",
        context={"error": error, "next": next},
    )


@app.post("/login")
async def login_submit(request: Request, username: str = Form(...),
                       password: str = Form(...), next: str = Form("/"), csrf_token: str = Form("")):
    _check_csrf(request, csrf_token)
    if next not in {"/", "/pc", "/web", "/reports", "/risks", "/clients", "/tokens", "/admin/users", "/admin/network"}:
        next = "/"
    db = SessionLocal()
    try:
        user = store.get_user_by_username(db, username.strip())
        ok = user and user.is_active and auth.verify_password(password, user.password_hash)
        if not ok:
            return templates.TemplateResponse(
                request=request, name="login.html",
                context={"error": "Incorrect username or password.", "next": next},
                status_code=401,
            )

        # Break-glass: password is the only factor. Loudly audited, because an
        # unwatched exempt account is just a backdoor.
        if user.is_2fa_exempt:
            # flush=True: gunicorn block-buffers stdout, and an audit line that
            # never reaches journalctl is not an audit line.
            print(f"[audit] BREAK-GLASS LOGIN: '{user.username}' from "
                  f"{request.client.host if request.client else 'unknown'} at {_now()}",
                  flush=True)
            auth.login_session(request, user)
            return RedirectResponse(next or "/", status_code=303)

        # Everyone else: password only reaches the pending state.
        auth.begin_pending(request, user)
        request.session["pending_next"] = next or "/"
        destination = "/2fa/verify" if user.totp_secret else "/2fa/enroll"
    finally:
        db.close()
    return RedirectResponse(destination, status_code=303)


@app.post("/logout")
async def logout(request: Request, csrf_token: str = Form("")):
    _check_csrf(request, csrf_token)
    auth.logout_session(request)
    return RedirectResponse("/login", status_code=303)


# ===================== two-factor auth =====================

def _finish_2fa(request: Request, user: User) -> RedirectResponse:
    """Promote pending -> authenticated and go where the user was headed."""
    destination = request.session.get("pending_next") or "/"
    request.session.pop("pending_next", None)
    auth.login_session(request, user)      # clears pending_uid + totp_candidate
    return RedirectResponse(destination, status_code=303)


@app.get("/2fa/enroll", response_class=HTMLResponse)
async def totp_enroll_page(request: Request, error: str = ""):
    user = require_pending(request)
    if user.totp_secret:
        return RedirectResponse("/2fa/verify", status_code=303)

    # Hold the candidate secret in the session, NOT in `users`. Committing it on
    # page render would strand anyone who loads this page and closes the tab:
    # 2FA is mandatory, so they'd be locked out by a secret they never scanned.
    secret = request.session.get("totp_candidate")
    if not secret:
        secret = auth.new_totp_secret()
        request.session["totp_candidate"] = secret

    uri = auth.provisioning_uri(user.username, secret)
    return templates.TemplateResponse(
        request=request, name="2fa_enroll.html",
        context={"qr_svg": auth.totp_qr_svg(uri), "secret": secret,
                 "username": user.username, "error": error},
    )


@app.post("/2fa/enroll")
async def totp_enroll_submit(request: Request, code: str = Form(...), csrf_token: str = Form("")):
    user = require_pending(request)
    _check_csrf(request, csrf_token)
    secret = request.session.get("totp_candidate")
    if not secret:
        return RedirectResponse("/2fa/enroll", status_code=303)

    step = auth.matched_counter(secret, code)
    if step is None:
        return RedirectResponse(
            "/2fa/enroll?error=That+code+is+not+valid.+Check+your+authenticator+and+try+again.",
            status_code=303)

    # Proven: the authenticator holds the secret. Only now does it persist.
    db = SessionLocal()
    try:
        row = db.query(User).filter(User.id == user.id).first()
        row.totp_secret = secret
        row.totp_last_counter = step
        row.totp_failures = 0
        db.commit()
        print(f"[audit] 2FA enrolled for '{row.username}' at {_now()}", flush=True)
        return _finish_2fa(request, row)
    finally:
        db.close()


@app.get("/2fa/verify", response_class=HTMLResponse)
async def totp_verify_page(request: Request, error: str = ""):
    user = require_pending(request)
    if not user.totp_secret:
        return RedirectResponse("/2fa/enroll", status_code=303)
    return templates.TemplateResponse(
        request=request, name="2fa_verify.html",
        context={"username": user.username, "error": error},
    )


@app.post("/2fa/verify")
async def totp_verify_submit(request: Request, code: str = Form(...), csrf_token: str = Form("")):
    user = require_pending(request)
    _check_csrf(request, csrf_token)
    db = SessionLocal()
    try:
        row = db.query(User).filter(User.id == user.id).first()
        if auth.verify_totp(db, row, code):
            return _finish_2fa(request, row)

        # Too many misses: drop the pending session. Guessing further now costs
        # the attacker a fresh password authentication.
        if auth.totp_locked_out(row):
            row.totp_failures = 0
            db.commit()
            auth.clear_pending(request)
            print(f"[audit] 2FA lockout for '{row.username}' at {_now()} — pending session dropped",
                  flush=True)
            return RedirectResponse(
                "/login?error=Too+many+incorrect+codes.+Please+sign+in+again.",
                status_code=303)
    finally:
        db.close()

    return RedirectResponse("/2fa/verify?error=Incorrect+code.+Try+the+current+one.",
                            status_code=303)


# ===================== dashboard / scanners (login required) =====================

@app.get("/", response_class=HTMLResponse)
def get_dashboard(request: Request, kind: Literal["all","pc","web","ubuntu"]="all"):
    from reports.dashboard import overview
    from sqlalchemy.exc import SQLAlchemyError
    user = require_user(request)
    try:
        with SessionLocal() as db:
            data = overview(db,user,datetime.now(timezone.utc).date(),kind)
            return _page(request,"security_overview.html","dashboard",user,**data)
    except SQLAlchemyError:
        logging.getLogger(__name__).exception("Dashboard database read failed")
        return HTMLResponse("Dashboard data is unavailable. Please retry.",status_code=503)


@app.get("/fleet",response_class=HTMLResponse)
def fleet_page(request: Request, offset: int = Query(0,ge=0)):
    from db import fleet
    user=require_user(request)
    with SessionLocal() as db:
        rows,more,missing=fleet.roster(db,user,offset)
        return _page(request,"fleet.html","fleet",user,rows=rows,more=more,offset=offset,missing=missing,utc=timezone.utc)


from scanner import composer_inbox
from db.models import ComposerDeployment


@app.get("/composer-deployments",response_class=HTMLResponse)
def composer_deployments(request: Request, offset: int = Query(0,ge=0)):
    user = require_user(request)
    with SessionLocal() as db:
        rows = db.query(ComposerDeployment).filter(store.client_scope(ComposerDeployment.client_id,user)).order_by(
            ComposerDeployment.label,ComposerDeployment.id).offset(offset).limit(31).all()
        return _page(request,"composer_deployments.html","web",user,rows=rows[:30],more=len(rows)>30,
                     offset=offset,now=int(datetime.now(timezone.utc).timestamp()),
                     utcstamp=lambda ts: datetime.fromtimestamp(ts,timezone.utc).strftime("%Y-%m-%d %H:%M"))


@app.post("/composer-deployments/enroll")
def composer_enroll(request: Request, client_id: int=Form(...,ge=1),label: str=Form(...,max_length=80),csrf_token: str=Form("")):
    user=require_admin_page(request)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db:
        secret=composer_inbox.enroll(db,client_id,label)
    response=_page(request,"composer_secret.html","web",user,secret=secret)
    response.headers["Cache-Control"]="no-store"
    return response


@app.post("/composer-deployments/{key}/revoke")
def composer_revoke(key: str, request: Request, csrf_token: str=Form("")):
    require_admin_page(request)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db:
        row=db.query(ComposerDeployment).filter_by(id=key).with_for_update().first()
        if not row: raise HTTPException(404,"Deployment not found")
        row.credential_hash=None
        db.commit()
    return RedirectResponse("/composer-deployments",303)


@app.post("/api/composer-deployments/refresh",status_code=204)
def composer_upload(request: Request, message: composer_inbox.Upload):
    with SessionLocal() as db:
        composer_inbox.accept(db,request.headers.get("authorization",""),message)
    return Response(status_code=204)


@app.post("/fleet/enroll",response_class=HTMLResponse)
def fleet_enroll(request: Request,client_id: int=Form(...,ge=1),label: str=Form(...,max_length=80),csrf_token: str=Form("")):
    from db import fleet
    user=require_admin_page(request)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db:
        secret=fleet.enroll(db,user,client_id,label)
    return _page(request,"fleet_secret.html","fleet",user,secret=secret)


@app.post("/fleet/{key}/revoke")
def fleet_revoke(key: str,request:Request,csrf_token: str=Form("")):
    from db import fleet
    user=require_admin_page(request)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db: fleet.revoke(db,user,key)
    return RedirectResponse("/fleet",303)


@app.post("/api/fleet/heartbeat",status_code=204)
def fleet_heartbeat(request:Request):
    from db import fleet
    with SessionLocal() as db: fleet.beat(db,request.headers.get("authorization",""))
    return Response(status_code=204)


@app.get("/static-dashboard/{name}")
def dashboard_styles(name: Literal["style.css","dashboard.css","icon.svg"]):
    from fastapi.responses import FileResponse
    return FileResponse("security360/app/"+name)


@app.get("/dashboard/reports", response_class=HTMLResponse)
def report_breakdown(request: Request):
    from db.remediation import dashboard_counts
    user = require_user(request)
    with SessionLocal() as db:
        metrics=dashboard_counts(db,user,datetime.now(timezone.utc).date())
    return _page(request, "overview.html", "breakdown", user, metrics=metrics)


@app.get("/pc", response_class=HTMLResponse)
async def get_pc_scanner(request: Request):
    user = require_user(request)
    _require_operator(user)
    db = SessionLocal()
    try:
        tokens = [t for t in store.token_query(db, user) if t.is_spendable]
        token_opts = [{"value": t.token, "client": t.client.name if t.client else "—",
                       "remaining": t.remaining} for t in tokens]
    finally:
        db.close()
    return _page(request, "pc_scan.html", "pc", user, tokens=token_opts)


@app.get("/web", response_class=HTMLResponse)
async def get_web_dashboard(request: Request):
    user = require_user(request)
    _require_operator(user)
    db = SessionLocal()
    try:
        tokens = [t for t in store.token_query(db, user) if t.is_spendable]
        token_opts = [{"value": t.token, "client": t.client.name if t.client else "—",
                       "remaining": t.remaining} for t in tokens]
    finally:
        db.close()
    return _page(request, "web_scan.html", "web", user, tokens=token_opts)


@app.get("/risks", response_class=HTMLResponse)
async def get_risks(request: Request):
    user = require_user(request)
    return _page(request, "risks.html", "risks", user)


@app.get("/reports", response_class=HTMLResponse)
async def get_reports(request: Request):
    user = require_user(request)
    return _page(request, "reports.html", "reports", user)


# ===================== clients (admin) =====================

@app.get("/clients", response_class=HTMLResponse)
async def clients_page(request: Request, error: str = "", ok: str = ""):
    user = require_admin_page(request)
    db = SessionLocal()
    try:
        clients = store.list_clients(db)
        rollup = {r["client_id"]: r for r in store.scans_by_client(db)}
        rows = [{
            "id": c.id, "name": c.name, "contact": c.contact, "notes": c.notes,
            "created_at": c.created_at,
            "scan_count": rollup.get(c.id, {}).get("scan_count", 0),
            "token_count": len(c.tokens),
        } for c in clients]
    finally:
        db.close()
    return _page(request, "clients.html", "clients", user,
                 clients=rows, error=error, ok=ok)


@app.post("/clients")
async def create_client(request: Request, name: str = Form(...),
                        contact: str = Form(""), notes: str = Form(""), csrf_token: str = Form("")):
    require_admin_page(request)
    _check_csrf(request, csrf_token)
    name = name.strip()
    if not name:
        return RedirectResponse("/clients?error=Client+name+is+required", status_code=303)
    db = SessionLocal()
    try:
        if db.query(store.Client).filter(store.Client.name == name).first():
            return RedirectResponse("/clients?error=A+client+with+that+name+already+exists",
                                    status_code=303)
        store.create_client(db, name, contact, notes)
    finally:
        db.close()
    return RedirectResponse("/clients?ok=Client+created", status_code=303)


# ===================== tokens (admin) =====================

@app.get("/tokens", response_class=HTMLResponse)
async def tokens_page(request: Request, error: str = "", ok: str = ""):
    user = require_admin_page(request)
    db = SessionLocal()
    try:
        clients = [{"id": c.id, "name": c.name} for c in store.list_clients(db)]
        tokens = store.list_tokens(db)
        rows = []
        for t in tokens:
            last = store.token_usage(db, t.id)
            last_use = None
            if last:
                lu = last[0]
                op = db.query(User).filter(User.id == lu.operator_id).first()
                last_use = {"by": op.username if op else "unknown",
                            "target": lu.target, "at": lu.created_at}
            rows.append({
                "id": t.id, "token": t.token,
                "client": t.client.name if t.client else "—",
                "limit": t.scan_limit, "uses": t.uses, "remaining": t.remaining,
                "active": t.is_active, "spendable": t.is_spendable,
                "created_at": t.created_at, "last_use": last_use,
            })
    finally:
        db.close()
    return _page(request, "tokens.html", "tokens", user,
                 clients=clients, tokens=rows, error=error, ok=ok)


@app.post("/tokens")
async def generate_token(request: Request, client_id: int = Form(...),
                         scan_limit: int = Form(...), csrf_token: str = Form("")):
    user = require_admin_page(request)
    _check_csrf(request, csrf_token)
    if not client_id:
        return RedirectResponse("/tokens?error=Choose+a+client", status_code=303)
    if scan_limit < 1:
        return RedirectResponse("/tokens?error=Scan+limit+must+be+at+least+1", status_code=303)
    db = SessionLocal()
    try:
        if not store.get_client(db, client_id):
            return RedirectResponse("/tokens?error=Unknown+client", status_code=303)
        tok = store.generate_token(db, client_id, scan_limit, user.id)
    finally:
        db.close()
    return RedirectResponse("/tokens?ok=Token+generated", status_code=303)


@app.post("/tokens/{token_id}/revoke")
async def revoke_token(request: Request, token_id: int, csrf_token: str = Form("")):
    require_admin_page(request)
    _check_csrf(request, csrf_token)
    db = SessionLocal()
    try:
        store.revoke_token(db, token_id)
    finally:
        db.close()
    return RedirectResponse("/tokens?ok=Token+revoked", status_code=303)


# ===================== admin: users =====================

@app.get("/admin/users", response_class=HTMLResponse)
async def admin_users_page(request: Request, error: str = "", ok: str = ""):
    user = require_admin_page(request)
    db = SessionLocal()
    try:
        clients = [{"id": c.id, "name": c.name} for c in store.list_clients(db)]
        grants = {}
        for uid, name in db.query(ClientMembership.user_id, store.Client.name).join(
                store.Client, store.Client.id == ClientMembership.client_id).order_by(store.Client.name):
            grants.setdefault(uid, []).append(name)
        users = [{"id": u.id, "username": u.username, "full_name": u.full_name,
                  "role": u.role, "is_active": u.is_active, "created_at": u.created_at,
                  "has_2fa": bool(u.totp_secret), "is_2fa_exempt": bool(u.is_2fa_exempt)}
                 for u in store.list_users(db)]
    finally:
        db.close()
    return _page(request, "admin_users.html", "users", user,
                 users=users, clients=clients, grants=grants, error=error, ok=ok,
                 min_password_len=MIN_PASSWORD_LEN)


@app.post("/admin/memberships")
async def change_membership(request: Request, user_id: int = Form(...), client_id: int = Form(...),
                            action: Literal["grant","revoke"] = Form(...), csrf_token: str = Form("")):
    actor = require_admin_page(request)
    _check_csrf(request, csrf_token)
    with SessionLocal() as db:
        target = db.query(User).filter_by(id=user_id).with_for_update().first()
        if target is None or db.get(store.Client, client_id) is None:
            raise HTTPException(404, "Unknown account or organization.")
        if target.role not in {"customer", "analyst"}:
            raise HTTPException(422, "Only customers and analysts use organization assignments.")
        grant = db.get(ClientMembership, (user_id, client_id))
        if action == "grant" and grant is None:
            if target.role == "customer" and db.query(ClientMembership).filter_by(user_id=user_id).first():
                raise HTTPException(409, "Revoke the existing organization before assigning another.")
            db.add(ClientMembership(user_id=user_id, client_id=client_id))
        elif action == "revoke" and grant is not None:
            db.delete(grant)
        else:
            return RedirectResponse("/admin/users?ok=No+change", status_code=303)
        db.add(MembershipEvent(actor_id=actor.id, user_id=user_id, client_id=client_id, action=action))
        db.commit()
    return RedirectResponse("/admin/users?ok=Assignment+updated", status_code=303)


@app.post("/admin/users")
async def admin_create_user(request: Request, username: str = Form(...),
                            password: str = Form(...), full_name: str = Form(""),
                            role: str = Form("analyst"), csrf_token: str = Form("")):
    require_admin_page(request)
    _check_csrf(request, csrf_token)
    username = username.strip()
    role = role if role in ("admin", "analyst", "customer") else "analyst"
    if not username or len(password) < MIN_PASSWORD_LEN:
        return RedirectResponse(
            f"/admin/users?error=Username+required+and+password+must+be+{MIN_PASSWORD_LEN}%2B+characters",
            status_code=303)
    db = SessionLocal()
    try:
        if store.get_user_by_username(db, username):
            return RedirectResponse("/admin/users?error=That+username+is+taken",
                                    status_code=303)
        db.add(User(username=username, full_name=(full_name or None),
                    password_hash=auth.hash_password(password), role=role, is_active=True))
        db.commit()
    finally:
        db.close()
    return RedirectResponse("/admin/users?ok=Account+created", status_code=303)


@app.post("/admin/users/{user_id}/reset-2fa")
async def admin_reset_2fa(request: Request, user_id: int, csrf_token: str = Form("")):
    """Clear a user's TOTP secret so they re-enroll on next login (lost device)."""
    admin = require_admin_page(request)
    _check_csrf(request, csrf_token)
    db = SessionLocal()
    try:
        target = db.query(User).filter(User.id == user_id).first()
        if not target:
            return RedirectResponse("/admin/users?error=No+such+user", status_code=303)
        if target.is_2fa_exempt:
            return RedirectResponse(
                "/admin/users?error=The+break-glass+account+does+not+use+2FA",
                status_code=303)

        target.totp_secret = None
        target.totp_last_counter = None
        target.totp_failures = 0
        db.commit()
        print(f"[audit] 2FA reset for '{target.username}' by '{admin.username}' at {_now()}",
              flush=True)
        username = target.username
    finally:
        db.close()
    return RedirectResponse(
        f"/admin/users?ok=2FA+reset+for+{username}.+They+will+re-enroll+at+next+sign-in.",
        status_code=303)


@app.get("/admin/network", response_class=HTMLResponse)
def network_discovery_page(request: Request):
    user = require_admin_page(request)
    from scanner.discovery import selected_networks
    try:
        subnet_choices = [str(n) for n in selected_networks()]
        scope_error = ''
    except ValueError as exc:
        subnet_choices, scope_error = [], str(exc)
    with SessionLocal() as db:
        network_runs = db.query(NetworkScanRun).order_by(NetworkScanRun.started_at.desc()).limit(20).all()
        return _page(request, "network.html", "network", user,
                     subnet_choices=subnet_choices, scope_error=scope_error,
                     network_runs=network_runs,
                     enabled=os.getenv("NETWORK_DISCOVERY_ENABLED", "0") == "1",
                     ranges=os.getenv("NETWORK_DISCOVERY_CIDRS", ""))


class SubnetSelection(BaseModel):
    networks: list[str] = Field(min_length=1, max_length=4)


class NetworkScanRequest(SubnetSelection):
    approval: str
    identity_profile_id: str = ''


@app.post('/api/network-scans', status_code=202)
def start_network_scan(payload: NetworkScanRequest, request: Request, tasks: BackgroundTasks,
                       user: User = Depends(require_admin_api)):
    _check_csrf(request)
    if payload.approval != 'SCAN_APPROVED_SUBNETS':
        raise HTTPException(status_code=422, detail='Approval for active service probes is required.')
    from scripts import scan_network
    try:
        run_id = scan_network.enqueue(payload.networks, user.id, payload.identity_profile_id)
    except (ValueError, OSError):
        raise HTTPException(status_code=422, detail='Invalid subnet selection or reviewed identity profile.')
    if run_id is None:
        raise HTTPException(status_code=409, detail='A network operation is already queued or running.')
    tasks.add_task(scan_network.run, run_id)
    logging.getLogger(__name__).info('Network workflow requested run=%s admin=%s', run_id, user.id)
    return {'run_id': run_id}


def network_device_report(run_id, target):
    with SessionLocal() as db:
        row = db.get(NetworkScanRun, run_id)
        report = next((r.get('report') for r in row.results if r.get('ip') == target), None) if row else None
        if not report:
            raise HTTPException(status_code=404, detail='Device report not found.')
        return report


@app.get('/admin/network-scans/{run_id}/{target}/report', response_class=HTMLResponse)
def network_report_page(request: Request, run_id: str, target: str):
    user = require_admin_page(request)
    return _page(request, 'report.html', 'network', user, report=network_device_report(run_id, target),
                 network_report=True, pdf_url=f'/admin/network-scans/{run_id}/{target}/pdf')


@app.get('/admin/network-scans/{run_id}/{target}/pdf')
def network_report_pdf(request: Request, run_id: str, target: str):
    require_admin_page(request)
    return Response(content=build_pdf(network_device_report(run_id, target), scan_type='host'), media_type='application/pdf')


@app.post("/api/discovery", status_code=202)
def start_discovery(request: Request, tasks: BackgroundTasks,
                    payload: SubnetSelection | None = None,
                    user: User = Depends(require_admin_api)):
    _check_csrf(request)
    from scripts import discover_network
    try:
        run_id = discover_network.enqueue(networks=payload.networks) if payload else discover_network.enqueue()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if run_id is None:
        raise HTTPException(status_code=409, detail="Discovery is already queued or running.")
    tasks.add_task(discover_network.run, run_id=run_id)
    logging.getLogger(__name__).info("Discovery requested run=%s admin=%s", run_id, user.id)
    return {"run_id": run_id}


# ===================== scans (login + token required) =====================

class DeviceAuditRequest(BaseModel):
    target: str
    identity_profile_id: str = ''
    approval: str = ''


@app.post('/api/devices/identify')
def audit_device(payload: DeviceAuditRequest, request: Request,
                 user: User = Depends(require_admin_api)):
    _check_csrf(request)
    action = 'identify'
    if os.getenv('DEVICE_AUDIT_ENABLED', '0') != '1':
        raise HTTPException(status_code=403, detail='Device auditing is disabled on this server.')
    from scanner import device_audit
    from sqlalchemy.exc import IntegrityError
    identity_profile = None
    try:
        target = device_audit.validate_target(payload.target)
        if payload.identity_profile_id:
            from scanner.identity_profiles import load_profiles
            identity_profile = next((p for p in load_profiles() if p.id == payload.identity_profile_id), None)
            if identity_profile is None:
                raise HTTPException(status_code=422, detail='No reviewed identification profile selected.')
    except (ValueError, OSError):
        raise HTTPException(status_code=422, detail='Invalid target or device-profile configuration.')
    # Unique persistent key reserves budget before any network activity; survives
    # process crashes, duplicate clicks and multiple workers. Failed checks consume it.
    key = f'{action}:{target}'
    if action == 'identify':
        key += ':' + datetime.now(timezone.utc).strftime('%Y%m%d%H%M')
    with SessionLocal() as db:
        row = DeviceAudit(key=key, target=target, action=action, operator_id=user.id,
                          created_at=_now(), result={'status': 'running'})
        db.add(row)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail='Attempt limit reached for this device. No request sent.')
        try:
            result = device_audit.identify(target, identity_profile) if identity_profile else device_audit.identify(target)
        except Exception:
            # Never expose request objects, credentials or device-controlled errors.
            result = {'status': 'inconclusive', 'reason': 'Connection, certificate or response validation failed. No retry performed.'}
        row.result = result
        db.commit()
        logging.getLogger(__name__).warning('Device audit action=%s target=%s admin=%s status=%s',
                                           action, target, user.id, result['status'])
        return {'target': target, 'created_at': row.created_at, **result}

@app.post("/scan")
def create_scan(request: ScanRequest, http_request: Request, user: User = Depends(require_user_api)):
    _check_csrf(http_request)
    # Sync def on purpose: the scan is fully blocking (nmap subprocess, DB, and the
    # LLM HTTP call). FastAPI runs sync path operations in a threadpool, so a long
    # scan does not freeze the worker's event loop — the gunicorn liveness heartbeat
    # keeps firing and other requests stay served. Declaring this async would block
    # the single UvicornWorker loop for minutes and trip a spurious WORKER TIMEOUT.
    _validate_token(request.token, user)

    try:
        raw_scan = run_scan(request.target)
        scan_result = parse_scan_result(raw_scan)
    except Exception as e:
        if "Nmap error" in str(e) or "not installed" in str(e).lower():
            raise HTTPException(status_code=500, detail="Nmap not installed or error executing.")
        raise HTTPException(status_code=422, detail=f"Host not reachable or scan failed: {e}")

    db = SessionLocal()
    try:
        version = request.version or detected_product_version(scan_result, request.vendor, request.product)
        cves = find_cves(db, request.vendor, request.product, version=version)
    finally:
        db.close()

    llm_analysis = analyze_vulnerabilities(scan_result, cves)

    scan_id = str(uuid.uuid4())
    final_report = format_report_data(scan_id, scan_result, cves, llm_analysis)

    _finalize_scan(final_report, "pc", request.token, user)
    return final_report


@app.post("/scan-web")
def create_web_scan(request: WebScanRequest, http_request: Request, user: User = Depends(require_user_api)):
    _check_csrf(http_request)
    # Sync def on purpose — same reason as /scan: blocking scan work runs in the
    # threadpool so it doesn't stall the event loop / worker heartbeat.
    client_id, _ = _validate_token(request.token, user)
    measured_at = _now()
    try:
        raw = run_web_scan(request.url,request.pages) if request.pages else run_web_scan(request.url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        import re
        code = re.search(r"returned HTTP (\d{3})", str(e))
        origin, scope_key = website_history.identity(request.url)
        with SessionLocal() as db:
            db.add(WebsiteMeasurement(client_id=client_id, origin=origin, scope_key=scope_key,
                                      measured_at=measured_at, status_code=int(code[1]) if code else None))
            db.commit()
        raise HTTPException(422, "Website not assessed; attempt saved in website history.") from e
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Target not reachable or scan failed: {e}")

    parsed = parse_web_result(raw)
    parsed["browser_coverage"] = request.browser_coverage.model_dump() if request.browser_coverage else None
    parsed["capture_review"] = request.capture_review.model_dump(exclude_unset=True) if request.capture_review else None
    parsed["contract_review"] = request.contract_review.model_dump(exclude_unset=True) if request.contract_review else None
    parsed["integrity_review"] = request.integrity_review.model_dump(exclude_none=True) if request.integrity_review else None
    parsed["access_review"] = request.access_review.model_dump(exclude_none=True) if request.access_review else None
    parsed["php_source_review"] = request.php_source_review.model_dump() if request.php_source_review else None
    web_findings = run_passive_checks(parsed)

    db = SessionLocal()
    try:
        parsed["composer_review"] = compare_composer(db, request.composer_evidence)
        parsed["dependency_review"]=compare_web_dependencies(db,(parsed.get("homepage_evidence") or {}).get("assets",[]),
                                                            request.locked_dependencies)
        cves = []
        seen = set()
        for vendor, product in banner_to_targets(parsed):
            for cve in find_cves(db, vendor, product, version=banner_version(parsed, vendor, product)):
                if cve["cve_id"] not in seen:
                    seen.add(cve["cve_id"])
                    cves.append(cve)
    finally:
        db.close()

    llm_analysis = analyze_web_vulnerabilities(parsed, web_findings, cves)

    scan_id = str(uuid.uuid4())
    final_report = format_web_report_data(scan_id, parsed, web_findings, cves, llm_analysis)
    origin, scope_key = website_history.identity(request.url)
    if raw.get("final_key"):
        final_report["measurement"] = dict(origin=origin, scope_key=scope_key, final_key=raw["final_key"],
            measured_at=measured_at, status_code=raw["status_code"],
            missing=missing_header_names(web_findings))

    _finalize_scan(final_report, "web", request.token, user)
    return final_report


# ===================== sync (login required) =====================

@app.post("/sync")
async def trigger_sync(request: Request, background_tasks: BackgroundTasks, user: User = Depends(require_admin_api)):
    _check_csrf(request)
    def run_sync():
        db = SessionLocal()
        try:
            sync_cves(db)
        finally:
            db.close()

    background_tasks.add_task(run_sync)
    return {"message": "Full NVD sync started in the background."}


# A sync killed mid-run (host shutdown, OOM, SIGKILL) never reaches the except
# block in sync.nvd_sync that would mark it "failed", so its row stays "running"
# forever. Reporting the newest row unconditionally then shows a phantom sync in
# progress for good. A real sync takes ~10 minutes, so anything still "running"
# after this long was abandoned. Age is the discriminator: filtering out
# "running" rows outright would hide a genuinely in-flight sync instead.
STALLED_SYNC_AFTER = timedelta(hours=1)


def _sync_is_stalled(started_at: str | None) -> bool:
    """True if a still-"running" sync row is old enough to be considered abandoned.

    ``started_at`` is a String column holding an ISO timestamp. An unparseable or
    missing value means we cannot prove the sync is live, so treat it as stalled.
    """
    if not started_at:
        return True
    try:
        started = datetime.fromisoformat(started_at)
    except ValueError:
        return True
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - started > STALLED_SYNC_AFTER


@app.get("/sync/status")
async def get_sync_status(user: User = Depends(require_user_api)):
    db = SessionLocal()
    try:
        log = db.query(SyncLog).order_by(SyncLog.id.desc()).first()
        if not log:
            return {"status": "No sync has been run yet"}
        status = log.status
        if status == "running" and _sync_is_stalled(log.started_at):
            status = "interrupted (no result recorded; the sync did not finish)"
        return {
            "status": status,
            "started_at": log.started_at,
            "finished_at": log.finished_at,
            "records_added": log.records_added,
            "records_updated": log.records_updated,
        }
    finally:
        db.close()


# ===================== risk status / scan APIs (login required) =====================

@app.post("/api/risk-status")
async def set_risk_status(req: RiskStatusRequest, request: Request, user: User = Depends(require_user_api)):
    """Mark a finding as accepted (acknowledged / won't-fix / false positive) or reopen it."""
    _check_csrf(request)
    _require_operator(user)
    with SessionLocal() as db:
        row = store.report_query(db, user, req.scan_type).filter_by(scan_id=req.scan_id).with_for_update().first()
        if row is None:
            raise HTTPException(404, "Scan not found")
        report = json.loads(row.payload)
        matched = [f for f in report.get("findings", []) if str(f.get("cve_id")) == req.cve_id]
        if not matched:
            raise HTTPException(404, "Finding not found in scan")
        new_status = "accepted" if req.accepted else "open"
        for finding in matched:
            finding["status"] = new_status
        _recount(report)
        row.payload = json.dumps(report)
        row.critical_count = report["critical_count"]
        row.high_count = report["high_count"]
        db.commit()

    return {
        "ok": True,
        "status": new_status,
        "critical_count": report["critical_count"],
        "high_count": report["high_count"],
    }


def _report(user, kind, scan_id):
    with SessionLocal() as db:
        row = store.report_query(db, user, kind).filter_by(scan_id=scan_id).first()
        if row is None:
            raise HTTPException(404, "Report not found")
        return json.loads(row.payload)


def _reports(user, kind, recent=None):
    with SessionLocal() as db:
        query = store.report_query(db, user, kind)
        if recent is not None:
            rows = query.order_by(store.Scan.created_at.desc(),store.Scan.scan_id.desc()).limit(recent).all()
            entries = []
            for row in reversed(rows):
                report=json.loads(row.payload)
                summary={k:report.get(k) for k in ("host","server","os","critical_count","high_count","cves_found")}
                summary.update(scan_id=row.scan_id,summary=(report.get("summary") or "")[:200],
                               finding_count=len(report.get("findings") or []))
                entries.append(summary)
            return {"scans":entries}
        rows = query.order_by(store.Scan.created_at)
        return {"scans": [json.loads(row.payload) for row in rows]}


class AssetLabels(BaseModel):
    owner: str | None = Field(default=None, max_length=120)
    tags: list[str] = Field(default_factory=list,max_length=20)
    exposure: Literal["unknown","internal","external"] = "unknown"


@app.get("/api/assets")
def asset_inventory(after: str = Query("",max_length=64), limit: int = Query(50,ge=1,le=200),
                    user: User = Depends(require_user_api)):
    with SessionLocal() as db:
        return inventory.listed(db,user,after,limit)


@app.get("/assets", response_class=HTMLResponse)
def assets_page(request: Request, after: str = Query("", max_length=64)):
    from reports.asset_workspace import latest_patch_counts
    user = require_user(request)
    with SessionLocal() as db:
        page = inventory.listed(db, user, after, 30)
        counts = latest_patch_counts(db, user, [a["id"] for a in page["assets"] if a["kind"] == "ubuntu"])
    return _page(request, "assets.html", "assets", user, page=page, counts=counts)


def _scoped_asset(db,user,asset_id):
    asset=db.query(Asset).filter(Asset.id==asset_id,store.client_scope(Asset.client_id,user),
                                 db.query(AssetObservation).filter_by(asset_id=asset_id).exists()).first()
    if not asset:
        raise HTTPException(404,"Asset not found")
    return asset


@app.put("/api/assets/{asset_id}/labels")
def label_asset(asset_id: str, labels: AssetLabels, request: Request, user: User = Depends(require_user_api)):
    _require_operator(user)
    _check_csrf(request)
    _save_asset_labels(asset_id, labels, user)
    return {"ok":True}


def _save_asset_labels(asset_id, labels, user):
    tags=sorted({v.strip() for v in labels.tags if v.strip()})
    if any(len(v)>48 for v in tags):
        raise HTTPException(422,"Tags must be 48 characters or shorter.")
    with SessionLocal() as db:
        asset=_scoped_asset(db,user,asset_id)
        asset.owner=(labels.owner or "").strip() or None
        asset.tags=tags
        asset.exposure=labels.exposure
        db.commit()


@app.post("/assets/{asset_id}/labels")
def asset_label_form(asset_id: str, request: Request, owner: str = Form("", max_length=120),
                     tags: str = Form("", max_length=1000),
                     exposure: Literal["unknown","internal","external"] = Form("unknown"),
                     csrf_token: str = Form("")):
    user = require_user(request)
    _require_operator(user)
    _check_csrf(request, csrf_token)
    values = [s.strip() for s in tags.split(",") if s.strip()]
    if len(values) > 20:
        raise HTTPException(422, "Use at most 20 tags.")
    _save_asset_labels(asset_id, AssetLabels(owner=owner, tags=values, exposure=exposure), user)
    return RedirectResponse(f"/assets/{asset_id}?saved=1", status_code=303)


@app.get("/assets/{asset_id}", response_class=HTMLResponse)
def asset_detail_page(asset_id: str, request: Request, observation: str = Query("", max_length=128),
                      baseline: str = Query("", max_length=128), offset: int = Query(0, ge=0),
                      saved: bool = False):
    from reports.asset_workspace import detail
    user = require_user(request)
    with SessionLocal() as db:
        asset = _scoped_asset(db, user, asset_id)
        data = detail(db, user, asset, observation, baseline, offset)
        data["reassessment"] = (db.query(ReassessmentRequest).filter_by(asset_id=asset.id)
                                .order_by(ReassessmentRequest.id.desc()).first())
        return _page(request, "asset_detail.html", "assets", user, asset=asset, saved=saved, **data)


@app.post("/assets/{asset_id}/reassessment")
def request_reassessment(asset_id: str, request: Request, csrf_token: str = Form("")):
    user = require_user(request)
    _check_csrf(request, csrf_token)
    if user.role != "customer":
        raise HTTPException(403, "Customer account required.")
    with SessionLocal() as db:
        asset = _scoped_asset(db, user, asset_id)
        db.query(Asset).filter_by(id=asset.id).with_for_update().one()
        if not db.query(ReassessmentRequest).filter_by(asset_id=asset.id, reviewed_at=None).first():
            db.add(ReassessmentRequest(asset_id=asset.id, requester_id=user.id))
            db.commit()
    return RedirectResponse(f"/assets/{asset_id}", status_code=303)


@app.post("/assets/{asset_id}/reassessment/{request_id}/review")
def review_reassessment(asset_id: str, request_id: int, request: Request, csrf_token: str = Form("")):
    user = require_user(request)
    _require_operator(user)
    _check_csrf(request, csrf_token)
    with SessionLocal() as db:
        asset = _scoped_asset(db, user, asset_id)
        row = db.query(ReassessmentRequest).filter_by(id=request_id, asset_id=asset.id).with_for_update().first()
        if row is None:
            raise HTTPException(404, "Request not found.")
        if row.reviewed_at is None:
            row.reviewed_at, row.reviewer_id = _now(), user.id
            db.commit()
    return RedirectResponse(f"/assets/{asset_id}", status_code=303)


@app.get("/reassessment-requests", response_class=HTMLResponse)
def reassessment_queue(request: Request, before: int | None = Query(None, gt=0)):
    user = require_user(request)
    with SessionLocal() as db:
        q = (db.query(ReassessmentRequest, Asset).join(Asset, Asset.id==ReassessmentRequest.asset_id)
             .filter(store.client_scope(Asset.client_id,user),
                     db.query(AssetObservation).filter(AssetObservation.asset_id==Asset.id).exists()))
        if before:
            q=q.filter(ReassessmentRequest.id < before)
        rows=q.order_by(ReassessmentRequest.id.desc()).limit(51).all()
        return _page(request,"reassessment_requests.html","assets",user,rows=rows[:50],
                     next_id=rows[49][0].id if len(rows)>50 else None)


@app.get("/api/assets/{asset_id}/history")
def asset_history(asset_id: str, offset: int = Query(0,ge=0), limit: int = Query(25,ge=1,le=100),
                  user: User = Depends(require_user_api)):
    with SessionLocal() as db:
        asset=_scoped_asset(db,user,asset_id)
        rows=(db.query(AssetObservation).filter_by(asset_id=asset.id)
              .order_by(AssetObservation.seen_at.desc().nullslast(),AssetObservation.scan_id)
              .offset(offset).limit(limit+1).all())
        ids={f["cve_id"] for r in rows[:limit] for f in r.findings if CVE_ID.fullmatch(str(f["cve_id"]))}
        context={}
        if ids:
            for entry in db.query(CVEContext).filter(CVEContext.cve_id.in_(ids)):
                context.setdefault(entry.cve_id,[]).append(contextualize(entry))
        return {"identity":asset.identity,"kind":asset.kind,"current_intelligence":context,
                "observations":[{"scan_id":r.scan_id,"observed_at":r.seen_at,"services":r.services,
                                 "findings":r.findings,"uncertain_count":r.uncertain_count} for r in rows[:limit]],
                "next_offset":offset+limit if len(rows)>limit else None}


@app.post("/assets/{asset_id}/work")
def start_asset_work(asset_id: str, request: Request, observation: str = Form(...,max_length=128),
                     finding: str = Form(...,max_length=128), csrf_token: str = Form("")):
    from reports.asset_workspace import detail
    from db import remediation
    user=require_user(request)
    _require_operator(user)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db:
        asset=_scoped_asset(db,user,asset_id)
        data=detail(db,user,asset,observation,"",0)
        identity=data["choices"].get(finding)
        if not identity:
            raise HTTPException(422,"Select a recorded finding from this observation.")
        key=remediation.begin(db,asset,observation,finding,identity,user)
    return RedirectResponse("/remediation/"+key,status_code=303)


@app.get("/remediation",response_class=HTMLResponse)
def remediation_queue(request: Request, offset: int = Query(0,ge=0), overdue: bool = False):
    from db import remediation as r
    user=require_user(request)
    today=datetime.now(timezone.utc).date()
    with SessionLocal() as db:
        rows=r.queue_rows(db,user,today,overdue).offset(offset).limit(31).all()
        return _page(request,"remediation.html","remediation",user,rows=rows[:30],more=len(rows)>30,
                     offset=offset,overdue=overdue,today=today,states=r.STATES)


@app.get("/remediation/export/progress.csv")
def remediation_csv(request: Request, offset: int = Query(0,ge=0), overdue: bool = False):
    import csv
    import io
    from db import remediation as r
    user=require_user(request)
    today=datetime.now(timezone.utc).date()
    out=io.StringIO(newline="")
    writer=csv.writer(out)
    writer.writerow(("Asset","Finding","State","Assigned to","Due (UTC)","Overdue"))
    def cell(value):
        text=str(value)
        return "'"+text if text.lstrip().startswith(("=","+","-","@")) or text.startswith(("\t","\r","\n")) else text
    with SessionLocal() as db:
        for task,identity,owner in r.queue_rows(db,user,today,overdue).offset(offset).limit(30):
            writer.writerow([cell(value) for value in (identity,task.finding,r.STATES[task.state],owner,
                task.due or "","Yes" if task.due and task.due<today and task.state not in r.INACTIVE else "No")])
    return Response(out.getvalue(),media_type="text/csv",headers={"Content-Disposition":
        'attachment; filename="remediation-progress-page.csv"', "X-Content-Type-Options":"nosniff"})


@app.get("/remediation/progress",response_class=HTMLResponse)
def remediation_progress(request: Request, fmt: Literal["html","json","pdf"]="html"):
    from db import remediation as r
    user=require_user(request)
    with SessionLocal() as db:
        report=r.progress(db,user,datetime.now(timezone.utc).date())
    if fmt=="json":
        return JSONResponse(report,headers={"Content-Disposition":'attachment; filename="remediation-progress.json"'})
    if fmt=="pdf":
        from reports.ubuntu_exports import progress_pdf
        return Response(progress_pdf(report,r.STATES),media_type="application/pdf",headers={
            "Content-Disposition":'attachment; filename="remediation-progress.pdf"',"X-Content-Type-Options":"nosniff"})
    return _page(request,"remediation_progress.html","remediation",user,report=report,states=r.STATES)


@app.get("/remediation/{key}",response_class=HTMLResponse)
def remediation_detail(key: str, request: Request, offset: int = Query(0,ge=0)):
    from db import remediation as r
    user=require_user(request)
    with SessionLocal() as db:
        item=r.query(db,user).filter(r.Task.id==key).first()
        if item is None:
            raise HTTPException(404,"Work item not found")
        events=(db.query(r.Event,User.username).join(User,User.id==r.Event.actor_id)
                .filter(r.Event.task_id==key).order_by(r.Event.id.desc()).offset(offset).limit(31).all())
        candidates=[]
        guide=None
        if item.source_scan and db.get(Asset,item.asset_id).kind=="ubuntu":
            from reports.ubuntu_review import manual_guide
            try:
                checks=_ubuntu_review(db,user,item.source_scan)["checks"]
            except HTTPException as exc:
                if exc.status_code not in (404,409): raise
            else:
                guide=manual_guide(next((c for c in checks if c["id"]==item.finding),None))
        if item.source_scan and db.get(Asset,item.asset_id).kind=="ubuntu" and user.role in ("admin","analyst"):
            candidates=(r.retest_rows(db,user,item.asset_id).filter(store.Scan.scan_id!=item.source_scan)
                        .with_entities(store.Scan.scan_id,store.Scan.created_at)
                        .order_by(store.Scan.created_at.desc(),store.Scan.scan_id.desc()).limit(30).all())
        return _page(request,"remediation_detail.html","remediation",user,item=item,candidates=candidates,manual=r.MANUAL,
                     identity=db.get(Asset,item.asset_id).identity,owner=db.get(User,item.assignee).username,
                     states=r.STATES,events=events[:30],more=len(events)>30,offset=offset,guide=guide)


@app.post("/remediation/{key}/advisory",response_class=HTMLResponse)
def work_advisory(key: str,request: Request,csrf_token: str=Form("")):
    from agent.guide_focus import suggest_focus
    from db import remediation as r
    from reports.ubuntu_review import manual_guide
    user=require_user(request)
    _require_operator(user)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db:
        item=r.query(db,user).filter(r.Task.id==key).first()
        if not item or not item.source_scan:
            raise HTTPException(404,"Source observation unavailable")
        checks=_ubuntu_review(db,user,item.source_scan)["checks"]
        finding=item.finding
        guide=manual_guide(next((c for c in checks if c["id"]==finding),None))
    if not guide: raise HTTPException(409,"No supported measured deviation")
    topic=suggest_focus(finding,guide)
    return _page(request,"work_advisory.html","remediation",user,guide=guide,key=key,topic=topic,finding=finding)


@app.post("/remediation/{key}")
def update_remediation(key: str, request: Request, revision: int = Form(...,ge=1),
                       state: str = Form(...,max_length=32), due: str = Form("",max_length=10),
                       take: bool = Form(False), note: str = Form("",max_length=500),csrf_token: str = Form("")):
    from db import remediation as r
    user=require_user(request)
    _require_operator(user)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db:
        r.edit(db,user,key,revision,state,due,take,note)
    return RedirectResponse("/remediation/"+key,status_code=303)


@app.post("/remediation/{key}/verify")
def verify_remediation(key: str, request: Request, revision: int = Form(...,ge=1),
                       observation: str = Form(...,max_length=128), csrf_token: str = Form("")):
    from db import remediation as r
    user=require_user(request)
    _require_operator(user)
    _check_csrf(request,csrf_token)
    with SessionLocal() as db:
        r.verify(db,user,key,revision,observation)
    return RedirectResponse("/remediation/"+key,status_code=303)


@app.get("/api/ubuntu-evidence/{scan_id}")
def ubuntu_evidence(scan_id: str, user: User = Depends(require_user_api)):
    return _report(user, "ubuntu", scan_id)


def _ubuntu_review(db, user, scan_id):
    from reports.ubuntu_review import review
    row = store.report_query(db, user, "ubuntu").filter_by(scan_id=scan_id).first()
    if not row:
        raise HTTPException(404, "Report not found")
    try:
        return review(json.loads(row.payload), row.client_id)
    except ValueError as exc:
        raise HTTPException(409, "Cannot interpret assessment profile") from exc


@app.get("/api/ubuntu-evidence/{scan_id}/review")
def ubuntu_review(scan_id: str, user: User = Depends(require_user_api)):
    with SessionLocal() as db:
        return _ubuntu_review(db, user, scan_id)


@app.get("/api/ubuntu-retest")
def ubuntu_retest(scan_id: list[str] = Query(..., min_length=2, max_length=16),
                  user: User = Depends(require_user_api)):
    from reports.ubuntu_review import retest
    with SessionLocal() as db:
        reviews = [_ubuntu_review(db, user, sid) for sid in scan_id]
    try:
        return retest(reviews)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/ubuntu-evidence/{scan_id}/export/{fmt}")
def ubuntu_export(scan_id: str, fmt: Literal["csv","json","pdf","xlsx"], user: User = Depends(require_user_api)):
    from reports.ubuntu_exports import TYPES, findings_export
    with SessionLocal() as db:
        review = _ubuntu_review(db, user, scan_id)
    return Response(findings_export(review, fmt), media_type=TYPES[fmt],
                    headers={"Content-Disposition": f'attachment; filename="ubuntu-findings.{fmt}"',
                             "X-Content-Type-Options": "nosniff"})


@app.get("/api/scans")
def list_scans(user: User = Depends(require_user_api), recent: int | None = Query(None,ge=1,le=50)):
    return _reports(user, "pc",recent)


@app.get("/api/web-scans")
def list_web_scans(user: User = Depends(require_user_api), recent: int | None = Query(None,ge=1,le=50)):
    return _reports(user, "web",recent)


@app.get("/api/scans-by-client")
def api_scans_by_client(user: User = Depends(require_user_api)):
    db = SessionLocal()
    try:
        return JSONResponse(content={"clients": store.scans_by_client(db, user)})
    finally:
        db.close()


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str, request: Request, user: User = Depends(require_admin_api)):
    _check_csrf(request)

    db = SessionLocal()
    try:
        in_db = store.delete_scan(db, scan_id)
    finally:
        db.close()

    if not in_db:
        raise HTTPException(status_code=404, detail="Scan not found")

    logging.getLogger(__name__).info("Scan deleted scan=%s admin=%s", scan_id, user.id)
    return {"ok": True}


# ===================== reports (login required) =====================

@app.get("/report/{scan_id}")
def get_report_json(scan_id: str, user: User = Depends(require_user_api)):
    report = _report(user, "pc", scan_id)
    return report


@app.get("/report/{scan_id}/html", response_class=HTMLResponse)
def get_report_html(request: Request, scan_id: str):
    user = require_user(request)
    report = _report(user, "pc", scan_id)
    return templates.TemplateResponse(
        request=request, name="report.html",
        context={"report": report, "active": "reports", "user": user},
    )


@app.get("/report/{scan_id}/pdf")
def get_report_pdf(request: Request, scan_id: str):
    user = require_user(request)
    report = _report(user, "pc", scan_id)
    pdf_bytes = build_pdf(report, scan_type="host")
    return Response(
        content=pdf_bytes, media_type="application/pdf",
        headers={"Content-Disposition": f'inline; filename="vulnsense-host-{scan_id}.pdf"'},
    )


@app.get("/web-report/{scan_id}")
def get_web_report_json(scan_id: str, user: User = Depends(require_user_api)):
    report = _report(user, "web", scan_id)
    return report


@app.get("/web-report/{scan_id}/html", response_class=HTMLResponse)
def get_web_report_html(request: Request, scan_id: str):
    user = require_user(request)
    report = _report(user, "web", scan_id)
    with SessionLocal() as db:
        row = website_history.visible(db, user).filter_by(scan_id=scan_id).first()
        delta = website_history.comparison(db, row) if row else None
    return templates.TemplateResponse(
        request=request, name="web_report.html",
        context={"report": report, "active": "reports", "user": user, "measurement":row, "delta":delta},
    )


@app.get("/web/history", response_class=HTMLResponse)
def website_history_page(request: Request, before: int | None = Query(None, gt=0),
                         site: int | None = Query(None, gt=0)):
    user = require_user(request)
    with SessionLocal() as db:
        query = website_history.visible(db, user)
        if site is not None:
            selected = query.filter_by(id=site).first()
            if not selected:
                raise HTTPException(404, "Website measurement not found.")
            query = query.filter_by(origin=selected.origin, client_id=selected.client_id)
        if before:
            query = query.filter(WebsiteMeasurement.id < before)
        rows = query.order_by(WebsiteMeasurement.id.desc()).limit(51).all()
    return _page(request, "website_history.html", "web", user, rows=rows[:50], site=site,
                 next_id=rows[49].id if len(rows)>50 else None)


@app.get("/web-report/{scan_id}/pdf")
def get_web_report_pdf(request: Request, scan_id: str):
    user = require_user(request)
    report = _report(user, "web", scan_id)
    pdf_bytes = build_pdf(report, scan_type="web")
    return Response(
        content=pdf_bytes, media_type="application/pdf",
        headers={"Content-Disposition": f'inline; filename="vulnsense-web-{scan_id}.pdf"'},
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
