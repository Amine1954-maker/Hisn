# -*- coding: utf-8 -*-
"""HISN MVP – API FastAPI.   Lancer :  uvicorn app.main:app --reload"""
import os
import threading
import time
from collections import defaultdict, deque

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import messages, netsafe, scanner, verify
from .config import Settings, get_settings
from .db import DB

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")

app = FastAPI(title="HISN – cyber-hygiène pour TPE/PME", version="0.1.0",
              description="MVP : vérification de propriété, diagnostic passif, vérificateur de message.")


# ───────────── plumbing ─────────────
class RateLimiter:
    """In-memory sliding window per client IP (fine for one process; use Redis behind several workers)."""
    def __init__(self):
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def check(self, key: str, limit: int, window: float):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] < now - window:
                q.popleft()
            if len(q) >= limit:
                raise HTTPException(429, "Trop de requêtes, réessayez plus tard.")
            q.append(now)


limiter = RateLimiter()


def settings() -> Settings:
    return get_settings()


def db(s: Settings = Depends(settings)) -> DB:
    return DB(s.db_path)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
    return resp


# ───────────── models ─────────────
class DomainIn(BaseModel):
    domain: str = Field(min_length=3, max_length=300)


class ScanIn(BaseModel):
    domain_id: str = Field(min_length=8, max_length=64)


class MessageIn(BaseModel):
    text: str = Field(min_length=3, max_length=2000)


def _domain_view(d: dict, s: Settings) -> dict:
    return {"id": d["id"], "domain": d["domain"], "verified": verify.is_fresh(d["verified_at"], s), "method": d["method"],
            "token": d["token"], "instructions": verify.instructions(d["domain"], d["token"])}


# ───────────── routes ─────────────
@app.get("/api/health")
def health(s: Settings = Depends(settings)):
    return {"status": "ok", "ml_model": messages.get_model(s.model_path).ready}


@app.post("/api/domains")
def add_domain(body: DomainIn, s: Settings = Depends(settings), store: DB = Depends(db)):
    try:
        domain = netsafe.validate_domain(body.domain, dev=s.allow_private)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return _domain_view(store.get_or_create_domain(domain), s)


@app.get("/api/domains/{domain_id}")
def get_domain(domain_id: str, s: Settings = Depends(settings), store: DB = Depends(db)):
    d = store.get_domain(domain_id)
    if not d:
        raise HTTPException(404, "domaine inconnu")
    return _domain_view(d, s)


@app.post("/api/domains/{domain_id}/verify")
def verify_domain(domain_id: str, request: Request, s: Settings = Depends(settings), store: DB = Depends(db)):
    limiter.check("verify:" + client_ip(request), 20, 3600)
    d = store.get_domain(domain_id)
    if not d:
        raise HTTPException(404, "domaine inconnu")
    ok, info = verify.check_ownership(d["domain"], d["token"], s)
    if ok:
        store.mark_verified(domain_id, info)
    return {"verified": ok, "method": info if ok else None, "reason": None if ok else info}


def _run_scan(scan_id: str, domain: str, s: Settings):
    store = DB(s.db_path)
    try:
        store.finish_scan(scan_id, scanner.run_scan(domain, s))
    except netsafe.BlockedTarget as e:
        store.finish_scan(scan_id, None, str(e))
    except Exception as e:  # never leak a stack trace to the user
        store.finish_scan(scan_id, None, f"analyse interrompue ({type(e).__name__})")


@app.post("/api/scans", status_code=202)
def start_scan(body: ScanIn, tasks: BackgroundTasks, request: Request, s: Settings = Depends(settings), store: DB = Depends(db)):
    d = store.get_domain(body.domain_id)
    if not d:
        raise HTTPException(404, "domaine inconnu")
    if not verify.is_fresh(d["verified_at"], s):
        raise HTTPException(403, "Propriété du domaine non prouvée : vérifiez d'abord le domaine (DNS TXT ou fichier).")
    running = store.running_scan(d["domain"])
    if running:
        return {"scan_id": running, "status": "running"}
    limiter.check("scan:" + client_ip(request), s.max_scans_per_hour, 3600)
    sid = store.create_scan(d["domain"])
    tasks.add_task(_run_scan, sid, d["domain"], s)
    return {"scan_id": sid, "status": "running"}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str, store: DB = Depends(db)):
    sc = store.get_scan(scan_id)
    if not sc:
        raise HTTPException(404, "analyse inconnue")
    return {"id": sc["id"], "domain": sc["domain"], "status": sc["status"], "error": sc["error"], "result": sc["result"]}


@app.post("/api/messages/check")
def check_message(body: MessageIn, request: Request, s: Settings = Depends(settings)):
    limiter.check("msg:" + client_ip(request), s.max_checks_per_minute, 60)
    return messages.analyze(body.text, s.model_path)


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


app.mount("/static", StaticFiles(directory=STATIC), name="static")
