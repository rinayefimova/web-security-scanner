"""FastAPI scan management API and local single-user dashboard."""
from contextlib import asynccontextmanager
import os
from pathlib import Path
from threading import Lock
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool

from .demo import demo_report
from .scanner import ScopeError, allowed_url, crawl
from .storage import Store

STATIC = Path(__file__).parent / "static"


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    authorized: StrictBool


def create_app(store: Store | None = None, allowed_hosts: set[str] | None = None):
    store = store or Store()
    if allowed_hosts is None:
        allowed_hosts = {h.strip().lower().rstrip(".") for h in os.getenv("SCAN_ALLOWED_HOSTS", "").split(",") if h.strip()}
    scan_lock = Lock()

    @asynccontextmanager
    async def lifespan(app):
        store.initialize()
        yield

    app = FastAPI(title="Secure Web Scanner", version="1.0.0", lifespan=lifespan)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        return response

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(STATIC / "index.html")

    @app.get("/api/health")
    def health():
        return {"status": "ok", "storage": "sqlite" if store.sqlite else "postgresql"}

    @app.get("/api/config")
    def config():
        return {"allowed_hosts": sorted(allowed_hosts), "live_enabled": bool(allowed_hosts)}

    @app.post("/api/scans", status_code=201)
    def start_scan(body: ScanRequest):
        if not body.authorized:
            raise HTTPException(400, "Confirm authorization before scanning.")
        try:
            url = allowed_url(body.url, allowed_hosts)
        except ScopeError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not scan_lock.acquire(blocking=False):
            raise HTTPException(429, "One live scan is already running.")
        try:
            return store.save(crawl(url, allowed_hosts), "live")
        finally:
            scan_lock.release()

    @app.post("/api/demo", status_code=201)
    def run_demo():
        return store.save(demo_report(), "demo")

    @app.get("/api/scans")
    def history(limit: int = Query(25, ge=1, le=100)):
        return store.list(limit)

    def find_scan(scan_id: UUID):
        report = store.get(str(scan_id))
        if report is None:
            raise HTTPException(404, "Scan not found.")
        return report

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: UUID):
        return find_scan(scan_id)

    @app.get("/api/scans/{scan_id}/report")
    def download(scan_id: UUID):
        return JSONResponse(find_scan(scan_id), headers={
            "Content-Disposition": f'attachment; filename="scan-{scan_id}.json"'
        })

    return app


app = create_app()
