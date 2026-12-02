"""BinSentry FastAPI service. Uploaded artifacts are never executed."""
import json, os, time, uuid
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from .analysis import PROFILE, analyze_bytes
from .models import ExtractedIOC, Sample, SessionLocal, YaraMatch, init_db
from .quarantine import QuarantineManager

@asynccontextmanager
async def lifespan(_app):
    init_db()
    yield
app = FastAPI(title="BinSentry API", version="2.0.0", lifespan=lifespan)

class SecurityObservabilityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        supplied_id = request.headers.get("x-request-id", "")
        request_id = supplied_id[:128] if supplied_id and all(c.isalnum() or c in "._-" for c in supplied_id[:128]) else uuid.uuid4().hex
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            response = JSONResponse(status_code=500, content={"success": False, "error": {"code": "internal_error", "message": "internal server error"}})
        response.headers["x-request-id"] = request_id
        response.headers["x-processing-time-ms"] = str(round((time.perf_counter() - started) * 1000, 2))
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["x-frame-options"] = "DENY"
        response.headers["referrer-policy"] = "no-referrer"
        response.headers["permissions-policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["cache-control"] = "no-store"
        return response

app.add_middleware(SecurityObservabilityMiddleware)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request: Request, _exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"success": False, "error": {"code": "validation_error", "message": "request validation failed"}})

@app.exception_handler(Exception)
async def internal_error_handler(_request: Request, _exc: Exception):
    return JSONResponse(status_code=500, content={"success": False, "error": {"code": "internal_error", "message": "internal server error"}})

@app.exception_handler(HTTPException)
async def http_error_handler(_request: Request, exc: HTTPException):
    if isinstance(exc.detail, dict) and "success" in exc.detail and "error" in exc.detail:
        return JSONResponse(status_code=exc.status_code, content=exc.detail, headers=exc.headers)
    return JSONResponse(status_code=exc.status_code, content={"success": False, "error": {"code": "http_error", "message": str(exc.detail)}}, headers=exc.headers)

app.add_middleware(CORSMiddleware, allow_origins=[x.strip() for x in os.getenv("BINSENTRY_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173").split(",") if x.strip()], allow_methods=["GET","POST","DELETE"], allow_headers=["*"])
# Ensure CLI imports and non-lifespan test clients initialize the schema too.
init_db()
QUARANTINE = QuarantineManager(Path(os.getenv("BINSENTRY_QUARANTINE", ".quarantine")), 50 * 1024 * 1024)

def _error(status, code, message): return HTTPException(status_code=status, detail={"success": False, "error": {"code": code, "message": message}})
def _risk(score): return "HIGH_RISK" if score >= 56 else ("SUSPICIOUS" if score >= 21 else "CLEAN")
def _payload(row):
    return {"id": row.id, "filename": row.filename, "sha256": row.sha256, "md5": row.md5, "size": row.size, "mime_type": row.mime_type, "status": "completed", "verdict": row.verdict, "risk_level": row.risk_level, "score": row.score, "entropy": row.entropy, "spoofed": row.spoofed, "profile": row.profile, "created_at": row.created_at.isoformat() if row.created_at else None, "analysis": json.loads(row.analysis_json)}
@app.get("/health")
def health(): return {"status":"ok"}
async def _analyze(file: UploadFile):
    if not file.filename: raise _error(400, "invalid_filename", "filename is required")
    try:
        with QUARANTINE.store(file.file, file.filename) as item:
            data = item.path.read_bytes(); result = analyze_bytes(data, item.original_name)
    except ValueError as exc: raise _error(413 if "size" in str(exc) else 400, "invalid_upload", str(exc))
    db = SessionLocal()
    try:
        existing = db.query(Sample).filter_by(sha256=result.sha256, profile=PROFILE).first()
        if existing: return _payload(existing)
        row = Sample(filename=item.original_name, sha256=result.sha256, profile=PROFILE, md5=result.md5, size=result.size, mime_type=result.magic.mime, verdict=result.verdict, risk_level=_risk(result.score), score=result.score, entropy=result.entropy, spoofed=result.magic.spoofed, analysis_json=json.dumps(result.to_dict()))
        row.iocs = [ExtractedIOC(ioc_type=x['type'].upper(), value=x['value'], defanged=x['defanged']) for x in result.iocs.defanged]
        row.yara_matches = [YaraMatch(rule_name=x['rule'], severity=x['severity']) for x in result.yara['matches']]
        db.add(row); db.commit(); db.refresh(row); return _payload(row)
    except IntegrityError:
        db.rollback()
        # Older SQLite deployments had a SHA-only unique index; preserve their cached result.
        existing = db.query(Sample).filter(Sample.sha256 == result.sha256).first()
        if existing: return _payload(existing)
        raise _error(500, "persistence_error", "unable to save report")
    finally: db.close()
@app.post("/api/analyze", status_code=201)
async def analyze(file: UploadFile = File(...)): return await _analyze(file)

# Compatibility aliases for older local clients; canonical contract is /api.
@app.post("/samples", status_code=201)
async def upload_sample(file: UploadFile = File(...)): return await _analyze(file)
@app.get("/samples/{sample_id}")
def sample(sample_id: int): return report(sample_id)

@app.get("/api/reports")
def reports(limit: int = Query(50, ge=1, le=100), skip: int = Query(0, ge=0), risk_level: str | None = None):
    db = SessionLocal()
    try:
        q = db.query(Sample).order_by(Sample.created_at.desc())
        if risk_level: q = q.filter(Sample.risk_level == risk_level.upper())
        total = q.order_by(None).count()
        rows = q.offset(skip).limit(limit).all(); items = [_payload(r) for r in rows]
        return {"items": items, "reports": items, "limit": limit, "skip": skip, "total": total}
    finally: db.close()
@app.get("/api/reports/{report_id}")
def report(report_id: int):
    db = SessionLocal()
    try:
        row = db.get(Sample, report_id)
        if not row: raise _error(404, "not_found", "report not found")
        return _payload(row)
    finally: db.close()
@app.get("/api/rules")
def rules():
    from .analysis import RULES_DIR
    names = sorted(p.name for p in RULES_DIR.glob("*.yar")) if RULES_DIR.exists() else []
    available = _yara_available()
    rule_status = "active" if available else "fallback"
    return {"rules": [{"name": n, "status": rule_status, "path": n} for n in names], "yara": {"available": available, "status": "engine_available" if available else "fallback_rules_loaded", "directory": str(RULES_DIR)}}
def _yara_available():
    try: import yara; return True
    except ImportError: return False
@app.delete("/api/reports/{report_id}", status_code=204)
def delete_report(report_id: int):
    db = SessionLocal()
    try:
        row = db.get(Sample, report_id)
        if not row: raise _error(404, "not_found", "report not found")
        db.delete(row); db.commit()
    finally: db.close()
