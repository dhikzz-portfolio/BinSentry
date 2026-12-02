import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.analysis import analyze_bytes
from app.main import app
from app.models import ExtractedIOC, Sample, SessionLocal, YaraMatch

client = TestClient(app, raise_server_exceptions=False)


def test_duplicate_yara_matches_do_not_inflate_score(monkeypatch):
    import app.analysis as analysis
    monkeypatch.setattr(analysis, "yara_scan", lambda data: {
        "available": True,
        "matches": [
            {"rule": "same_rule", "severity": 10, "level": "LOW"},
            {"rule": "same_rule", "severity": 10, "level": "LOW"},
        ],
        "reason": None,
    })
    result = analyze_bytes(b"ordinary bytes")
    assert result.score == 10
    assert len(result.yara["matches"]) == 1


def test_persisted_findings_are_normalized_and_cascade(tmp_path, monkeypatch):
    monkeypatch.setattr("app.main.QUARANTINE", __import__("app.main", fromlist=["QUARANTINE"]).QuarantineManager(tmp_path))
    response = client.post("/api/analyze", files={"file": ("norm-unique.bin", b"http://normalize-unique.example", "application/octet-stream")})
    assert response.status_code == 201
    report_id = response.json()["id"]
    db = SessionLocal()
    try:
        iocs = db.query(ExtractedIOC).filter_by(report_id=report_id).all()
        assert iocs and iocs[0].ioc_type == "URL"
        assert len({(x.ioc_type, x.value) for x in iocs}) == len(iocs)
        matches = db.query(YaraMatch).filter_by(report_id=report_id).all()
        assert len({x.rule_name for x in matches}) == len(matches)
        row = db.get(Sample, report_id)
        assert row.created_at.tzinfo is not None
        assert row.created_at.utcoffset() == timezone.utc.utcoffset(row.created_at)
        db.delete(row)
        db.commit()
        assert not db.query(ExtractedIOC).filter_by(report_id=report_id).count()
    finally:
        db.close()


def test_unexpected_api_errors_are_sanitized(monkeypatch):
    import app.main as main
    monkeypatch.setattr(main, "_payload", lambda row: (_ for _ in ()).throw(RuntimeError("secret database path")))
    response = client.get("/api/reports/1")
    assert response.status_code == 500
    assert response.json() == {"success": False, "error": {"code": "internal_error", "message": "internal server error"}}
    assert "secret database path" not in response.text
