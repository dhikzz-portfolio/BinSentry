import importlib.util

import pytest

import app.analysis as analysis


yara_available = importlib.util.find_spec("yara") is not None


@pytest.mark.skipif(not yara_available, reason="yara-python is not installed")
def test_native_yara_compiles_and_matches_rule_bytes():
    result = analysis.yara_scan(b"this contains UPX!")

    assert result["available"] is True
    assert result["status"] == "engine_available"
    assert any(match["rule"] == "Packer_Indicators" for match in result["matches"])


@pytest.mark.skipif(not yara_available, reason="yara-python is not installed")
def test_native_yara_extracts_metadata_and_normalizes_severity():
    result = analysis.yara_scan(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE")

    match = next(match for match in result["matches"] if match["rule"] == "EICAR_Test_File")
    assert match["description"] == "Standard harmless antivirus test string"
    assert match["level"] == "HIGH"
    assert match["severity"] == 50


@pytest.mark.skipif(not yara_available, reason="yara-python is not installed")
def test_invalid_yara_rule_is_reported_without_disabling_valid_rules(tmp_path, monkeypatch):
    (tmp_path / "valid.yar").write_text(
        'rule ValidRule { strings: $x = "needle" condition: $x }',
        encoding="utf-8",
    )
    (tmp_path / "invalid.yar").write_text("rule BrokenRule { condition: this is not valid }", encoding="utf-8")
    monkeypatch.setattr(analysis, "RULES_DIR", tmp_path)

    result = analysis.yara_scan(b"needle")

    assert result["available"] is True
    assert any(match["rule"] == "ValidRule" for match in result["matches"])
    broken = next(rule for rule in result["rules"] if rule["name"] == "invalid")
    assert broken["status"] == "invalid"
    assert "error" in broken


@pytest.mark.skipif(not yara_available, reason="yara-python is not installed")
def test_native_yara_rule_status_reports_loaded_rules():
    result = analysis.yara_scan(b"")

    statuses = {rule["name"]: rule["status"] for rule in result["rules"]}
    assert statuses["eicar"] == "active"
    assert statuses["packer_detection"] == "active"
    assert statuses["suspicious_strings"] == "active"
