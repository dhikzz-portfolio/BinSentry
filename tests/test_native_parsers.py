import io
import zipfile

import pytest

import app.analysis as analysis


def zip_bytes(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return out.getvalue()


def test_malformed_and_truncated_mz_is_reported_as_unparsed_pe():
    result = analysis.optional_parsers(b"MZ" + b"\0" * 62)
    assert result[0].available is True
    assert result[0].parsed is False
    assert result[0].reason.startswith("PE parse failed:")


def test_pefile_unavailable_is_explicit(monkeypatch):
    real_import = __import__("builtins").__import__

    def blocked(name, *args, **kwargs):
        if name == "pefile":
            raise ImportError("blocked for test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", blocked)
    result = analysis.optional_parsers(b"MZ" + b"\0" * 62)[0]
    assert result.available is False
    assert result.parsed is False
    assert result.reason == "pefile is not installed"


def test_valid_zip_is_not_reported_as_apk():
    pe, apk = analysis.optional_parsers(zip_bytes({"notes.txt": b"hello"}))
    assert pe.available is False
    assert apk.available is False
    assert apk.reason == "not an APK"


def test_apk_reports_manifest_permissions_and_dex_metadata():
    manifest = b'<manifest package="com.example.app"><uses-permission android:name="android.permission.INTERNET"/><uses-permission android:name="android.permission.RECORD_AUDIO"/><application><receiver android:name="BOOT_COMPLETED"/></application></manifest>'
    dex = b"dex\n035\0" + b"dalvik.system.DexClassLoader"
    _, apk = analysis.optional_parsers(zip_bytes({"AndroidManifest.xml": manifest, "classes.dex": dex}))
    assert apk.available is True
    assert apk.parsed is True
    assert apk.details["package"] == "com.example.app"
    assert "android.permission.INTERNET" in apk.details["permissions"]
    assert apk.details["dex_files"] == ["classes.dex"]
    assert apk.details["dex_count"] == 1
    assert apk.details["dynamic_class_loading"] is True


def test_apk_archive_limits_reject_excessive_entries(monkeypatch):
    monkeypatch.setattr(analysis, "MAX_ARCHIVE_ENTRIES", 1)
    data = zip_bytes({"AndroidManifest.xml": b"x", "classes.dex": b"dex"})
    _, apk = analysis.optional_parsers(data)
    assert apk.parsed is False
    assert apk.reason == "APK archive exceeds entry limit"


def test_apk_archive_limits_reject_excessive_uncompressed_size(monkeypatch):
    monkeypatch.setattr(analysis, "MAX_ARCHIVE_UNCOMPRESSED", 3)
    data = zip_bytes({"AndroidManifest.xml": b"manifest"})
    _, apk = analysis.optional_parsers(data)
    assert apk.parsed is False
    assert apk.reason == "APK archive exceeds uncompressed size limit"
