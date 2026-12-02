import io
from pathlib import Path
from app.analysis import analyze_bytes
from app.quarantine import QuarantineManager


def test_hash_magic_entropy_and_iocs():
    result = analyze_bytes(b'MZ' + b'A' * 100 + b' http://example.com/x test@example.com 1.2.3.4')
    assert len(result.sha256) == 64
    assert result.magic.kind == 'pe'
    assert result.magic.spoofed is False
    assert result.entropy >= 0
    assert 'http://example.com/x' in result.iocs.urls
    assert 'test@example.com' in result.iocs.emails
    assert '1.2.3.4' in result.iocs.ips


def test_magic_spoofing_for_extension_mismatch():
    result = analyze_bytes(b'MZ' + b'\0' * 64, filename='photo.jpg')
    assert result.magic.spoofed is True


def test_unavailable_yara_is_not_reported_clean(monkeypatch):
    import app.analysis as analysis
    monkeypatch.setattr(analysis, 'yara_scan', lambda data: {
        'available': False, 'matches': [], 'reason': 'test unavailable'
    })
    result = analyze_bytes(b'ordinary bytes', filename='notes.txt')
    assert result.verdict in {'review', 'suspicious'}
    assert result.yara['available'] is False


def test_quarantine_validates_and_cleans(tmp_path: Path):
    manager = QuarantineManager(tmp_path, max_bytes=10)
    with manager.store(io.BytesIO(b'12345'), 'sample.bin') as item:
        assert item.path.exists()
        assert item.path.parent == tmp_path
    assert not item.path.exists()


def test_quarantine_rejects_oversize_and_invalid_name(tmp_path: Path):
    manager = QuarantineManager(tmp_path, max_bytes=2)
    import pytest
    with pytest.raises(ValueError):
        with manager.store(io.BytesIO(b'123'), 'x.bin'):
            pass
    with pytest.raises(ValueError):
        with manager.store(io.BytesIO(b'1'), '../evil'):
            pass
