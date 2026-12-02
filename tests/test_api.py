from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health():
    response = client.get('/health')
    assert response.status_code == 200
    assert response.json()['status'] == 'ok'
    assert response.headers['x-request-id']
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['x-frame-options'] == 'DENY'
    assert response.headers['permissions-policy'] == 'geolocation=(), microphone=(), camera=()'
    assert response.headers['cache-control'] == 'no-store'


def test_upload_never_executes_and_returns_analysis():
    response = client.post('/samples', files={'file': ('x.txt', b'hello http://example.com', 'text/plain')})
    assert response.status_code == 201
    data = response.json()
    assert data['sha256']
    assert data['analysis']['iocs']['urls'] == ['http://example.com']
    assert data['status'] == 'completed'


def test_api_acceptance_fixtures_and_no_binary_persistence(tmp_path, monkeypatch):
    monkeypatch.setattr('app.main.QUARANTINE', __import__('app.main', fromlist=['QUARANTINE']).QuarantineManager(tmp_path))
    fixtures = [
        ('eicar.txt', b'X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*', 'EICAR_Test_File'),
        ('photo.jpg', b'MZ' + b'\\0' * 64, None),
        ('blob.bin', bytes(range(256)) * 64, None),
        ('package.apk', b'PK\\x03\\x04' + b'AndroidManifest.xml INTERNET', None),
    ]
    for filename, body, expected_rule in fixtures:
        response = client.post('/api/analyze', files={'file': (filename, body, 'application/octet-stream')})
        assert response.status_code == 201, response.text
        report = response.json()
        assert report['status'] == 'completed'
        assert report['analysis']['size'] == len(body)
        assert report['analysis']['magic']['kind'] in {'unknown', 'pe', 'apk', 'zip'}
        if expected_rule:
            assert any(m['rule'] == expected_rule for m in report['analysis']['yara']['matches'])
    assert not list(tmp_path.iterdir())
    assert all('binary' not in key.lower() for key in report)


def test_api_reports_rules_and_delete_cascades():
    response = client.post('/api/analyze', files={'file': ('cascade.bin', b'cascade http://cascade.example', 'application/octet-stream')})
    assert response.status_code == 201
    report = response.json()
    listed = client.get('/api/reports')
    assert listed.status_code == 200
    assert any(item['id'] == report['id'] for item in listed.json()['items'])
    rules = client.get('/api/rules')
    assert rules.status_code == 200
    assert rules.json()['rules']
    assert all('C:' not in item.get('path', '') and '\\\\' not in item.get('path', '') for item in rules.json()['rules'])
    deleted = client.delete(f"/api/reports/{report['id']}")
    assert deleted.status_code == 204
    assert client.get(f"/api/reports/{report['id']}").status_code == 404


def test_api_errors_have_consistent_shape():
    missing = client.post('/api/analyze', files={})
    assert missing.status_code == 422
    assert missing.json() == {'success': False, 'error': {'code': 'validation_error', 'message': 'request validation failed'}}
    not_found = client.delete('/api/reports/999999999')
    assert not_found.status_code == 404
    assert set(not_found.json()) == {'success', 'error'}
    assert not_found.json()['error']['code'] == 'not_found'


def test_report_total_respects_risk_filter():
    clean = client.post('/api/analyze', files={'file': ('filtered-clean.bin', b'plain data', 'application/octet-stream')})
    suspicious = client.post('/api/analyze', files={'file': ('filtered-suspicious.bin', b'http://filtered.example', 'application/octet-stream')})
    assert clean.status_code == 201
    assert suspicious.status_code == 201
    response = client.get('/api/reports', params={'risk_level': 'SUSPICIOUS'})
    assert response.status_code == 200
    body = response.json()
    assert body['total'] == len(body['items'])
    assert all(item['risk_level'] == 'SUSPICIOUS' for item in body['items'])


def test_rule_catalog_reports_fallback_status(monkeypatch):
    import app.main as main
    monkeypatch.setattr(main, '_yara_available', lambda: False)
    response = client.get('/api/rules')
    assert response.status_code == 200
    body = response.json()
    assert body['yara']['status'] == 'fallback_rules_loaded'
    assert all(item['status'] == 'fallback' for item in body['rules'])
