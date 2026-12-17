from fastapi.testclient import TestClient
import pytest

import app

DB = app.DB


@pytest.fixture(autouse=True)
def clean(tmp_path, monkeypatch):
    monkeypatch.setattr(app, 'DB', tmp_path / 'test.sqlite')
    yield


@pytest.fixture
def client():
    with TestClient(app.app) as c:
        yield c


def test_seeded_queue(client):
    data = client.get('/api/alerts').json()
    assert len(data) > 20
    assert {a['severity'] for a in data} == {'Critical', 'High', 'Medium', 'Low'}
    assert all(a['status'] in {'New', 'In review', 'Resolved'} for a in data)


def test_update_and_missing(client):
    alert = client.get('/api/alerts').json()[0]
    response = client.patch(f"/api/alerts/{alert['id']}", json={'status': 'Resolved', 'note': 'Closed after host isolation.'})
    assert response.status_code == 200
    assert client.patch('/api/alerts/99999', json={'status': 'New', 'note': ''}).status_code == 404


def test_import_windows_and_ids(client):
    events = [
        {'@timestamp': '2026-12-17T09:12:00Z', 'winlog': {'event_id': 1102}, 'host': {'name': 'DC-01'}},
        {'@timestamp': '2026-12-17T09:20:00Z', 'alert': {'signature': 'Possible credential dumping', 'severity': 1, 'signature_id': 9001}, 'dest_ip': '10.42.20.15'},
    ]
    result = client.post('/api/import', json={'events': events}).json()
    assert result == {'imported': 2, 'duplicates': 0}
    assert client.post('/api/import', json={'events': events}).json()['duplicates'] == 2
    live = client.get('/api/alerts?demo=false').json()
    # Newest first: the IDS alert at 09:20 precedes the Windows event at 09:12.
    assert [a['technique'] for a in live] == [None, 'T1070.001']
    assert live[0]['host'] == '10.42.20.15'
    # The default listing mixes imported records with the demo seed.
    all_alerts = client.get('/api/alerts').json()
    assert len(all_alerts) == len(live) + len(client.get('/api/alerts?demo=true').json())
    assert all_alerts[0]['id'] == live[0]['id'] and all_alerts[0]['demo'] == 0


def test_bad_import_is_atomic(client):
    before = len(client.get('/api/alerts?demo=false').json())
    bad = [{'@timestamp': '2026-12-17T09:12:00Z', 'winlog': {'event_id': 1102}, 'host': {'name': 'DC-01'}},
           {'@timestamp': 'not-a-time', 'winlog': {'event_id': 1102}, 'host': {'name': 'DC-01'}}]
    assert client.post('/api/import', json={'events': bad}).status_code == 422
    assert len(client.get('/api/alerts?demo=false').json()) == before
    assert client.post('/api/import', json={'events': [{'host': {'name': 'x'}}]}).status_code == 422
