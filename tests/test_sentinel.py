from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sentinel.integrity import snapshot, compare
from sentinel.cli import scan
from sentinel.store import Store
from sentinel.logs import analyse
from sentinel.api import create_app
from sentinel.host import host_snapshot

TOKEN = 'test-only-token-at-least-24-characters'

@pytest.fixture
def lab(tmp_path):
    root = tmp_path/'monitored'; root.mkdir()
    (root/'a.txt').write_text('initial'); (root/'a.txt').chmod(0o644)
    store = Store(tmp_path/'events.sqlite')
    files, errors = snapshot(root)
    assert not errors
    store.set_baseline(root.resolve(), files)
    return root, store


def test_baseline_unchanged(lab):
    root, store = lab
    assert scan(store, root)['events'] == 0


def test_modified_added_and_permissions(lab):
    root, store = lab
    (root/'a.txt').write_text('changed'); (root/'a.txt').chmod(0o600)
    (root/'new.txt').write_text('new')
    assert scan(store, root)['events'] == 3
    assert {e['kind'] for e in store.recent()} == {'file_modified','file_added','permission_changed'}


def test_missing(lab):
    root, store = lab
    (root/'a.txt').unlink()
    scan(store, root)
    assert store.recent()[0]['kind'] == 'file_missing'


def test_symlink_skipped(lab, tmp_path):
    root, store = lab
    outside = tmp_path/'outside'; outside.write_text('private')
    (root/'link').symlink_to(outside)
    assert 'link' not in snapshot(root)[0]


def test_incomplete_scan_no_false_missing():
    assert compare({'a':('digest',0o644)}, {}, incomplete=True) == []


def test_wrong_root(lab, tmp_path):
    _, store = lab
    with pytest.raises(ValueError): scan(store, tmp_path)


def test_log_threshold(tmp_path):
    p=tmp_path/'auth.log'
    p.write_text('sshd: Failed password for test from 192.0.2.1 port 123 ssh2\n'*5)
    assert len(analyse(p)) == 1
    assert analyse(p, 6) == []


def test_api_requires_token(lab):
    _, store = lab
    c=TestClient(create_app(store.path,TOKEN))
    for endpoint in ['/api/events','/api/summary','/api/host','/api/report.csv']:
        assert c.get(endpoint).status_code == 401
        assert c.get(endpoint,headers={'Authorization':'Bearer wrong'}).status_code == 401
    assert c.get('/').status_code == 200


def test_api_filter_and_report(lab):
    root, store = lab
    (root/'a.txt').write_text('changed'); scan(store, root)
    store.record([('test','low','=1+1','fixture','test')])
    c=TestClient(create_app(store.path,TOKEN)); headers={'Authorization':'Bearer '+TOKEN}
    assert c.get('/api/summary',headers=headers).json()['events'] == 2
    assert len(c.get('/api/events?severity=high',headers=headers).json()) == 1
    assert c.get('/api/events?limit=0',headers=headers).status_code == 422
    assert "'=1+1" in c.get('/api/report.csv',headers=headers).text


def test_short_token(lab):
    _, store=lab
    with pytest.raises(ValueError): create_app(store.path,'short')


def test_host():
    data=host_snapshot()
    assert 0 <= data['cpu_percent'] <= 100
    assert data['process_count'] >= 1
