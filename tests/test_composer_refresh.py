import hashlib
import json
import time
from pathlib import Path

from scripts import composer_refresh as job


def test_refresh_success_failure_recovery(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    lock = Path("composer.lock")
    lock.write_text(json.dumps({"packages":[{"name":n, "version":"1.0.0"} for n in ("vendor/a","private/b","vendor/c")]}))
    digest = hashlib.sha256(lock.read_bytes()).hexdigest()
    manifest = Path("vendor/composer/installed.json")
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"packages":[{"name":"private/b","version":"2.0.0"},{"name":"vendor/a","version":"1.0.0"}]}))
    state = tmp_path/"state"
    sample = tmp_path/"runtime.json"
    sample.write_text(json.dumps(dict(sapi="fpm-fcgi",version="8.3.8",at=int(time.time()),sha256=digest)))
    def result():
        return dict(format="security360-composer-1",sha256=digest,audit={"advisories":{}})
    monkeypatch.setattr(job, "collect", result)
    assert job.refresh(state, sample)
    path = state/"audit.json"
    head = json.loads(path.read_text())
    assert head["refresh"]["inventory"] == dict(matched=1,missing=1,different=1)
    assert head["refresh"]["runtime"]["version"] == "8.3.8"
    assert "private/b" not in str(head["refresh"])
    assert path.stat().st_mode & 0o077 == 0
    def down():
        raise ValueError("registry unreachable")
    monkeypatch.setattr(job, "collect", down)
    assert not job.refresh(state, sample)
    stale = json.loads(path.read_text())
    assert stale["refresh"]["failed"] and stale["refresh"]["success"] == head["refresh"]["success"]
    assert stale["audit"] == head["audit"] and stale["sha256"] == digest
    assert not job.refresh(tmp_path/"empty")
    assert "audit" not in json.loads((tmp_path/"empty/audit.json").read_text())
    monkeypatch.setattr(job, "collect", result)
    sample.write_text("not JSON")
    assert job.refresh(state,sample)
    assert json.loads(path.read_text())["refresh"]["runtime"] is None
    for change in (dict(sapi="cli"), dict(sha256="0"*64), dict(at=1)):
        raw = dict(sapi="fpm-fcgi",version="8.3.8",at=int(time.time()),sha256=digest)
        sample.write_text(json.dumps(raw | change))
        assert job.refresh(state,sample)
        f=json.loads(path.read_text())["refresh"]
        assert f["runtime"] is None and not f["failed"]


def test_stale_report_and_reject_invalid_refresh():
    import pytest
    from pydantic import ValidationError
    from scanner.composer_review import ComposerEvidence, compare_composer
    now = int(time.time())
    raw = dict(packages={}, skipped=0, native=dict(production=0, affected=0, advisory_ids=[], ignored_present=False))
    for success, failed, stale in ((now,False,False),(now,True,True),(now-9*86400,False,True)):
        f = dict(success=success, attempted=success, failed=failed)
        assert compare_composer(None, ComposerEvidence(**raw,refresh=f))["refresh"]["stale"] is stale
    with pytest.raises(ValidationError):
        ComposerEvidence(**raw,refresh=dict(success=now, attempted=now, failed=False,
                         runtime=dict(version="8.3.0",sapi="cli",at=now)))
