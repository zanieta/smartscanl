import subprocess
from types import SimpleNamespace

import pytest

from scanner import ubuntu_evidence as evidence


def test_partial_evidence(monkeypatch):
    monkeypatch.setattr(evidence, "journal_storage", lambda: {"policy":"Not assessed"})
    monkeypatch.setattr(evidence, "ssh_policy", lambda: {"status":"Not assessed"})
    monkeypatch.setattr(evidence, "service_snapshot", lambda: {"status":"unsupported","units":{}})
    monkeypatch.setattr(evidence, "local_updates", lambda: {"status":"not_assessed","count":None})
    monkeypatch.setattr(evidence.platform, "system", lambda: "Linux")
    monkeypatch.setattr(evidence.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu"})
    values = {"/etc/machine-id": "a"*32, "/proc/sys/fs/protected_symlinks": "0",
              "/proc/sys/fs/protected_hardlinks": "unexpected-private-text"}
    monkeypatch.setattr(evidence, "_read", values.get)
    def query(args, **kwargs):
        assert args[0] == "/usr/bin/dpkg-query" and kwargs["timeout"] == 5
        return SimpleNamespace(returncode=1, stdout=b"nginx\tinstalled\t1.2-3\nlibc6\tconfig-files\t9\n")
    monkeypatch.setattr(evidence.subprocess, "run", query)
    report = evidence.collect()
    assert report["service_snapshot"]["status"]=="unsupported"
    assert [v["status"] for v in report["controls"][:2]] == ["deviation", "not_assessed"]
    assert report["profile"] == evidence.APPARMOR_PROFILE and len(report["controls"]) == 7
    assert "a"*32 not in str(report) and "unexpected-private-text" not in str(report)
    assert [p["name"] for p in report["packages"] if p["status"] == "observed"] == ["nginx"]


def test_timeout(monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("fixed query", 5)
    monkeypatch.setattr(evidence.subprocess, "run", timeout)
    assert evidence.package_versions() == {}


@pytest.mark.parametrize("flag,state",[("Y","pass"),("N","open"),(None,"not_assessed"),("unexpected","not_assessed")])
def test_apparmor_only_measured_kernel_flag(monkeypatch,flag,state):
    from reports.ubuntu_review import review
    monkeypatch.setattr(evidence.platform,"system",lambda:"Linux")
    monkeypatch.setattr(evidence.platform,"freedesktop_os_release",lambda:{"ID":"ubuntu"})
    monkeypatch.setattr(evidence,"_read",lambda p:flag if p.endswith("apparmor/parameters/enabled") else None)
    monkeypatch.setattr(evidence,"local_updates",lambda:{})
    monkeypatch.setattr(evidence,"package_versions",lambda:{})
    record=evidence.collect()
    assert review(record,1)["checks"][-1]["state"]==state
    assert len(review({**record,"profile":evidence.FILE_PROFILE},1)["checks"])==6


def test_passive_web_and_network_fixture_evidence():
    from scanner.web_checks import parse_web_result,run_passive_checks
    from scanner.device_inventory import classify
    def ids(headers):
        return {i["id"] for i in run_passive_checks(parse_web_result({"scheme":"https","headers":headers}))}
    assert "WEB-XFO" in ids({"content-security-policy-report-only":"frame-ancestors 'none'"})
    assert "WEB-XFO" in ids({"content-security-policy":"frame-ancestors *; frame-ancestors 'none'"})
    assert "WEB-XFO" not in ids({"content-security-policy":"default-src 'self'; frame-ancestors 'none'"})
    hint=classify({"ip":"192.0.2.1","mac":"02:00:00:00:00:01"},{"192.0.2.1"},{})
    assert hint["device_type"]=="Router / gateway" and not hint["vendor"]


def test_review_focus_validates_ollama_response(monkeypatch):
    import httpx,json
    from agent import guide_focus as g
    factory=httpx.Client
    def respond(req):
        payload=json.loads(req.content)
        assert "role" in payload["messages"][0] and "customer" not in str(payload)
        return httpx.Response(200,json={"message":{"content":json.dumps({"topic":value})}})
    monkeypatch.setattr(g.httpx,"Client",lambda **kw:factory(transport=httpx.MockTransport(respond),**kw))
    guide=dict(observed="0644",expected="no group write",private="customer-name-redacted")
    for url in ("https://external.example","http://[invalid","http://localhost:invalid"):
        monkeypatch.setenv("OLLAMA_BASE_URL",url)
        assert g.suggest_focus("file.mode.shadow",guide) is None
    monkeypatch.setenv("OLLAMA_BASE_URL","http://localhost:11434")
    for value,expected in [("Rollback","Rollback"),("arbitrary commands",None)]:
        assert g.suggest_focus("file.mode.shadow",guide)==expected


def test_heartbeat_sender_restricts_destinations_and_credentials(tmp_path,monkeypatch):
    import httpx
    from scripts import fleet_heartbeat as h
    path=tmp_path/"test-key"
    path.write_text("x"*43)
    path.chmod(0o644)
    with pytest.raises(ValueError): h.send("http://server.example",str(path))
    with pytest.raises(ValueError): h.send("https://server.example",str(path))
    path.chmod(0o600)
    alias=tmp_path/"symlink"
    alias.symlink_to(path)
    with pytest.raises(OSError): h.send("https://server.example",str(alias))
    def respond(req):
        assert req.url.path=="/api/fleet/heartbeat" and req.content==b""
        assert req.headers["authorization"]=="Bearer "+"x"*43
        return httpx.Response(204)
    factory=httpx.Client
    monkeypatch.setattr(h.httpx,"Client",lambda **kw:factory(transport=httpx.MockTransport(respond),**kw))
    h.send("https://server.example",str(path))


@pytest.mark.parametrize("name,bits,state", [
    ("passwd",0o100644,"pass"),("passwd",0o100664,"deviation"),("group",0o100646,"deviation"),
    ("shadow",0o100640,"pass"),("shadow",0o100644,"deviation"),("gshadow",0o100620,"deviation"),
    ("shadow",0o120777,"not_assessed"),("group",0o040755,"not_assessed"),("shadow",None,"not_assessed")])
def test_account_file_metadata_only(monkeypatch,name,bits,state):
    def observe(path):
        assert str(path)=="/etc/"+name
        if bits is None:
            raise PermissionError()
        return SimpleNamespace(st_mode=bits)
    monkeypatch.setattr(evidence.Path,"lstat",observe)
    monkeypatch.setattr(evidence.Path,"open",lambda *a:pytest.fail("Account files must not be opened"))
    control=evidence.file_observation(name)
    assert control["status"]==state
    assert control["observed"]==(None if state=="not_assessed" else format(bits & 0o7777,"04o"))


def test_permission_policy_cannot_be_inferred_from_invalid_records():
    from reports.ubuntu_review import review
    f={"id":"file.mode.shadow","expected":evidence.file_policy("shadow")[1],"observed":"0644","status":"deviation"}
    for samples in ([{**f,"status":"pass"}],[{**f,"expected":"approved"}],[{**f,"observed":"644"}],[f,f]):
        result=review({"profile":evidence.FILE_PROFILE,"scan_id":"x","controls":samples},1)
        assert result["counts"]=={"open":0,"pass":0,"not_assessed":6}


def test_reject_other_os(monkeypatch):
    monkeypatch.setattr(evidence.platform, "system", lambda: "Other")
    with pytest.raises(ValueError, match="Ubuntu"):
        evidence.collect()


def test_review_never_equates_missing_with_pass():
    from reports.ubuntu_review import review
    sample = {"id":"fs.protected_symlinks", "expected":"1", "observed":"0", "status":"deviation"}
    record = {"scan_id":"a","profile":evidence.PROFILE,"host":"ubuntu","installation":"b"*64,"controls":[sample]}
    a = review(record, 1)
    assert a["counts"] == {"open":1,"not_assessed":1,"pass":0}
    case = a["checks"][0]["case_id"]
    assert case and review({**record,"scan_id":"b"},1)["checks"][0]["case_id"] == case
    assert review(record,2)["checks"][0]["case_id"] != case
    assert review({**record,"installation":None},1)["checks"][0]["case_id"] is None
    for controls in ([sample,sample], [{**sample,"status":"pass"}], None, []):
        assert review({**record,"controls":controls},1)["counts"]["not_assessed"] == 2


def test_cached_security_updates_do_not_count_untrusted_or_nonsecurity():
    from datetime import datetime, timedelta, timezone
    from scanner.ubuntu_updates import inventory
    t = datetime.now(timezone.utc)
    def version(v, archive="noble-security", trusted=True):
        origin = SimpleNamespace(trusted=trusted, origin="Ubuntu", archive=archive)
        return SimpleNamespace(version=v, architecture="amd64", origins=[origin])
    package = SimpleNamespace(name="fixture", installed=version("1"),
        versions=[version("5","noble-updates"),version("4",trusted=False),version("2"),version("3")])
    def check(published):
        return inventory([package], lambda a,b:int(a)-int(b), "noble", published, t)
    result = check(t)
    assert result["status"]=="observed" and result["count"]==1
    assert result["packages"][0]["security_version"]=="3"
    assert check(t-timedelta(days=8))["status"]=="stale_index"
    assert check(None)["count"] is None and check(t+timedelta(days=1))["count"] is None


def test_security_index_date(tmp_path):
    from scanner.ubuntu_updates import release_date
    path = tmp_path / "mirror_dists_noble-security_InRelease"
    path.write_text("Origin: Ubuntu\nSuite: noble-security\nDate: Thu, 26 Nov 2026 12:00:00 UTC\n")
    assert release_date(tmp_path, "noble").year == 2026
    path.write_text("Origin: Example\nSuite: noble-security\nDate: Thu, 26 Nov 2026 12:00:00 UTC\n")
    assert release_date(tmp_path,"noble") is None
