from types import SimpleNamespace
from scanner import ubuntu_services as services


def test_states(monkeypatch):
    monkeypatch.setattr(services.Path,"is_dir",lambda _:True)
    monkeypatch.setattr(services.subprocess,"run",lambda *a, **kw:SimpleNamespace(stdout=
        "Id=ssh.service\nLoadState=loaded\nActiveState=inactive\n\n"
        "Id=auditd.service\nLoadState=not-found\nActiveState=inactive\n\n"
        "Id=systemd-journald.service\nLoadState=loaded\nActiveState=active\n"))
    result=services.service_snapshot()
    assert result["units"]=={"ssh.service":"inactive","auditd.service":"not installed",
                             "systemd-journald.service":"active","rsyslog.service":"unavailable"}
    monkeypatch.setattr(services.Path,"is_dir",lambda _:False)
    assert services.service_snapshot()=={"status":"unsupported","units":{}}
