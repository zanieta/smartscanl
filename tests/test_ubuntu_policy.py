import subprocess
from types import SimpleNamespace
import pytest
from scanner import ubuntu_policy as p


BASE = "# /etc/systemd/journald.conf\n[Journal]\n"
DROP = "/etc/systemd/journald.conf.d/99-policy.conf"


@pytest.mark.parametrize("text,label",[
    (None,"Not assessed"), ("","Not assessed"), (BASE+"#Storage=persistent","Automatic"),
    (BASE+"Storage=auto","Automatic"), (BASE+"Storage=none","Disabled"),
    (BASE+"Storage=volatile","Volatile"), (BASE+"Storage=persistent","Persistent"),
    (BASE+"Storage=unknown","Not assessed"), (BASE+"Other=x\\\nStorage=persistent","Not assessed")])
def test_journal(monkeypatch,text,label):
    monkeypatch.setattr(p,"_output",lambda _:text)
    assert p.journal_storage()["policy"]==label


def test_dropin_wins(monkeypatch):
    monkeypatch.setattr(p,"_output",lambda _:BASE+"Storage=persistent\n# "+DROP+"\n[Journal]\nStorage=volatile")
    assert p.journal_storage()=={"policy":"Volatile","source":DROP}


def test_ssh_filters_output(monkeypatch):
    monkeypatch.setattr(p,"_output",lambda _:"passwordauthentication no\npermitrootlogin prohibit-password\npubkeyauthentication yes\nother private-value")
    result=p.ssh_policy()
    assert result["settings"]["passwordauthentication"]=="no" and "private-value" not in str(result)
    monkeypatch.setattr(p,"_output",lambda _:None)
    assert p.ssh_policy()=={"status":"Not assessed"}


def test_unreadable_or_timeout(monkeypatch):
    monkeypatch.setattr(p.subprocess,"run",lambda *a,**kw:SimpleNamespace(returncode=0,stderr=b"Permission denied",stdout=BASE.encode()))
    assert p.journal_storage()=={"policy":"Not assessed"}
    def timeout(*a,**kw):
        raise subprocess.TimeoutExpired("test",4)
    monkeypatch.setattr(p.subprocess,"run",timeout)
    assert p.ssh_policy()=={"status":"Not assessed"}


def test_native_systemd_dropin_order(tmp_path,monkeypatch):
    from pathlib import Path
    if not Path("/usr/bin/systemd-analyze").exists():
        pytest.skip("Ubuntu systemd reader required")
    for name,value in (("etc/systemd/journald.conf","none"),
                       ("usr/lib/systemd/journald.conf.d/20-store.conf","volatile"),
                       ("etc/systemd/journald.conf.d/20-store.conf","persistent")):
        file=tmp_path/name
        file.parent.mkdir(parents=True,exist_ok=True)
        file.write_text("[Journal]\nStorage="+value+"\n")
    native=p._output
    def fixture(argv):
        text=native([argv[0],"--root="+str(tmp_path),*argv[1:]])
        return text.replace(str(tmp_path),"") if text else text
    monkeypatch.setattr(p,"_output",fixture)
    assert p.journal_storage()=={"policy":"Persistent","source":"/etc/systemd/journald.conf.d/20-store.conf"}
