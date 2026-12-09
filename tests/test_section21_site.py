from types import SimpleNamespace

import pytest
from bs4 import BeautifulSoup
from fastapi.testclient import TestClient
from sqlalchemy import event

from scanner.upload_acceptance import UploadObservation, check_upload
from section21_site import create_site
from test_customer_isolation import tenant_env


@pytest.fixture
def site(tmp_path, tenant_env):
    _, _, db, _ = tenant_env
    app, tickets, outbound = create_site(tmp_path, db)
    def browser(name=None):
        c = TestClient(app, base_url="https://fixture.example")
        if name:
            r = c.post("/login", headers={"ticket":tickets[name]})
            assert r.status_code == 200
            c.headers["X-CSRF"] = r.json()["csrf"]
        return c
    return SimpleNamespace(browser=browser, root=tmp_path, outbound=outbound, db=db)


def upload(site, filename, data, expected):
    before=set(site.root.iterdir())
    r=site.browser("alice").post("/upload",files={"asset":(filename,data,"text/plain")})
    new=set(site.root.iterdir())-before
    decision={201:"accepted",413:"size_rejected",415:"type_rejected"}.get(r.status_code,"other")
    check_upload(UploadObservation(decision,bool(new)),expected)
    if expected=="accepted":
        assert new=={site.root/r.json()["id"]} and new.pop().read_bytes()==data


def test_allowed_upload_accepted(site):
    upload(site,"sample.txt",b"A"*64,"accepted")


def test_disallowed_upload_rejected(site):
    upload(site,"sample.bin",b"harmless","type_rejected")


def test_oversize_upload_rejected(site):
    upload(site,"sample.txt",b"A"*65,"size_rejected")


def test_anonymous_denied(site):
    assert site.browser("alice").get("/api/records/alice").json()=={"owner":"alice"}
    assert site.browser().get("/api/records/alice").status_code==401


def test_other_user_denied(site):
    for owner, other in (("alice","bob"),("bob","alice")):
        c=site.browser(owner)
        assert c.get("/api/records/"+owner).json()=={"owner":owner}
        assert c.get("/api/records/"+other).status_code==404


def test_rest_object_policy(site):
    test_other_user_denied(site)


def test_signed_out_denied(site):
    c=site.browser("alice")
    assert c.get("/api/records/alice").status_code==200
    assert c.post("/logout").status_code==200
    assert c.get("/api/records/alice").status_code==401


def test_session_revoked(site):
    c=site.browser("alice")
    prior=site.browser()
    prior.cookies.update(c.cookies)
    assert prior.get("/api/records/alice").status_code==200
    assert c.post("/logout").status_code==200
    assert prior.get("/api/records/alice").status_code==401


def test_sql_parameters_bound(site):
    with site.db() as db:
        conn=db.get_bind()
    calls=[]
    def observe(conn,cursor,statement,parameters,context,executemany):
        calls.append((statement,parameters))
    c=site.browser("alice")
    event.listen(conn,"before_cursor_execute",observe)
    try:
        assert c.get("/api/records/alice").json()=={"owner":"alice"}
        assert any("alice" not in sql and isinstance(p,dict) and p.get("owner")=="alice" for sql,p in calls)
    finally:
        event.remove(conn,"before_cursor_execute",observe)


def test_output_encoded(site):
    label="A < B & C"
    r=site.browser().get("/preview",params={"label":label})
    assert r.status_code==200 and "A &lt; B &amp; C" in r.text
    assert BeautifulSoup(r.text,"html.parser").p.get_text()==label


def test_csrf_enforced(site):
    c=site.browser("alice")
    token=c.headers.pop("X-CSRF")
    assert c.post("/dispatch",params={"destination":"internal-catalog"}).status_code==403
    assert site.outbound==[]
    assert c.post("/dispatch",params={"destination":"internal-catalog"},headers={"X-CSRF":token}).status_code==200
    assert site.outbound==["internal-catalog"]


def test_outbound_destination_restricted(site):
    c=site.browser("alice")
    assert c.post("/dispatch",params={"destination":"unlisted"}).status_code==403 and site.outbound==[]
    assert c.post("/dispatch",params={"destination":"internal-catalog"}).status_code==200
    assert site.outbound==["internal-catalog"]


def test_graphql_field_policy(site):
    pytest.importorskip("graphql",reason="Install test-only graphql-core to exercise a real resolver")
    c=site.browser("alice")
    def query(owner):
        return c.post("/graphql",json={"query":"query($o:String!){publicLabel privateLabel(owner:$o)}",
                                      "variables":{"o":owner}}).json()
    assert query("alice")=={"data":{"publicLabel":"sample","privateLabel":"alice"}}
    other=query("bob")
    assert other["data"]=={"publicLabel":"sample","privateLabel":None}
    assert other["errors"][0]["path"]==["privateLabel"]
