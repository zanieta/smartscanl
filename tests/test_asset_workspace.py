import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path

import pytest
from test_customer_isolation import tenant_env


@pytest.fixture
def workspace(tenant_env):
    from scanner.ubuntu_evidence import PROFILE
    from db import store
    client,user,local,main = tenant_env
    with local() as db:
        for i,org,host,state in [(1,1,"node-a","0"),(2,1,"node-a","1"),(3,2,"node-b","1")]:
            store.persist_scan(db,dict(scan_id=f"obs-{i}",created_at=f"2026-01-0{i}T00:00:00Z",
                profile=PROFILE,host=host,installation="b"*64,
                **({"journal_storage":{"policy":"Persistent","source":"/etc/systemd/journald.conf.d/92-storage.conf"},
                    "ssh_policy":{"status":"Observed","settings":{"passwordauthentication":"no"}}} if i==2 else {}),
                controls=[dict(id="fs.protected_symlinks",expected="1",observed=state,
                               status="pass" if state=="1" else "deviation")],
                os={"version":"24.04","running_kernel":"6.8-test"},
                security_updates={"status":"stale_index","index_published_at":"2025-12-01","count":1,
                    "packages":[dict(package="fixture-package",installed="1.0",security_version="1.1")]} if i!=1 else {}),
                "ubuntu",client_id=org)
    aid=client.get("/api/assets").json()["assets"][0]["id"]
    return client,user,main,"/assets/"+aid


def test_workspace_scopes_latest_and_history(workspace):
    client,user,main,path=workspace
    listing=client.get("/assets")
    assert "node-a" in listing.text and "node-b" not in listing.text
    assert "1 pending · stale index" in listing.text
    detail=client.get(path)
    assert "92-storage.conf" in detail.text and "passwordauthentication" in detail.text
    assert "Journal storage policy</h3><p>Not recorded" in client.get(path+"?observation=obs-1").text
    assert detail.status_code==200 and "fixture-package" in detail.text and "6.8-test" in detail.text
    assert "Edit asset details" not in detail.text and "no-store" in detail.headers["cache-control"]
    assert "Not assessed" in client.get(path+"?observation=obs-1").text
    assert "Verified resolved" in client.get(path+"?baseline=obs-1").text
    assert client.get(path+"?observation=obs-3").status_code==404
    assert client.get(path+"?baseline=obs-3").status_code==404
    user.id=3
    assert client.get(path).status_code==404


def test_customer_reassessment(workspace, tenant_env):
    from db.models import ReassessmentRequest
    client,user,_,path=workspace
    assert client.post(path+"/reassessment").status_code==303
    assert client.post(path+"/reassessment").status_code==303
    with tenant_env[2]() as db:
        row=db.query(ReassessmentRequest).one()
        review=path+"/reassessment/"+str(row.id)+"/review"
    assert "Awaiting operator review" in client.get("/reassessment-requests").text
    assert client.post(review).status_code==403
    user.id=3
    assert "node-a" not in client.get("/reassessment-requests").text
    assert client.post(path+"/reassessment").status_code==404
    user.id,user.role=4,"analyst"
    assert client.post(review).status_code==303
    assert "Reviewed" in client.get("/reassessment-requests").text
    user.id,user.role=2,"customer"
    assert "Request reassessment</button>" in client.get(path).text


def test_failed_report_does_not_spend_quota(tenant_env,monkeypatch):
    from db import store
    from db.models import ScanToken, TokenUsage
    _,user,local,main=tenant_env
    user.id,user.role=4,"analyst"
    def fail(*args):
        raise RuntimeError("storage unavailable")
    monkeypatch.setattr(store,"persist_scan",fail)
    with pytest.raises(RuntimeError,match="storage unavailable"):
        main._finalize_scan({"scan_id":"no-save","host":"example.test"},"web","fixture-1",user)
    with local() as db:
        assert db.query(ScanToken).filter_by(token="fixture-1").one().uses==0
        assert db.query(TokenUsage).filter_by(scan_id="no-save").count()==0


def test_progress_scope_and_advisory(workspace,monkeypatch):
    from agent import guide_focus
    client,user,_,asset=workspace
    report="/remediation/progress?fmt="
    assert client.get(report+"json").json()["verified_percent"] is None
    user.id,user.role=4,"analyst"
    key=client.post(asset+"/work",data={"observation":"obs-1","finding":"fs.protected_symlinks"}).headers["location"]
    assert "Rollback" in client.get(key).text
    assert client.post(key,data={"revision":1,"state":"awaiting_retest","due":"2020-01-01"}).status_code==303
    data=client.get(report+"json").json()
    assert (data["tracked"],data["overdue"],data["states"]["awaiting_retest"],data["verified_percent"])==(1,1,1,0)
    assert client.get(report+"pdf").content.startswith(b"%PDF")
    monkeypatch.setattr(guide_focus,"suggest_focus",lambda *_:"Rollback")
    assert "Model-selected review topic: Rollback" in client.post(key+"/advisory").text
    monkeypatch.setattr(guide_focus,"suggest_focus",lambda *_:None)
    assert "No validated model selection" in client.post(key+"/advisory").text
    assert client.post(key+"/verify",data={"revision":2,"observation":"obs-2"}).status_code==303
    data=client.get(report+"json").json()
    assert (data["states"]["verified_resolved"],data["overdue"],data["verified_percent"])==(1,0,100)
    user.id,user.role=3,"customer"
    assert client.get(report+"json").json()["tracked"]==0
    assert client.post(key+"/advisory").status_code==403


def test_file_permission_workflow_across_agent_versions(workspace,tenant_env):
    from db import store
    from scanner.ubuntu_evidence import PROFILE, FILE_PROFILE, file_policy
    client,user,_,asset=workspace
    finding="file.mode.shadow"
    with tenant_env[2]() as db:
        for day,mode,profile in [(4,"0644",FILE_PROFILE),(5,None,PROFILE),(6,"0640",FILE_PROFILE),(7,"0644",FILE_PROFILE),
                                 (8,"0644",FILE_PROFILE),(9,"0640",FILE_PROFILE)]:
            store.persist_scan(db,dict(scan_id=f"f{day}",created_at=f"2026-01-0{day}T00:00:00Z",
                profile=profile,host="node-a",installation="b"*64,
                controls=[] if mode is None else [dict(id=finding,observed=mode,expected=file_policy("shadow")[1],
                    status="pass" if mode=="0640" else "deviation")]),"ubuntu",client_id=1)
    raw=client.get("/api/ubuntu-evidence/f4/export/json").json()["findings"]
    assert len(raw)==1 and raw[0]["control"]==finding and "ACLs" in raw[0]["recommendation"]
    assert finding in client.get(asset+"?observation=f4").text
    user.id,user.role=4,"analyst"
    task=client.post(asset+"/work",data={"finding":finding,"observation":"f4"}).headers["location"]
    progress="/remediation/progress?fmt=json"
    for revision,sid in enumerate(("f5","f6","f7","f8","f9"),1):
        assert client.post(task+"/verify",data={"observation":sid,"revision":revision}).status_code==303
        detail=client.get(task).text
        assert {1:"not verified",2:"verified resolved",3:"reopened",4:"reopened",5:"verified resolved"}[revision] in detail.lower()
        summary=client.get(progress).json()
        assert summary["ever_reopened"]==int(revision>=3)
        assert summary["states"]["reopened"]==int(revision in (3,4))
    user.id,user.role=3,"customer"
    assert client.get(progress).json()["ever_reopened"]==0
    assert client.get(task).status_code==404 and client.get("/api/ubuntu-evidence/f4/export/json").status_code==404


def test_workspace_permissions_and_csrf(workspace):
    client,user,_,path=workspace
    form={"owner":"Operations","tags":"server, server","exposure":"internal"}
    assert client.post(path+"/labels",data=form).status_code==403
    user.id,user.role=4,"analyst"
    token=client.headers.pop("X-CSRF-Token")
    assert client.post(path+"/labels",data=form).status_code==403
    assert client.post(path+"/labels",data={**form,"csrf_token":token}).status_code==303
    assert "Operations" in client.get(path).text
    user.id=5
    assert client.post(path+"/labels",data={**form,"csrf_token":token}).status_code==404
    assert "No assets on this page" in client.get("/assets").text


def test_work_queue_scoped_idempotent_audited(workspace):
    client,user,_,asset=workspace
    start=asset+"/work"
    evidence={"observation":"obs-1","finding":"fs.protected_symlinks"}
    assert client.post(start,data=evidence).status_code==403
    user.id,user.role=4,"analyst"
    assert client.post(start,data={**evidence,"observation":"obs-2"}).status_code==422
    assert client.post(start,data={**evidence,"observation":"obs-3"}).status_code==404
    path=client.post(start,data=evidence).headers["location"]
    assert client.post(start,data=evidence).headers["location"]==path
    assert client.get(path).text.count("Tracking started")==1
    data={"revision":1,"state":"awaiting_retest","due":"2020-01-01","note":"Waiting for change window"}
    token=client.headers.pop("X-CSRF-Token")
    assert client.post(path,data=data).status_code==403
    client.headers["X-CSRF-Token"]=token
    assert client.post(path,data=data).status_code==303
    assert client.post(path,data=data).status_code==409
    assert "fs.protected_symlinks" in client.get("/remediation?overdue=true").text
    assert "node-a" in client.get("/remediation/export/progress.csv?overdue=true").text
    assert "Asset and remediation overview" in client.get("/").text
    exc={**data,"revision":2,"state":"exception","note":""}
    assert client.post(path,data=exc).status_code==422
    assert client.post(path,data={**exc,"note":"Time-limited change freeze"}).status_code==303
    assert "fs.protected_symlinks" not in client.get("/remediation?overdue=true").text
    user.id,user.role=2,"customer"
    assert "Time-limited change freeze" in client.get(path).text
    assert client.post(path,data=data).status_code==403
    user.id=3
    assert client.get(path).status_code==404 and "fs.protected_symlinks" not in client.get("/remediation").text
    assert "node-a" not in client.get("/remediation/export/progress.csv").text


def test_only_comparable_evidence_closes_or_reopens_work(workspace,tenant_env):
    import json
    from db import store
    from db.models import Scan
    client,user,_,asset=workspace
    user.id,user.role=4,"analyst"
    path=client.post(asset+"/work",data={"observation":"obs-1","finding":"fs.protected_symlinks"}).headers["location"]
    assert client.post(path,data={"revision":1,"state":"verified_resolved"}).status_code==422
    def verify(n,sid):
        return client.post(path+"/verify",data={"revision":n,"observation":sid}).status_code
    assert verify(1,"obs-3")==404 and verify(1,"obs-1")==409
    assert verify(1,"obs-2")==303 and verify(2,"obs-2")==409
    with tenant_env[2]() as db:
        for num,controls in [(4,[]),(5,None)]:
            r=json.loads(db.get(Scan,"obs-1").payload)
            if controls is not None: r["controls"]=controls
            r.update(scan_id=f"obs-{num}",created_at=f"2026-01-0{num}T00:00:00Z")
            store.persist_scan(db,r,"ubuntu",client_id=1)
    assert verify(2,"obs-4")==303
    page=client.get(path).text
    assert "Retest recorded: not verified" in page and "Verified resolved" in page
    assert verify(3,"obs-5")==303 and "Reopened" in client.get(path).text
    user.id,user.role=2,"customer"
    assert verify(4,"obs-5")==403


def test_dashboard_scoped_observations_and_filters(workspace,tenant_env):
    from db import store
    client,user,_,_=workspace
    with tenant_env[2]() as db:
        for org,host in [(1,"visible.example"),(2,"private.example")]:
            store.persist_scan(db,dict(scan_id=f"dashboard-{org}",host=host,created_at="2026-11-29T01:00:00Z",
                findings=[dict(cve_id="CVE-2026-1234",severity="High"),
                          dict(cve_id="CVE-2026-9999",severity="High",match_status="uncertain")]),"pc",client_id=org)
    home=client.get("/").text
    assert "visible.example" in home and "private.example" not in home and "node-b" not in home
    assert "1 recorded CVE observations" in home and "CVE-2026-9999" not in home
    assert "CVE-2026-1234" not in client.get("/?kind=ubuntu").text
    assert client.get("/?kind=invalid").status_code==422
    user.id=5
    assert "No indexed observations" in client.get("/").text


@pytest.mark.skipif(os.getenv("RUN_CONSOLE_BROWSER")!="1",reason="Opt-in local Ubuntu browser acceptance")
def test_workspace_browser(workspace,tenant_env,tmp_path,monkeypatch):
    import uvicorn
    from playwright.sync_api import sync_playwright
    _,user,main,asset=workspace
    nonce=secrets.token_hex(32)
    import json
    from db.models import Scan, WebsiteMeasurement
    with tenant_env[2]() as db:
        sample=db.get(Scan,"web-1")
        from scanner.homepage_evidence import inventory
        markup=b'<meta name="generator" content="WordPress 6.4.2"><input type="file"><script src="/jquery-3.3.1.js"></script>'
        counts=dict(skipped=2,blocked=1,name_only=1,config_body=1,database_body=0,listing_body=0,other=0)
        contract=dict(auth_declared=1,anonymous_allowed=1,unspecified=0,unknown=0,multipart=1,unresolved_paths=1,unresolved_bodies=1)
        integrity=dict(added=1,changed=1,missing=0,unchanged=0,script_differences=1)
        access=dict(test_anonymous_denied="passed",test_other_user_denied="failed",test_signed_out_denied="not assessed",test_disallowed_upload_rejected="failed")
        sample.payload=json.dumps({**json.loads(sample.payload),"access_review":access,"integrity_review":integrity,"contract_review":contract,"capture_review":counts,"homepage_evidence":inventory(markup,False),"page_coverage":[
            {"page":"Submitted page","status":"inspected","http":200,"forms":1,"methods":{"get":0,"post":1,"other":0},
             "apis":["/api/contact"],"parameters":["email"],"outside":1},
            {"page":"/restricted","status":"blocked","http":406}]})
        db.add(WebsiteMeasurement(client_id=1, origin="https://website.example/",
                                  scope_key="0"*64, status_code=406, measured_at="2026-12-01T12:00:00Z"))
        db.commit()
    async def fixture_app(scope,receive,send):
        if (scope["type"]!="http" or scope["method"] not in ("GET","POST") or
                (scope["path"] not in ("/","/fleet","/composer-deployments","/login","/2fa/verify","/risks","/reports","/dashboard/reports",
                                       "/pc","/web","/web/history","/reassessment-requests","/clients","/tokens","/admin/users","/admin/network",
                                       "/api/scans","/api/web-scans","/api/scans-by-client") and
                 not scope["path"].startswith(("/assets","/report/","/web-report/","/static/","/static-dashboard/","/remediation","/api/ubuntu-evidence/"))) or
                dict(scope["headers"]).get(b"x-qa")!=nonce.encode()):
            await send({"type":"http.response.start","status":403,"headers":[]})
            await send({"type":"http.response.body","body":b""})
            return
        await main.app(scope,receive,send)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        base=f"http://127.0.0.1:{sock.getsockname()[1]}"
        server=uvicorn.Server(uvicorn.Config(fixture_app,lifespan="off",log_level="error"))
        worker=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        worker.start()
        try:
            for _ in range(100):
                if server.started: break
                time.sleep(.05)
            assert server.started
            with sync_playwright() as pw:
                browser=pw.chromium.launch()
                page=browser.new_page(extra_http_headers={"x-qa":nonce})
                errors=[]
                page.on("pageerror",lambda e:errors.append(str(e)))
                page.on("console",lambda m:errors.append(m.text) if m.type=="error" else None)
                def failed(request):
                    # Chromium cancels in-flight icon fetches when leaving a page.
                    # Check the actual SVG response and decoded image on settled pages below.
                    if (request.url==base+"/static-dashboard/icon.svg" and
                            request.failure=="net::ERR_ABORTED" and request.resource_type in ("image","other")):
                        return
                    errors.append((request.url,request.resource_type,request.failure))
                page.on("requestfailed",failed)
                page.on("response",lambda r:errors.append(str(r.status)) if r.status>=400 else None)
                icon=page.request.get(base+"/static-dashboard/icon.svg")
                assert icon.ok and "<svg" in icon.text()
                user.id,user.role=1,"admin"
                monkeypatch.setenv("NETWORK_DISCOVERY_ENABLED","1")
                monkeypatch.setenv("NETWORK_DISCOVERY_CIDRS","10.254.254.2/32")
                for width in (375,768,1280,1440):
                    page.set_viewport_size({"width":width,"height":900})
                    for path,label in (("/pc","PC Scan"),("/web","Web Scan"),("/web/history","Web Scan"),("/reassessment-requests","Assets"),("/clients","Clients"),
                                       ("/tokens","Tokens"),("/admin/users","Accounts"),("/admin/network","Network discovery")):
                        page.goto(base+path,wait_until="networkidle")
                        assert page.locator("nav [aria-current=page]").text_content()==label
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),(width,path)
                        if path=="/admin/network" and width==375:
                            accepted=[]
                            def accept(route):
                                accepted.append(route.request.post_data_json)
                                route.fulfill(status=202,content_type="application/json",body='{"run_id":"fixture"}')
                            page.route("**/api/network-scans",accept)
                            page.locator('input[name="scan-subnet"]').first.check()
                            for n in (1,2):
                                page.locator("#network-consent").check()
                                page.locator("#scan-network").click()
                                page.wait_for_function("!document.querySelector('#scan-network').disabled && !document.querySelector('#network-consent').checked")
                                assert len(accepted)==n
                            page.unroute("**/api/network-scans",accept)
                        if path=="/web":
                            href=page.get_by_role("link",name="Composer deployments").get_attribute("href")
                            page.goto(base+href,wait_until="networkidle")
                            assert page.get_by_role("heading",name="Composer deployments",exact=True).is_visible()
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                            page.goto(base+"/web",wait_until="networkidle")
                            page.get_by_label("Additional public pages (optional)").fill("/about, /restricted")
                            if width==375:
                                sent=[]
                                def capture(route):
                                    sent.append(route.request.post_data_json)
                                    route.fulfill(content_type="application/json",body='{"scan_id":"web-1"}')
                                page.route("**/scan-web",capture)
                                page.locator("#url").fill("https://fixture.example/")
                                page.locator("#token").select_option(index=1)
                                page.get_by_text("Optional deployment evidence",exact=True).click()
                                page.locator("#npm-lock").set_input_files({"name":"package-lock.json","mimeType":"application/json",
                                    "buffer":b'{"lockfileVersion":3,"packages":{"node_modules/jquery":{"version":"3.3.1","resolved":"private-registry-secret"},"node_modules/bootstrap":{"version":"3.0.0","dev":true}}}'})
                                import hashlib, json
                                lock = b'{"packages":[{"name":"twig/twig","version":"v3.13.0","dist":{"url":"private-composer"}},{"name":"private/module","version":"1.0.0"}],"packages-dev":[{"name":"private/vendor","version":"6.0.0"}]}'
                                audit = {"format":"security360-composer-1", "sha256":hashlib.sha256(lock).hexdigest(),
                                         "audit":{"advisories":{"private/module":[{"packageName":"private/module","cve":"CVE-2099-1234"}]}}}
                                for selector,name,data in (("#composer-lock","composer.lock",lock),
                                                           ("#composer-audit","audit.json",json.dumps(audit).encode())):
                                    page.locator(selector).set_input_files({"name":name,"mimeType":"application/json","buffer":data})
                                def entry(url,status=200,headers=None,body=""):
                                    return dict(request=dict(url=url,method="GET",headers=headers or [],cookies=[]),
                                                response=dict(status=status,content=dict(text=body,mimeType="text/plain")))
                                example="https://fixture.example/"
                                entries=[entry(example+".env",body="DEMO_ALPHA=private-fixture\nDEMO_BETA=two"),
                                         entry(example+"archive.bak"),entry(example+".env",406,body="DEMO_ALPHA=one\nDEMO_BETA=two"),
                                         entry("https://other.invalid/.env"),entry(example+".env",headers=[dict(name="Cookie",value="private-cookie")])]
                                page.locator("#capture-file").set_input_files({"name":"sample.har","mimeType":"application/json",
                                    "buffer":json.dumps({"log":{"entries":entries}}).encode()})
                                schema={"openapi":"3.1.0","security":[{"example":[]}],"paths":{
                                    "/private-operation":{"$ref":"#/components/pathItems/PrivateItem"},
                                    "/unresolved":{"$ref":"https://external.invalid/spec"}}}
                                schema["components"]={"securitySchemes":{"example":{"type":"http","scheme":"bearer"}},"pathItems":{"PrivateItem":{
                                    "get":{"requestBody":{"$ref":"https://external.invalid/body"}},
                                    "post":{"security":[{}],"requestBody":{"$ref":"#/components/requestBodies/PrivateBody"}}}},
                                    "requestBodies":{"PrivateBody":{"content":{"multipart/form-data":{}}}}}
                                page.locator("#contract-file").set_input_files({"name":"spec.json","mimeType":"application/json",
                                    "buffer":json.dumps(schema).encode()})
                                pair={"expected":[{"path":"private-release.php","sha256":"a"*64}],
                                      "current":[{"path":"private-release.php","sha256":"b"*64},{"path":"style.css","sha256":"a"*64}]}
                                page.locator("#integrity-file").set_input_files({"name":"pair.json","mimeType":"application/json",
                                    "buffer":json.dumps(pair).encode()})
                                page.locator("#access-file").set_input_files({"name":"test.xml","mimeType":"application/xml",
                                    "buffer":b'<testsuites><testsuite name="security360.access@https://fixture.example"><testcase name="test_anonymous_denied"/><testcase name="test_other_user_denied"><failure>private-log</failure></testcase><testcase name="test_disallowed_upload_rejected"><failure/></testcase></testsuite></testsuites>'})
                                page.locator("#submit-btn").click()
                                page.wait_for_url("**/web-report/web-1/html")
                                assert sent[0]["locked_dependencies"]==[{"name":"jquery","version":"3.3.1"}]
                                assert sent[0]["composer_evidence"]["native"]["advisory_ids"]==["CVE-2099-1234"]
                                assert "private/module" not in str(sent)
                                assert "private-composer" not in str(sent) and "private/vendor" not in str(sent)
                                assert "private-registry-secret" not in str(sent)
                                assert sent[0]["capture_review"]==counts
                                assert sent[0]["access_review"]==access and "private-log" not in str(sent)
                                assert sent[0]["contract_review"]==contract and "private-operation" not in str(sent)
                                assert "PrivateBody" not in str(sent) and "external.invalid" not in str(sent)
                                assert sent[0]["integrity_review"]==integrity and "private-release" not in str(sent)
                                assert all(v not in str(sent) for v in ("private-fixture",".env","archive.bak","private-cookie"))
                                page.unroute("**/scan-web")
                            page.goto(base+"/web-report/web-1/html",wait_until="networkidle")
                            coverage=page.get_by_role("region",name="Page coverage")
                            capture_section=page.get_by_role("region",name="Exposure evidence")
                            assert "not assessed" in page.get_by_role("region",name="Application access tests").inner_text()
                            assert "Disallowed file type rejected" in page.get_by_role("region",name="Application access tests").inner_text()
                            assert "No endpoints were contacted" in page.get_by_role("region",name="API contract review").inner_text()
                            assert "Request body definitions not evaluated" in page.get_by_role("region",name="API contract review").inner_text()
                            assert "Filename only" in capture_section.inner_text()
                            capture_section.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/f"exposure-{width}.png"))
                            evidence=page.get_by_role("region",name="Homepage evidence")
                            assert "Evidence: filename" in evidence.inner_text() and "File inputs: 1" in evidence.inner_text()
                            assert "WordPress" in evidence.inner_text()
                            assert "HTTP 406" in coverage.inner_text() and "/api/contact" in coverage.inner_text()
                            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                            coverage.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/f"page-coverage-{width}.png"))
                        if path=="/web/history":
                            page.get_by_role("link",name="History for this website").click()
                            assert page.get_by_text("Not assessed",exact=True).is_visible()
                            page.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/f"website-history-{width}.png"))
                user.id,user.role=2,"customer"
                page.goto(base+asset)
                with page.expect_response(lambda r:r.request.method=="POST" and r.url.endswith("/reassessment")) as saved:
                    page.get_by_role("button",name="Request reassessment").click()
                assert saved.value.status==303, saved.value.text() if saved.value.status!=303 else ""
                page.get_by_text("Awaiting operator review · Requested",exact=False).wait_for()
                page.get_by_role("link",name="View request history").click()
                page.get_by_text("Awaiting operator review",exact=True).wait_for()
                page.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/"reassessment-request.png"))
                user.id,user.role=4,"analyst"
                page.get_by_role("link",name="node-a").click()
                page.get_by_role("button",name="Mark request reviewed").click()
                page.get_by_text("Reviewed · Requested",exact=False).wait_for()
                user.id,user.role=2,"customer"
                for width in [375,768,1280,1440]:
                    page.set_viewport_size({"width":width,"height":900})
                    page.goto(base+"/assets")
                    if width==375:
                        page.get_by_role("button",name="Menu").click()
                        page.get_by_role("link",name="Assets",exact=True).click()
                    page.get_by_role("link",name="node-a").click()
                    page.get_by_text("fixture-package",exact=True).wait_for()
                    panel=page.locator("section").filter(has=page.get_by_role("heading",name="Services and logging"))
                    assert "92-storage.conf" in panel.inner_text() and "passwordauthentication" in panel.inner_text()
                    panel.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/f"ubuntu-policy-{width}.png"))
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.get_by_role("link",name="Compare as baseline").click()
                    page.get_by_text("Verified resolved",exact=True).wait_for()
                    page.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/f"assets-{width}.png"))
                user.id,user.role=4,"analyst"
                page.goto(base+asset+"?observation=obs-1")
                page.get_by_role("button",name="Track finding").click()
                page.get_by_label("Due date").fill("2020-01-01")
                page.get_by_label("Customer-visible note",exact=False).fill("Change window booked")
                page.get_by_role("button",name="Save update").click()
                page.get_by_text("Change window booked",exact=True).wait_for(timeout=5000)
                page.get_by_role("link",name="Remediation queue",exact=False).click()
                page.get_by_role("link",name="Overdue only").click()
                page.get_by_text("fs.protected_symlinks",exact=True).wait_for()
                page.get_by_role("link",name="fs.protected_symlinks").click()
                page.get_by_role("button",name="Record retest").click()
                page.get_by_text("Retest recorded: verified resolved",exact=False).first.wait_for()
                media=os.getenv("CONSOLE_MEDIA_DIR")
                if media:
                    Path(media).mkdir(exist_ok=True,parents=True)
                    with monkeypatch.context() as config:
                        # Exercise the real transport's unavailable-model fallback.
                        with socket.socket() as offline:
                            offline.bind(("127.0.0.1",0))
                            config.setenv("OLLAMA_BASE_URL",f"http://127.0.0.1:{offline.getsockname()[1]}")
                            page.get_by_role("button",name="Ask local AI for a review focus").click()
                            page.get_by_role("status").filter(has_text="No validated model selection").wait_for()
                            page.screenshot(path=str(Path(media)/"14-assistant-fallback.png"))
                # Use the real two-factor sign-in and a new browser session for dashboard acceptance.
                import auth, pyotp
                from db.models import User
                local=tenant_env[2]
                monkeypatch.setattr(auth,"SessionLocal",local)
                monkeypatch.setattr(auth,"current_user",main.current_user)
                pw,secret=secrets.token_urlsafe(32),pyotp.random_base32()
                with local() as db:
                    person=db.get(User,2)
                    person.password_hash=auth.hash_password(pw)
                    person.totp_secret=secret
                    db.commit()
                page.context.clear_cookies()
                assert page.request.get(base+"/",max_redirects=0).status==303
                page.goto(base+"/login")
                page.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/"sign-in.png"))
                page.get_by_label("Username").fill("u2")
                page.get_by_label("Password").fill(pw)
                page.get_by_role("button",name="Sign in",exact=True).click()
                page.wait_for_url(base+"/2fa/verify")
                page.get_by_label("Authenticator code").fill(pyotp.TOTP(secret).now())
                page.wait_for_url(base+"/")
                for width in (375,768,1280,1440):
                    page.set_viewport_size({"width":width,"height":900})
                    page.goto(base+"/")
                    page.get_by_role("heading",name="Security overview").wait_for()
                    page.get_by_role("link",name="Recorded assets 1 Hosts and websites").wait_for()
                    assert "node-b" not in page.locator("body").inner_text()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.screenshot(path=str(Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path)/f"dashboard-{width}.png"))
                    _check_workspace_shell(page,base,width,asset,Path(os.getenv("CONSOLE_SCREENSHOT_DIR") or tmp_path))
                page.goto(base+"/")
                page.get_by_role("link",name="fs.protected_symlinks",exact=True).click()
                page.get_by_text("Verified resolved",exact=True).first.wait_for()
                page.get_by_role("link",name="View supporting observation").click()
                page.get_by_role("heading",name="node-a").wait_for()
                for payload,expected in [('{}',"Reports could not be loaded"),('{"scans":[]}',"No reports yet")]:
                    page.route("**/api/*scans",lambda route:route.fulfill(content_type="application/json",body=payload))
                    page.goto(base+"/reports",wait_until="networkidle")
                    page.get_by_text(expected,exact=False).wait_for()
                    page.unroute("**/api/*scans")
                if os.getenv("CONSOLE_MEDIA_DIR"):
                    _record_walkthrough(browser,page,base,nonce,asset,local,Path(os.environ["CONSOLE_MEDIA_DIR"]))
                assert not errors,errors
                browser.close()
        finally:
            server.should_exit=True
            worker.join(timeout=5)


def _check_workspace_shell(page,base,width,asset,out):
    """Catch a return to the old layout, even when every data assertion still passes."""
    brand=page.locator(".s360-brand")
    reference=brand.screenshot()
    menu=page.get_by_role("button",name="Menu",exact=True)
    for path,current in [("/","Dashboard"),("/assets","Assets"),(asset,"Assets"),("/risks","Findings"),
                         ("/remediation","Remediation"),("/reports","Reports"),("/dashboard/reports","Report breakdown"),
                         ("/fleet","Scanner fleet")]:
        page.goto(base+path,wait_until="networkidle")
        assert page.locator(".s360-sidebar").evaluate("e => getComputedStyle(e).backgroundColor")=="rgb(16, 42, 64)"
        assert brand.locator("img").evaluate("img => img.complete && img.naturalWidth > 0")
        assert brand.screenshot()==reference, (width,path)
        if width<=850:
            menu.click()
        nav=page.get_by_role("navigation",name="Workspace")
        assert nav.is_visible() and nav.locator('[aria-current="page"]').inner_text()==current
        assert nav.get_by_text("Accounts",exact=True).count()==0
        if width<=850:
            page.keyboard.press("Escape")
            assert not nav.is_visible() and menu.evaluate("e => document.activeElement===e")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"),(path,width)
        if path=="/reports":
            view=page.get_by_role("link",name="View",exact=True).first
            view.wait_for()
        if path in ("/fleet","/reports","/risks"):
            page.screenshot(path=str(out/f"{path[1:]}-{width}.png"))
        if path=="/reports":
            view.click()
            page.get_by_role("heading",name="Executive Summary").wait_for()
            assert page.locator("nav [aria-current=page]").inner_text()=="Reports"
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def _record_walkthrough(browser,page,base,nonce,asset,local,out):
    """Optional evidence capture: only disposable fixtures, no login screen or session export."""
    from datetime import datetime,timezone,timedelta
    from uuid import uuid4
    from db import store,remediation as r
    from db.models import Asset,User
    from reports.ubuntu_review import review
    from scanner.ubuntu_evidence import APPARMOR_PROFILE,file_policy
    out.mkdir(exist_ok=True,parents=True)
    sid=str(uuid4())
    sample=dict(scan_id=sid,profile=APPARMOR_PROFILE,host="node-a",installation="b"*64,
                created_at="2026-11-30T08:00:00Z",os={"version":"24.04","running_kernel":"fixture"},
                controls=[dict(id="file.mode.shadow",observed="0644",expected=file_policy("shadow")[1],status="deviation"),
                          dict(id="apparmor.kernel_enabled",observed="N",expected="Y",status="deviation")])
    with local() as db:
        store.persist_scan(db,sample,"ubuntu",client_id=1)
        from db import fleet
        stale=fleet.enroll(db,db.get(User,1),1,"QA-branch-not-reporting")
        live=fleet.enroll(db,db.get(User,1),1,"QA-ubuntu-primary")
        fleet.beat(db,"Bearer "+live)
        fleet.beat(db,"Bearer "+stale)
        db.query(fleet.Scanner).filter_by(label="QA-branch-not-reporting").one().last_seen=fleet.timestamp()-timedelta(hours=1)
        db.commit()
        a=db.get(Asset,asset.split("/")[-1])
        person=db.get(User,4)
        c=next(c for c in review(sample,1)["checks"] if c["id"]=="file.mode.shadow")
        key=r.begin(db,a,sid,c["id"],c["case_id"],person)
        r.edit(db,person,key,1,"awaiting_retest",(datetime.now(timezone.utc).date()-timedelta(days=1)).isoformat(),False,"Fixture change under review.")
        store.persist_scan(db,dict(scan_id="site-example",url="https://sample.example",created_at="2026-11-29T08:00:00Z",
            findings=[dict(cve_id="CVE-2099-9000",severity="High")]),"web",client_id=1)
    ctx=browser.new_context(storage_state=page.context.storage_state(),extra_http_headers={"x-qa":nonce},
                            viewport={"width":1280,"height":900},record_video_dir=str(out),
                            record_video_size={"width":1280,"height":900})
    tab=ctx.new_page()
    def capture(name,section=None):
        if section:
            panel=tab.get_by_role("heading",name=section,exact=True).locator("..")
            panel.scroll_into_view_if_needed()
            panel.screenshot(path=str(out/(name+".png")))
        else:
            tab.screenshot(path=str(out/(name+".png")))
        # Playback hold only; assertions and locators, not sleeps, determine readiness.
        tab.wait_for_timeout(1100)
    tab.goto(base+"/")
    tab.get_by_role("heading",name="Security overview").wait_for()
    capture("01-dashboard")
    tab.get_by_role("link",name="CVE-2099-9000",exact=True).click()
    tab.get_by_text("CVE-2099-9000",exact=True).first.click()
    capture("02-website-record")
    tab.goto(base+asset+"?observation="+sid)
    capture("03-ubuntu-baseline","Baseline checks")
    download=tab.request.get(base+f"/api/ubuntu-evidence/{sid}/export/pdf")
    assert download.status==200 and download.body().startswith(b"%PDF")
    (out/"ubuntu-findings.pdf").write_bytes(download.body())
    tab.goto(base+"/remediation/"+key)
    capture("04-manual-guide","Manual remediation guide")
    tab.goto(base+"/remediation?overdue=true")
    tab.get_by_text("file.mode.shadow",exact=True).wait_for()
    capture("05-overdue")
    tab.get_by_role("link",name="Remediation progress report").click()
    tab.get_by_role("heading",name="Work summary").wait_for()
    capture("06-progress")
    for fmt in ("pdf","json"):
        response=tab.request.get(base+"/remediation/progress?fmt="+fmt)
        assert response.status==200
        (out/("work-progress."+fmt)).write_bytes(response.body())
    tab.goto(base+"/remediation")
    tab.get_by_role("link",name="fs.protected_symlinks",exact=True).click()
    capture("07-retest-history","Activity history")
    tab.goto(base+"/fleet")
    tab.get_by_text("Contact overdue",exact=True).wait_for()
    capture("08-fleet")
    for width in (375,768,1280,1440):
        tab.set_viewport_size({"width":width,"height":900})
        for path in ("/fleet","/remediation/progress","/remediation/"+key):
            tab.goto(base+path)
            assert tab.evaluate("document.documentElement.scrollWidth <= innerWidth")
    video=tab.video
    ctx.close()
    video.path().replace(out/"ubuntu-walkthrough.webm")


def test_fleet_enrollment_authorization_heartbeat_and_revocation(tenant_env):
    from datetime import timedelta
    from db import fleet
    client,user,local,_=tenant_env
    enroll={"client_id":1,"label":"lab-scanner"}
    assert client.post("/fleet/enroll",data=enroll).status_code!=200
    user.id,user.role=1,"admin"
    token=client.headers.pop("X-CSRF-Token")
    assert client.post("/fleet/enroll",data=enroll).status_code==403
    client.headers["X-CSRF-Token"]=token
    made=client.post("/fleet/enroll",data=enroll)
    assert made.status_code==200 and "no-store" in made.headers["cache-control"]
    secret=re.search(r"<code>([A-Za-z0-9_-]{43})</code>",made.text).group(1)
    url="/api/fleet/heartbeat"
    head={"Authorization":"Bearer "+secret}
    assert client.post(url).status_code==401
    assert client.post(url,headers=head).status_code==204
    assert client.post(url,headers=head).status_code==429
    with local() as db:
        row=db.query(fleet.Scanner).one()
        assert secret!=row.token_hash
        key=row.id
        row.last_seen=fleet.timestamp()-timedelta(hours=1)
        expected_utc=row.last_seen.strftime("%Y-%m-%d %H:%M")
        db.commit()
    user.id,user.role=2,"customer"
    roster=client.get("/fleet").text
    assert "Contact overdue" in roster and secret not in roster and expected_utc in roster
    user.id=3
    assert "lab-scanner" not in client.get("/fleet").text
    denied=client.post("/fleet/"+key+"/revoke")
    assert denied.status_code in (303,403)
    with local() as db:
        assert db.get(fleet.Scanner,key).revoked_at is None
    user.id,user.role=1,"admin"
    assert client.post("/fleet/"+key+"/revoke").status_code==303
    assert client.post(url,headers=head).status_code==401
