"""Opt-in: import the real fixture JUnit through Chromium and scan local TLS twice."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import threading
import time

import pytest
import uvicorn

from section21_site import create_site
from test_customer_isolation import tenant_env


@contextmanager
def serve(app, **tls):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        server=uvicorn.Server(uvicorn.Config(app,lifespan="off",log_level="error",**tls))
        thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started: break
                time.sleep(.025)
            assert server.started
            yield sock.getsockname()
        finally:
            server.should_exit=True
            thread.join(5)


@pytest.mark.skipif(not os.getenv("SECTION21_ARTIFACTS"),reason="Requires fresh fixture JUnit from acceptance runner")
def test_real_browser_scan_twice(tenant_env,monkeypatch,tmp_path):
    from playwright.sync_api import sync_playwright
    from scanner import web_scanner
    _,user,db,main=tenant_env
    user.id,user.role=4,"analyst"
    # External AI and synthetic console identity are not part of this acceptance target.
    monkeypatch.setattr(main,"analyze_web_vulnerabilities",lambda *_:{})
    artifacts=Path(os.environ["SECTION21_ARTIFACTS"])
    cert,key=tmp_path/"fixture.pem",tmp_path/"fixture.key"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                    "-subj","/CN=fixture.example","-addext","subjectAltName=DNS:fixture.example",
                    "-keyout",str(key),"-out",str(cert)],capture_output=True,check=True)
    monkeypatch.setenv("SSL_CERT_FILE",str(cert))
    site,_,_=create_site(tmp_path,db)
    nonce=secrets.token_hex(32)
    async def console(scope,receive,send):
        if scope["type"]=="http" and dict(scope["headers"]).get(b"x-qa")==nonce.encode():
            await main.app(scope,receive,send)
        else:
            await send({"type":"http.response.start","status":403,"headers":[]})
            await send({"type":"http.response.body","body":b""})
    with serve(site,ssl_certfile=str(cert),ssl_keyfile=str(key)) as addr, serve(console) as frontend:
        def fixture_only(host,port):
            assert (host,port)==("fixture.example",443)
            return socket.AF_INET,socket.SOCK_STREAM,0,"",addr
        monkeypatch.setattr(web_scanner,"_address",fixture_only)
        with sync_playwright() as pw:
            browser=pw.chromium.launch()
            page=browser.new_page(extra_http_headers={"x-qa":nonce})
            base=f"http://127.0.0.1:{frontend[1]}"
            ids=[]
            for _ in range(2):
                page.goto(base+"/web")
                page.locator("#token").select_option("fixture-1")
                page.locator("#url").fill("https://fixture.example")
                page.locator("#approved-pages").fill("/about,/team")
                page.get_by_text("Optional deployment evidence",exact=True).click()
                page.locator("#access-file").set_input_files(artifacts/"controls.xml")
                if not ids:
                    source={"format":"security360-php-source-1","files":[{"input":1,"signals":[
                        {"rule":"review-output-encoding","line":7,"snippet":"private-php-source"}]}]}
                    page.locator("#php-source").set_input_files({"name":"review.json","mimeType":"application/json",
                                                               "buffer":json.dumps(source).encode()})
                contract={"openapi":"3.1.1","paths":{"/fixture-private-route":{"$ref":"#/components/pathItems/Fixture"}},
                          "components":{"pathItems":{"Fixture":{"post":{"requestBody":{"$ref":"#/components/requestBodies/Upload"}},
                                                                 "patch":{"requestBody":{"$ref":"#/components/requestBodies/Missing"}}}},
                                        "requestBodies":{"Upload":{"content":{"multipart/form-data":{}}}}}}
                page.locator("#contract-file").set_input_files({"name":"fixture.json","mimeType":"application/json",
                                                               "buffer":json.dumps(contract).encode()})
                with page.expect_response(lambda r:r.url==base+"/scan-web" and r.request.method=="POST") as res:
                    page.locator("#submit-btn").click()
                assert res.value.ok, res.value.text()
                page.wait_for_url("**/web-report/*/html")
                sid=page.url.split("/")[-2]
                report=page.request.get(base+"/web-report/"+sid).json()
                if not ids:
                    assert report["php_source_review"]==dict(files=1,output_encoding=1,query_construction=0,resource_destination=0,dynamic_code=0)
                    assert "private-php-source" not in json.dumps(report)
                    assert page.get_by_role("region",name="PHP source review").is_visible()
                else:
                    assert report.get("php_source_review") is None
                assert page.get_by_role("region",name="Application access tests").locator("dd").all_text_contents()==["passed"]*13
                assert len(report["access_review"])==13 and set(report["access_review"].values())=={"passed"}
                assert report["contract_review"]=={"auth_declared":0,"anonymous_allowed":0,"unspecified":2,
                    "unknown":0,"multipart":1,"unresolved_paths":0,"unresolved_bodies":1}
                assert "fixture-private-route" not in json.dumps(report)
                review=page.get_by_role("region",name="API contract review")
                for label in ("Operations declaring multipart form data","Request body definitions not evaluated"):
                    assert review.get_by_text(label,exact=True).locator("xpath=following-sibling::dd[1]").inner_text()=="1"
                assert [row["http"] for row in report["page_coverage"]]==[200]*3
                assert report["tls_protocol"] and report["homepage_evidence"]["upload_controls"]==1
                ids.append(sid)
            assert ids[0]!=ids[1]
            for sid in ids:
                assert page.request.get(base+"/web-report/"+sid).json()["scan_id"]==sid
            pdf=page.request.get(base+"/web-report/"+ids[-1]+"/pdf")
            assert pdf.ok and pdf.body().startswith(b"%PDF")
            (artifacts/"fixture-report.pdf").write_bytes(pdf.body())
            page.get_by_role("region",name="Application access tests").screenshot(path=str(artifacts/"control-results.png"))
            browser.close()
