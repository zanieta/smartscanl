"""Browser acceptance against the installed application in a throwaway guest only."""
import json
from pathlib import Path
import secrets
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import urlsplit


def run(mode):
    if (mode not in {"fresh","upgrade"} or socket.gethostname() != "security360-qa-"+mode
            or Path.cwd() != Path("/opt/vulnsense") or not Path("/run/security360-qa/guest.sh").is_file()):
        raise SystemExit("Requires the isolated Ubuntu installer rehearsal")
    from dotenv import dotenv_values, load_dotenv
    from playwright.sync_api import sync_playwright
    load_dotenv(".env")
    from db.models import Client, ScanToken
    from db.session import SessionLocal
    marker=secrets.token_hex(16)
    token=secrets.token_urlsafe(24)
    with SessionLocal.begin() as db:
        customer=Client(name="OpenAPI QA "+marker[:8])
        db.add(customer)
        db.flush()
        db.add(ScanToken(token=token,client_id=customer.id,scan_limit=2))
    scheme="https" if mode=="upgrade" else "http"
    base=scheme+"://localhost"
    conf=dotenv_values(".env")
    calls=[]
    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.end_headers()
            self.wfile.write(b"<title>Local fixture</title>")
        def log_message(self,*args):
            pass
    with ThreadingHTTPServer(("10.254.254.2",0),Site) as fixture, sync_playwright() as pw:
        thread=Thread(target=fixture.serve_forever,daemon=True)
        thread.start()
        try:
            browser=pw.chromium.launch()
            # The upgrade fixture uses a self-signed localhost certificate.
            page=browser.new_page(ignore_https_errors=mode=="upgrade")
            external=[]
            def restrict(route):
                if urlsplit(route.request.url).hostname=="localhost":
                    return route.continue_()
                external.append(route.request.url)
                route.abort()
            page.route("**/*",restrict)
            page.goto(base+"/login")
            page.locator("#username").fill(conf["BREAKGLASS_USERNAME"])
            page.locator("#password").fill(conf["BREAKGLASS_PASSWORD"])
            page.locator('button[type="submit"]').click()
            page.wait_for_url(base+"/")
            contract={"openapi":"3.1.1","paths":{"/"+marker:{"$ref":"#/components/pathItems/Shared"}},
                      "components":{"pathItems":{"Shared":{
                          "post":{"security":[{"bearer":[]}],"requestBody":{"$ref":"#/components/requestBodies/File"}},
                          "patch":{"security":[{"undefined":[]}],"requestBody":{"$ref":"https://external.invalid/"+marker}},
                          "get":{"security":[]}}},
                          "securitySchemes":{"bearer":{"type":"http","scheme":"bearer"}},
                          "requestBodies":{"File":{"content":{"multipart/form-data":{}}}}}}
            expected=dict(auth_declared=1,anonymous_allowed=1,unspecified=0,unknown=1,multipart=1,
                          unresolved_paths=0,unresolved_bodies=1)
            ids=set()
            for with_contract in (True,False):
                page.goto(base+"/web")
                page.locator("#url").fill(f"http://10.254.254.2:{fixture.server_port}/")
                page.locator("#token").select_option(token)
                if with_contract:
                    page.get_by_text("Optional deployment evidence",exact=True).click()
                    page.locator("#contract-file").set_input_files({"name":"contract.json","mimeType":"application/json",
                                                                  "buffer":json.dumps(contract).encode()})
                with page.expect_response(lambda r:r.url==base+"/scan-web" and r.request.method=="POST") as result:
                    page.locator("#submit-btn").click()
                assert result.value.ok
                payload=result.value.request.post_data_json
                assert marker not in json.dumps(payload) and payload.get("contract_review")== (expected if with_contract else None)
                page.wait_for_url("**/web-report/*/html")
                sid=page.url.split("/")[-2]
                ids.add(sid)
                report=page.request.get(base+"/web-report/"+sid)
                assert report.ok and marker not in report.text() and marker not in page.content()
                assert report.json().get("contract_review")== (expected if with_contract else None)
                panel=page.get_by_role("region",name="API contract review")
                assert panel.count()==int(with_contract)
                if with_contract:
                    for label in ("Operations declaring multipart form data","Request body definitions not evaluated"):
                        assert panel.get_by_text(label,exact=True).locator("xpath=following-sibling::dd[1]").inner_text()=="1"
            assert len(ids)==2 and calls==["/","/"]
            assert not any(marker in url for url in external)
            browser.close()
        finally:
            fixture.shutdown()
            thread.join(5)


if __name__=="__main__":
    run(sys.argv[1])
