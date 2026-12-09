"""Black-box gate for the disposable Ubuntu installer guest only."""
import re
import secrets
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread, Event
from concurrent.futures import ThreadPoolExecutor


def run(mode):
    if (mode not in {"fresh","upgrade"} or socket.gethostname() != "security360-qa-"+mode
            or Path.cwd() != Path("/opt/vulnsense") or not Path("/run/security360-qa/guest.sh").is_file()):
        raise SystemExit("This gate requires an isolated installer rehearsal guest")
    import httpx
    from dotenv import dotenv_values, load_dotenv
    load_dotenv(".env")
    from db.models import Client, ScanToken
    from db.session import SessionLocal
    from scripts.smoke_stack import form_token

    marker = secrets.token_hex(16)
    token = secrets.token_urlsafe(24)
    target_entered,allow_response=Event(),Event()
    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            target_entered.set()
            if not allow_response.wait(7):
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.send_header("Set-Cookie",f"qa_session={marker}; HttpOnly; SameSite=None")
            self.send_header("Set-Cookie",f"qa_prefs={marker}; Secure; HttpOnly; SameSite={marker}")
            self.send_header("Set-Cookie",f"qa_control={marker}; Secure; HttpOnly; SameSite=Strict")
            self.end_headers()
            self.wfile.write(b"<html><title>Cookie policy fixture</title></html>")
        def log_message(self,*args):
            pass

    with SessionLocal.begin() as db:
        owner=Client(name="Cookie gate "+secrets.token_hex(4))
        db.add(owner)
        db.flush()
        db.add(ScanToken(token=token,client_id=owner.id,scan_limit=2))
    conf=dotenv_values(".env")
    base="https://localhost" if mode=="upgrade" else "http://localhost"
    with ThreadingHTTPServer(("10.254.254.2",0),Site) as server, httpx.Client(
            base_url=base,trust_env=False,timeout=60,
            verify="/etc/ssl/certs/qa.crt" if mode=="upgrade" else True) as client:
        worker=Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            login=client.post("/login",data={"csrf_token":form_token(client.get("/login")),
                "username":conf["BREAKGLASS_USERNAME"],"password":conf["BREAKGLASS_PASSWORD"]})
            assert login.status_code==303 and login.headers["location"]=="/"
            csrf=re.search(r'name="csrf-token" content="([^"]+)"',client.get("/web").text).group(1)
            ids=set()
            for attempt in range(2):
                evidence = {"php_source_review":dict(files=2,output_encoding=1,query_construction=0,
                            resource_destination=0,dynamic_code=0)} if attempt==0 else {}
                if not attempt:
                    evidence.update(browser_coverage=dict(origin=f"http://10.254.254.2:{server.server_port}",release="qa",rendered=1,login_required=1,unverified=0),
                        access_review=dict(release="qa",test_anonymous_denied="passed",test_other_user_denied="failed",
                                           test_signed_out_denied="not assessed"),
                        integrity_review=dict(release="qa",added=1,changed=0,missing=0,unchanged=1,
                                              script_differences=1,known_digest_matches=0))
                    mismatch={**evidence,"browser_coverage":{**evidence["browser_coverage"],"release":"old"}}
                    rejected=client.post("/scan-web",headers={"X-CSRF-Token":csrf},json={
                        "url":f"http://10.254.254.2:{server.server_port}/","token":token,**mismatch})
                    assert rejected.status_code==422
                with ThreadPoolExecutor(max_workers=1) as executor:
                    pending=executor.submit(client.post,"/scan-web",headers={"X-CSRF-Token":csrf},json={
                        "url":f"http://10.254.254.2:{server.server_port}/", "token":token, **evidence})
                    if attempt==0:
                        try:
                            assert target_entered.wait(5)
                            assert client.get("/web",timeout=3).status_code==200
                            assert client.get("/api/web-scans?recent=20",timeout=3).status_code==200
                            assert not pending.done()
                        finally:
                            allow_response.set()
                    result=pending.result(timeout=60)
                result.raise_for_status()
                sid=result.json()["scan_id"]
                ids.add(sid)
                path="/web-report/"+sid
                saved=client.get(path)
                html=client.get(path+"/html")
                for view in (result,saved,html):
                    assert view.status_code==200 and marker not in view.text
                    assert "SameSite=None without Secure" in view.text and "invalid SameSite" in view.text
                findings=[f for f in saved.json()["findings"] if f["cve_id"].startswith("WEB-COOKIE-")]
                assert saved.json().get("php_source_review")==evidence.get("php_source_review")
                for key in ("access_review","browser_coverage","integrity_review"):
                    assert saved.json().get(key)==evidence.get(key)
                assert ("Partial coverage." in html.text)==(attempt==0)
                assert ('aria-label="PHP source review"' in html.text)==(attempt==0)
                assert len(findings)==2 and "qa_control" not in str(findings)
            assert len(ids)==2 and all(client.get("/web-report/"+sid).status_code==200 for sid in ids)
            # Same installed worker, no restart; the guest replaces only the external
            # discovery executable with a delayed empty result. No devices are contacted.
            from db.models import NetworkScanRun
            jobs=set()
            for _ in range(2):
                response=client.post("/api/network-scans",headers={"X-CSRF-Token":csrf},json={
                    "networks":["10.254.254.2/32"],"approval":"SCAN_APPROVED_SUBNETS"})
                assert response.status_code==202, response.status_code
                rid=response.json()["run_id"]
                jobs.add(rid)
                assert client.get("/admin/network",timeout=3).status_code==200
                for _ in range(80):
                    with SessionLocal() as db:
                        row=db.get(NetworkScanRun,rid)
                        if row and row.status not in ("queued","running"):
                            assert row.status=="completed" and row.results==[], (
                                f"network gate: status={row.status!s}, count={len(row.results)}")
                            break
                    time.sleep(.15)
                else:
                    raise AssertionError("Network job did not finish")
            assert len(jobs)==2
        finally:
            server.shutdown()
            worker.join(3)


if __name__=="__main__":
    run(sys.argv[1])
