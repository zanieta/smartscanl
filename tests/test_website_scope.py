"""Exercise the real HTTP transport against an isolated Ubuntu loopback fixture."""
import socket
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from scanner import web_scanner as web
from scanner.web_checks import parse_web_result


@pytest.fixture
def website(monkeypatch):
    hits = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response({"/go":302,"/blocked":302,"/unavailable":503,"/restricted":406}.get(self.path,200))
            if self.path in ("/go","/blocked"):
                self.send_header("Location","/private-token?key=query-secret" if self.path=="/go" else "http://outside.invalid/")
            self.send_header("Set-Cookie","sid=cookie-secret; HttpOnly")
            self.send_header("Set-Cookie","preferences=value-secret; SameSite=policy-secret; HttpOnly")
            self.send_header("Content-Type","text/html")
            self.end_headers()
            if self.path=="/":
                self.wfile.write(b'<a href="/about">About</a><a href="/restricted">Restricted</a><a href="https://outside.invalid/">External</a><a href="/unapproved">Skip</a><form action="/api/contact?lang=secret-query" method="post"><input name="email" value="secret-input"></form>')
            if self.path=="/about":
                self.wfile.write(b'<form><input name="search"></form><a href="/graphql">API</a><a href="/team">Team</a>')
            if self.path=="/team":
                self.wfile.write(b'<a href="/about">Cycle</a><a href="/private">Not approved</a>')
            if self.path.startswith("/private-token"):
                self.wfile.write(b'<script src="/jquery-3.3.1.min.js?key=asset-secret"></script><form><input type="hidden" value="form-secret"></form>')

        def log_message(self,*args):
            pass

    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as http:
        worker=Thread(target=http.serve_forever,daemon=True)
        worker.start()
        def fixture_address(host,port):
            assert (host,port)==("fixture.test",http.server_port)
            return socket.AF_INET,socket.SOCK_STREAM,0,"",http.server_address
        monkeypatch.setattr(web,"_address",fixture_address)
        try:
            yield f"http://fixture.test:{http.server_port}",hits
        finally:
            http.shutdown()
            worker.join()


def test_success(website):
    url,hits=website
    raw=web.run_web_scan(url+"/go")
    assert hits==["/go","/private-token?key=query-secret"]
    assert raw["status_code"]==200 and parse_web_result(raw)["cookies"][0]["httponly"]
    assert raw["cookies"][1]["samesite"]=="invalid"
    assert "value-secret" not in repr(raw) and "policy-secret" not in repr(raw)
    evidence=parse_web_result(raw)["homepage_evidence"]
    assert evidence["assets"][0]["version"]=="3.3.1" and evidence["forms"]==evidence["hidden"]==1
    assert all(secret not in repr(raw) for secret in ("private-token","query-secret","cookie-secret","asset-secret","form-secret"))


def test_bounded_page_inventory(website):
    url,hits=website
    rows=parse_web_result(web.run_web_scan(url,["/about","/restricted","/missing"]))["page_coverage"]
    assert hits==["/","/about","/restricted"]
    assert rows[0]["parameters"]==["email","lang"] and rows[0]["apis"]==["/api/contact"]
    assert rows[0]["outside"]==rows[0]["unapproved"]==1 and rows[0]["methods"]["post"]==1
    assert rows[1]["apis"]==["/graphql"] and rows[1]["parameters"]==["search"]
    assert [(r["status"],r["http"]) for r in rows]==[("inspected",200),("inspected",200),("blocked",406),("skipped",None)]
    assert "secret-" not in repr(rows)


@pytest.mark.parametrize("paths",[["//outside.invalid"],["/about?token=x"],["/api/contact"],["/a","/b","/c","/d"]])
def test_invalid_inventory_scope(website,paths):
    url,hits=website
    with pytest.raises(ValueError):
        web.run_web_scan(url,paths)
    assert hits==[]


def test_nested_approved_pages_once_only(website):
    url,hits=website
    rows=web.run_web_scan(url,["/team","/about"])["page_coverage"]
    assert hits==["/","/about","/team"]
    assert [(r["page"],r["http"]) for r in rows[1:]]==[("/team",200),("/about",200)]


def test_blocked(website):
    url,hits=website
    with pytest.raises(ValueError,match="Blocked"):
        web.run_web_scan(url+"/blocked")
    assert hits==["/blocked"]


def test_incomplete(website):
    with pytest.raises(RuntimeError,match="Scan incomplete: website returned HTTP 503"):
        web.run_web_scan(website[0]+"/unavailable")


def test_loopback_blocked_even_in_private_mode(monkeypatch):
    monkeypatch.setenv("WEB_SCAN_ALLOW_PRIVATE","1")
    with pytest.raises(ValueError,match="Blocked"):
        web._address("127.0.0.1",80)


def test_tls_uses_connected_server_and_custom_port(tmp_path,monkeypatch):
    cert,key=tmp_path/"cert.pem",tmp_path/"key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","2",
                    "-subj","/CN=fixture.test","-addext","subjectAltName=DNS:fixture.test",
                    "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert,key)
    names=[]
    context.set_servername_callback(lambda sock,name,ctx:names.append(name))
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Strict-Transport-Security","max-age=0")
            self.send_header("X-Content-Type-Options","wrong")
            self.send_header("Content-Security-Policy-Report-Only","report-uri /private-endpoint")
            self.end_headers()
    with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
        server.socket=context.wrap_socket(server.socket,server_side=True)
        worker=Thread(target=server.serve_forever,daemon=True)
        worker.start()
        def address(host,port):
            assert (host,port)==("fixture.test",server.server_port)
            return socket.AF_INET,socket.SOCK_STREAM,0,"",server.server_address
        monkeypatch.setattr(web,"_address",address)
        monkeypatch.setenv("SSL_CERT_FILE",str(cert))
        try:
            raw=web.run_web_scan(f"https://fixture.test:{server.server_port}/")
            assert names==["fixture.test"] and "fixture.test" in raw["tls"]["issuer"]
            assert raw["tls"]["protocol"] in {"TLSv1.2","TLSv1.3"} and raw["tls"]["cipher"]
            assert set(raw["header_policy_flags"])=={"hsts_zero","nosniff_invalid","csp_report_only"}
            assert "private-endpoint" not in repr(raw)
        finally:
            server.shutdown()
            worker.join()
