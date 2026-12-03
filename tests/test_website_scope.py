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
            self.send_response({"/go":302,"/blocked":302,"/unavailable":503}.get(self.path,200))
            if self.path in ("/go","/blocked"):
                self.send_header("Location","/private-token?key=query-secret" if self.path=="/go" else "http://outside.invalid/")
            self.send_header("Set-Cookie","sid=cookie-secret; HttpOnly")
            self.send_header("Content-Type","text/html")
            self.end_headers()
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
    evidence=parse_web_result(raw)["homepage_evidence"]
    assert evidence["assets"][0]["version"]=="3.3.1" and evidence["forms"]==evidence["hidden"]==1
    assert all(secret not in repr(raw) for secret in ("private-token","query-secret","cookie-secret","asset-secret","form-secret"))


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
        finally:
            server.shutdown()
            worker.join()
