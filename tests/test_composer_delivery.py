import re
import time

from test_customer_isolation import tenant_env


def test_project_host_to_running_api(tenant_env, tmp_path, monkeypatch):
    import hashlib, json, socket, threading
    import uvicorn
    from scripts import composer_refresh as job
    from scripts.composer_publish import publish
    client,user,local,main=tenant_env
    from scanner.composer_inbox import enroll
    with local() as db:
        token=enroll(db,1,"Wire rehearsal")
    secret=tmp_path/"secret"
    secret.write_text(token)
    secret.chmod(0o600)
    from pathlib import Path
    root=Path.cwd()
    monkeypatch.chdir(tmp_path)
    lock=tmp_path/"composer.lock"
    lock.write_text('{"packages":[{"name":"private/module","version":"1.2.3"}]}')
    digest=hashlib.sha256(lock.read_bytes()).hexdigest()
    monkeypatch.setattr(job,"collect",lambda:dict(sha256=digest,audit={"advisories":{"private/module":[
        {"packageName":"private/module","cve":"CVE-2099-9998"}]}}))
    state=tmp_path/"state"
    assert job.refresh(state)
    monkeypatch.chdir(root)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        server=uvicorn.Server(uvicorn.Config(main.app,lifespan="off",log_level="error"))
        thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started: break
                time.sleep(.025)
            assert server.started
            publish(json.loads((state/"audit.json").read_text()),f"http://127.0.0.1:{sock.getsockname()[1]}",secret)
        finally:
            server.should_exit=True
            thread.join(5)
    user.id,user.role=2,"customer"
    page=client.get("/composer-deployments").text
    assert "Wire rehearsal" in page and "CVE-2099-9998" in page and "private/module" not in page


def test_delivery_and_revocation(tenant_env):
    from scripts.composer_publish import payload
    from db.models import ComposerDeployment
    client,user,local,_=tenant_env
    csrf=client.headers["X-CSRF-Token"]
    enroll=dict(client_id=1,label="Billing production",csrf_token=csrf)
    assert client.post("/composer-deployments/enroll",data=enroll).status_code!=200
    user.id,user.role=1,"admin"
    reply=client.post("/composer-deployments/enroll",data=enroll)
    assert reply.status_code==200 and "no-store" in [x.strip() for x in reply.headers["cache-control"].split(",")]
    token=re.search(r"<code\b[^>]*>([A-Za-z0-9_-]{43})</code>",reply.text)[1]
    with local() as db:
        row=db.query(ComposerDeployment).one()
        assert row.credential_hash!=token
        key=row.id
    now=int(time.time())-10
    msg=payload({"refresh":{"production":1,"attempted":now,"failed":False},
                 "sha256":"a"*64,"audit":{"advisories":{"private/name":[{"cve":"CVE-2099-9999","title":"private"}]}}})
    assert "private" not in str(msg)
    endpoint="/api/composer-deployments/refresh"
    def post(body,cred=token):
        return client.post(endpoint,json=body,headers={"Authorization":"Bearer "+cred}).status_code
    assert post(msg,"x"*43)==401
    assert post(dict(msg,client_id=2))==422
    assert post(msg)==204 and post(msg)==204
    assert post(dict(msg,attempted=now-1))==409
    assert post({"attempted":now+1,"snapshot":None})==204
    user.id,user.role=2,"customer"
    page=client.get("/composer-deployments").text
    assert "CVE-2099-9999" in page and "Latest refresh failed" in page and "Stale" in page
    user.id=3
    assert "Billing production" not in client.get("/composer-deployments").text
    user.id,user.role=1,"admin"
    assert client.post(f"/composer-deployments/{key}/revoke",data={"csrf_token":csrf}).status_code==303
    assert post(dict(msg,attempted=now+2))==401


def test_upload_transport(tmp_path):
    import json, threading
    from http.server import BaseHTTPRequestHandler,HTTPServer
    import pytest
    from scripts.composer_publish import publish
    secret=tmp_path/"key"
    secret.write_text("A"*43)
    secret.chmod(0o600)
    state={"refresh":{"failed":True,"attempted":123}}
    seen=[]
    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append((self.path,self.headers["Authorization"],json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(204)
            self.end_headers()
        def log_message(self,*args): pass
    with HTTPServer(("127.0.0.1",0),Receiver) as svc:
        thread=threading.Thread(target=svc.handle_request,daemon=True)
        thread.start()
        base=f"http://127.0.0.1:{svc.server_port}"
        publish(state,base,secret)
        thread.join(2)
        assert seen==[("/api/composer-deployments/refresh","Bearer "+"A"*43,{"attempted":123,"snapshot":None})]
        secret.chmod(0o644)
        with pytest.raises(ValueError): publish(state,base,secret)
        with pytest.raises(ValueError): publish(state,"http://example.com",secret)
