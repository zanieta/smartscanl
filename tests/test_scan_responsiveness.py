"""Reproduce a slow scan-history read without slowing the rest of a single-worker console."""
from concurrent.futures import ThreadPoolExecutor
import socket
import threading
import time

import httpx
import uvicorn
from test_customer_isolation import tenant_env


def test_recent_scan_list_is_bounded_and_scoped(tenant_env):
    client,_,_,_=tenant_env
    data=client.get("/api/web-scans?recent=1").json()["scans"]
    assert len(data)==1 and data[0]["scan_id"]=="web-1" and data[0]["finding_count"]==1
    assert "findings" not in data[0]
    assert "findings" in client.get("/api/web-scans").json()["scans"][0]
    assert client.get("/api/web-scans?recent=99").status_code==422


def test_single_worker_console_responds_during_slow_history(tenant_env,monkeypatch):
    _,_,_,main=tenant_env
    entered,release=threading.Event(),threading.Event()
    def busy(*args):
        entered.set()
        if not release.wait(6):
            raise RuntimeError("Console could not respond before history read completed")
        return {"scans":[]}
    monkeypatch.setattr(main,"_reports",busy)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        base=f"http://127.0.0.1:{sock.getsockname()[1]}"
        server=uvicorn.Server(uvicorn.Config(main.app,lifespan="off",log_level="error"))
        worker=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        worker.start()
        try:
            for _ in range(200):
                if server.started: break
                time.sleep(.025)
            assert server.started
            with ThreadPoolExecutor(max_workers=1) as pool,httpx.Client(base_url=base,trust_env=False,timeout=9) as client:
                pending=pool.submit(client.get,"/api/web-scans")
                try:
                    assert entered.wait(3)
                    assert client.get("/login",timeout=2).status_code in (200,303)
                    assert not pending.done()
                finally:
                    release.set()
                assert pending.result().status_code==200
                assert client.get("/api/web-scans").status_code==200
        finally:
            release.set()
            server.should_exit=True
            worker.join(5)
