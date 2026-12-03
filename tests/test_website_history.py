from test_customer_isolation import tenant_env


def test_history_across_scans(tenant_env, monkeypatch):
    from db.models import ScanToken
    from db.website_history import identity
    from scanner.homepage_evidence import inventory
    client,user,local,main=tenant_env
    user.id,user.role=4,"analyst"
    with local() as db:
        db.query(ScanToken).update({ScanToken.scan_limit:20})
        db.commit()
    url="https://fixture.example/private?key=secret"
    origin,key=identity(url)
    response=dict(input_url=origin,final_url=origin,final_key=key,scheme="https",host="fixture.example",
                  status_code=200,headers={},cookies=[],tls=None)
    def fetch(_):
        if response["status_code"]==406:
            raise RuntimeError("Scan incomplete: website returned HTTP 406")
        return response
    monkeypatch.setattr(main,"run_web_scan",fetch)
    monkeypatch.setattr(main,"analyze_web_vulnerabilities",lambda *_:{})
    def scan():
        return client.post("/scan-web",json={"url":url,"token":"fixture-1"})
    def view():
        result=scan()
        assert result.status_code==200, result.text
        return client.get("/web-report/"+result.json()["scan_id"]+"/html").text
    assert "Baseline:" in view()
    assert "No longer flagged (0)" in view()
    response["status_code"]=406
    assert scan().status_code==422
    timeline=client.get("/web/history").text
    assert "HTTP 406" in timeline and "Not assessed" in timeline and "key=secret" not in timeline
    import re
    site=re.search(r'\?site=(\d+)',timeline)[1]
    assert "HTTP 406" in client.get("/web/history?site="+site).text
    response.update(status_code=200,headers={"strict-transport-security":"present"})
    assert "No longer flagged (1)" in view()
    response["headers"]={}
    assert "New missing headers (1)" in view()
    response["final_key"]="a"*64
    assert "Baseline:" in view()
    user.id,user.role=3,"customer"
    assert "fixture.example" not in client.get("/web/history").text
    assert client.get("/web/history?site="+site).status_code==404
    assert identity(url)!=identity(url.replace("private","different"))
    assert inventory(b'<form></form><form method="POST"></form>',False)["methods"]=={"get":1,"post":1,"other":0}
