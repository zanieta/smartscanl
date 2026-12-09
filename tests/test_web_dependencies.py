from test_customer_isolation import tenant_env


def test_scoped_advisory_review(tenant_env,monkeypatch):
    from db.models import CVE,CPEMatch,ScanToken
    client,user,local,main=tenant_env
    user.id,user.role=4,"analyst"
    with local() as db:
        db.query(ScanToken).update({ScanToken.scan_limit:20})
        db.add(CVE(cve_id="CVE-2099-1111",severity="High"))
        db.flush()
        db.add(CPEMatch(cve_id="CVE-2099-1111",vendor="getbootstrap",product="bootstrap",part="a",version="*",
                        match_criteria={"vulnerable":True,"versionEndExcluding":"4.3.1"}))
        db.commit()
    assets=[{"name":"bootstrap","version":None,"file":"bootstrap.min.js"}]
    monkeypatch.setattr(main,"run_web_scan",lambda _:{"scheme":"https","host":"fixture.example","status_code":200,
        "final_url":"https://fixture.example/","homepage_evidence":{"assets":assets}})
    monkeypatch.setattr(main,"analyze_web_vulnerabilities",lambda *_:{})
    def scan(version):
        return client.post("/scan-web",json={"url":"https://fixture.example","token":"fixture-1",
            "locked_dependencies":[{"name":"bootstrap","version":version}]})
    assert scan("^4.0").status_code==422
    report=scan("4.0.0").json()
    review=report["dependency_review"][0]
    assert review["advisories"]==["CVE-2099-1111"] and "served version unknown" in review["status"]
    assert report["cves_found"]==0 and "CVE-2099-1111" not in str(report["findings"])
    html=client.get("/web-report/"+report["scan_id"]+"/html")
    assert html.status_code==200 and "CVE-2099-1111" in html.text
    assets[0]["version"]="4.3.1"
    assert scan("4.3.1").json()["dependency_review"][0]["advisories"]==[]
    assert "Conflicting" in scan("4.0.0").json()["dependency_review"][0]["status"]
    assets.clear()
    assert "No reference observed" in scan("4.0.0").json()["dependency_review"][0]["status"]
