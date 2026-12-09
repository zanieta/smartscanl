from test_customer_isolation import tenant_env


def test_composer_scan(tenant_env, monkeypatch):
    from db.models import CVE, CPEMatch
    client, user, local, main = tenant_env
    user.id, user.role = 4, "analyst"
    with local() as db:
        db.add(CVE(cve_id="CVE-2099-2345", severity="High"))
        db.flush()
        db.add(CPEMatch(cve_id="CVE-2099-2345", vendor="symfony", product="twig", part="a",
                        version="*", match_criteria={"vulnerable": True, "versionEndExcluding": "3.14.0"}))
        db.commit()
    monkeypatch.setattr(main, "run_web_scan", lambda _: {"scheme":"https", "host":"fixture.example",
                        "status_code":200, "final_url":"https://fixture.example/"})
    monkeypatch.setattr(main, "analyze_web_vulnerabilities", lambda *_: {})
    def scan(packages, **extra):
        return client.post("/scan-web", json={"url":"https://fixture.example", "token":"fixture-1",
                           "composer_evidence":{"packages":packages, "skipped":2, **extra}})
    assert scan({"twig/twig":"dev-main"}).status_code == 422
    assert scan({"private/app":"1.0.0"}).status_code == 422
    native = dict(production=3, affected=1, advisory_ids=["CVE-2099-9876"], ignored_present=True)
    assert scan({}, native=native).status_code == 422
    import time
    now = int(time.time())
    refresh = dict(success=now-60, attempted=now, failed=True, inventory=dict(matched=2, missing=1, different=0),
                   runtime=dict(sapi="fpm-fcgi", version="8.3.8", at=now-61))
    report = scan({"twig/twig":"3.13.0"}, native=native, refresh=refresh).json()
    assert report["composer_review"]["packages"][0]["advisories"] == ["CVE-2099-2345"]
    assert report["cves_found"] == 0 and "CVE-2099-2345" not in str(report["findings"])
    html = client.get("/web-report/"+report["scan_id"]+"/html").text
    assert "CVE-2099-2345" in html and "Skipped: 2" in html
    assert "CVE-2099-9876" in html and "ignored advisories" in html
    assert "Stale at scan time" in html and "8.3.8 (fpm-fcgi)" in html and "2 production versions match" in html
    assert "CVE-2099-9876" not in str(report["findings"])
    assert scan({"twig/twig":"3.14.0"}).json()["composer_review"]["packages"][0]["advisories"] == []
