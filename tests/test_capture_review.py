import pytest
from pydantic import ValidationError
from scanner.capture_review import CaptureReview
from test_customer_isolation import tenant_env

COUNTS=dict(skipped=1,blocked=1,name_only=1,config_body=1,database_body=0,listing_body=0,other=0)


@pytest.mark.parametrize("extra",[{"body":"private"}, {"other":True}, {"other":-1}, {"other":200}])
def test_only_bounded_counts(extra):
    with pytest.raises(ValidationError):
        CaptureReview(**{**COUNTS,**extra})


def test_capture_counts_are_scoped_and_not_findings(tenant_env,monkeypatch):
    client,user,_,main=tenant_env
    user.id,user.role=4,"analyst"
    monkeypatch.setattr(main,"run_web_scan",lambda _:dict(scheme="https",host="fixture.example",status_code=200))
    monkeypatch.setattr(main,"analyze_web_vulnerabilities",lambda *_:{})
    payload=dict(url="https://fixture.example",token="fixture-1")
    baseline=client.post("/scan-web",json=payload).json()
    contract=dict(auth_declared=1,anonymous_allowed=0,unspecified=1,unknown=0,multipart=1,unresolved_paths=0)
    assert client.post("/scan-web",json={**payload,"contract_review":{**contract,"multipart":3}}).status_code==422
    assert client.post("/scan-web",json={**payload,"contract_review":{**contract,"unresolved_bodies":2}}).status_code==422
    integrity=dict(added=1,changed=0,missing=0,unchanged=1,script_differences=1)
    access=dict(test_anonymous_denied="passed",test_other_user_denied="failed",test_signed_out_denied="error",
                test_allowed_upload_accepted="passed",test_oversize_upload_rejected="failed",test_graphql_field_policy="not assessed")
    assert client.post("/scan-web",json={**payload,"integrity_review":{**integrity,"known_digest_matches":3}}).status_code==422
    integrity["known_digest_matches"]=1
    assert client.post("/scan-web",json={**payload,"access_review":{**access,"logs":"private"}}).status_code==422
    result=client.post("/scan-web",json={**payload,"capture_review":COUNTS,"contract_review":contract,"integrity_review":integrity,"access_review":access})
    assert result.status_code==200,result.text
    report=result.json()
    assert report["capture_review"]==COUNTS and report["findings"]==baseline["findings"]
    assert report["contract_review"]==contract
    assert report["integrity_review"]==integrity
    assert report["access_review"]==access
    path="/web-report/"+report["scan_id"]+"/html"
    assert "Exposure evidence" in client.get(path).text
    html=client.get(path).text
    assert "did not measure unresolved request bodies" in html
    assert "Oversized file rejected" in html and "supplied known-malicious SHA-256 list: 1" in html
    user.id,user.role=3,"customer"
    assert client.get(path).status_code==404


def test_cookie_evidence_saved_without_cookie_or_unknown_attribute_values(tenant_env,monkeypatch):
    client,user,_,main=tenant_env
    user.id,user.role=4,"analyst"
    monkeypatch.setattr(main,"run_web_scan",lambda _:dict(scheme="https",host="fixture.example",status_code=200,
        set_cookie=["session=private-value; HttpOnly; SameSite=None",
                    "prefs=private-value; HttpOnly; Secure; SameSite=private-policy"]))
    monkeypatch.setattr(main,"analyze_web_vulnerabilities",lambda *_:{})
    response=client.post("/scan-web",json={"url":"https://fixture.example","token":"fixture-1"})
    assert response.status_code==200
    path="/web-report/"+response.json()["scan_id"]
    saved=client.get(path)
    rendered=client.get(path+"/html")
    for view in (saved,rendered):
        assert view.status_code==200
        assert "SameSite=None without Secure" in view.text and "invalid SameSite" in view.text
        assert "private-value" not in view.text and "private-policy" not in view.text
