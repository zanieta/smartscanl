import pytest
from fastapi.testclient import TestClient
from section21_site import create_site

from scanner.upload_acceptance import UploadObservation, check_upload


@pytest.mark.parametrize("decision", ["accepted","type_rejected","size_rejected"])
def test_acceptance_requires_both_policy_decision_and_storage_readback(decision):
    stored = decision == "accepted"
    check_upload(UploadObservation(decision, stored), decision)
    with pytest.raises(AssertionError):
        check_upload(UploadObservation(decision, not stored), decision)
    with pytest.raises(AssertionError):
        check_upload(UploadObservation("other", False), decision)


def test_closed_fixture_does_not_pass_as_working_upload_control(tmp_path):
    # A deliberately over-restrictive deployment rejects even a legitimate file.
    app,tickets,_=create_site(tmp_path,None,upload_limit=0)
    client=TestClient(app,base_url="https://fixture.example")
    csrf=client.post("/login",headers={"ticket":tickets["alice"]}).json()["csrf"]
    result=client.post("/upload",headers={"X-CSRF":csrf},files={"asset":("ok.txt",b"ok","text/plain")})
    assert result.status_code==413 and not any(tmp_path.iterdir())
    with pytest.raises(AssertionError,match="Expected accepted"):
        check_upload(UploadObservation("size_rejected",False),"accepted")
