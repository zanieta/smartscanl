import pytest
from scanner.bootstrap_fingerprints import RELEASES, identify_bytes, license_version
from scanner.homepage_evidence import inventory
from scanner.web_dependencies import LockedDependency, compare


def asset(url, token):
    body=f'<script src="{url}" integrity="{token}"></script>'.encode()
    return inventory(body,False)["assets"][0]


@pytest.mark.parametrize("version",RELEASES)
def test_unversioned_filename_with_publisher_declaration(version):
    row=asset("/assets/bootstrap.min.js","sha384-"+RELEASES[version][1])
    assert row["version"]==version and "bytes not checked" in row["source"]


def test_conflict_does_not_lookup_advisories():
    row=asset("/bootstrap@4.6.2/dist/js/bootstrap.min.js","sha384-"+RELEASES["4.0.0"][1])
    assert row["version"] is None
    result=compare(None,[row],[LockedDependency(name="bootstrap",version="4.6.2")])[0]
    assert "Conflicting" in result["status"] and not result.get("lookup")


def test_ambiguous_wrong_file_or_unknown_bytes_do_not_identify_release():
    token="sha384-"+RELEASES["4.0.0"][1]
    for value in (token+" "+token,token+"?", "sha384-"+RELEASES["4.0.0"][0],""):
        assert asset("/bootstrap.min.js",value)["version"] is None
    assert identify_bytes(b"/* Bootstrap v4.0.0-beta */") is None


def test_license_is_a_declaration_not_content_identity():
    sample=b"/*!\n * Bootstrap v4.0.0-beta.2 (example) */"
    assert identify_bytes(sample) is None and license_version(sample)=="4.0.0-beta.2"
    assert license_version(b"some code;"+sample) is None
    assert license_version(b"/*! Bootstrap v4.0.0-beta.2whatever */") is None
