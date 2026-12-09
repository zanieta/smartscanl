import pytest

from scanner.web_checks import parse_web_result, run_passive_checks


def assess(*fields, scheme="https"):
    parsed = parse_web_result({"scheme": scheme, "set_cookie": fields})
    findings = [f for f in run_passive_checks(parsed) if f["category"] == "Cookie"]
    return parsed["cookies"], findings


@pytest.mark.parametrize("policy", ["Lax", "STRICT", "None"])
def test_recognized_policies_and_presence_only_flags(policy):
    cookies, findings = assess(f"sid=private-value; Secure=false; HTTPOnly=yes; SameSite = {policy}")
    assert cookies == [{"name":"sid", "secure":True, "httponly":True, "samesite":policy.lower()}]
    assert not findings


@pytest.mark.parametrize("scheme", ["https","http"])
def test_cross_site_without_secure_is_one_configuration_finding(scheme):
    _, findings = assess("sid=private-value; HttpOnly; SameSite=None", scheme=scheme)
    assert len(findings) == 1 and "SameSite=None without Secure" in findings[0]["title"]
    assert "private-value" not in str(findings)


def test_last_samesite_wins_and_invalid_value_is_not_retained():
    cookies, findings = assess("private-nameless-value", "invalid name=x",
        "sid=private-value; HttpOnly; Secure; SameSite=Lax; SameSite=private-policy")
    assert len(cookies) == 1 and cookies[0]["samesite"] == "invalid"
    assert len(findings) == 1 and "invalid SameSite" in findings[0]["title"]
    assert "private-" not in str((cookies, findings))
    assert not assess("sid=x; HttpOnly; Secure; SameSite=bad; SameSite=Lax")[1]


def test_empty_policy_distinguished_from_absent():
    _, invalid = assess("sid=x; Secure; HttpOnly; SameSite=")
    _, missing = assess("sid=x; Secure; HttpOnly")
    assert "invalid" in invalid[0]["title"] and "missing" in missing[0]["title"]
