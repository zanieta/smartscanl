"""Owner-side acceptance example: real application routes, isolated database."""
import secrets

import pytest
from fastapi.testclient import TestClient
from test_console_controls import token
from test_customer_isolation import tenant_env


@pytest.fixture
def access_clients(tenant_env):
    _, _, local, main = tenant_env
    import auth
    from db.models import User
    password = secrets.token_urlsafe(24)
    with local() as db:
        for uid in (2, 3):
            user = db.get(User, uid)
            user.password_hash = auth.hash_password(password)
            user.is_2fa_exempt = True  # No MFA claims in this profile.
        db.commit()
    def browser(uid=None):
        page = TestClient(main.app, base_url="https://fixture.example", follow_redirects=False)
        if uid:
            res = page.post("/login", data={"username":f"u{uid}", "password":password,
                                            "csrf_token":token(page.get("/login"))})
            assert res.status_code == 303
            assert page.get(f"/web-report/web-{uid-1}").json()["scan_id"] == f"web-{uid-1}"
        return page
    return browser


def test_anonymous_denied(access_clients):
    access_clients(2)
    assert access_clients().get("/web-report/web-1").status_code == 401


def test_other_user_denied(access_clients):
    owner, other = access_clients(2), access_clients(3)
    assert other.get("/web-report/web-1").status_code == 404
    assert owner.get("/web-report/web-2").status_code == 404


def test_signed_out_denied(access_clients):
    owner = access_clients(2)
    res = owner.post("/logout", data={"csrf_token":token(owner.get("/risks"))})
    assert res.status_code == 303 and res.headers["location"] == "/login"
    assert owner.get("/web-report/web-1").status_code == 401
