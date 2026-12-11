"""Authentication and access-boundary regression tests."""

from fastapi.testclient import TestClient

from app.core.auth import create_session_token, verify_session_token


def test_public_login_page_and_protected_dashboard(anonymous_client: TestClient):
    login_page = anonymous_client.get("/")
    assert login_page.status_code == 200
    assert "Welcome back" in login_page.text
    assert "USER LOGIN" in login_page.text
    assert "ADMIN LOGIN" in login_page.text
    assert "Sign In" in login_page.text

    dashboard = anonymous_client.get("/dashboard", follow_redirects=False)
    assert dashboard.status_code == 303
    assert dashboard.headers["location"] == "/"

    api = anonymous_client.get("/api/v1/dashboard/stats")
    assert api.status_code == 401
    assert anonymous_client.get("/docs").status_code == 401
    assert anonymous_client.get("/openapi.json").status_code == 401


def test_login_rejects_bad_credentials_and_sets_http_only_cookie(
    anonymous_client: TestClient, test_settings
):
    bad = anonymous_client.post(
        "/auth/login",
        json={
            "username": test_settings.admin_username,
            "account_type": "admin",
            "password": "wrong-password",
        },
    )
    assert bad.status_code == 401

    good = anonymous_client.post(
        "/auth/login",
        json={
            "username": test_settings.admin_username,
            "account_type": "admin",
            "password": test_settings.admin_password,
        },
    )
    assert good.status_code == 200
    cookie = good.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert anonymous_client.get("/auth/me").status_code == 200
    assert anonymous_client.get("/dashboard").status_code == 200


def test_sensor_ingestion_requires_dedicated_api_key(anonymous_client: TestClient):
    payload = {}
    missing = anonymous_client.post("/api/v1/flows", json=payload)
    assert missing.status_code == 401

    wrong = anonymous_client.post(
        "/api/v1/flows", json=payload, headers={"X-TRAWIQ-INGEST-KEY": "wrong"}
    )
    assert wrong.status_code == 401

    accepted_auth = anonymous_client.post(
        "/api/v1/flows",
        json=payload,
        headers={"X-TRAWIQ-INGEST-KEY": "test-ingest-key-0123456789-abcdefghijklmnopqrstuvwxyz"},
    )
    assert accepted_auth.status_code == 422  # key accepted; payload validation ran


def test_logout_revokes_browser_access(anonymous_client: TestClient, test_settings):
    anonymous_client.post(
        "/auth/login",
        json={
            "username": test_settings.admin_username,
            "account_type": "admin",
            "password": test_settings.admin_password,
        },
    )
    assert anonymous_client.get("/api/v1/dashboard/stats").status_code == 200
    logout = anonymous_client.post("/auth/logout")
    assert logout.status_code == 200
    assert anonymous_client.get("/api/v1/dashboard/stats").status_code == 401


def test_session_signature_and_expiration(test_settings):
    token = create_session_token(test_settings.admin_username, test_settings, now=1000)
    assert verify_session_token(token, test_settings, now=1001)
    assert not verify_session_token(token, test_settings, now=1000 + test_settings.session_duration_seconds)
    assert not verify_session_token(token + "tampered", test_settings, now=1001)


def test_public_customer_registration_requires_email_verification_and_operator_can_delete(
    anonymous_client: TestClient, test_settings, monkeypatch
):
    import re

    sent = {}

    class FakeResendResponse:
        def raise_for_status(self):
            return None

    def fake_resend(url, headers, json, timeout):
        sent.update(json)
        return FakeResendResponse()

    monkeypatch.setattr("app.api.routes.auth.httpx.post", fake_resend)
    registration = anonymous_client.post(
        "/auth/register",
        json={
            "full_name": "TRAWIQ Test Customer",
            "username": "trawiq_test_customer",
            "email": "new-customer@example.com",
            "password": "StrongPass123!",
            "confirm_password": "StrongPass123!",
        },
    )
    assert registration.status_code == 201
    assert registration.json()["verification_required"] is True
    assert "set-cookie" not in registration.headers
    assert anonymous_client.get("/auth/me").status_code == 401

    blocked_login = anonymous_client.post(
        "/auth/login",
        json={"username": "trawiq_test_customer", "account_type": "user", "password": "StrongPass123!"},
    )
    assert blocked_login.status_code == 403
    token_match = re.search(r"verify_token=([A-Za-z0-9_-]+)", sent["html"])
    assert token_match
    verified = anonymous_client.post("/auth/verify-email", json={"token": token_match.group(1)})
    assert verified.status_code == 200
    assert verified.json()["verified"] is True

    good_login = anonymous_client.post(
        "/auth/login",
        json={"username": "trawiq_test_customer", "account_type": "user", "password": "StrongPass123!"},
    )
    assert good_login.status_code == 200
    assert anonymous_client.get("/auth/me").json()["role"] == "customer"
    assert anonymous_client.get("/auth/users").status_code == 403
    assert anonymous_client.post("/auth/activity").json()["recorded"] is True

    anonymous_client.post("/auth/logout")
    admin_login = anonymous_client.post(
        "/auth/login",
        json={
            "username": test_settings.admin_username,
            "account_type": "admin",
            "password": test_settings.admin_password,
        },
    )
    assert admin_login.status_code == 200
    directory = anonymous_client.get("/auth/users")
    assert directory.status_code == 200
    payload = directory.json()
    assert payload["total_users"] == 1
    assert payload["users"][0]["is_verified"] is True
    user_id = payload["users"][0]["id"]

    details = anonymous_client.get(f"/auth/users/{user_id}")
    assert details.status_code == 200
    detail_payload = details.json()
    assert detail_payload["full_name"] == "TRAWIQ Test Customer"
    assert detail_payload["total_logins"] == 1
    assert detail_payload["sessions"][0]["status"] == "Logged out"
    assert detail_payload["total_time_seconds"] >= 0

    blocked = anonymous_client.post(
        "/auth/blocked-emails",
        json={"email": "NEW-CUSTOMER@example.com", "reason": "Abuse test"},
    )
    assert blocked.status_code == 201
    assert blocked.json()["existing_account_deactivated"] is True
    disabled_login = anonymous_client.post(
        "/auth/login",
        json={"username": "trawiq_test_customer", "account_type": "user", "password": "StrongPass123!"},
    )
    assert disabled_login.status_code == 401
    blocked_registration = anonymous_client.post(
        "/auth/register",
        json={
            "full_name": "Blocked Customer",
            "username": "blocked_customer",
            "email": "new-customer@example.com",
            "password": "StrongPass123!",
            "confirm_password": "StrongPass123!",
        },
    )
    assert blocked_registration.status_code == 403

    unblock = anonymous_client.delete(f"/auth/blocked-emails/{blocked.json()['id']}")
    assert unblock.status_code == 200
    assert anonymous_client.get(f"/auth/users/{user_id}").json()["is_active"] is True

    deleted = anonymous_client.delete(f"/auth/users/{user_id}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert anonymous_client.get("/auth/users").json()["total_users"] == 0


def test_anonymous_user_cannot_delete_users(anonymous_client: TestClient):
    assert anonymous_client.delete("/auth/users/1").status_code == 401
    assert anonymous_client.get("/auth/users/1").status_code == 401
    assert anonymous_client.get("/auth/blocked-emails").status_code == 401
    assert anonymous_client.post("/auth/blocked-emails", json={"email": "blocked@example.com"}).status_code == 401


def test_public_registration_rejects_password_mismatch(anonymous_client: TestClient):
    response = anonymous_client.post(
        "/auth/register",
        json={
            "full_name": "Mismatch Customer",
            "username": "mismatch_customer",
            "email": "mismatch@example.com",
            "password": "StrongPass123!",
            "confirm_password": "DifferentPass123!",
        },
    )
    assert response.status_code == 422
