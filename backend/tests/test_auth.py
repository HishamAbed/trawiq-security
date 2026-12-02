"""Authentication and access-boundary regression tests."""

from fastapi.testclient import TestClient

from app.core.auth import create_session_token, verify_session_token


def test_public_login_page_and_protected_dashboard(anonymous_client: TestClient):
    login_page = anonymous_client.get("/")
    assert login_page.status_code == 200
    assert "SECURE SIGN IN" in login_page.text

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
        json={"username": test_settings.admin_username, "password": "wrong-password"},
    )
    assert bad.status_code == 401

    good = anonymous_client.post(
        "/auth/login",
        json={
            "username": test_settings.admin_username,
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


def test_public_customer_registration_and_operator_user_directory(
    anonymous_client: TestClient, test_settings
):
    registration = anonymous_client.post(
        "/auth/register",
        json={
            "full_name": "TRAWIQ Test Customer",
            "username": "trawiq-test",
            "email": "new-customer@example.com",
            "password": "StrongPass123!",
            "confirm_password": "StrongPass123!",
        },
    )
    assert registration.status_code == 201
    assert "httponly" in registration.headers["set-cookie"].lower()
    assert anonymous_client.get("/auth/me").json()["role"] == "customer"
    anonymous_client.post("/auth/logout")
    customer_login = anonymous_client.post("/auth/login", json={"username": "TRAWIQ-TEST", "password": "StrongPass123!"})
    assert customer_login.status_code == 200
    assert customer_login.json()["username"] == "trawiq-test"
    anonymous_client.post("/auth/logout")
    email_login = anonymous_client.post("/auth/login", json={"username": "new-customer@example.com", "password": "StrongPass123!"})
    assert email_login.status_code == 422
    assert anonymous_client.get("/auth/users").status_code == 403

    anonymous_client.post(
        "/auth/logout",
    )
    admin_login = anonymous_client.post(
        "/auth/login",
        json={
            "username": test_settings.admin_username,
            "password": test_settings.admin_password,
        },
    )
    assert admin_login.status_code == 200
    directory = anonymous_client.get("/auth/users")
    assert directory.status_code == 200
    payload = directory.json()
    assert payload["total_users"] >= 1
    assert any(user["email"] == "new-customer@example.com" for user in payload["users"])


def test_public_registration_rejects_password_mismatch(anonymous_client: TestClient):
    response = anonymous_client.post(
        "/auth/register",
        json={
            "full_name": "Mismatch Customer",
            "username": "mismatch-customer",
            "email": "mismatch@example.com",
            "password": "StrongPass123!",
            "confirm_password": "DifferentPass123!",
        },
    )
    assert response.status_code == 422

