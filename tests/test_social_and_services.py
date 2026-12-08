"""Socialite providers and the hosted identity services, with every HTTP call faked."""

import json
import time
from urllib.parse import parse_qs, urlparse

import pytest

from piravel_auth import (
    Auth0,
    Clerk,
    Firebase,
    InvalidStateException,
    Socialite,
    SocialiteException,
    Supabase,
    WorkOS,
    jwt,
)
from piravel_auth.http import HttpResponse
from piravel_auth.services.oidc import OidcClient
from piravel_auth.socialite import socialite
from tests.conftest import FakeRequest, FakeSession, User


@pytest.fixture
def rsa():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa as rsaModule

    private = rsaModule.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    numbers = private.public_key().public_numbers()
    jwk = {"kty": "RSA", "kid": "kid-1", "alg": "RS256", "use": "sig",
           "n": jwt.b64encode(numbers.n.to_bytes(256, "big")), "e": jwt.b64encode(numbers.e.to_bytes(3, "big"))}
    return pem, jwk


def _issue(pem, claims):
    return jwt.encode({"iat": int(time.time()), "exp": int(time.time()) + 300, **claims}, pem, "RS256", {"kid": "kid-1"})


@pytest.fixture
def github(http):
    socialite.configure({"github": {"client_id": "gh-id", "client_secret": "gh-secret", "redirect": "https://app.test/auth/github/callback"}})
    session = FakeSession()
    socialite.requestResolver = lambda: (FakeRequest(), session)
    yield session
    socialite.requestResolver = lambda: (None, None)


def test_socialite_redirect_and_callback(http, github):
    session = github
    url = Socialite.driver("github").redirect()
    parsed = urlparse(url)
    query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
    assert parsed.netloc == "github.com" and query["client_id"] == "gh-id" and query["scope"] == "user:email"
    state = query["state"]
    assert session["socialite_githubprovider_state"] == state

    def tokenEndpoint(method, url, headers, body):
        fields = {key: values[0] for key, values in parse_qs(body.decode()).items()}
        assert fields["code"] == "abc" and fields["client_secret"] == "gh-secret"
        return HttpResponse(200, json.dumps({"access_token": "gho_token", "scope": "user:email", "token_type": "bearer"}))

    http.fake({
        "https://github.com/login/oauth/access_token": tokenEndpoint,
        "https://api.github.com/user/emails": [{"email": "octo@example.com", "primary": True, "verified": True}],
        "https://api.github.com/user": {"id": 42, "login": "octo", "name": "Octo Cat", "avatar_url": "https://a/x.png", "email": None},
    })
    socialite.requestResolver = lambda: (FakeRequest(query={"code": "abc", "state": state}), session)
    user = Socialite.driver("github").user()
    assert user.id == 42 and user.nickname == "octo" and user.email == "octo@example.com" and user.token == "gho_token"
    assert user.approvedScopes == ["user:email"]
    assert "socialite_githubprovider_state" not in session


def test_socialite_rejects_bad_state_and_provider_errors(http, github):
    session = github
    Socialite.driver("github").redirect()
    socialite.requestResolver = lambda: (FakeRequest(query={"code": "abc", "state": "forged"}), session)
    with pytest.raises(InvalidStateException):
        Socialite.driver("github").user()

    socialite.requestResolver = lambda: (FakeRequest(query={"error": "access_denied", "error_description": "Nope"}), session)
    with pytest.raises(SocialiteException, match="Nope"):
        Socialite.driver("github").stateless().user()

    with pytest.raises(ValueError, match="client_id"):
        Socialite.driver("google")


def test_socialite_pkce_and_openid(http, github, rsa):
    pem, jwk = rsa
    session = github
    socialite.configure({"x": {"client_id": "x-id", "client_secret": "x-secret", "redirect": "https://app.test/cb"},
                         "acme": {"driver": "oidc", "issuer": "https://id.acme.test", "client_id": "acme-id",
                                  "client_secret": "s", "redirect": "https://app.test/cb"}})
    url = Socialite.driver("x").redirect()
    query = {key: values[0] for key, values in parse_qs(urlparse(url).query).items()}
    assert query["code_challenge_method"] == "S256" and session["socialite_xprovider_code_verifier"]

    http.fake({
        "https://id.acme.test/.well-known/openid-configuration": {
            "issuer": "https://id.acme.test", "authorization_endpoint": "https://id.acme.test/auth",
            "token_endpoint": "https://id.acme.test/token", "userinfo_endpoint": "https://id.acme.test/me",
            "jwks_uri": "https://id.acme.test/jwks"},
        "https://id.acme.test/jwks": {"keys": [jwk]},
        "https://id.acme.test/token": lambda method, url, headers, body: HttpResponse(200, json.dumps({
            "access_token": "at", "id_token": _issue(pem, {"iss": "https://id.acme.test", "aud": "acme-id", "sub": "u-1",
                                                           "email": "u@acme.test", "nonce": session["socialite_openidprovider_nonce"]})})),
        "https://id.acme.test/me": {"sub": "u-1", "name": "Uma", "email": "u@acme.test"},
    })
    url = Socialite.driver("acme").redirect()
    state = {key: values[0] for key, values in parse_qs(urlparse(url).query).items()}["state"]
    socialite.requestResolver = lambda: (FakeRequest(query={"code": "c", "state": state}), session)
    user = Socialite.driver("acme").user()
    assert user.id == "u-1" and user.name == "Uma" and user.claims["email"] == "u@acme.test" and user.idToken


def test_workos_authkit_flow_and_guard(http, manager, rsa):
    pem, jwk = rsa
    http.fake({
        "https://api.workos.com/user_management/authenticate": lambda method, url, headers, body: HttpResponse(200, json.dumps({
            "user": {"id": "user_01", "email": "w@example.com"}, "access_token": _issue(pem, {
                "iss": "https://api.workos.com/user_management/client_01", "sub": "user_01", "sid": "session_01"}),
            "refresh_token": "rt"})),
        "https://api.workos.com/sso/jwks/client_01": {"keys": [jwk]},
        "https://api.workos.com/user_management/users/user_01": {"id": "user_01", "email": "w@example.com", "first_name": "Wo"},
    })
    workos = WorkOS("sk_test", "client_01")
    url = workos.userManagement.authorizationUrl("https://app.test/cb", state="s1")
    assert url.startswith("https://api.workos.com/user_management/authorize?") and "provider=authkit" in url
    result = workos.userManagement.authenticateWithCode("code")
    assert result["user"]["email"] == "w@example.com"
    assert workos.verifyAccessToken(result["access_token"])["sub"] == "user_01"
    assert workos.userManagement.getUser("user_01")["first_name"] == "Wo"
    assert "connection=conn_1" in workos.sso.authorizationUrl("https://app.test/cb", connection="conn_1")
    with pytest.raises(ValueError):
        workos.sso.authorizationUrl("https://app.test/cb")

    User.create({"name": "Wo", "email": "w@example.com", "external_id": "user_01"})
    manager.config["guards"]["api"] = {"driver": "workos", "client_id": "client_01", "api_key": "sk_test", "provider": "users", "column": "external_id"}
    auth = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {result['access_token']}"}))
    user = auth.guard("api").user()
    assert user.email == "w@example.com" and user.tokenClaims["sid"] == "session_01"
    assert manager.forRequest(FakeRequest(headers={"Authorization": "Bearer junk"})).guard("api").guest()

    # no provider: a GenericUser from the claims
    manager.config["guards"]["loose"] = {"driver": "workos", "client_id": "client_01", "api_key": "sk_test"}
    loose = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {result['access_token']}"}))
    assert loose.guard("loose").user().id == "user_01"


def test_auth0_oidc_client_and_guard(http, manager, rsa):
    pem, jwk = rsa
    http.fake({
        "https://acme.auth0.test/.well-known/openid-configuration": {
            "issuer": "https://acme.auth0.test/", "authorization_endpoint": "https://acme.auth0.test/authorize",
            "token_endpoint": "https://acme.auth0.test/oauth/token", "userinfo_endpoint": "https://acme.auth0.test/userinfo",
            "jwks_uri": "https://acme.auth0.test/.well-known/jwks.json", "end_session_endpoint": "https://acme.auth0.test/v2/logout"},
        "https://acme.auth0.test/.well-known/jwks.json": {"keys": [jwk]},
        "https://acme.auth0.test/oauth/token": {"access_token": "at", "id_token": _issue(pem, {"iss": "https://acme.auth0.test/", "aud": "cid", "sub": "auth0|1", "nonce": "n1"})},
        "https://acme.auth0.test/userinfo": {"sub": "auth0|1", "email": "a0@example.com"},
    })
    auth0 = Auth0("acme.auth0.test", "cid", "csecret", audience="https://api.acme.test")
    url = auth0.client.authorizationUrl("https://app.test/cb", "st", nonce="n1", audience="https://api.acme.test")
    assert url.startswith("https://acme.auth0.test/authorize?") and "audience=" in url
    tokens = auth0.client.exchangeCode("code", "https://app.test/cb")
    claims = auth0.client.verifyIdToken(tokens["id_token"], nonce="n1")
    assert claims["sub"] == "auth0|1" and auth0.client.userinfo("at")["email"] == "a0@example.com"
    assert auth0.logoutUrl("https://app.test").startswith("https://acme.auth0.test/v2/logout?client_id=cid")

    manager.config["guards"]["api"] = {"driver": "auth0", "domain": "acme.auth0.test", "client_id": "cid", "audience": "https://api.acme.test"}
    accessToken = _issue(pem, {"iss": "https://acme.auth0.test/", "aud": ["https://api.acme.test"], "sub": "auth0|1", "scope": "read"})
    auth = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {accessToken}"}))
    assert auth.guard("api").user().id == "auth0|1"
    wrongAudience = _issue(pem, {"iss": "https://acme.auth0.test/", "aud": "other", "sub": "auth0|1"})
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {wrongAudience}"})).guard("api").guest()


def test_clerk_cookie_firebase_and_supabase_guards(http, manager, rsa):
    pem, jwk = rsa
    http.fake({
        "https://api.clerk.com/v1/jwks": lambda method, url, headers, body: HttpResponse(
            200 if headers.get("Authorization") == "Bearer sk_clerk" else 401, json.dumps({"keys": [jwk]})),
        "https://api.clerk.com/v1/users/user_1": {"id": "user_1", "email_addresses": [{"email_address": "c@example.com"}]},
        "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com": {"keys": [jwk]},
        "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword": {"idToken": "id", "localId": "uid-1"},
        "https://xyz.supabase.test/auth/v1/token?grant_type=password": {"access_token": "sb", "user": {"id": "sb-1"}},
    })
    manager.config["guards"]["clerk"] = {"driver": "clerk", "secret_key": "sk_clerk", "authorized_parties": ["https://app.test"]}
    sessionToken = _issue(pem, {"sub": "user_1", "azp": "https://app.test", "sid": "sess_1"})
    auth = manager.forRequest(FakeRequest(cookies={"__session": sessionToken}))
    assert auth.guard("clerk").user().id == "user_1"
    foreign = _issue(pem, {"sub": "user_1", "azp": "https://evil.test"})
    assert manager.forRequest(FakeRequest(cookies={"__session": foreign})).guard("clerk").guest()
    assert Clerk("sk_clerk").getUser("user_1")["id"] == "user_1"

    manager.config["guards"]["firebase"] = {"driver": "firebase", "project_id": "acme-prod"}
    idToken = _issue(pem, {"iss": "https://securetoken.google.com/acme-prod", "aud": "acme-prod", "sub": "uid-1", "email": "f@example.com"})
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {idToken}"})).guard("firebase").user().email == "f@example.com"
    assert Firebase("acme-prod", "web-key").signInWithPassword("f@example.com", "pw")["localId"] == "uid-1"
    assert Firebase("acme-prod").verifyIdToken(idToken)["sub"] == "uid-1"

    manager.config["guards"]["supabase"] = {"driver": "supabase", "url": "https://xyz.supabase.test", "anon_key": "anon", "jwt_secret": "sb-secret"}
    sbToken = jwt.encode({"iss": "https://xyz.supabase.test/auth/v1", "aud": "authenticated", "sub": "sb-1", "role": "authenticated",
                          "exp": int(time.time()) + 60}, "sb-secret")
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {sbToken}"})).guard("supabase").user().role == "authenticated"
    assert Supabase("https://xyz.supabase.test", "anon").signInWithPassword("s@example.com", "pw")["user"]["id"] == "sb-1"


def test_generic_jwks_guard_with_inline_keys(http, manager, rsa):
    pem, jwk = rsa
    manager.config["guards"]["api"] = {"driver": "jwks", "jwks": [jwk], "issuer": "https://issuer.test", "audience": "api", "provider": "users", "column": "external_id"}
    User.create({"name": "Ext", "email": "e@example.com", "external_id": "ext-9"})
    token = _issue(pem, {"iss": "https://issuer.test", "aud": "api", "sub": "ext-9"})
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {token}"})).guard("api").user().email == "e@example.com"
    unknown = _issue(pem, {"iss": "https://issuer.test", "aud": "api", "sub": "nobody"})
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {unknown}"})).guard("api").guest()


def test_oidc_client_errors_are_plain(http):
    http.fake({"https://idp.test/.well-known/openid-configuration": HttpResponse(500, "down")})
    with pytest.raises(Exception, match="OpenID configuration"):
        OidcClient("https://idp.test", "c").discovery()
