"""Sanctum tokens, JWTs and the Passport OAuth2 server."""

import base64
import hashlib
import time
from datetime import datetime, timedelta

import pytest

from snakeorm import Schema

from piravel_auth import (
    OAuthError,
    Passport,
    PersonalAccessToken,
    Sanctum,
    TokenException,
    jwt,
)
from piravel_auth.passport import ClientRepository, OAuthAccessToken, pkceChallenge
from tests.conftest import FakeCookies, FakeRequest, FakeSession, PassportUser, User


@pytest.fixture
def sanctumTables():
    with Schema.create("personal_access_tokens") as table:
        Sanctum.blueprint(table)


@pytest.fixture
def passportTables():
    for name, blueprint in Passport.blueprints().items():
        with Schema.create(name) as table:
            blueprint(table)
    Passport.reset()
    Passport.useKey("test-key-" * 4)
    Passport.tokensCan({"orders:read": "Read orders", "orders:write": "Write orders"})
    Passport.setDefaultScope([])
    yield
    Passport.reset()
    Passport.usersResolver = None


def test_sanctum_create_find_and_guard(manager, alice, sanctumTables):
    manager.config["guards"]["api"] = {"driver": "sanctum", "provider": "users"}
    fresh = User.find(alice.id)
    issued = fresh.createToken("phone", ["orders:read"], datetime.now() + timedelta(days=1))
    plain = issued.plainTextToken
    assert plain.startswith(f"{issued.accessToken.id}|")
    assert PersonalAccessToken.findToken(plain).name == "phone"
    assert PersonalAccessToken.findToken(plain.replace("|", "|x")) is None

    request = FakeRequest(headers={"Authorization": f"Bearer {plain}"})
    auth = manager.forRequest(request)
    user = auth.guard("api").user()
    assert user.id == alice.id and user.tokenCan("orders:read") and not user.tokenCan("orders:write")
    assert PersonalAccessToken.find(issued.accessToken.id).last_used_at is not None

    assert manager.forRequest(FakeRequest(headers={"Authorization": "Bearer 1|nope"})).guard("api").guest()

    expired = fresh.createToken("old", ["*"], datetime.now() - timedelta(minutes=1)).plainTextToken
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {expired}"})).guard("api").guest()

    assert fresh.tokens().count() == 2
    fresh.revokeTokens("old")
    assert fresh.tokens().count() == 1


def test_sanctum_falls_back_to_the_web_session(manager, alice, sanctumTables):
    manager.config["guards"]["api"] = {"driver": "sanctum", "provider": "users"}
    session = FakeSession()
    first = manager.forRequest(FakeRequest(), session, FakeCookies())
    first.login(alice)
    second = manager.forRequest(FakeRequest(), session, FakeCookies())
    assert second.guard("api").user().id == alice.id


def test_sanctum_acting_as(alice):
    Sanctum.actingAs(alice, ["orders:read"])
    assert alice.tokenCan("orders:read") and alice.tokenCant("orders:write")


def test_jwt_hs256_round_trip_and_checks():
    token = jwt.encode({"sub": 5, "aud": "app", "iss": "me", "exp": time.time() + 60}, "secret")
    assert jwt.decode(token, "secret", audience="app", issuer="me")["sub"] == 5
    with pytest.raises(TokenException):
        jwt.decode(token, "other")
    with pytest.raises(TokenException):
        jwt.decode(token, "secret", audience="elsewhere")
    with pytest.raises(TokenException):
        jwt.decode(token, "secret", issuer="someone")
    with pytest.raises(TokenException):
        jwt.decode(jwt.encode({"exp": time.time() - 5}, "secret"), "secret")
    assert jwt.decode(jwt.encode({"exp": time.time() - 5}, "secret"), "secret", leeway=30)
    noneAlgorithm = jwt.b64encode(b'{"alg":"none","typ":"JWT"}') + token[token.index("."):]
    with pytest.raises(TokenException):
        jwt.decode(noneAlgorithm, "secret")
    with pytest.raises(TokenException):
        jwt.decode("not.a.jwt", "secret")


@pytest.fixture
def rsaKeys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    privatePem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()).decode()
    public = private.public_key()
    publicPem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    numbers = public.public_numbers()
    jwk = {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
           "n": jwt.b64encode(numbers.n.to_bytes(256, "big")), "e": jwt.b64encode(numbers.e.to_bytes(3, "big"))}
    return privatePem, publicPem, jwk


def test_rs256_verifies_with_pem_and_jwks(rsaKeys, http):
    privatePem, publicPem, jwk = rsaKeys
    token = jwt.encode({"sub": "abc", "exp": time.time() + 60}, privatePem, "RS256", {"kid": "k1"})
    assert jwt.decode(token, publicPem, ["RS256"])["sub"] == "abc"
    assert jwt.decode(token, jwk, ["RS256"])["sub"] == "abc"

    http.fake({"https://issuer/jwks": {"keys": [jwk]}})
    keys = jwt.Jwks("https://issuer/jwks")
    assert jwt.decode(token, jwks=keys)["sub"] == "abc"
    with pytest.raises(TokenException):
        jwt.decode(token + "x", jwks=keys)
    with pytest.raises(TokenException):
        jwt.decode(jwt.encode({"sub": 1}, "hmac-secret"), jwks=keys)   # HS256 is not accepted for a JWKS


def test_jwt_guard_attempt_user_refresh_logout(manager, alice):
    manager.config["guards"]["api"] = {"driver": "jwt", "provider": "users", "secret": "jwt-secret", "ttl": 1}
    auth = manager.forRequest(FakeRequest())
    assert auth.guard("api").attempt({"email": "alice@example.com", "password": "bad"}) is False
    token = auth.guard("api").attempt({"email": "alice@example.com", "password": "secret"})
    assert token and auth.guard("api").user().id == alice.id

    bearer = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {token}"}))
    assert bearer.guard("api").user().id == alice.id
    assert bearer.guard("api").payload()["sub"] == alice.id

    renewed = bearer.guard("api").refresh()
    assert renewed != token
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {token}"})).guard("api").guest()   # old one blacklisted
    again = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {renewed}"}))
    assert again.guard("api").check()
    again.guard("api").logout()
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {renewed}"})).guard("api").guest()

    custom = auth.guard("api").claims({"role": "admin"}).fromUser(alice)
    assert jwt.unverified(custom)["role"] == "admin"


def _tokenRequest(body, client=None, secret=None):
    headers = {}
    if client:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{client}:{secret or ''}".encode()).decode()
    return FakeRequest(headers=headers, body=body)


def test_passport_authorization_code_with_pkce_and_refresh(manager, alice, passportTables):
    manager.config["guards"]["api"] = {"driver": "passport", "provider": "users"}
    clients = ClientRepository()
    client, secret = clients.create(alice.id, "Web app", "https://app.test/callback")
    server = Passport.server()

    verifier = "a" * 50
    authorization = server.validateAuthorizationRequest(FakeRequest(query={
        "client_id": client.id, "redirect_uri": "https://app.test/callback", "response_type": "code",
        "scope": "orders:read", "state": "xyz", "code_challenge": pkceChallenge(verifier), "code_challenge_method": "S256"}))
    assert authorization.scopes == ["orders:read"] and authorization.toDict()["client"]["name"] == "Web app"
    location = server.approveAuthorization(authorization, alice)
    assert location.startswith("https://app.test/callback?code=") and "state=xyz" in location
    code = location.split("code=")[1].split("&")[0]

    with pytest.raises(OAuthError) as refused:
        server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "authorization_code", "code": code,
                                                          "redirect_uri": "https://app.test/callback", "code_verifier": "wrong"}, client.id, secret))
    assert refused.value.error == "invalid_grant"

    tokens = server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "authorization_code", "code": code,
                                                               "redirect_uri": "https://app.test/callback", "code_verifier": verifier}, client.id, secret))
    assert tokens["token_type"] == "Bearer" and "refresh_token" in tokens

    api = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {tokens['access_token']}"}))
    user = api.guard("api").user()
    assert user.id == alice.id and api.guard("api").tokenCan("orders:read") and not api.guard("api").tokenCan("orders:write")
    assert api.guard("api").client().id == client.id

    # the code is single use
    with pytest.raises(OAuthError):
        server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "authorization_code", "code": code,
                                                          "redirect_uri": "https://app.test/callback", "code_verifier": verifier}, client.id, secret))

    refreshed = server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}, client.id, secret))
    assert refreshed["access_token"] != tokens["access_token"]
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {tokens['access_token']}"})).guard("api").guest()
    with pytest.raises(OAuthError):
        server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                                          "scope": "orders:write"}, client.id, secret))


def test_passport_client_credentials_password_and_personal_tokens(manager, alice, passportTables):
    manager.config["guards"]["api"] = {"driver": "passport", "provider": "users"}
    manager.forRequest(FakeRequest()).guard("api")     # wires the user provider into Passport
    clients = ClientRepository()
    machine, machineSecret = clients.create(None, "Cron", "http://localhost", grantTypes=["client_credentials"])
    server = Passport.server()

    tokens = server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "client_credentials", "scope": "orders:read"}, machine.id, machineSecret))
    assert "refresh_token" not in tokens
    api = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {tokens['access_token']}"}))
    assert api.guard("api").user() is None and api.guard("api").client().id == machine.id and api.guard("api").tokenCan("orders:read")

    with pytest.raises(OAuthError) as refused:
        server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "password", "username": "alice@example.com", "password": "secret"}, machine.id, machineSecret))
    assert refused.value.error == "unauthorized_client"

    passwordClient, passwordSecret = clients.createPasswordGrantClient(None, "Mobile", "http://localhost")
    tokens = server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "password", "username": "alice@example.com", "password": "secret"}, passwordClient.id, passwordSecret))
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {tokens['access_token']}"})).guard("api").user().id == alice.id
    with pytest.raises(OAuthError):
        server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "password", "username": "alice@example.com", "password": "wrong"}, passwordClient.id, passwordSecret))
    with pytest.raises(OAuthError) as badScope:
        server.respondToAccessTokenRequest(_tokenRequest({"grant_type": "password", "username": "alice@example.com", "password": "secret", "scope": "nope"}, passwordClient.id, passwordSecret))
    assert badScope.value.error == "invalid_scope"

    person = PassportUser.find(alice.id)
    personal = person.createToken("CLI", ["orders:write"])
    assert OAuthAccessToken.find(personal.token.id).name == "CLI"
    api = manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {personal.accessToken}"}))
    assert api.guard("api").user().id == alice.id and api.guard("api").tokenCan("orders:write")
    server.revokeToken(personal.token.id)
    assert manager.forRequest(FakeRequest(headers={"Authorization": f"Bearer {personal.accessToken}"})).guard("api").guest()


def test_passport_rejects_public_client_without_pkce_and_bad_redirect(passportTables):
    public, secret = ClientRepository().create(None, "SPA", "https://spa.test/cb", confidential=False)
    assert secret is None
    server = Passport.server()
    with pytest.raises(OAuthError) as refused:
        server.validateAuthorizationRequest(FakeRequest(query={"client_id": public.id, "response_type": "code"}))
    assert "code_challenge" in refused.value.description
    with pytest.raises(OAuthError) as wrongUri:
        server.validateAuthorizationRequest(FakeRequest(query={"client_id": public.id, "response_type": "code",
                                                               "redirect_uri": "https://evil.test/"}))
    assert wrongUri.value.error == "invalid_client"
    assert OAuthError("invalid_request", "why").toDict() == {"error": "invalid_request", "error_description": "why"}
    assert pkceChallenge("abc") == jwt.b64encode(hashlib.sha256(b"abc").digest())
