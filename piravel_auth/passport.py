"""Passport: a full OAuth 2.0 server for your own API.

Grants: authorization code (with PKCE for public clients), client credentials, password,
refresh token, and personal access tokens created from code. Access tokens are signed JWTs
whose ids are also stored, so they can be revoked. Scopes work like Laravel's.

    Passport.tokensCan({'orders:read': 'See orders', 'orders:write': 'Place orders'})
    server = Passport.server()                      # once config and key are set
    server.respondToAccessTokenRequest(request)      # the /oauth/token endpoint

The framework adds the routes; this module is the engine and the models.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Callable
from urllib.parse import urlencode

from snakeorm import Model

from piravel_auth import jwt
from piravel_auth.exceptions import OAuthError, TokenException
from piravel_auth.guards import Guard
from piravel_auth.hashing import Hash
from piravel_auth.providers import UserProvider

DATE = "%Y-%m-%d %H:%M:%S"


class OAuthClient(Model):
    table = "oauth_clients"
    incrementing = False
    keyType = "string"
    fillable = ["id", "user_id", "name", "secret", "provider", "redirect", "personal_access_client",
                "password_client", "revoked", "grant_types"]
    casts = {"personal_access_client": "bool", "password_client": "bool", "revoked": "bool", "grant_types": "json"}
    hidden = ["secret"]

    def confidential(this) -> bool:
        return bool(this.secret)

    def redirectUris(this) -> list[str]:
        return [uri.strip() for uri in str(this.redirect or "").split(",") if uri.strip()]

    def allows(this, grant: str) -> bool:
        grants = this.grant_types
        return not grants or grant in grants

    @classmethod
    def blueprint(cls, table: Any) -> None:
        table.string("id", 36).primary()
        table.unsignedBigInteger("user_id").nullable()
        table.string("name")
        table.string("secret", 255).nullable()
        table.string("provider").nullable()
        table.text("redirect")
        table.boolean("personal_access_client").default(False)
        table.boolean("password_client").default(False)
        table.text("grant_types").nullable()
        table.boolean("revoked").default(False)
        table.timestamps()


class OAuthAuthCode(Model):
    table = "oauth_auth_codes"
    incrementing = False
    keyType = "string"
    timestamps = False
    fillable = ["id", "user_id", "client_id", "scopes", "revoked", "expires_at", "redirect_uri",
                "code_challenge", "code_challenge_method"]
    casts = {"scopes": "json", "revoked": "bool"}

    @classmethod
    def blueprint(cls, table: Any) -> None:
        table.string("id", 100).primary()
        table.unsignedBigInteger("user_id")
        table.string("client_id", 36)
        table.text("scopes").nullable()
        table.boolean("revoked").default(False)
        table.string("redirect_uri", 2000).nullable()
        table.string("code_challenge", 128).nullable()
        table.string("code_challenge_method", 10).nullable()
        table.dateTime("expires_at").nullable()


class OAuthAccessToken(Model):
    table = "oauth_access_tokens"
    incrementing = False
    keyType = "string"
    fillable = ["id", "user_id", "client_id", "name", "scopes", "revoked", "expires_at"]
    casts = {"scopes": "json", "revoked": "bool"}

    def can(this, scope: str) -> bool:
        scopes = this.scopes or []
        return "*" in scopes or scope in scopes

    def cant(this, scope: str) -> bool:
        return not this.can(scope)

    def revoke(this) -> None:
        this.forceFill({"revoked": True}).save()

    def transient(this) -> bool:
        return False

    @classmethod
    def blueprint(cls, table: Any) -> None:
        table.string("id", 100).primary()
        table.unsignedBigInteger("user_id").nullable()
        table.string("client_id", 36)
        table.string("name").nullable()
        table.text("scopes").nullable()
        table.boolean("revoked").default(False)
        table.timestamps()
        table.dateTime("expires_at").nullable()
        table.index("user_id")


class OAuthRefreshToken(Model):
    table = "oauth_refresh_tokens"
    incrementing = False
    keyType = "string"
    timestamps = False
    fillable = ["id", "access_token_id", "revoked", "expires_at"]
    casts = {"revoked": "bool"}

    @classmethod
    def blueprint(cls, table: Any) -> None:
        table.string("id", 100).primary()
        table.string("access_token_id", 100)
        table.boolean("revoked").default(False)
        table.dateTime("expires_at").nullable()
        table.index("access_token_id")


class ClientRepository:
    def find(this, identifier: str) -> OAuthClient | None:
        return OAuthClient.find(identifier)

    def findActive(this, identifier: str) -> OAuthClient | None:
        client = this.find(identifier)
        return client if client is not None and not client.revoked else None

    def create(this, userId: Any, name: str, redirect: str | list[str], provider: str | None = None,
               personalAccess: bool = False, password: bool = False, confidential: bool = True,
               grantTypes: list[str] | None = None) -> tuple[OAuthClient, str | None]:
        """A new client and its plain secret (shown once; the row stores a hash)."""
        secret = secrets.token_urlsafe(32) if confidential else None
        client = OAuthClient.create({
            "id": str(uuid.uuid4()), "user_id": userId, "name": name,
            "secret": Hash.make(secret) if secret else None, "provider": provider,
            "redirect": ",".join(redirect) if isinstance(redirect, (list, tuple)) else redirect,
            "personal_access_client": personalAccess, "password_client": password, "revoked": False,
            "grant_types": grantTypes,
        })
        return client, secret

    def createPersonalAccessClient(this, userId: Any, name: str, redirect: str) -> tuple[OAuthClient, str | None]:
        return this.create(userId, name, redirect, personalAccess=True)

    def createPasswordGrantClient(this, userId: Any, name: str, redirect: str, provider: str | None = None) -> tuple[OAuthClient, str | None]:
        return this.create(userId, name, redirect, provider, password=True)

    def personalAccessClient(this) -> OAuthClient:
        client = OAuthClient.query().where("personal_access_client", True).where("revoked", False).first()
        if client is None:
            client, _secret = this.create(None, "Personal Access Client", "http://localhost", personalAccess=True, confidential=False)
        return client

    def validateSecret(this, client: OAuthClient, secret: str | None) -> bool:
        if not client.confidential():
            return True
        return bool(secret) and Hash.check(secret, client.secret)

    def revoke(this, identifier: str) -> None:
        client = this.find(identifier)
        if client is not None:
            client.forceFill({"revoked": True}).save()
            OAuthAccessToken.query().where("client_id", identifier).update({"revoked": True})


class AuthorizationRequest:
    """What the /oauth/authorize page shows the user before they approve."""

    def __init__(this, client: OAuthClient, redirectUri: str, scopes: list[str], state: str | None,
                 codeChallenge: str | None, codeChallengeMethod: str | None, responseType: str) -> None:
        this.client = client
        this.redirectUri = redirectUri
        this.scopes = scopes
        this.state = state
        this.codeChallenge = codeChallenge
        this.codeChallengeMethod = codeChallengeMethod
        this.responseType = responseType

    def toDict(this) -> dict[str, Any]:
        return {"client": {"id": this.client.id, "name": this.client.name}, "scopes": this.scopes,
                "redirect_uri": this.redirectUri, "state": this.state}


class AuthorizationServer:
    def __init__(this, key: str, users: UserProvider | None = None, tokensExpireIn: int = 60 * 24 * 365,
                 refreshTokensExpireIn: int = 60 * 24 * 365, authCodesExpireIn: int = 10, scopes: dict[str, str] | None = None,
                 clients: ClientRepository | None = None, issuer: str | None = None, defaultScopes: list[str] | None = None) -> None:
        if not key:
            raise ValueError("Passport needs a key to sign tokens with (APP_KEY or PASSPORT_KEY).")
        this.key = key
        this.users = users
        this.tokensExpireIn = tokensExpireIn
        this.refreshTokensExpireIn = refreshTokensExpireIn
        this.authCodesExpireIn = authCodesExpireIn
        this.scopes = dict(scopes or {})
        this.defaultScopes = list(defaultScopes or [])
        this.clients = clients or ClientRepository()
        this.issuer = issuer
        this.userProviderResolver: Callable[[str | None], UserProvider] | None = None

    # /oauth/authorize ---------------------------------------------------------------------------

    def validateAuthorizationRequest(this, request: Any) -> AuthorizationRequest:
        query = _params(request)
        clientId = query.get("client_id")
        client = this.clients.findActive(clientId) if clientId else None
        if client is None:
            raise OAuthError("invalid_client", "Client authentication failed.", 401)
        redirectUri = query.get("redirect_uri") or (client.redirectUris()[0] if client.redirectUris() else None)
        if not redirectUri or redirectUri not in client.redirectUris():
            raise OAuthError("invalid_client", "The redirect URI is not registered for this client.", 401)
        if query.get("response_type") != "code":
            raise OAuthError("unsupported_response_type", "Only response_type=code is supported.")
        if not client.allows("authorization_code"):
            raise OAuthError("unauthorized_client", "This client may not use the authorization code grant.")
        scopes = this.validateScopes(query.get("scope"))
        challenge = query.get("code_challenge")
        method = (query.get("code_challenge_method") or "plain") if challenge else None
        if not client.confidential() and not challenge:
            raise OAuthError("invalid_request", "Public clients must send a code_challenge (PKCE).")
        if method not in (None, "plain", "S256"):
            raise OAuthError("invalid_request", "code_challenge_method must be plain or S256.")
        return AuthorizationRequest(client, redirectUri, scopes, query.get("state"), challenge, method, "code")

    def approveAuthorization(this, authorization: AuthorizationRequest, user: Any) -> str:
        """The URL to send the browser to, carrying the code."""
        code = secrets.token_urlsafe(48)
        OAuthAuthCode.create({
            "id": code, "user_id": user.getAuthIdentifier(), "client_id": authorization.client.id,
            "scopes": authorization.scopes, "revoked": False, "redirect_uri": authorization.redirectUri,
            "code_challenge": authorization.codeChallenge, "code_challenge_method": authorization.codeChallengeMethod,
            "expires_at": (datetime.now() + timedelta(minutes=this.authCodesExpireIn)).strftime(DATE),
        })
        return _withQuery(authorization.redirectUri, {"code": code, **({"state": authorization.state} if authorization.state else {})})

    def denyAuthorization(this, authorization: AuthorizationRequest) -> str:
        return _withQuery(authorization.redirectUri, {"error": "access_denied", "error_description": "The user denied the request.",
                                                      **({"state": authorization.state} if authorization.state else {})})

    # /oauth/token --------------------------------------------------------------------------------

    def respondToAccessTokenRequest(this, request: Any) -> dict[str, Any]:
        body = _params(request, body=True)
        grant = body.get("grant_type")
        client = this.authenticateClient(request, body, grant)
        if grant == "authorization_code":
            return this._authorizationCodeGrant(client, body)
        if grant == "client_credentials":
            return this._clientCredentialsGrant(client, body)
        if grant == "password":
            return this._passwordGrant(client, body)
        if grant == "refresh_token":
            return this._refreshTokenGrant(client, body)
        raise OAuthError("unsupported_grant_type", f"Grant type {grant!r} is not supported.")

    def authenticateClient(this, request: Any, body: dict[str, Any], grant: str | None) -> OAuthClient:
        clientId, secret = body.get("client_id"), body.get("client_secret")
        header = _header(request, "authorization") or ""
        if header.lower().startswith("basic "):
            try:
                clientId, _sep, secret = base64.b64decode(header[6:]).decode("utf-8").partition(":")
            except (ValueError, UnicodeDecodeError):
                raise OAuthError("invalid_client", "Client authentication failed.", 401)
        client = this.clients.findActive(clientId) if clientId else None
        if client is None:
            raise OAuthError("invalid_client", "Client authentication failed.", 401)
        if grant in ("client_credentials", "password") and not client.confidential():
            raise OAuthError("invalid_client", "This grant needs a confidential client.", 401)
        if client.confidential() and not this.clients.validateSecret(client, secret):
            raise OAuthError("invalid_client", "Client authentication failed.", 401)
        if grant and not client.allows(grant):
            raise OAuthError("unauthorized_client", f"This client may not use the {grant} grant.")
        return client

    def _authorizationCodeGrant(this, client: OAuthClient, body: dict[str, Any]) -> dict[str, Any]:
        code = OAuthAuthCode.find(body.get("code") or "")
        if code is None or code.revoked or code.client_id != client.id:
            raise OAuthError("invalid_grant", "The authorization code is invalid.")
        if _asDatetime(code.expires_at) <= datetime.now():
            raise OAuthError("invalid_grant", "The authorization code has expired.")
        if code.redirect_uri and body.get("redirect_uri") and body["redirect_uri"] != code.redirect_uri:
            raise OAuthError("invalid_grant", "The redirect URI does not match the one the code was issued for.")
        if code.code_challenge:
            verifier = body.get("code_verifier")
            if not verifier or not _pkceMatches(code.code_challenge, code.code_challenge_method, verifier):
                raise OAuthError("invalid_grant", "The PKCE code verifier is wrong.")
        code.forceFill({"revoked": True}).save()
        return this.issueTokens(client, code.user_id, code.scopes or [])

    def _clientCredentialsGrant(this, client: OAuthClient, body: dict[str, Any]) -> dict[str, Any]:
        scopes = this.validateScopes(body.get("scope"))
        return this.issueTokens(client, None, scopes, refresh=False)

    def _passwordGrant(this, client: OAuthClient, body: dict[str, Any]) -> dict[str, Any]:
        if not client.password_client:
            raise OAuthError("unauthorized_client", "This client may not use the password grant.")
        users = this.usersFor(client)
        username, password = body.get("username"), body.get("password")
        if not username or not password:
            raise OAuthError("invalid_request", "username and password are required.")
        field = body.get("username_field") or "email"
        user = users.retrieveByCredentials({field: username})
        if user is None or not users.validateCredentials(user, {"password": password}):
            raise OAuthError("invalid_grant", "The user credentials were incorrect.")
        return this.issueTokens(client, user.getAuthIdentifier(), this.validateScopes(body.get("scope")))

    def _refreshTokenGrant(this, client: OAuthClient, body: dict[str, Any]) -> dict[str, Any]:
        raw = body.get("refresh_token")
        if not raw:
            raise OAuthError("invalid_request", "refresh_token is required.")
        try:
            claims = jwt.decode(raw, this.key, ["HS256"])
        except TokenException:
            raise OAuthError("invalid_grant", "The refresh token is invalid.")
        refresh = OAuthRefreshToken.find(claims.get("jti", ""))
        if refresh is None or refresh.revoked or _asDatetime(refresh.expires_at) <= datetime.now():
            raise OAuthError("invalid_grant", "The refresh token is invalid or has expired.")
        access = OAuthAccessToken.find(refresh.access_token_id)
        if access is None or access.client_id != client.id:
            raise OAuthError("invalid_grant", "The refresh token belongs to another client.")
        scopes = this.validateScopes(body.get("scope")) if body.get("scope") else (access.scopes or [])
        if any(scope not in (access.scopes or []) and "*" not in (access.scopes or []) for scope in scopes):
            raise OAuthError("invalid_scope", "A refreshed token cannot gain scopes.")
        refresh.forceFill({"revoked": True}).save()
        access.revoke()
        return this.issueTokens(client, access.user_id, scopes)

    # Tokens ---------------------------------------------------------------------------------------

    def issueTokens(this, client: OAuthClient, userId: Any, scopes: list[str], refresh: bool = True,
                    name: str | None = None, expiresIn: int | None = None) -> dict[str, Any]:
        tokenId = secrets.token_hex(40)
        minutes = expiresIn or this.tokensExpireIn
        expiresAt = datetime.now() + timedelta(minutes=minutes)
        OAuthAccessToken.create({"id": tokenId, "user_id": userId, "client_id": client.id, "name": name,
                                 "scopes": scopes, "revoked": False, "expires_at": expiresAt.strftime(DATE)})
        now = int(time.time())
        claims = {"aud": client.id, "jti": tokenId, "iat": now, "nbf": now, "exp": now + minutes * 60,
                  "sub": str(userId) if userId is not None else "", "scopes": scopes}
        if this.issuer:
            claims["iss"] = this.issuer
        answer = {"token_type": "Bearer", "expires_in": minutes * 60, "access_token": jwt.encode(claims, this.key)}
        if refresh:
            refreshId = secrets.token_hex(40)
            refreshExpires = datetime.now() + timedelta(minutes=this.refreshTokensExpireIn)
            OAuthRefreshToken.create({"id": refreshId, "access_token_id": tokenId, "revoked": False,
                                      "expires_at": refreshExpires.strftime(DATE)})
            answer["refresh_token"] = jwt.encode({"jti": refreshId, "access_token_id": tokenId, "exp": int(refreshExpires.timestamp())}, this.key)
        return answer

    def createPersonalAccessToken(this, user: Any, name: str, scopes: list[str] | None = None) -> "PersonalAccessTokenResult":
        client = this.clients.personalAccessClient()
        scopes = this.validateScopes(scopes) if scopes else ["*"]
        answer = this.issueTokens(client, user.getAuthIdentifier(), scopes, refresh=False, name=name)
        token = OAuthAccessToken.find(jwt.unverified(answer["access_token"])["jti"])
        return PersonalAccessTokenResult(answer["access_token"], token)

    def validateToken(this, accessToken: str) -> tuple[dict[str, Any], OAuthAccessToken]:
        claims = jwt.decode(accessToken, this.key, ["HS256"], issuer=this.issuer)
        row = OAuthAccessToken.find(claims.get("jti", ""))
        if row is None or row.revoked:
            raise TokenException("The access token has been revoked.")
        if row.expires_at and _asDatetime(row.expires_at) <= datetime.now():
            raise TokenException("The access token has expired.")
        return claims, row

    def revokeToken(this, tokenId: str) -> None:
        token = OAuthAccessToken.find(tokenId)
        if token is not None:
            token.revoke()
            OAuthRefreshToken.query().where("access_token_id", tokenId).update({"revoked": True})

    # Scopes ----------------------------------------------------------------------------------------

    def validateScopes(this, requested: Any) -> list[str]:
        if requested in (None, ""):
            return list(this.defaultScopes)
        names = requested if isinstance(requested, list) else str(requested).replace(",", " ").split()
        unknown = [name for name in names if name not in this.scopes and name != "*"]
        if unknown:
            raise OAuthError("invalid_scope", f"Unknown scope: {', '.join(unknown)}.")
        return names

    def usersFor(this, client: OAuthClient) -> UserProvider:
        if this.userProviderResolver is not None:
            return this.userProviderResolver(client.provider)
        if this.users is None:
            raise OAuthError("server_error", "Passport has no user provider.", 500)
        return this.users


class PersonalAccessTokenResult:
    def __init__(this, accessToken: str, token: OAuthAccessToken) -> None:
        this.accessToken = accessToken
        this.token = token

    def toDict(this) -> dict[str, Any]:
        return {"accessToken": this.accessToken, "token": this.token.toDict()}

    def __str__(this) -> str:
        return this.accessToken


class HasPassportTokens:
    """Mixin for the user model when the API is a Passport API."""

    def tokens(this):
        return OAuthAccessToken.query().where("user_id", this.getKey())

    def token(this) -> OAuthAccessToken | None:
        return this.__dict__.get("_accessToken")

    def withAccessToken(this, token: OAuthAccessToken | None):
        object.__setattr__(this, "_accessToken", token)
        return this

    def tokenCan(this, scope: str) -> bool:
        token = this.token()
        return token is not None and token.can(scope)

    def createToken(this, name: str, scopes: list[str] | None = None) -> PersonalAccessTokenResult:
        return Passport.server().createPersonalAccessToken(this, name, scopes)

    def clients(this):
        return OAuthClient.query().where("user_id", this.getKey())


class PassportGuard(Guard):
    def __init__(this, name: str, provider: UserProvider | None, request: Any, server: AuthorizationServer) -> None:
        super().__init__(name, provider, request)
        this.server = server
        this._token: OAuthAccessToken | None = None
        this._client: OAuthClient | None = None

    def resolveUser(this) -> Any:
        bearer = this.bearerToken()
        if not bearer:
            return None
        try:
            claims, row = this.server.validateToken(bearer)
        except TokenException:
            return None
        this._token = row
        this._client = this.server.clients.find(row.client_id)
        if not claims.get("sub"):
            return None
        provider = this.provider or (this.server.usersFor(this._client) if this._client else this.server.users)
        user = provider.retrieveById(claims["sub"]) if provider else None
        if user is not None and hasattr(user, "withAccessToken"):
            user.withAccessToken(row)
        return user

    def token(this) -> OAuthAccessToken | None:
        this.user()
        return this._token

    def client(this) -> OAuthClient | None:
        this.user()
        return this._client

    def tokenCan(this, scope: str) -> bool:
        token = this.token()
        return token is not None and token.can(scope)


class Passport:
    """Static configuration, like Laravel's Passport class."""

    _server: AuthorizationServer | None = None
    key: str | None = None
    scopes: dict[str, str] = {}
    defaultScopes: list[str] = []
    tokensExpireIn: int = 60 * 24 * 365
    refreshTokensExpireIn: int = 60 * 24 * 365
    personalAccessTokensExpireIn: int = 60 * 24 * 365
    authCodesExpireIn: int = 10
    usersResolver: Callable[[], UserProvider | None] | None = None
    issuer: str | None = None

    @classmethod
    def useKey(cls, key: str) -> None:
        cls.key = key
        cls._server = None

    @classmethod
    def tokensCan(cls, scopes: dict[str, str]) -> None:
        cls.scopes = dict(scopes)
        if cls._server:
            cls._server.scopes = cls.scopes

    @classmethod
    def setDefaultScope(cls, scopes: list[str]) -> None:
        cls.defaultScopes = list(scopes)
        if cls._server:
            cls._server.defaultScopes = cls.defaultScopes

    @classmethod
    def hasScope(cls, scope: str) -> bool:
        return scope in cls.scopes

    @classmethod
    def scopeIds(cls) -> list[str]:
        return list(cls.scopes)

    @classmethod
    def tokensExpireInMinutes(cls, minutes: int) -> None:
        cls.tokensExpireIn = minutes
        cls._server = None

    @classmethod
    def refreshTokensExpireInMinutes(cls, minutes: int) -> None:
        cls.refreshTokensExpireIn = minutes
        cls._server = None

    @classmethod
    def authorizationCodesExpireInMinutes(cls, minutes: int) -> None:
        cls.authCodesExpireIn = minutes
        cls._server = None

    @classmethod
    def server(cls) -> AuthorizationServer:
        if cls._server is None:
            users = cls.usersResolver() if cls.usersResolver else None
            cls._server = AuthorizationServer(cls.key or "", users, cls.tokensExpireIn, cls.refreshTokensExpireIn,
                                              cls.authCodesExpireIn, cls.scopes, issuer=cls.issuer,
                                              defaultScopes=cls.defaultScopes)
        return cls._server

    @classmethod
    def reset(cls) -> None:
        cls._server = None

    @classmethod
    def blueprints(cls) -> dict[str, Callable]:
        """Table name -> blueprint callback, for the install migration."""
        return {OAuthClient.table: OAuthClient.blueprint, OAuthAuthCode.table: OAuthAuthCode.blueprint,
                OAuthAccessToken.table: OAuthAccessToken.blueprint, OAuthRefreshToken.table: OAuthRefreshToken.blueprint}

    @classmethod
    def actingAs(cls, user: Any, scopes: list[str] | None = None, guard: Any = None) -> Any:
        token = OAuthAccessToken({"scopes": list(scopes or ["*"]), "revoked": False})
        if hasattr(user, "withAccessToken"):
            user.withAccessToken(token)
        if guard is not None:
            guard.setUser(user)
        return user


def passportGuardFactory(name: str, settings: dict[str, Any], scope: Any, provider: UserProvider | None, manager: Any) -> PassportGuard:
    if settings.get("key"):
        Passport.useKey(settings["key"])
    if Passport.usersResolver is None:
        Passport.usersResolver = lambda: manager.createUserProvider(settings.get("provider"))
    server = Passport.server()
    if server.userProviderResolver is None:
        server.userProviderResolver = lambda providerName: manager.createUserProvider(providerName or settings.get("provider"))
    return PassportGuard(name, provider, scope.request, server)


def pkceChallenge(verifier: str, method: str = "S256") -> str:
    if method == "plain":
        return verifier
    return jwt.b64encode(hashlib.sha256(verifier.encode("ascii")).digest())


def _pkceMatches(challenge: str, method: str | None, verifier: str) -> bool:
    import hmac

    return hmac.compare_digest(pkceChallenge(verifier, method or "plain"), challenge)


def _params(request: Any, body: bool = False) -> dict[str, Any]:
    if isinstance(request, dict):
        return request
    getter = getattr(request, "all", None) if body else (getattr(request, "query", None) or getattr(request, "all", None))
    if callable(getter):
        data = getter()
        return dict(data) if isinstance(data, dict) else {}
    return {}


def _header(request: Any, name: str) -> str | None:
    if request is None or isinstance(request, dict):
        return None
    getter = getattr(request, "header", None)
    if callable(getter):
        return getter(name)
    return (getattr(request, "headers", {}) or {}).get(name)


def _withQuery(url: str, params: dict[str, Any]) -> str:
    return url + ("&" if "?" in url else "?") + urlencode(params)


def _asDatetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", ""))
