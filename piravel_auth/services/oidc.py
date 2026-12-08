"""The two building blocks every hosted identity service is made of:

OidcClient   talks to any OpenID Connect issuer: discovery, login URL, code exchange, userinfo,
             id_token verification, client-credentials tokens.
JwksGuard    a guard that trusts bearer tokens signed by the issuer's published keys and maps
             their claims to one of your users (or to a GenericUser when you keep no user table).

    'api': {'driver': 'jwks', 'jwks': 'https://issuer/.well-known/jwks.json',
            'issuer': 'https://issuer/', 'audience': 'my-api', 'provider': 'users', 'column': 'external_id'}
"""

from __future__ import annotations

import secrets
from typing import Any, Callable
from urllib.parse import urlencode

from piravel_auth import jwt
from piravel_auth.authenticatable import GenericUser
from piravel_auth.exceptions import TokenException
from piravel_auth.guards import Guard
from piravel_auth.http import Http
from piravel_auth.providers import UserProvider


class OidcClient:
    def __init__(this, issuer: str, clientId: str, clientSecret: str | None = None, http: Any = None,
                 discovery: dict[str, Any] | None = None, scopes: list[str] | None = None) -> None:
        this.issuer = issuer.rstrip("/")
        this.clientId = clientId
        this.clientSecret = clientSecret
        this.http = http or Http
        this._discovery = discovery
        this._jwks: jwt.Jwks | None = None
        this.scopes = list(scopes or ["openid", "profile", "email"])

    def discovery(this) -> dict[str, Any]:
        if this._discovery is None:
            reply = this.http.get(f"{this.issuer}/.well-known/openid-configuration")
            if not reply.ok:
                raise TokenException(f"Could not read the OpenID configuration of {this.issuer} (HTTP {reply.status}).")
            this._discovery = reply.json()
        return this._discovery

    def endpoint(this, name: str) -> str:
        url = this.discovery().get(f"{name}_endpoint") or this.discovery().get(name)
        if not url:
            raise TokenException(f"The issuer {this.issuer} publishes no {name} endpoint.")
        return url

    def jwks(this) -> jwt.Jwks:
        if this._jwks is None:
            this._jwks = jwt.Jwks(this.discovery()["jwks_uri"], http=this.http)
        return this._jwks

    def authorizationUrl(this, redirectUri: str, state: str | None = None, scopes: list[str] | None = None,
                         nonce: str | None = None, codeChallenge: str | None = None, **extra: Any) -> str:
        params = {"client_id": this.clientId, "redirect_uri": redirectUri, "response_type": "code",
                  "scope": " ".join(scopes or this.scopes)}
        if state:
            params["state"] = state
        if nonce:
            params["nonce"] = nonce
        if codeChallenge:
            params["code_challenge"] = codeChallenge
            params["code_challenge_method"] = "S256"
        params.update({key: value for key, value in extra.items() if value is not None})
        return this.endpoint("authorization") + "?" + urlencode(params)

    def exchangeCode(this, code: str, redirectUri: str, codeVerifier: str | None = None) -> dict[str, Any]:
        fields = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirectUri, "client_id": this.clientId}
        if this.clientSecret:
            fields["client_secret"] = this.clientSecret
        if codeVerifier:
            fields["code_verifier"] = codeVerifier
        return this._token(fields)

    def refresh(this, refreshToken: str) -> dict[str, Any]:
        fields = {"grant_type": "refresh_token", "refresh_token": refreshToken, "client_id": this.clientId}
        if this.clientSecret:
            fields["client_secret"] = this.clientSecret
        return this._token(fields)

    def clientCredentials(this, scopes: list[str] | None = None, audience: str | None = None) -> dict[str, Any]:
        fields = {"grant_type": "client_credentials", "client_id": this.clientId, "client_secret": this.clientSecret or ""}
        if scopes:
            fields["scope"] = " ".join(scopes)
        if audience:
            fields["audience"] = audience
        return this._token(fields)

    def _token(this, fields: dict[str, Any]) -> dict[str, Any]:
        reply = this.http.post(this.endpoint("token"), data=fields)
        data = reply.json()
        if not reply.ok:
            raise TokenException(data.get("error_description") or data.get("error") or f"Token endpoint answered HTTP {reply.status}.")
        return data

    def userinfo(this, accessToken: str) -> dict[str, Any]:
        reply = this.http.get(this.endpoint("userinfo"), bearer=accessToken)
        if not reply.ok:
            raise TokenException(f"The userinfo endpoint answered HTTP {reply.status}.")
        return reply.json()

    def verifyIdToken(this, idToken: str, nonce: str | None = None, audience: str | None = None) -> dict[str, Any]:
        claims = this.verify(idToken, audience or this.clientId)
        if nonce is not None and claims.get("nonce") != nonce:
            raise TokenException("The id_token nonce did not match.")
        return claims

    def verify(this, token: str, audience: str | list[str] | None = None, algorithms: list[str] | None = None,
               leeway: int = 60) -> dict[str, Any]:
        header = jwt.header(token)
        algorithms = algorithms or [header.get("alg", "RS256")]
        return jwt.decode(token, None, algorithms, audience, this.discovery().get("issuer", this.issuer), leeway, jwks=this.jwks())

    def endSessionUrl(this, redirectUri: str | None = None, idToken: str | None = None) -> str:
        params = {}
        if redirectUri:
            params["post_logout_redirect_uri"] = redirectUri
        if idToken:
            params["id_token_hint"] = idToken
        params["client_id"] = this.clientId
        return this.endpoint("end_session") + "?" + urlencode(params)

    @staticmethod
    def state() -> str:
        return secrets.token_urlsafe(32)


class JwksGuard(Guard):
    """Trust a bearer token signed by the published keys of an issuer."""

    def __init__(this, name: str, provider: UserProvider | None, request: Any, jwks: jwt.Jwks, issuer: str | None = None,
                 audience: str | list[str] | None = None, algorithms: list[str] | None = None, column: str = "external_id",
                 resolveUser: Callable[[dict[str, Any], UserProvider | None], Any] | None = None, leeway: int = 60,
                 tokenReader: Callable[[Any], str | None] | None = None, afterVerify: Callable[[dict[str, Any]], None] | None = None) -> None:
        super().__init__(name, provider, request)
        this.jwks = jwks
        this.issuer = issuer
        this.audience = audience
        this.algorithms = algorithms or ["RS256"]
        this.column = column
        this.resolveUserCallback = resolveUser
        this.leeway = leeway
        this.tokenReader = tokenReader
        this.afterVerify = afterVerify
        this._claims: dict[str, Any] | None = None

    def getToken(this) -> str | None:
        if this.tokenReader is not None:
            token = this.tokenReader(this.request)
            if token:
                return token
        return this.bearerToken()

    def claims(this) -> dict[str, Any] | None:
        if this._claims is None:
            token = this.getToken()
            if not token:
                return None
            this._claims = this.verify(token)
        return this._claims

    def verify(this, token: str) -> dict[str, Any]:
        claims = jwt.decode(token, None, this.algorithms, this.audience, this.issuer, this.leeway, jwks=this.jwks)
        if this.afterVerify is not None:
            this.afterVerify(claims)
        return claims

    def resolveUser(this) -> Any:
        try:
            claims = this.claims()
        except TokenException:
            return None
        if not claims:
            return None
        if this.resolveUserCallback is not None:
            return this.resolveUserCallback(claims, this.provider)
        return this.userFromClaims(claims)

    def userFromClaims(this, claims: dict[str, Any]) -> Any:
        subject = claims.get("sub")
        if subject is None:
            return None
        if this.provider is None:
            user = GenericUser({"id": subject, **{key: value for key, value in claims.items() if key != "sub"}})
        else:
            user = this.provider.retrieveByCredentials({this.column: subject})
        if user is not None:
            try:
                object.__setattr__(user, "tokenClaims", claims)
            except (AttributeError, TypeError):
                pass
        return user

    def validate(this, credentials: dict[str, Any]) -> bool:
        token = credentials.get("token")
        if not token:
            return False
        try:
            this.verify(token)
            return True
        except TokenException:
            return False
