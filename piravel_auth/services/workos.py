"""WorkOS: enterprise SSO and AuthKit user management.

    workos = WorkOS(apiKey, clientId)
    url = workos.userManagement.authorizationUrl(redirectUri, provider='authkit', state=state)
    result = workos.userManagement.authenticateWithCode(code)   # {'user': {...}, 'access_token': ..., ...}

    url = workos.sso.authorizationUrl(redirectUri, connection='conn_...')  # or organization=, provider='GoogleOAuth'
    profile = workos.sso.profileAndToken(code)

Guard: `'api': {'driver': 'workos', 'client_id': ..., 'api_key': ..., 'provider': 'users', 'column': 'workos_id'}`
verifies AuthKit access tokens against WorkOS's JWKS for your client.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from piravel_auth import jwt
from piravel_auth.exceptions import TokenException
from piravel_auth.http import Http
from piravel_auth.providers import UserProvider
from piravel_auth.services.oidc import JwksGuard

API = "https://api.workos.com"


class WorkOS:
    def __init__(this, apiKey: str, clientId: str, http: Any = None, baseUrl: str = API) -> None:
        this.apiKey = apiKey
        this.clientId = clientId
        this.http = http or Http
        this.baseUrl = baseUrl.rstrip("/")
        this.sso = SSO(this)
        this.userManagement = UserManagement(this)
        this.organizations = Organizations(this)

    def jwksUrl(this) -> str:
        return f"{this.baseUrl}/sso/jwks/{this.clientId}"

    def jwks(this) -> jwt.Jwks:
        return jwt.Jwks(this.jwksUrl(), http=this.http)

    def issuer(this) -> str:
        return f"{this.baseUrl}/user_management/{this.clientId}"

    def get(this, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return this._check(this.http.get(f"{this.baseUrl}{path}", params=params, bearer=this.apiKey))

    def post(this, path: str, json: dict[str, Any] | None = None, authenticated: bool = True) -> dict[str, Any]:
        return this._check(this.http.post(f"{this.baseUrl}{path}", json=json or {}, bearer=this.apiKey if authenticated else None))

    def _check(this, reply) -> dict[str, Any]:
        data = reply.json()
        if not reply.ok:
            raise TokenException(data.get("message") or data.get("error_description") or data.get("error") or f"WorkOS answered HTTP {reply.status}.")
        return data

    def verifyAccessToken(this, token: str) -> dict[str, Any]:
        return jwt.decode(token, None, ["RS256"], None, this.issuer(), 60, jwks=this.jwks())


class SSO:
    def __init__(this, workos: WorkOS) -> None:
        this.workos = workos

    def authorizationUrl(this, redirectUri: str, connection: str | None = None, organization: str | None = None,
                         provider: str | None = None, state: str | None = None, domainHint: str | None = None,
                         loginHint: str | None = None) -> str:
        if not (connection or organization or provider):
            raise ValueError("WorkOS SSO needs a connection, an organization or a provider.")
        params = {"client_id": this.workos.clientId, "redirect_uri": redirectUri, "response_type": "code"}
        for key, value in (("connection", connection), ("organization", organization), ("provider", provider),
                           ("state", state), ("domain_hint", domainHint), ("login_hint", loginHint)):
            if value:
                params[key] = value
        return f"{this.workos.baseUrl}/sso/authorize?{urlencode(params)}"

    def profileAndToken(this, code: str) -> dict[str, Any]:
        return this.workos.post("/sso/token", {"client_id": this.workos.clientId, "client_secret": this.workos.apiKey,
                                               "grant_type": "authorization_code", "code": code}, authenticated=False)

    def profile(this, accessToken: str) -> dict[str, Any]:
        return this.workos._check(this.workos.http.get(f"{this.workos.baseUrl}/sso/profile", bearer=accessToken))

    def connections(this, **params: Any) -> dict[str, Any]:
        return this.workos.get("/connections", params)


class UserManagement:
    def __init__(this, workos: WorkOS) -> None:
        this.workos = workos

    def authorizationUrl(this, redirectUri: str, provider: str = "authkit", state: str | None = None,
                         connectionId: str | None = None, organizationId: str | None = None, loginHint: str | None = None,
                         domainHint: str | None = None, screenHint: str | None = None, codeChallenge: str | None = None) -> str:
        params = {"client_id": this.workos.clientId, "redirect_uri": redirectUri, "response_type": "code"}
        if connectionId:
            params["connection_id"] = connectionId
        elif organizationId:
            params["organization_id"] = organizationId
        else:
            params["provider"] = provider
        for key, value in (("state", state), ("login_hint", loginHint), ("domain_hint", domainHint), ("screen_hint", screenHint)):
            if value:
                params[key] = value
        if codeChallenge:
            params["code_challenge"] = codeChallenge
            params["code_challenge_method"] = "S256"
        return f"{this.workos.baseUrl}/user_management/authorize?{urlencode(params)}"

    def authenticateWithCode(this, code: str, codeVerifier: str | None = None, ipAddress: str | None = None,
                             userAgent: str | None = None) -> dict[str, Any]:
        body = {"client_id": this.workos.clientId, "client_secret": this.workos.apiKey, "grant_type": "authorization_code", "code": code}
        if codeVerifier:
            body["code_verifier"] = codeVerifier
        if ipAddress:
            body["ip_address"] = ipAddress
        if userAgent:
            body["user_agent"] = userAgent
        return this.workos.post("/user_management/authenticate", body, authenticated=False)

    def authenticateWithPassword(this, email: str, password: str) -> dict[str, Any]:
        return this.workos.post("/user_management/authenticate", {
            "client_id": this.workos.clientId, "client_secret": this.workos.apiKey, "grant_type": "password",
            "email": email, "password": password}, authenticated=False)

    def authenticateWithRefreshToken(this, refreshToken: str, organizationId: str | None = None) -> dict[str, Any]:
        body = {"client_id": this.workos.clientId, "client_secret": this.workos.apiKey, "grant_type": "refresh_token",
                "refresh_token": refreshToken}
        if organizationId:
            body["organization_id"] = organizationId
        return this.workos.post("/user_management/authenticate", body, authenticated=False)

    def authenticateWithMagicAuth(this, code: str, email: str) -> dict[str, Any]:
        return this.workos.post("/user_management/authenticate", {
            "client_id": this.workos.clientId, "client_secret": this.workos.apiKey,
            "grant_type": "urn:workos:oauth:grant-type:magic-auth:code", "code": code, "email": email}, authenticated=False)

    def sendMagicAuthCode(this, email: str) -> dict[str, Any]:
        return this.workos.post("/user_management/magic_auth", {"email": email})

    def getUser(this, userId: str) -> dict[str, Any]:
        return this.workos.get(f"/user_management/users/{userId}")

    def listUsers(this, **params: Any) -> dict[str, Any]:
        return this.workos.get("/user_management/users", params)

    def createUser(this, email: str, password: str | None = None, firstName: str | None = None, lastName: str | None = None,
                   emailVerified: bool = False) -> dict[str, Any]:
        body: dict[str, Any] = {"email": email, "email_verified": emailVerified}
        if password:
            body["password"] = password
        if firstName:
            body["first_name"] = firstName
        if lastName:
            body["last_name"] = lastName
        return this.workos.post("/user_management/users", body)

    def logoutUrl(this, sessionId: str, returnTo: str | None = None) -> str:
        params = {"session_id": sessionId}
        if returnTo:
            params["return_to"] = returnTo
        return f"{this.workos.baseUrl}/user_management/sessions/logout?{urlencode(params)}"

    def jwksUrl(this) -> str:
        return this.workos.jwksUrl()


class Organizations:
    def __init__(this, workos: WorkOS) -> None:
        this.workos = workos

    def get(this, organizationId: str) -> dict[str, Any]:
        return this.workos.get(f"/organizations/{organizationId}")

    def list(this, **params: Any) -> dict[str, Any]:
        return this.workos.get("/organizations", params)


class WorkOSGuard(JwksGuard):
    """Bearer AuthKit access tokens. The user is found by the `column` (default `workos_id`)
    holding the WorkOS user id, or a GenericUser is built from the claims."""

    def __init__(this, name: str, provider: UserProvider | None, request: Any, workos: WorkOS, column: str = "workos_id", **options: Any) -> None:
        super().__init__(name, provider, request, workos.jwks(), workos.issuer(), None, ["RS256"], column, **options)
        this.workos = workos


def workosGuard(name: str, settings: dict[str, Any], scope: Any, provider: UserProvider | None, manager: Any) -> WorkOSGuard:
    workos = settings.get("client") or WorkOS(settings.get("api_key") or "", settings.get("client_id") or "",
                                              settings.get("http"), settings.get("base_url", API))
    return WorkOSGuard(name, provider, scope.request, workos, settings.get("column", "workos_id"),
                       resolveUser=settings.get("resolve_user"))
