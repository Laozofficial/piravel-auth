"""Hosted identity services, one class each, all thin layers over OidcClient and JwksGuard.

    Auth0, Clerk, Firebase, Supabase, Okta, Keycloak, Cognito, and GenericOidc.

Each has:
    client     an OidcClient where the service speaks OpenID Connect
    guard()    settings for a `jwks`-style guard, used by the auth driver of the same name
    extra REST helpers where a service is more than OIDC (Clerk's backend API, Firebase's
    Identity Toolkit, Supabase's GoTrue)
"""

from __future__ import annotations

from typing import Any

from piravel_auth import jwt
from piravel_auth.exceptions import TokenException
from piravel_auth.http import Http
from piravel_auth.providers import UserProvider
from piravel_auth.services.oidc import JwksGuard, OidcClient


class GenericOidc:
    """Any OpenID Connect issuer by its URL."""

    driver = "oidc"

    def __init__(this, issuer: str, clientId: str, clientSecret: str | None = None, audience: str | None = None,
                 http: Any = None, scopes: list[str] | None = None) -> None:
        this.issuer = issuer.rstrip("/")
        this.clientId = clientId
        this.clientSecret = clientSecret
        this.audience = audience or clientId
        this.http = http or Http
        this.client = OidcClient(this.issuer, clientId, clientSecret, this.http, scopes=scopes)

    def jwks(this) -> jwt.Jwks:
        return this.client.jwks()

    def expectedIssuer(this) -> str:
        return this.client.discovery().get("issuer", this.issuer)

    def algorithms(this) -> list[str]:
        return ["RS256"]

    def guard(this, name: str, provider: UserProvider | None, request: Any, column: str = "external_id", **options: Any) -> JwksGuard:
        return JwksGuard(name, provider, request, this.jwks(), this.expectedIssuer(), this.audience, this.algorithms(), column, **options)

    def verify(this, token: str) -> dict[str, Any]:
        return this.client.verify(token, this.audience, this.algorithms())


class Auth0(GenericOidc):
    driver = "auth0"

    def __init__(this, domain: str, clientId: str, clientSecret: str | None = None, audience: str | None = None, http: Any = None) -> None:
        domain = domain.replace("https://", "").rstrip("/")
        super().__init__(f"https://{domain}", clientId, clientSecret, audience, http)
        this.domain = domain

    def expectedIssuer(this) -> str:
        return f"https://{this.domain}/"

    def jwks(this) -> jwt.Jwks:
        return jwt.Jwks(f"https://{this.domain}/.well-known/jwks.json", http=this.http)

    def logoutUrl(this, returnTo: str | None = None, federated: bool = False) -> str:
        from urllib.parse import urlencode

        params = {"client_id": this.clientId}
        if returnTo:
            params["returnTo"] = returnTo
        url = f"https://{this.domain}/v2/logout?{urlencode(params)}"
        return url + "&federated" if federated else url

    def managementToken(this) -> str:
        data = this.client.clientCredentials(audience=f"https://{this.domain}/api/v2/")
        return data["access_token"]

    def getUser(this, userId: str, managementToken: str | None = None) -> dict[str, Any]:
        token = managementToken or this.managementToken()
        reply = this.http.get(f"https://{this.domain}/api/v2/users/{userId}", bearer=token)
        if not reply.ok:
            raise TokenException(f"Auth0 answered HTTP {reply.status}.")
        return reply.json()


class Clerk:
    """Clerk session tokens: the `__session` cookie on the same site or a bearer token."""

    driver = "clerk"

    def __init__(this, secretKey: str, publishableKey: str | None = None, jwksUrl: str | None = None,
                 authorizedParties: list[str] | None = None, http: Any = None, apiUrl: str = "https://api.clerk.com/v1") -> None:
        this.secretKey = secretKey
        this.publishableKey = publishableKey
        this.http = http or Http
        this.apiUrl = apiUrl.rstrip("/")
        this.jwksUrl = jwksUrl or f"{this.apiUrl}/jwks"
        this.authorizedParties = list(authorizedParties or [])

    def jwks(this) -> jwt.Jwks:
        return jwt.Jwks(this.jwksUrl, http=this.http, headers={"Authorization": f"Bearer {this.secretKey}"})

    def verifyToken(this, token: str) -> dict[str, Any]:
        claims = jwt.decode(token, None, ["RS256"], None, None, 60, jwks=this.jwks())
        this.checkAuthorizedParty(claims)
        return claims

    def checkAuthorizedParty(this, claims: dict[str, Any]) -> None:
        party = claims.get("azp")
        if this.authorizedParties and party and party not in this.authorizedParties:
            raise TokenException("The Clerk token was issued for another site.")

    def guard(this, name: str, provider: UserProvider | None, request: Any, column: str = "clerk_id", **options: Any) -> JwksGuard:
        def readToken(request: Any) -> str | None:
            cookie = getattr(request, "cookie", None)
            if callable(cookie):
                value = cookie("__session")
                if value:
                    return value
            cookies = getattr(request, "cookies", None) or {}
            return cookies.get("__session")

        return JwksGuard(name, provider, request, this.jwks(), None, None, ["RS256"], column, tokenReader=readToken,
                         afterVerify=this.checkAuthorizedParty, **options)

    def get(this, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        reply = this.http.get(f"{this.apiUrl}{path}", params=params, bearer=this.secretKey)
        if not reply.ok:
            raise TokenException(f"Clerk answered HTTP {reply.status}.")
        return reply.json()

    def getUser(this, userId: str) -> dict[str, Any]:
        return this.get(f"/users/{userId}")

    def getSession(this, sessionId: str) -> dict[str, Any]:
        return this.get(f"/sessions/{sessionId}")

    def revokeSession(this, sessionId: str) -> dict[str, Any]:
        reply = this.http.post(f"{this.apiUrl}/sessions/{sessionId}/revoke", json={}, bearer=this.secretKey)
        return reply.json()


class Firebase:
    """Firebase Authentication id tokens, plus the Identity Toolkit REST calls a backend makes."""

    driver = "firebase"
    JWKS = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
    TOOLKIT = "https://identitytoolkit.googleapis.com/v1"

    def __init__(this, projectId: str, apiKey: str | None = None, http: Any = None) -> None:
        this.projectId = projectId
        this.apiKey = apiKey
        this.http = http or Http

    def jwks(this) -> jwt.Jwks:
        return jwt.Jwks(this.JWKS, http=this.http)

    def issuer(this) -> str:
        return f"https://securetoken.google.com/{this.projectId}"

    def verifyIdToken(this, token: str) -> dict[str, Any]:
        claims = jwt.decode(token, None, ["RS256"], this.projectId, this.issuer(), 60, jwks=this.jwks())
        if not claims.get("sub"):
            raise TokenException("The Firebase token has no subject.")
        return claims

    def guard(this, name: str, provider: UserProvider | None, request: Any, column: str = "firebase_uid", **options: Any) -> JwksGuard:
        return JwksGuard(name, provider, request, this.jwks(), this.issuer(), this.projectId, ["RS256"], column, **options)

    def _toolkit(this, action: str, body: dict[str, Any]) -> dict[str, Any]:
        if not this.apiKey:
            raise ValueError("Firebase REST calls need the web API key.")
        reply = this.http.post(f"{this.TOOLKIT}/accounts:{action}", params={"key": this.apiKey}, json=body)
        data = reply.json()
        if not reply.ok:
            raise TokenException((data.get("error") or {}).get("message") or f"Firebase answered HTTP {reply.status}.")
        return data

    def signInWithPassword(this, email: str, password: str) -> dict[str, Any]:
        return this._toolkit("signInWithPassword", {"email": email, "password": password, "returnSecureToken": True})

    def signUp(this, email: str, password: str) -> dict[str, Any]:
        return this._toolkit("signUp", {"email": email, "password": password, "returnSecureToken": True})

    def lookup(this, idToken: str) -> dict[str, Any]:
        return this._toolkit("lookup", {"idToken": idToken})

    def sendPasswordReset(this, email: str) -> dict[str, Any]:
        return this._toolkit("sendOobCode", {"requestType": "PASSWORD_RESET", "email": email})


class Supabase:
    """Supabase Auth (GoTrue). Tokens are HS256 with the project's JWT secret, or signed with the
    project's published keys when asymmetric signing is on."""

    driver = "supabase"

    def __init__(this, url: str, anonKey: str, jwtSecret: str | None = None, serviceRoleKey: str | None = None, http: Any = None) -> None:
        this.url = url.rstrip("/")
        this.anonKey = anonKey
        this.jwtSecret = jwtSecret
        this.serviceRoleKey = serviceRoleKey
        this.http = http or Http

    def jwks(this) -> jwt.Jwks:
        return jwt.Jwks(f"{this.url}/auth/v1/.well-known/jwks.json", http=this.http)

    def issuer(this) -> str:
        return f"{this.url}/auth/v1"

    def verify(this, token: str) -> dict[str, Any]:
        algorithm = jwt.header(token).get("alg", "HS256")
        if algorithm.startswith("HS"):
            if not this.jwtSecret:
                raise TokenException("Supabase HS256 tokens need the project's JWT secret.")
            return jwt.decode(token, this.jwtSecret, [algorithm], "authenticated", this.issuer(), 60)
        return jwt.decode(token, None, [algorithm], "authenticated", this.issuer(), 60, jwks=this.jwks())

    def guard(this, name: str, provider: UserProvider | None, request: Any, column: str = "supabase_id", **options: Any) -> JwksGuard:
        guard = JwksGuard(name, provider, request, this.jwks(), this.issuer(), "authenticated", ["RS256", "ES256", "HS256"], column, **options)
        guard.verify = this.verify  # type: ignore[method-assign]
        return guard

    def _auth(this, method: str, path: str, json: dict[str, Any] | None = None, token: str | None = None) -> dict[str, Any]:
        headers = {"apikey": this.anonKey}
        reply = this.http.request(method, f"{this.url}/auth/v1{path}", headers=headers, json=json, bearer=token or this.anonKey)
        data = reply.json()
        if not reply.ok:
            raise TokenException(data.get("msg") or data.get("error_description") or data.get("message") or f"Supabase answered HTTP {reply.status}.")
        return data

    def signInWithPassword(this, email: str, password: str) -> dict[str, Any]:
        return this._auth("POST", "/token?grant_type=password", {"email": email, "password": password})

    def signUp(this, email: str, password: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        return this._auth("POST", "/signup", {"email": email, "password": password, "data": data or {}})

    def refreshSession(this, refreshToken: str) -> dict[str, Any]:
        return this._auth("POST", "/token?grant_type=refresh_token", {"refresh_token": refreshToken})

    def getUser(this, accessToken: str) -> dict[str, Any]:
        return this._auth("GET", "/user", token=accessToken)

    def signOut(this, accessToken: str) -> dict[str, Any]:
        return this._auth("POST", "/logout", {}, token=accessToken)

    def adminGetUser(this, userId: str) -> dict[str, Any]:
        if not this.serviceRoleKey:
            raise ValueError("Admin calls need the service role key.")
        return this._auth("GET", f"/admin/users/{userId}", token=this.serviceRoleKey)


class Okta(GenericOidc):
    driver = "okta"

    def __init__(this, domain: str, clientId: str, clientSecret: str | None = None, audience: str | None = None,
                 authorizationServer: str | None = "default", http: Any = None) -> None:
        domain = domain.replace("https://", "").rstrip("/")
        issuer = f"https://{domain}/oauth2/{authorizationServer}" if authorizationServer else f"https://{domain}"
        super().__init__(issuer, clientId, clientSecret, audience or "api://default", http)
        this.domain = domain


class Keycloak(GenericOidc):
    driver = "keycloak"

    def __init__(this, serverUrl: str, realm: str, clientId: str, clientSecret: str | None = None, audience: str | None = None, http: Any = None) -> None:
        super().__init__(f"{serverUrl.rstrip('/')}/realms/{realm}", clientId, clientSecret, audience or "account", http)
        this.realm = realm


class Cognito(GenericOidc):
    driver = "cognito"

    def __init__(this, region: str, userPoolId: str, clientId: str, clientSecret: str | None = None, domain: str | None = None, http: Any = None) -> None:
        super().__init__(f"https://cognito-idp.{region}.amazonaws.com/{userPoolId}", clientId, clientSecret, clientId, http)
        this.region, this.userPoolId, this.domain = region, userPoolId, domain
        if domain:
            # Cognito keeps login endpoints on the hosted-UI domain, not the issuer
            this.client._discovery = None

    def jwks(this) -> jwt.Jwks:
        return jwt.Jwks(f"{this.issuer}/.well-known/jwks.json", http=this.http)

    def guard(this, name: str, provider: UserProvider | None, request: Any, column: str = "cognito_sub", **options: Any) -> JwksGuard:
        # Access tokens carry client_id instead of aud
        def checkClient(claims: dict[str, Any]) -> None:
            if claims.get("token_use") == "access" and claims.get("client_id") != this.clientId:
                raise TokenException("The Cognito token belongs to another app client.")

        return JwksGuard(name, provider, request, this.jwks(), this.issuer, None, ["RS256"], column, afterVerify=checkClient, **options)


SERVICES = {"oidc": GenericOidc, "auth0": Auth0, "clerk": Clerk, "firebase": Firebase, "supabase": Supabase,
            "okta": Okta, "keycloak": Keycloak, "cognito": Cognito}


def buildService(driver: str, settings: dict[str, Any]) -> Any:
    """A service object from its config/auth.py or config/services.py block."""
    if settings.get("client") is not None:
        return settings["client"]
    http = settings.get("http")
    if driver == "oidc":
        return GenericOidc(settings["issuer"], settings.get("client_id", ""), settings.get("client_secret"), settings.get("audience"), http)
    if driver == "auth0":
        return Auth0(settings["domain"], settings.get("client_id", ""), settings.get("client_secret"), settings.get("audience"), http)
    if driver == "clerk":
        return Clerk(settings.get("secret_key", ""), settings.get("publishable_key"), settings.get("jwks_url"),
                     settings.get("authorized_parties"), http)
    if driver == "firebase":
        return Firebase(settings["project_id"], settings.get("api_key"), http)
    if driver == "supabase":
        return Supabase(settings["url"], settings.get("anon_key", ""), settings.get("jwt_secret"), settings.get("service_role_key"), http)
    if driver == "okta":
        return Okta(settings["domain"], settings.get("client_id", ""), settings.get("client_secret"), settings.get("audience"),
                    settings.get("authorization_server", "default"), http)
    if driver == "keycloak":
        return Keycloak(settings["server_url"], settings["realm"], settings.get("client_id", ""), settings.get("client_secret"), settings.get("audience"), http)
    if driver == "cognito":
        return Cognito(settings["region"], settings["user_pool_id"], settings.get("client_id", ""), settings.get("client_secret"), settings.get("domain"), http)
    raise ValueError(f"Unknown identity service [{driver}].")
