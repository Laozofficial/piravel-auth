"""Hosted identity services and the guard drivers named after them.

    'api': {'driver': 'auth0', 'domain': 'acme.us.auth0.com', 'client_id': ..., 'audience': 'https://api.acme.com',
            'provider': 'users', 'column': 'auth0_id'}
    'api': {'driver': 'jwks', 'jwks': 'https://.../jwks.json', 'issuer': ..., 'audience': ...}

Leave `provider` out to get a GenericUser built from the token's claims.
"""

from __future__ import annotations

from typing import Any, Callable

from piravel_auth import jwt
from piravel_auth.providers import UserProvider
from piravel_auth.services.oidc import JwksGuard, OidcClient
from piravel_auth.services.providers import SERVICES, Auth0, Clerk, Cognito, Firebase, GenericOidc, Keycloak, Okta, Supabase, buildService
from piravel_auth.services.workos import WorkOS, WorkOSGuard, workosGuard

__all__ = ["OidcClient", "JwksGuard", "WorkOS", "WorkOSGuard", "Auth0", "Clerk", "Firebase", "Supabase", "Okta", "Keycloak",
           "Cognito", "GenericOidc", "SERVICES", "buildService", "serviceGuardFactory"]


def _jwksGuard(name: str, settings: dict[str, Any], scope: Any, provider: UserProvider | None, manager: Any) -> JwksGuard:
    source = settings.get("jwks")
    if isinstance(source, jwt.Jwks):
        keys = source
    elif isinstance(source, (list, tuple)):
        keys = jwt.Jwks(keys=list(source))
    elif isinstance(source, dict):
        keys = jwt.Jwks(keys=list(source.get("keys", [])))
    elif isinstance(source, str):
        keys = jwt.Jwks(source, http=settings.get("http"))
    elif settings.get("issuer"):
        keys = OidcClient(settings["issuer"], settings.get("client_id", ""), http=settings.get("http")).jwks()
    else:
        raise ValueError(f"The jwks guard [{name}] needs `jwks` (a URL or keys) or an `issuer`.")
    return JwksGuard(name, provider, scope.request, keys, settings.get("issuer"), settings.get("audience"),
                     settings.get("algorithms"), settings.get("column", "external_id"), settings.get("resolve_user"),
                     int(settings.get("leeway", 60)))


def _serviceGuard(driver: str) -> Callable:
    def build(name: str, settings: dict[str, Any], scope: Any, provider: UserProvider | None, manager: Any) -> JwksGuard:
        cache = manager.__dict__.setdefault("_services", {})
        service = cache.get(name)
        if service is None:
            service = cache[name] = buildService(driver, settings)
        options = {"resolveUser": settings.get("resolve_user")} if settings.get("resolve_user") else {}
        column = settings.get("column")
        return service.guard(name, provider, scope.request, **({"column": column} if column else {}), **options)

    return build


def serviceGuardFactory(driver: str) -> Callable:
    if driver == "jwks":
        return _jwksGuard
    if driver == "workos":
        return workosGuard
    if driver in SERVICES:
        return _serviceGuard(driver)
    raise ValueError(f"Unknown auth service driver [{driver}].")
