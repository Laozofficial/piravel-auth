"""venom-auth: every way a Venom app authenticates, in one package.

    Auth        guards, user providers, remember me, Auth.attempt / user / logout
    Gate        abilities and policies
    Hash        passwords (pbkdf2 built in; bcrypt and argon2 as extras)
    Password    reset tokens
    Sanctum     personal access tokens for APIs and SPAs
    jwt         JSON Web Tokens and the `jwt` guard
    Passport    an OAuth 2.0 server
    Socialite   log in with GitHub, Google, Facebook, Apple, X and more
    services    WorkOS, Auth0, Clerk, Firebase, Supabase, Okta, Keycloak, Cognito, any OIDC issuer
"""

from venom_auth import jwt
from venom_auth.access import Gate as GateClass
from venom_auth.access import Policy, Response
from venom_auth.authenticatable import Authenticatable, Authorizable, GenericUser, MustVerifyEmail
from venom_auth.exceptions import (
    AuthenticationException,
    AuthorizationException,
    InvalidStateException,
    OAuthError,
    SocialiteException,
    TokenException,
)
from venom_auth.guards import Guard, RequestGuard, SessionGuard, StatefulGuard, TokenGuard
from venom_auth.hashing import Hash, HashManager
from venom_auth.http import Http, HttpClient, HttpResponse
from venom_auth.jwt import JwtGuard, Jwks
from venom_auth.manager import Auth, AuthManager, GateFacade as Gate, Password, RequestAuth
from venom_auth.passwords import PasswordBroker
from venom_auth.providers import ArrayUserProvider, ModelUserProvider, UserProvider
from venom_auth.socialite import AbstractProvider, Socialite, SocialiteManager, SocialiteUser
from venom_auth.services import (
    Auth0,
    Clerk,
    Cognito,
    Firebase,
    GenericOidc,
    JwksGuard,
    Keycloak,
    OidcClient,
    Okta,
    Supabase,
    WorkOS,
)

# Sanctum and Passport keep their tokens in database tables through VenomORM models, as Laravel's
# keep theirs through Eloquent. They load on first use, so the rest of venom-auth works with any
# ORM, or none: `from venom_auth import Sanctum` is what imports venomorm.
_LAZY = {
    "AuthorizationServer": "passport", "HasPassportTokens": "passport", "OAuthAccessToken": "passport",
    "OAuthAuthCode": "passport", "OAuthClient": "passport", "OAuthRefreshToken": "passport",
    "Passport": "passport", "PassportGuard": "passport",
    "HasApiTokens": "sanctum", "NewAccessToken": "sanctum", "PersonalAccessToken": "sanctum",
    "Sanctum": "sanctum", "SanctumGuard": "sanctum",
}


def __getattr__(name: str):
    moduleName = _LAZY.get(name)
    if moduleName is None:
        raise AttributeError(f"module 'venom_auth' has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(f"venom_auth.{moduleName}"), name)
    globals()[name] = value
    return value


__version__ = "0.0.5"

__all__ = [
    "AbstractProvider", "ArrayUserProvider", "Auth", "Auth0", "AuthManager", "AuthenticationException",
    "Authenticatable", "AuthorizationException", "Authorizable", "AuthorizationServer", "Clerk", "Cognito", "Firebase", "Gate",
    "GateClass", "GenericOidc", "GenericUser", "Guard", "HasApiTokens", "HasPassportTokens", "Hash", "HashManager",
    "Http", "HttpClient", "HttpResponse", "InvalidStateException", "Jwks", "JwksGuard", "JwtGuard", "Keycloak",
    "ModelUserProvider", "MustVerifyEmail", "NewAccessToken", "OAuthAccessToken", "OAuthAuthCode", "OAuthClient",
    "OAuthError", "OAuthRefreshToken", "OidcClient", "Okta", "Passport", "PassportGuard", "Password", "PasswordBroker",
    "PersonalAccessToken", "Policy", "RequestAuth", "RequestGuard", "Response", "Sanctum", "SanctumGuard",
    "SessionGuard", "Socialite", "SocialiteException", "SocialiteManager", "SocialiteUser", "StatefulGuard",
    "Supabase", "TokenException", "TokenGuard", "UserProvider", "WorkOS", "jwt",
]
