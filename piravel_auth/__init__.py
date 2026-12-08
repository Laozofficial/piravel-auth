"""piravel-auth: every way a Piravel app authenticates, in one package.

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

from piravel_auth import jwt
from piravel_auth.access import Gate as GateClass
from piravel_auth.access import Policy, Response
from piravel_auth.authenticatable import Authenticatable, GenericUser, MustVerifyEmail
from piravel_auth.exceptions import (
    AuthenticationException,
    AuthorizationException,
    InvalidStateException,
    OAuthError,
    SocialiteException,
    TokenException,
)
from piravel_auth.guards import Guard, RequestGuard, SessionGuard, StatefulGuard, TokenGuard
from piravel_auth.hashing import Hash, HashManager
from piravel_auth.http import Http, HttpClient, HttpResponse
from piravel_auth.jwt import JwtGuard, Jwks
from piravel_auth.manager import Auth, AuthManager, GateFacade as Gate, Password, RequestAuth
from piravel_auth.passport import (
    AuthorizationServer,
    HasPassportTokens,
    OAuthAccessToken,
    OAuthAuthCode,
    OAuthClient,
    OAuthRefreshToken,
    Passport,
    PassportGuard,
)
from piravel_auth.passwords import PasswordBroker
from piravel_auth.providers import ArrayUserProvider, ModelUserProvider, UserProvider
from piravel_auth.sanctum import HasApiTokens, NewAccessToken, PersonalAccessToken, Sanctum, SanctumGuard
from piravel_auth.socialite import AbstractProvider, Socialite, SocialiteManager, SocialiteUser
from piravel_auth.services import (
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

__version__ = "0.0.1"

__all__ = [
    "AbstractProvider", "ArrayUserProvider", "Auth", "Auth0", "AuthManager", "AuthenticationException",
    "Authenticatable", "AuthorizationException", "AuthorizationServer", "Clerk", "Cognito", "Firebase", "Gate",
    "GateClass", "GenericOidc", "GenericUser", "Guard", "HasApiTokens", "HasPassportTokens", "Hash", "HashManager",
    "Http", "HttpClient", "HttpResponse", "InvalidStateException", "Jwks", "JwksGuard", "JwtGuard", "Keycloak",
    "ModelUserProvider", "MustVerifyEmail", "NewAccessToken", "OAuthAccessToken", "OAuthAuthCode", "OAuthClient",
    "OAuthError", "OAuthRefreshToken", "OidcClient", "Okta", "Passport", "PassportGuard", "Password", "PasswordBroker",
    "PersonalAccessToken", "Policy", "RequestAuth", "RequestGuard", "Response", "Sanctum", "SanctumGuard",
    "SessionGuard", "Socialite", "SocialiteException", "SocialiteManager", "SocialiteUser", "StatefulGuard",
    "Supabase", "TokenException", "TokenGuard", "UserProvider", "WorkOS", "jwt",
]
