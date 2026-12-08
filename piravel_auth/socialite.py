"""Socialite: log in with GitHub, Google, Facebook, GitLab, Discord, Microsoft, LinkedIn, X,
Bitbucket, Slack, Apple, or any OpenID Connect issuer.

    return redirect(Socialite.driver('github').redirect())        # /auth/github
    githubUser = Socialite.driver('github').user()                 # /auth/github/callback
    user = User.firstOrCreate({'github_id': githubUser.id}, {...})

config/services.py:

    'github': {'client_id': env('GITHUB_CLIENT_ID'), 'client_secret': env('GITHUB_CLIENT_SECRET'),
               'redirect': '/auth/github/callback'}

Every provider is the same OAuth 2.0 dance; subclasses only know three URLs and how to read
the profile. `Socialite.extend('acme', factory)` adds one.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any, Callable
from urllib.parse import urlencode

from piravel_auth import jwt
from piravel_auth.exceptions import InvalidStateException, SocialiteException
from piravel_auth.http import Http


class SocialiteUser:
    def __init__(this, raw: dict[str, Any], **attributes: Any) -> None:
        this.raw = raw
        this.id = attributes.get("id")
        this.nickname = attributes.get("nickname")
        this.name = attributes.get("name")
        this.email = attributes.get("email")
        this.avatar = attributes.get("avatar")
        this.token: str | None = None
        this.refreshToken: str | None = None
        this.expiresIn: int | None = None
        this.approvedScopes: list[str] = []
        this.idToken: str | None = None
        this.claims: dict[str, Any] = {}

    def getId(this) -> Any:
        return this.id

    def getNickname(this) -> str | None:
        return this.nickname

    def getName(this) -> str | None:
        return this.name

    def getEmail(this) -> str | None:
        return this.email

    def getAvatar(this) -> str | None:
        return this.avatar

    def getRaw(this) -> dict[str, Any]:
        return this.raw

    def setToken(this, token: str | None) -> "SocialiteUser":
        this.token = token
        return this

    def setRefreshToken(this, token: str | None) -> "SocialiteUser":
        this.refreshToken = token
        return this

    def setExpiresIn(this, seconds: int | None) -> "SocialiteUser":
        this.expiresIn = int(seconds) if seconds is not None else None
        return this

    def setApprovedScopes(this, scopes: list[str]) -> "SocialiteUser":
        this.approvedScopes = list(scopes)
        return this

    def toDict(this) -> dict[str, Any]:
        return {"id": this.id, "nickname": this.nickname, "name": this.name, "email": this.email, "avatar": this.avatar}

    def __repr__(this) -> str:
        return f"SocialiteUser({this.toDict()!r})"


class AbstractProvider:
    scopes: list[str] = []
    scopeSeparator = " "
    usesPKCE = False
    stateless_ = False

    def __init__(this, clientId: str, clientSecret: str | None, redirectUrl: str, request: Any = None,
                 session: Any = None, http: Any = None, scopes: list[str] | None = None, parameters: dict[str, Any] | None = None) -> None:
        this.clientId = clientId
        this.clientSecret = clientSecret
        this.redirectUrl_ = redirectUrl
        this.request = request
        this.session = session
        this.http = http or Http
        this.scopes = list(scopes) if scopes is not None else list(type(this).scopes)
        this.parameters = dict(parameters or {})
        this._user: SocialiteUser | None = None

    # URLs each provider knows ---------------------------------------------------------------------

    def getAuthUrl(this, state: str | None) -> str:
        raise NotImplementedError

    def getTokenUrl(this) -> str:
        raise NotImplementedError

    def getUserByToken(this, token: str) -> dict[str, Any]:
        raise NotImplementedError

    def mapUserToObject(this, user: dict[str, Any]) -> SocialiteUser:
        raise NotImplementedError

    # Fluent configuration --------------------------------------------------------------------------

    def setScopes(this, scopes: list[str]) -> "AbstractProvider":
        this.scopes = list(scopes)
        return this

    def addScopes(this, *scopes: str) -> "AbstractProvider":  # Laravel: scopes()
        for scope in scopes:
            if scope not in this.scopes:
                this.scopes.append(scope)
        return this

    def getScopes(this) -> list[str]:
        return this.scopes

    def with_(this, parameters: dict[str, Any]) -> "AbstractProvider":
        this.parameters.update(parameters)
        return this

    def redirectUrl(this, url: str) -> "AbstractProvider":
        this.redirectUrl_ = url
        return this

    def stateless(this) -> "AbstractProvider":
        this.stateless_ = True
        return this

    def enablePKCE(this) -> "AbstractProvider":
        this.usesPKCE = True
        return this

    def setRequest(this, request: Any, session: Any = None) -> "AbstractProvider":
        this.request = request
        if session is not None:
            this.session = session
        return this

    def setHttpClient(this, http: Any) -> "AbstractProvider":
        this.http = http
        return this

    # The dance ---------------------------------------------------------------------------------------

    def redirect(this) -> str:
        """The URL to send the browser to. The framework wraps it in a redirect response."""
        state = None
        if not this.stateless_:
            state = secrets.token_urlsafe(32)
            this._sessionPut("state", state)
        if this.usesPKCE:
            verifier = secrets.token_urlsafe(64)[:96]
            this._sessionPut("code_verifier", verifier)
        return this.getAuthUrl(state)

    def buildAuthUrlFromBase(this, url: str, state: str | None) -> str:
        return url + "?" + urlencode(this.getCodeFields(state))

    def getCodeFields(this, state: str | None) -> dict[str, Any]:
        fields = {"client_id": this.clientId, "redirect_uri": this.redirectUrl_, "scope": this.formatScopes(),
                  "response_type": "code"}
        if state is not None:
            fields["state"] = state
        if this.usesPKCE:
            verifier = this._sessionGet("code_verifier")
            fields["code_challenge"] = jwt.b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
            fields["code_challenge_method"] = "S256"
        fields.update(this.parameters)
        return fields

    def formatScopes(this) -> str:
        return this.scopeSeparator.join(this.scopes)

    def user(this) -> SocialiteUser:
        if this._user is not None:
            return this._user
        if this.hasInvalidState():
            raise InvalidStateException()
        error = _input(this.request, "error")
        if error:
            raise SocialiteException(_input(this.request, "error_description") or f"The provider answered: {error}")
        code = this.getCode()
        if not code:
            raise SocialiteException("No authorization code came back from the provider.")
        response = this.getAccessTokenResponse(code)
        token = response.get("access_token")
        if not token and not response.get("id_token"):
            raise SocialiteException(response.get("error_description") or response.get("error") or "No access token in the provider's answer.")
        user = this.userFromTokenResponse(response)
        this._user = user.setToken(token).setRefreshToken(response.get("refresh_token")) \
            .setExpiresIn(response.get("expires_in")).setApprovedScopes(this.parseApprovedScopes(response))
        return this._user

    def userFromTokenResponse(this, response: dict[str, Any]) -> SocialiteUser:
        raw = this.getUserByToken(response["access_token"])
        return this.mapUserToObject(raw)

    def userFromToken(this, token: str) -> SocialiteUser:
        user = this.mapUserToObject(this.getUserByToken(token))
        return user.setToken(token)

    def getCode(this) -> str | None:
        return _input(this.request, "code")

    def hasInvalidState(this) -> bool:
        if this.stateless_:
            return False
        expected = this._sessionPull("state")
        given = _input(this.request, "state")
        return not expected or not given or not secrets.compare_digest(str(expected), str(given))

    def getAccessTokenResponse(this, code: str) -> dict[str, Any]:
        reply = this.http.post(this.getTokenUrl(), data=this.getTokenFields(code), headers=this.tokenHeaders())
        data = reply.json()
        if not reply.ok and "error" not in data:
            raise SocialiteException(f"The token endpoint answered HTTP {reply.status}.")
        return data

    def tokenHeaders(this) -> dict[str, str]:
        return {"Accept": "application/json"}

    def getTokenFields(this, code: str) -> dict[str, Any]:
        fields = {"grant_type": "authorization_code", "client_id": this.clientId, "code": code,
                  "redirect_uri": this.redirectUrl_}
        if this.clientSecret:
            fields["client_secret"] = this.clientSecret
        if this.usesPKCE:
            fields["code_verifier"] = this._sessionPull("code_verifier")
        return fields

    def refreshToken(this, refreshToken: str) -> dict[str, Any]:
        fields = {"grant_type": "refresh_token", "refresh_token": refreshToken, "client_id": this.clientId}
        if this.clientSecret:
            fields["client_secret"] = this.clientSecret
        return this.http.post(this.getTokenUrl(), data=fields, headers=this.tokenHeaders()).json()

    def parseApprovedScopes(this, response: dict[str, Any]) -> list[str]:
        scope = response.get("scope")
        if not scope:
            return []
        return scope.replace(",", " ").split() if isinstance(scope, str) else list(scope)

    # Session helpers -------------------------------------------------------------------------------------

    def _key(this, name: str) -> str:
        return f"socialite_{type(this).__name__.lower()}_{name}"

    def _sessionPut(this, name: str, value: Any) -> None:
        if this.session is None:
            raise SocialiteException("Socialite needs a session; call stateless() when there is none.")
        this.session.put(this._key(name), value)

    def _sessionGet(this, name: str) -> Any:
        return this.session.get(this._key(name)) if this.session is not None else None

    def _sessionPull(this, name: str) -> Any:
        if this.session is None:
            return None
        pull = getattr(this.session, "pull", None)
        if callable(pull):
            return pull(this._key(name))
        value = this.session.get(this._key(name))
        this.session.forget(this._key(name))
        return value


class GitHubProvider(AbstractProvider):
    scopes = ["user:email"]
    scopeSeparator = ","

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://github.com/login/oauth/authorize", state)

    def getTokenUrl(this):
        return "https://github.com/login/oauth/access_token"

    def getUserByToken(this, token):
        user = this.http.get("https://api.github.com/user", bearer=token).json()
        if not user.get("email") and "user:email" in this.scopes:
            emails = this.http.get("https://api.github.com/user/emails", bearer=token).json()
            if isinstance(emails, list):
                primary = next((row for row in emails if row.get("primary") and row.get("verified")), None)
                user["email"] = (primary or (emails[0] if emails else {})).get("email")
        return user

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("id"), nickname=user.get("login"), name=user.get("name"),
                             email=user.get("email"), avatar=user.get("avatar_url"))


class GoogleProvider(AbstractProvider):
    scopes = ["openid", "profile", "email"]

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://accounts.google.com/o/oauth2/v2/auth", state)

    def getTokenUrl(this):
        return "https://oauth2.googleapis.com/token"

    def getUserByToken(this, token):
        return this.http.get("https://www.googleapis.com/oauth2/v3/userinfo", bearer=token).json()

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("sub"), nickname=user.get("nickname"), name=user.get("name"),
                             email=user.get("email"), avatar=user.get("picture"))


class FacebookProvider(AbstractProvider):
    scopes = ["email"]
    scopeSeparator = ","
    fields = ["name", "email", "gender", "verified", "link"]

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://www.facebook.com/v19.0/dialog/oauth", state)

    def getTokenUrl(this):
        return "https://graph.facebook.com/v19.0/oauth/access_token"

    def getUserByToken(this, token):
        return this.http.get("https://graph.facebook.com/v19.0/me", params={"fields": ",".join(this.fields)}, bearer=token).json()

    def mapUserToObject(this, user):
        avatar = f"https://graph.facebook.com/v19.0/{user.get('id')}/picture?type=normal" if user.get("id") else None
        return SocialiteUser(user, id=user.get("id"), name=user.get("name"), email=user.get("email"), avatar=avatar)


class GitLabProvider(AbstractProvider):
    scopes = ["read_user"]

    def __init__(this, *arguments, host: str = "https://gitlab.com", **options):
        super().__init__(*arguments, **options)
        this.host = host.rstrip("/")

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase(f"{this.host}/oauth/authorize", state)

    def getTokenUrl(this):
        return f"{this.host}/oauth/token"

    def getUserByToken(this, token):
        return this.http.get(f"{this.host}/api/v4/user", bearer=token).json()

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("id"), nickname=user.get("username"), name=user.get("name"),
                             email=user.get("email"), avatar=user.get("avatar_url"))


class DiscordProvider(AbstractProvider):
    scopes = ["identify", "email"]

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://discord.com/oauth2/authorize", state)

    def getTokenUrl(this):
        return "https://discord.com/api/oauth2/token"

    def getUserByToken(this, token):
        return this.http.get("https://discord.com/api/users/@me", bearer=token).json()

    def mapUserToObject(this, user):
        avatar = f"https://cdn.discordapp.com/avatars/{user.get('id')}/{user.get('avatar')}.png" if user.get("avatar") else None
        return SocialiteUser(user, id=user.get("id"), nickname=user.get("username"), name=user.get("global_name") or user.get("username"),
                             email=user.get("email"), avatar=avatar)


class MicrosoftProvider(AbstractProvider):
    scopes = ["openid", "profile", "email", "User.Read"]

    def __init__(this, *arguments, tenant: str = "common", **options):
        super().__init__(*arguments, **options)
        this.tenant = tenant

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase(f"https://login.microsoftonline.com/{this.tenant}/oauth2/v2.0/authorize", state)

    def getTokenUrl(this):
        return f"https://login.microsoftonline.com/{this.tenant}/oauth2/v2.0/token"

    def getUserByToken(this, token):
        return this.http.get("https://graph.microsoft.com/v1.0/me", bearer=token).json()

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("id"), nickname=user.get("userPrincipalName"), name=user.get("displayName"),
                             email=user.get("mail") or user.get("userPrincipalName"), avatar=None)


class LinkedInProvider(AbstractProvider):
    scopes = ["openid", "profile", "email"]

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://www.linkedin.com/oauth/v2/authorization", state)

    def getTokenUrl(this):
        return "https://www.linkedin.com/oauth/v2/accessToken"

    def getUserByToken(this, token):
        return this.http.get("https://api.linkedin.com/v2/userinfo", bearer=token).json()

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("sub"), name=user.get("name"), email=user.get("email"), avatar=user.get("picture"))


class XProvider(AbstractProvider):
    """X (Twitter) OAuth 2.0 with PKCE, which X requires."""

    scopes = ["users.read", "tweet.read"]
    usesPKCE = True

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://x.com/i/oauth2/authorize", state)

    def getTokenUrl(this):
        return "https://api.x.com/2/oauth2/token"

    def tokenHeaders(this):
        headers = super().tokenHeaders()
        if this.clientSecret:
            import base64

            headers["Authorization"] = "Basic " + base64.b64encode(f"{this.clientId}:{this.clientSecret}".encode()).decode()
        return headers

    def getUserByToken(this, token):
        return this.http.get("https://api.x.com/2/users/me", params={"user.fields": "profile_image_url,name,username"}, bearer=token).json().get("data", {})

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("id"), nickname=user.get("username"), name=user.get("name"),
                             email=None, avatar=user.get("profile_image_url"))


TwitterProvider = XProvider


class BitbucketProvider(AbstractProvider):
    scopes = ["account", "email"]

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://bitbucket.org/site/oauth2/authorize", state)

    def getTokenUrl(this):
        return "https://bitbucket.org/site/oauth2/access_token"

    def getUserByToken(this, token):
        user = this.http.get("https://api.bitbucket.org/2.0/user", bearer=token).json()
        emails = this.http.get("https://api.bitbucket.org/2.0/user/emails", bearer=token).json().get("values", [])
        primary = next((row for row in emails if row.get("is_primary")), emails[0] if emails else {})
        user["email"] = primary.get("email")
        return user

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("uuid"), nickname=user.get("username"), name=user.get("display_name"),
                             email=user.get("email"), avatar=(user.get("links", {}).get("avatar", {}) or {}).get("href"))


class SlackProvider(AbstractProvider):
    scopes = ["openid", "profile", "email"]

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase("https://slack.com/openid/connect/authorize", state)

    def getTokenUrl(this):
        return "https://slack.com/api/openid.connect.token"

    def getUserByToken(this, token):
        return this.http.get("https://slack.com/api/openid.connect.userInfo", bearer=token).json()

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("sub"), name=user.get("name"), email=user.get("email"), avatar=user.get("picture"))


class OpenIdProvider(AbstractProvider):
    """Any OpenID Connect issuer, found through its discovery document. Reads the profile from the
    id_token when the issuer signs with RS256, otherwise from the userinfo endpoint."""

    scopes = ["openid", "profile", "email"]

    def __init__(this, *arguments, issuer: str, **options):
        super().__init__(*arguments, **options)
        this.issuer = issuer.rstrip("/")
        this._discovery: dict[str, Any] | None = None
        this._jwks: jwt.Jwks | None = None

    def discovery(this) -> dict[str, Any]:
        if this._discovery is None:
            reply = this.http.get(f"{this.issuer}/.well-known/openid-configuration")
            if not reply.ok:
                raise SocialiteException(f"Could not read the OpenID configuration of {this.issuer}.")
            this._discovery = reply.json()
        return this._discovery

    def jwks(this) -> jwt.Jwks:
        if this._jwks is None:
            this._jwks = jwt.Jwks(this.discovery()["jwks_uri"], http=this.http)
        return this._jwks

    def getCodeFields(this, state):
        fields = super().getCodeFields(state)
        nonce = secrets.token_urlsafe(16)
        if this.session is not None and not this.stateless_:
            this._sessionPut("nonce", nonce)
            fields["nonce"] = nonce
        return fields

    def getAuthUrl(this, state):
        return this.buildAuthUrlFromBase(this.discovery()["authorization_endpoint"], state)

    def getTokenUrl(this):
        return this.discovery()["token_endpoint"]

    def userFromTokenResponse(this, response):
        idToken = response.get("id_token")
        claims: dict[str, Any] = {}
        if idToken:
            claims = this.verifyIdToken(idToken)
        raw = dict(claims)
        if response.get("access_token") and this.discovery().get("userinfo_endpoint"):
            raw.update(this.getUserByToken(response["access_token"]))
        user = this.mapUserToObject(raw)
        user.idToken = idToken
        user.claims = claims
        return user

    def verifyIdToken(this, idToken: str) -> dict[str, Any]:
        header = jwt.header(idToken)
        claims = jwt.decode(idToken, None, [header.get("alg", "RS256")], audience=this.clientId,
                            issuer=this.discovery().get("issuer", this.issuer), jwks=this.jwks(), leeway=60)
        expectedNonce = this._sessionPull("nonce") if not this.stateless_ else None
        if expectedNonce and claims.get("nonce") != expectedNonce:
            raise SocialiteException("The id_token nonce did not match.")
        return claims

    def getUserByToken(this, token):
        return this.http.get(this.discovery()["userinfo_endpoint"], bearer=token).json()

    def mapUserToObject(this, user):
        return SocialiteUser(user, id=user.get("sub"), nickname=user.get("preferred_username"), name=user.get("name"),
                             email=user.get("email"), avatar=user.get("picture"))


class AppleProvider(OpenIdProvider):
    """Sign in with Apple. The client secret is a JWT signed with your .p8 key (ES256), so this
    provider needs the cryptography extra. Pass `team_id`, `key_id` and `private_key` in config."""

    scopes = ["name", "email"]

    def __init__(this, *arguments, teamId: str = "", keyId: str = "", privateKey: str = "", **options):
        options.setdefault("issuer", "https://appleid.apple.com")
        super().__init__(*arguments, **options)
        this.teamId, this.keyId, this.privateKey = teamId, keyId, privateKey

    def getCodeFields(this, state):
        fields = super().getCodeFields(state)
        fields["response_mode"] = "form_post"
        return fields

    def getTokenFields(this, code):
        fields = super().getTokenFields(code)
        now = int(time.time())
        fields["client_secret"] = jwt.encode({"iss": this.teamId, "iat": now, "exp": now + 3600,
                                              "aud": "https://appleid.apple.com", "sub": this.clientId},
                                             this.privateKey, "ES256", {"kid": this.keyId})
        return fields

    def userFromTokenResponse(this, response):
        claims = this.verifyIdToken(response["id_token"])
        user = this.mapUserToObject(claims)
        user.idToken = response["id_token"]
        user.claims = claims
        return user


PROVIDERS: dict[str, type[AbstractProvider]] = {
    "github": GitHubProvider, "google": GoogleProvider, "facebook": FacebookProvider, "gitlab": GitLabProvider,
    "discord": DiscordProvider, "microsoft": MicrosoftProvider, "azure": MicrosoftProvider, "linkedin": LinkedInProvider,
    "x": XProvider, "twitter": XProvider, "bitbucket": BitbucketProvider, "slack": SlackProvider,
    "oidc": OpenIdProvider, "openid": OpenIdProvider, "apple": AppleProvider,
}

EXTRA_OPTIONS = {"gitlab": ["host"], "microsoft": ["tenant"], "azure": ["tenant"], "oidc": ["issuer"], "openid": ["issuer"],
                 "apple": ["teamId", "keyId", "privateKey"]}


class SocialiteManager:
    def __init__(this) -> None:
        this.config: dict[str, dict[str, Any]] = {}
        this.custom: dict[str, Callable] = {}
        this.requestResolver: Callable[[], tuple[Any, Any]] = lambda: (None, None)
        this.urlResolver: Callable[[str], str] = lambda url: url
        this.http: Any = None

    def configure(this, services: dict[str, dict[str, Any]]) -> "SocialiteManager":
        this.config = {name: dict(settings) for name, settings in (services or {}).items() if isinstance(settings, dict)}
        return this

    def extend(this, name: str, factory: Callable) -> "SocialiteManager":
        this.custom[name] = factory
        return this

    def driver(this, name: str, settings: dict[str, Any] | None = None) -> AbstractProvider:
        settings = {**this.config.get(name, {}), **(settings or {})}
        request, session = this.requestResolver()
        if name in this.custom:
            return this.custom[name](settings, request, session)
        driver = settings.get("driver", name)
        providerClass = PROVIDERS.get(driver)
        if providerClass is None:
            raise ValueError(f"Socialite driver [{name}] is not supported. Add it to config/services.py with a known driver, or Socialite.extend().")
        if not settings.get("client_id"):
            raise ValueError(f"Socialite driver [{name}] has no client_id. Add it to config/services.py.")
        extras = {}
        for option in EXTRA_OPTIONS.get(driver, []):
            snake = "".join("_" + letter.lower() if letter.isupper() else letter for letter in option)
            if option in settings or snake in settings:
                extras[option] = settings.get(option, settings.get(snake))
        provider = providerClass(settings["client_id"], settings.get("client_secret"), this.urlResolver(settings.get("redirect", "")),
                                 request, session, this.http, settings.get("scopes"), settings.get("parameters"), **extras)
        if settings.get("stateless"):
            provider.stateless()
        if settings.get("pkce"):
            provider.enablePKCE()
        return provider

    def buildProvider(this, providerClass: type[AbstractProvider], settings: dict[str, Any]) -> AbstractProvider:
        request, session = this.requestResolver()
        return providerClass(settings["client_id"], settings.get("client_secret"), settings.get("redirect", ""), request, session, this.http)

    __call__ = driver


class _SocialiteFacade(type):
    def __getattr__(cls, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(socialite, name)


socialite = SocialiteManager()


class Socialite(metaclass=_SocialiteFacade):
    """`Socialite.driver('github').redirect()`; `Socialite.configure(config('services'))`."""


def _input(request: Any, key: str) -> Any:
    if request is None:
        return None
    if isinstance(request, dict):
        return request.get(key)
    for method in ("input", "query"):
        getter = getattr(request, method, None)
        if callable(getter):
            value = getter(key)
            if value not in (None, ""):
                return value
    return None
