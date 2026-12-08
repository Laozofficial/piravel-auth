"""Guards decide who the current user is.

    session   the browser login: user id in the session, optional remember-me cookie
    token     a plain API token column (`?api_token=` or `Authorization: Bearer`)
    request   whatever a callback says (`Auth.viaRequest`)

The token flavours (sanctum, jwt, passport, the hosted services) live in their own modules and
all extend `Guard`. A guard sees the request through three tiny interfaces the framework fills
in: the request (headers, input, cookies), the session (get, put, forget, regenerate) and the
cookie jar (queue, forget). Tests pass plain fakes.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any, Callable

from piravel_auth.exceptions import AuthenticationException
from piravel_auth.providers import UserProvider, hashToken


class Guard:
    def __init__(this, name: str, provider: UserProvider | None = None, request: Any = None) -> None:
        this.name = name
        this.provider = provider
        this.request = request
        this._user: Any = None
        this._resolved = False
        this.listeners: dict[str, list[Callable]] = {}

    # Who ---------------------------------------------------------------------------------------

    def user(this) -> Any:
        if not this._resolved:
            this._user = this.resolveUser()
            this._resolved = True
            if this._user is not None:
                this.fire("authenticated", this._user)
        return this._user

    def resolveUser(this) -> Any:
        return None

    def check(this) -> bool:
        return this.user() is not None

    def guest(this) -> bool:
        return not this.check()

    def hasUser(this) -> bool:
        return this._resolved and this._user is not None

    def id(this) -> Any:
        user = this.user()
        return user.getAuthIdentifier() if user is not None else None

    def authenticate(this) -> Any:
        user = this.user()
        if user is None:
            raise AuthenticationException(guards=[this.name])
        return user

    def setUser(this, user: Any) -> "Guard":
        this._user = user
        this._resolved = True
        return this

    def forgetUser(this) -> "Guard":
        this._user = None
        this._resolved = False
        return this

    def setRequest(this, request: Any) -> "Guard":
        this.request = request
        return this.forgetUser()

    def validate(this, credentials: dict[str, Any]) -> bool:
        if this.provider is None:
            return False
        user = this.provider.retrieveByCredentials(credentials)
        return user is not None and this.provider.validateCredentials(user, credentials)

    def getProvider(this) -> UserProvider | None:
        return this.provider

    def setProvider(this, provider: UserProvider) -> "Guard":
        this.provider = provider
        return this

    # Events --------------------------------------------------------------------------------------

    def listen(this, event: str, callback: Callable) -> "Guard":
        this.listeners.setdefault(event, []).append(callback)
        return this

    def fire(this, event: str, *payload: Any) -> None:
        for callback in this.listeners.get(event, []):
            callback(*payload)
        for callback in this.listeners.get("*", []):
            callback(event, *payload)

    # Helpers shared by the token guards -----------------------------------------------------------

    def bearerToken(this) -> str | None:
        if this.request is None:
            return None
        if hasattr(this.request, "bearerToken"):
            token = this.request.bearerToken()
            if token:
                return token
        header = _header(this.request, "authorization") or ""
        return header[7:].strip() if header.lower().startswith("bearer ") else None

    def basicCredentials(this) -> tuple[str, str] | None:
        header = _header(this.request, "authorization") or ""
        if not header.lower().startswith("basic "):
            return None
        try:
            decoded = base64.b64decode(header[6:].strip()).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        username, _separator, password = decoded.partition(":")
        return username, password


class StatefulGuard(Guard):
    """A guard that can log users in and out, not only read who they are."""

    def attempt(this, credentials: dict[str, Any], remember: bool = False) -> bool:
        raise NotImplementedError

    def once(this, credentials: dict[str, Any]) -> bool:
        raise NotImplementedError

    def login(this, user: Any, remember: bool = False) -> None:
        raise NotImplementedError

    def loginUsingId(this, identifier: Any, remember: bool = False) -> Any:
        raise NotImplementedError

    def onceUsingId(this, identifier: Any) -> Any:
        raise NotImplementedError

    def viaRemember(this) -> bool:
        return False

    def logout(this) -> None:
        raise NotImplementedError


class SessionGuard(StatefulGuard):
    REMEMBER_MINUTES = 60 * 24 * 365 * 5

    def __init__(this, name: str, provider: UserProvider, session: Any, request: Any = None, cookies: Any = None,
                 rememberDuration: int | None = None) -> None:
        super().__init__(name, provider, request)
        this.session = session
        this.cookies = cookies
        this.rememberDuration = rememberDuration or this.REMEMBER_MINUTES
        this.lastAttempted: Any = None
        this._viaRemember = False
        this._loggedOut = False

    def getName(this) -> str:
        return f"login_{this.name}_{hashlib.sha1(type(this).__name__.encode()).hexdigest()}"

    def getRecallerName(this) -> str:
        return f"remember_{this.name}_{hashlib.sha1(type(this).__name__.encode()).hexdigest()}"

    def resolveUser(this) -> Any:
        if this._loggedOut:
            return None
        identifier = this.session.get(this.getName()) if this.session is not None else None
        user = None
        if identifier is not None:
            user = this.provider.retrieveById(identifier)
        if user is None:
            user = this.userFromRecaller()
            if user is not None:
                this.updateSession(user.getAuthIdentifier())
                this.fire("login", user, True)
        return user

    # Remember me ---------------------------------------------------------------------------------

    def recaller(this) -> tuple[Any, str, str] | None:
        if this.request is None or this.cookies is None:
            return None
        raw = this.cookies.get(this.getRecallerName())
        if not raw or raw.count("|") < 2:
            return None
        identifier, token, passwordHash = raw.split("|", 2)
        return (identifier, token, passwordHash) if identifier and token else None

    def userFromRecaller(this) -> Any:
        recaller = this.recaller()
        if recaller is None:
            return None
        identifier, token, passwordHash = recaller
        user = this.provider.retrieveByToken(identifier, token)
        if user is None:
            return None
        currentHash = hashlib.sha256(str(user.getAuthPassword() or "").encode()).hexdigest()
        if passwordHash and passwordHash != currentHash:
            return None
        this._viaRemember = True
        return user

    def viaRemember(this) -> bool:
        return this._viaRemember

    def ensureRememberTokenIsSet(this, user: Any) -> None:
        if not user.getRememberToken():
            this.cycleRememberToken(user)

    def cycleRememberToken(this, user: Any) -> None:
        token = secrets.token_hex(30)
        this.provider.updateRememberToken(user, token)

    def queueRecallerCookie(this, user: Any) -> None:
        if this.cookies is None:
            return
        passwordHash = hashlib.sha256(str(user.getAuthPassword() or "").encode()).hexdigest()
        value = f"{user.getAuthIdentifier()}|{user.getRememberToken()}|{passwordHash}"
        this.cookies.queue(this.getRecallerName(), value, this.rememberDuration)

    # Logging in ----------------------------------------------------------------------------------

    def attempt(this, credentials: dict[str, Any], remember: bool = False) -> bool:
        this.fire("attempting", credentials, remember)
        this.lastAttempted = user = this.provider.retrieveByCredentials(credentials)
        if this.hasValidCredentials(user, credentials):
            this.provider.rehashPasswordIfRequired(user, credentials)
            this.login(user, remember)
            return True
        this.fire("failed", user, credentials)
        return False

    def attemptWhen(this, credentials: dict[str, Any], callbacks: Callable | list[Callable], remember: bool = False) -> bool:
        this.fire("attempting", credentials, remember)
        this.lastAttempted = user = this.provider.retrieveByCredentials(credentials)
        callbacks = callbacks if isinstance(callbacks, (list, tuple)) else [callbacks]
        if this.hasValidCredentials(user, credentials) and all(callback(user) for callback in callbacks):
            this.provider.rehashPasswordIfRequired(user, credentials)
            this.login(user, remember)
            return True
        this.fire("failed", user, credentials)
        return False

    def hasValidCredentials(this, user: Any, credentials: dict[str, Any]) -> bool:
        valid = user is not None and this.provider.validateCredentials(user, credentials)
        if valid:
            this.fire("validated", user)
        return valid

    def once(this, credentials: dict[str, Any]) -> bool:
        if this.validate(credentials):
            this.setUser(this.lastAttempted)
            return True
        return False

    def validate(this, credentials: dict[str, Any]) -> bool:
        this.lastAttempted = user = this.provider.retrieveByCredentials(credentials)
        return this.hasValidCredentials(user, credentials)

    def login(this, user: Any, remember: bool = False) -> None:
        this.updateSession(user.getAuthIdentifier())
        if remember:
            this.ensureRememberTokenIsSet(user)
            this.queueRecallerCookie(user)
        this.setUser(user)
        this._loggedOut = False
        this.fire("login", user, remember)

    def updateSession(this, identifier: Any) -> None:
        if this.session is None:
            return
        this.session.put(this.getName(), identifier)
        regenerate = getattr(this.session, "regenerate", None) or getattr(this.session, "migrate", None)
        if callable(regenerate):
            regenerate(True)

    def loginUsingId(this, identifier: Any, remember: bool = False) -> Any:
        user = this.provider.retrieveById(identifier)
        if user is None:
            return False
        this.login(user, remember)
        return user

    def onceUsingId(this, identifier: Any) -> Any:
        user = this.provider.retrieveById(identifier)
        if user is None:
            return False
        this.setUser(user)
        return user

    def basic(this, field: str = "email", extraConditions: dict[str, Any] | None = None) -> None:
        """HTTP Basic auth against the provider. Raises AuthenticationException when it fails so the
        framework can answer 401 with a WWW-Authenticate header."""
        if this.check():
            return
        if not this.attemptBasic(field, extraConditions):
            raise AuthenticationException("Invalid credentials.", guards=[this.name])

    def onceBasic(this, field: str = "email", extraConditions: dict[str, Any] | None = None) -> None:
        pair = this.basicCredentials()
        if pair is None or not this.once({field: pair[0], "password": pair[1], **(extraConditions or {})}):
            raise AuthenticationException("Invalid credentials.", guards=[this.name])

    def attemptBasic(this, field: str, extraConditions: dict[str, Any] | None = None) -> bool:
        pair = this.basicCredentials()
        if pair is None:
            return False
        return this.attempt({field: pair[0], "password": pair[1], **(extraConditions or {})})

    def logout(this) -> None:
        user = this.user()
        this.clearUserDataFromStorage()
        if user is not None and user.getRememberToken():
            this.cycleRememberToken(user)
        if user is not None:
            this.fire("logout", user)
        this._user = None
        this._resolved = True
        this._loggedOut = True

    def logoutCurrentDevice(this) -> None:
        user = this.user()
        this.clearUserDataFromStorage()
        if user is not None:
            this.fire("logout", user)
        this._user = None
        this._resolved = True
        this._loggedOut = True

    def logoutOtherDevices(this, password: str) -> Any:
        user = this.user()
        if user is None:
            return None
        this.provider.rehashPasswordIfRequired(user, {"password": password}, force=True)
        if this.recaller() is not None:
            this.queueRecallerCookie(user)
        return user

    def clearUserDataFromStorage(this) -> None:
        if this.session is not None:
            this.session.forget(this.getName())
        if this.cookies is not None and this.recaller() is not None:
            this.cookies.forget(this.getRecallerName())

    def getLastAttempted(this) -> Any:
        return this.lastAttempted


class TokenGuard(Guard):
    """Laravel's `token` driver: one random string per user in an `api_token` column."""

    def __init__(this, name: str, provider: UserProvider, request: Any = None, inputKey: str = "api_token",
                 storageKey: str = "api_token", hash: bool = False) -> None:
        super().__init__(name, provider, request)
        this.inputKey = inputKey
        this.storageKey = storageKey
        this.hash = hash

    def getTokenForRequest(this) -> str | None:
        if this.request is None:
            return None
        token = _input(this.request, this.inputKey)
        if not token:
            token = this.bearerToken()
        if not token:
            pair = this.basicCredentials()
            token = pair[1] if pair else None
        return token or None

    def resolveUser(this) -> Any:
        token = this.getTokenForRequest()
        if not token:
            return None
        return this.provider.retrieveByCredentials({this.storageKey: hashToken(token) if this.hash else token})

    def validate(this, credentials: dict[str, Any]) -> bool:
        token = credentials.get(this.inputKey)
        if not token:
            return False
        return this.provider.retrieveByCredentials({this.storageKey: hashToken(token) if this.hash else token}) is not None


class RequestGuard(Guard):
    """`Auth.viaRequest('custom', lambda request, provider: ...)`."""

    def __init__(this, name: str, callback: Callable, request: Any = None, provider: UserProvider | None = None) -> None:
        super().__init__(name, provider, request)
        this.callback = callback

    def resolveUser(this) -> Any:
        try:
            return this.callback(this.request, this.provider)
        except TypeError:
            return this.callback(this.request)

    def validate(this, credentials: dict[str, Any]) -> bool:
        return this.callback(credentials.get("request", this.request), this.provider) is not None


def _header(request: Any, name: str) -> str | None:
    if request is None:
        return None
    if hasattr(request, "header"):
        return request.header(name)
    headers = getattr(request, "headers", {}) or {}
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _input(request: Any, key: str) -> Any:
    for method in ("query", "input"):
        getter = getattr(request, method, None)
        if callable(getter):
            value = getter(key)
            if value not in (None, "", {}):
                return value
    return None


def _cookie(request: Any, name: str) -> Any:
    getter = getattr(request, "cookie", None)
    if callable(getter):
        return getter(name)
    cookies = getattr(request, "cookies", {}) or {}
    return cookies.get(name)
