"""AuthManager and the `Auth` facade.

config/auth.py has Laravel's shape:

    config = {
        'defaults': {'guard': 'web', 'passwords': 'users'},
        'guards': {
            'web': {'driver': 'session', 'provider': 'users'},
            'api': {'driver': 'sanctum', 'provider': 'users'},
        },
        'providers': {'users': {'driver': 'model', 'model': 'app.Models.User'}},
        'passwords': {'users': {'provider': 'users', 'table': 'password_reset_tokens', 'expire': 60, 'throttle': 60}},
    }

Drivers out of the box: session, token, request, sanctum, jwt, passport, jwks, oidc, workos,
auth0, clerk, firebase, supabase, okta, keycloak. `Auth.extend()` adds more.

One manager holds the configuration. For each request the framework calls
`manager.forRequest(request, session, cookies)`, which gives a RequestAuth that caches resolved
guards for that request only. `Auth` is the facade; it asks `Auth.resolver()` for the current
RequestAuth, so a framework can keep one per request in its context object.
"""

from __future__ import annotations

import importlib
from typing import Any, Callable

from venom_auth.access import Gate
from venom_auth.guards import Guard, RequestGuard, SessionGuard, TokenGuard
from venom_auth.passwords import PasswordBrokerManager
from venom_auth.providers import ArrayUserProvider, ModelUserProvider, UserProvider


class AuthManager:
    def __init__(this, config: dict[str, Any] | None = None) -> None:
        this.config: dict[str, Any] = {}
        this.customGuards: dict[str, Callable] = {}
        this.customProviders: dict[str, Callable] = {}
        this.providerInstances: dict[str, UserProvider] = {}
        this.listeners: dict[str, list[Callable]] = {}
        this.passwords = PasswordBrokerManager(this)
        this.gate = Gate(lambda: this.current().user())
        this.modelResolver: Callable[[str], type] = _importDotted
        this._current: RequestAuth | None = None
        this.configure(config or {})

    def configure(this, config: dict[str, Any]) -> "AuthManager":
        this.config = dict(config or {})
        this.config.setdefault("defaults", {"guard": "web", "passwords": "users"})
        this.config.setdefault("guards", {"web": {"driver": "session", "provider": "users"}})
        this.config.setdefault("providers", {"users": {"driver": "array", "users": []}})
        this.config.setdefault("passwords", {})
        this.providerInstances = {}
        this.passwords.configure(this.config["passwords"], this.config["defaults"].get("passwords"))
        this._current = None
        return this

    # Defaults ------------------------------------------------------------------------------------

    def getDefaultDriver(this) -> str:
        return this.config["defaults"].get("guard", "web")

    def setDefaultDriver(this, name: str) -> None:
        this.config["defaults"]["guard"] = name

    shouldUse = setDefaultDriver

    def guardConfig(this, name: str) -> dict[str, Any]:
        settings = this.config["guards"].get(name)
        if settings is None:
            raise ValueError(f"Auth guard [{name}] is not defined in config/auth.py.")
        return settings

    # Providers -----------------------------------------------------------------------------------

    def createUserProvider(this, name: str | None = None) -> UserProvider | None:
        if name is None:
            name = this.getDefaultUserProvider()
        if name is None:
            return None
        if name not in this.providerInstances:
            settings = this.config["providers"].get(name)
            if settings is None:
                raise ValueError(f"Authentication user provider [{name}] is not defined.")
            this.providerInstances[name] = this._buildProvider(name, dict(settings))
        return this.providerInstances[name]

    def _buildProvider(this, name: str, settings: dict[str, Any]) -> UserProvider:
        driver = settings.get("driver", "model")
        if driver in this.customProviders:
            return this.customProviders[driver](settings)
        if driver == "model":
            model = settings.get("model")
            if isinstance(model, str):
                model = this.modelResolver(model)
            if model is None:
                raise ValueError(f"Provider [{name}] needs a model.")
            return ModelUserProvider(model)
        if driver == "array":
            return ArrayUserProvider(settings.get("users", []))
        raise ValueError(f"Authentication user provider driver [{driver}] is not defined.")

    def getDefaultUserProvider(this) -> str | None:
        guard = this.config["guards"].get(this.getDefaultDriver(), {})
        provider = guard.get("provider")
        if provider is None and this.config["providers"]:
            provider = next(iter(this.config["providers"]))
        return provider

    def provider(this, driver: str, factory: Callable[[dict], UserProvider]) -> "AuthManager":
        this.customProviders[driver] = factory
        this.providerInstances = {}
        return this

    def setProvider(this, name: str, provider: UserProvider) -> "AuthManager":
        this.providerInstances[name] = provider
        this.config["providers"].setdefault(name, {"driver": "instance"})
        return this

    # Guards --------------------------------------------------------------------------------------

    def extend(this, driver: str, factory: Callable) -> "AuthManager":
        """factory(name, config, scope) -> Guard. `scope` is the RequestAuth with request, session,
        cookies and the manager."""
        this.customGuards[driver] = factory
        return this

    def viaRequest(this, driver: str, callback: Callable) -> "AuthManager":
        return this.extend(driver, lambda name, settings, scope: RequestGuard(
            name, callback, scope.request, this.createUserProvider(settings.get("provider"))))

    def buildGuard(this, name: str, scope: "RequestAuth") -> Guard:
        settings = dict(this.guardConfig(name))
        driver = settings.get("driver", "session")
        provider = this.createUserProvider(settings.get("provider")) if settings.get("provider") or driver in ("session", "token") else None
        if driver in this.customGuards:
            guard = this.customGuards[driver](name, settings, scope)
        elif driver == "session":
            guard = SessionGuard(name, provider, scope.session, scope.request, scope.cookies,
                                 settings.get("remember"))
        elif driver == "token":
            guard = TokenGuard(name, provider, scope.request, settings.get("input_key", "api_token"),
                               settings.get("storage_key", "api_token"), bool(settings.get("hash", False)))
        else:
            factory = _builtInGuardFactory(driver)
            if factory is None:
                raise ValueError(f"Auth driver [{driver}] for guard [{name}] is not defined.")
            guard = factory(name, settings, scope, provider, this)
        for event, callbacks in this.listeners.items():
            for callback in callbacks:
                guard.listen(event, callback)
        return guard

    def listen(this, event: str, callback: Callable) -> "AuthManager":
        """Hear login / logout / failed / attempting / authenticated from every guard."""
        this.listeners.setdefault(event, []).append(callback)
        return this

    # Requests ------------------------------------------------------------------------------------

    def forRequest(this, request: Any = None, session: Any = None, cookies: Any = None) -> "RequestAuth":
        scope = RequestAuth(this, request, session, cookies)
        this._current = scope
        return scope

    def current(this) -> "RequestAuth":
        if this._current is None:
            this._current = RequestAuth(this)
        return this._current

    def useResolver(this, resolver: Callable[[], "RequestAuth"]) -> None:
        this.current = resolver  # type: ignore[method-assign]

    # Passwords and access --------------------------------------------------------------------------

    def broker(this, name: str | None = None):
        return this.passwords.broker(name)

    def __getattr__(this, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(this.current(), name)


class RequestAuth:
    """Everything auth knows during one request: the guards it has resolved so far."""

    def __init__(this, manager: AuthManager, request: Any = None, session: Any = None, cookies: Any = None) -> None:
        this.manager = manager
        this.request = request
        this.session = session
        this.cookies = cookies
        this.guards: dict[str, Guard] = {}
        this._shouldUse: str | None = None

    def guard(this, name: str | None = None) -> Guard:
        name = name or this._shouldUse or this.manager.getDefaultDriver()
        if name not in this.guards:
            this.guards[name] = this.manager.buildGuard(name, this)
        return this.guards[name]

    def shouldUse(this, name: str) -> None:
        this._shouldUse = name

    def setRequest(this, request: Any) -> "RequestAuth":
        this.request = request
        for guard in this.guards.values():
            guard.setRequest(request)
        return this

    def userResolver(this) -> Callable[[str | None], Any]:
        return lambda guard=None: this.guard(guard).user()

    def gate(this) -> Gate:
        return this.manager.gate

    def __call__(this, guard: str | None = None) -> "RequestAuth":
        """auth() is auth, as Laravel's auth() helper is: `auth().user()` and `auth.user()` both work.
        auth('api') switches to that guard for this request, like Auth::shouldUse('api')."""
        if guard is None:
            return this
        scoped = RequestAuth(this.manager, this.request, this.session, this.cookies)
        scoped.guards = this.guards
        scoped._shouldUse = guard
        return scoped

    # The default guard's methods, written out so editors and type checkers know them.
    # Anything else a guard offers still reaches it through __getattr__ below.

    def user(this) -> Any:
        """The signed-in user, or None."""
        return this.guard().user()

    def check(this) -> bool:
        """True when someone is signed in."""
        return this.guard().check()

    def guest(this) -> bool:
        """True when nobody is signed in."""
        return this.guard().guest()

    def id(this) -> Any:
        """The signed-in user's id, or None."""
        return this.guard().id()

    def hasUser(this) -> bool:
        return this.guard().hasUser()

    def setUser(this, user: Any) -> Guard:
        return this.guard().setUser(user)

    def validate(this, credentials: dict[str, Any]) -> bool:
        return this.guard().validate(credentials)

    def attempt(this, credentials: dict[str, Any], remember: bool = False) -> bool:
        """Sign in with credentials such as {'email': ..., 'password': ...}; True when they match."""
        return this._stateful("attempt").attempt(credentials, remember)

    def attemptWhen(this, credentials: dict[str, Any], callbacks: Callable | list[Callable], remember: bool = False) -> bool:
        return this._stateful("attemptWhen").attemptWhen(credentials, callbacks, remember)

    def once(this, credentials: dict[str, Any]) -> bool:
        return this._stateful("once").once(credentials)

    def login(this, user: Any, remember: bool = False) -> None:
        this._stateful("login").login(user, remember)

    def loginUsingId(this, identifier: Any, remember: bool = False) -> Any:
        return this._stateful("loginUsingId").loginUsingId(identifier, remember)

    def onceUsingId(this, identifier: Any) -> Any:
        return this._stateful("onceUsingId").onceUsingId(identifier)

    def viaRemember(this) -> bool:
        return this._stateful("viaRemember").viaRemember()

    def logout(this) -> None:
        this._stateful("logout").logout()

    def logoutCurrentDevice(this) -> None:
        this._stateful("logoutCurrentDevice").logoutCurrentDevice()

    def logoutOtherDevices(this, password: str) -> Any:
        return this._stateful("logoutOtherDevices").logoutOtherDevices(password)

    def _stateful(this, method: str) -> Any:
        guard = this.guard()
        if not hasattr(guard, method):
            raise AttributeError(f"The {type(guard).__name__} guard has no {method}(): it keeps no session. "
                                 f"Use a session guard, as the web guard is.")
        return guard

    def __getattr__(this, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(this.guard(), name)


def _importDotted(path: str) -> type:
    """'app.Models.User' names a class the Laravel way: the class User in the module
    app/Models/User.py, or re-exported from the app.Models package."""
    className = path.rsplit(".", 1)[-1]
    try:
        module = importlib.import_module(path)
        found = getattr(module, className, None)
    except ModuleNotFoundError:
        module = importlib.import_module(path.rsplit(".", 1)[0])
        found = getattr(module, className, None)
    if found is None:
        raise ImportError(f"config/auth.py names the model {path}, but no class {className} was found there.")
    return found


def _builtInGuardFactory(driver: str) -> Callable | None:
    """The token-style drivers, imported lazily so the core has no hard dependency on them."""
    if driver == "sanctum":
        from venom_auth.sanctum import sanctumGuardFactory
        return sanctumGuardFactory
    if driver == "jwt":
        from venom_auth.jwt import jwtGuardFactory
        return jwtGuardFactory
    if driver == "passport":
        from venom_auth.passport import passportGuardFactory
        return passportGuardFactory
    if driver in ("jwks", "oidc", "workos", "auth0", "clerk", "firebase", "supabase", "okta", "keycloak", "cognito"):
        from venom_auth.services import serviceGuardFactory
        return serviceGuardFactory(driver)
    return None


class _Facade(type):
    resolver: Callable[[], Any]

    def __getattr__(cls, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(cls.resolver(), name)


manager = AuthManager()


class Auth(metaclass=_Facade):
    """`Auth.user()`, `Auth.attempt(...)`, `Auth.guard('api').check()`, `Auth.extend(...)`.

    Methods that configure (extend, provider, viaRequest, configure, listen, shouldUse) reach the
    manager; everything else reaches the current request's default guard."""

    resolver = staticmethod(lambda: manager.current())

    @classmethod
    def swap(cls, newManager: AuthManager) -> None:
        global manager
        manager = newManager
        cls.resolver = staticmethod(lambda: manager.current())

    @classmethod
    def getManager(cls) -> AuthManager:
        return manager

    @classmethod
    def configure(cls, config: dict[str, Any]) -> AuthManager:
        return manager.configure(config)

    @classmethod
    def extend(cls, driver: str, factory: Callable) -> AuthManager:
        return manager.extend(driver, factory)

    @classmethod
    def provider(cls, driver: str, factory: Callable) -> AuthManager:
        return manager.provider(driver, factory)

    @classmethod
    def viaRequest(cls, driver: str, callback: Callable) -> AuthManager:
        return manager.viaRequest(driver, callback)

    @classmethod
    def listen(cls, event: str, callback: Callable) -> AuthManager:
        return manager.listen(event, callback)

    @classmethod
    def createUserProvider(cls, name: str | None = None) -> UserProvider | None:
        return manager.createUserProvider(name)

    @classmethod
    def setProvider(cls, name: str, provider: UserProvider) -> AuthManager:
        return manager.setProvider(name, provider)

    @classmethod
    def getDefaultDriver(cls) -> str:
        return manager.getDefaultDriver()

    @classmethod
    def forRequest(cls, request: Any = None, session: Any = None, cookies: Any = None) -> RequestAuth:
        return manager.forRequest(request, session, cookies)

    @classmethod
    def broker(cls, name: str | None = None):
        return manager.broker(name)

    @classmethod
    def gate(cls) -> Gate:
        return manager.gate


class _GateFacade(type):
    def __getattr__(cls, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(manager.gate, name)


class GateFacade(metaclass=_GateFacade):
    """`Gate.define(...)`, `Gate.allows(...)`: the manager's Gate, whose user is Auth.user()."""


class _PasswordFacade(type):
    def __getattr__(cls, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(manager.passwords, name)


class Password(metaclass=_PasswordFacade):
    from venom_auth.passwords import (  # noqa: F401  (re-exported constants)
        INVALID_TOKEN,
        INVALID_USER,
        PASSWORD_RESET,
        RESET_LINK_SENT,
        RESET_THROTTLED,
    )
