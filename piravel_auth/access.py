"""Gate and policies: Laravel's authorization layer.

    Gate.define('edit-settings', lambda user: user.isAdmin)
    Gate.policy(Post, PostPolicy)

    Gate.allows('update', post)        # True / False
    Gate.authorize('update', post)     # raises AuthorizationException
    Gate.forUser(someone).denies(...)

A policy is a class with one method per ability. Each method receives the user first, then
whatever was passed after the ability name. A method whose user parameter defaults to None is
also consulted for guests.
"""

from __future__ import annotations

import inspect
from typing import Any, Callable

from piravel_auth.exceptions import AuthorizationException


class Response:
    """The answer to an authorization question, with a reason attached when it is a refusal."""

    def __init__(this, allowed: bool, message: str = "", code: Any = None, status: int | None = None) -> None:
        this._allowed = allowed
        this._message = message
        this._code = code
        this._status = status

    @classmethod
    def allow(cls, message: str = "", code: Any = None) -> "Response":
        return cls(True, message, code)

    @classmethod
    def deny(cls, message: str = "This action is unauthorized.", code: Any = None) -> "Response":
        return cls(False, message, code)

    @classmethod
    def denyWithStatus(cls, status: int, message: str = "", code: Any = None) -> "Response":
        return cls(False, message or "This action is unauthorized.", code, status)

    @classmethod
    def denyAsNotFound(cls, message: str = "", code: Any = None) -> "Response":
        return cls.denyWithStatus(404, message or "Not found.", code)

    def allowed(this) -> bool:
        return this._allowed

    def denied(this) -> bool:
        return not this._allowed

    def message(this) -> str:
        return this._message

    def code(this) -> Any:
        return this._code

    def status(this) -> int | None:
        return this._status

    def authorize(this) -> "Response":
        if this.denied():
            raise AuthorizationException(this._message, this._code, this._status or 403).setResponse(this)
        return this

    def __bool__(this) -> bool:
        return this._allowed

    def toDict(this) -> dict[str, Any]:
        return {"allowed": this._allowed, "message": this._message, "code": this._code}


class Policy:
    """Base class for policies. Subclasses add one method per ability."""

    def allow(this, message: str = "") -> Response:
        return Response.allow(message)

    def deny(this, message: str = "This action is unauthorized.", code: Any = None) -> Response:
        return Response.deny(message, code)

    def denyAsNotFound(this, message: str = "") -> Response:
        return Response.denyAsNotFound(message)

    def denyWithStatus(this, status: int, message: str = "") -> Response:
        return Response.denyWithStatus(status, message)


class Gate:
    def __init__(this, userResolver: Callable[[], Any] | None = None) -> None:
        this.userResolver = userResolver or (lambda: None)
        this.abilities: dict[str, Callable] = {}
        this.policies: dict[type, type] = {}
        this.beforeCallbacks: list[Callable] = []
        this.afterCallbacks: list[Callable] = []
        this.policyGuesser: Callable[[type], Any] | None = None
        this.policyResolver: Callable[[type], Any] = lambda policyClass: policyClass()
        this._policyInstances: dict[type, Any] = {}

    # Definitions ----------------------------------------------------------------------------------

    def define(this, ability: str, callback: Callable | list | tuple | str) -> "Gate":
        if isinstance(callback, (list, tuple)):
            policyClass, method = callback
            callback = lambda *arguments, _cls=policyClass, _method=method: getattr(this.resolvePolicy(_cls), _method)(*arguments)
        elif isinstance(callback, str) and "@" in callback:
            raise TypeError("Use [PolicyClass, 'method'] instead of 'Class@method' in Python.")
        this.abilities[ability] = callback
        return this

    def resource(this, name: str, policyClass: type, abilities: dict[str, str] | None = None) -> "Gate":
        abilities = abilities or {"viewAny": "viewAny", "view": "view", "create": "create", "update": "update", "delete": "delete"}
        for ability, method in abilities.items():
            this.define(f"{name}.{ability}", [policyClass, method])
        return this

    def policy(this, modelClass: type, policyClass: type) -> "Gate":
        this.policies[modelClass] = policyClass
        return this

    def before(this, callback: Callable) -> "Gate":
        this.beforeCallbacks.append(callback)
        return this

    def after(this, callback: Callable) -> "Gate":
        this.afterCallbacks.append(callback)
        return this

    def guessPolicyNamesUsing(this, callback: Callable[[type], Any]) -> "Gate":
        this.policyGuesser = callback
        return this

    def resolvePoliciesUsing(this, callback: Callable[[type], Any]) -> "Gate":
        this.policyResolver = callback
        return this

    def has(this, ability: str | list[str]) -> bool:
        abilities = ability if isinstance(ability, (list, tuple)) else [ability]
        return all(name in this.abilities for name in abilities)

    # Questions ------------------------------------------------------------------------------------

    def allows(this, ability: str, arguments: Any = None) -> bool:
        return this.check(ability, arguments)

    def denies(this, ability: str, arguments: Any = None) -> bool:
        return not this.allows(ability, arguments)

    def check(this, abilities: str | list[str], arguments: Any = None) -> bool:
        abilities = abilities if isinstance(abilities, (list, tuple)) else [abilities]
        return all(this.inspect(ability, arguments).allowed() for ability in abilities)

    def any(this, abilities: list[str], arguments: Any = None) -> bool:
        return any(this.inspect(ability, arguments).allowed() for ability in abilities)

    def none(this, abilities: list[str], arguments: Any = None) -> bool:
        return not this.any(abilities, arguments)

    def authorize(this, ability: str, arguments: Any = None) -> Response:
        return this.inspect(ability, arguments).authorize()

    def inspect(this, ability: str, arguments: Any = None) -> Response:
        try:
            result = this.raw(ability, arguments)
        except AuthorizationException as refused:
            return refused.response or Response.deny(str(refused), refused.code)
        if isinstance(result, Response):
            return result
        return Response.allow() if result else Response.deny()

    def raw(this, ability: str, arguments: Any = None) -> Any:
        arguments = _asList(arguments)
        user = this.resolveUser()
        result = this.callBeforeCallbacks(user, ability, arguments)
        if result is None:
            result = this.callAuthCallback(user, ability, arguments)
        afterResult = this.callAfterCallbacks(user, ability, arguments, result)
        return afterResult if afterResult is not None else result

    def callBeforeCallbacks(this, user: Any, ability: str, arguments: list) -> Any:
        for callback in this.beforeCallbacks:
            if user is None and not _acceptsGuest(callback):
                continue
            result = callback(user, ability, *arguments) if _arity(callback) is None or _arity(callback) > 2 \
                else callback(user, ability)
            if result is not None:
                return result
        return None

    def callAfterCallbacks(this, user: Any, ability: str, arguments: list, result: Any) -> Any:
        for callback in this.afterCallbacks:
            if user is None and not _acceptsGuest(callback):
                continue
            afterResult = callback(user, ability, result, *arguments)
            if afterResult is not None:
                return afterResult
        return None

    def callAuthCallback(this, user: Any, ability: str, arguments: list) -> Any:
        callback = this.resolveAuthCallback(user, ability, arguments)
        if callback is None:
            return False
        return callback(user, *arguments)

    def resolveAuthCallback(this, user: Any, ability: str, arguments: list) -> Callable | None:
        if arguments:
            policy = this.getPolicyFor(arguments[0])
            if policy is not None:
                return this.resolvePolicyCallback(user, ability, arguments, policy)
        if ability in this.abilities:
            callback = this.abilities[ability]
            if user is None and not _acceptsGuest(callback):
                return None
            return callback
        return None

    def resolvePolicyCallback(this, user: Any, ability: str, arguments: list, policy: Any) -> Callable | None:
        method = getattr(policy, _methodName(ability), None)
        if method is None:
            return None

        def run(user: Any, *arguments: Any) -> Any:
            before = getattr(policy, "before", None)
            if callable(before) and (user is not None or _acceptsGuest(before)):
                result = before(user, ability)
                if result is not None:
                    return result
            if user is None and not _acceptsGuest(method):
                return False
            return method(user, *arguments)

        return run

    # Policies -------------------------------------------------------------------------------------

    def getPolicyFor(this, subject: Any) -> Any:
        if isinstance(subject, str) and subject not in this.abilities:
            return None
        if not isinstance(subject, type):
            if isinstance(subject, str):
                return None
            subject = type(subject)
        for modelClass in subject.__mro__:
            if modelClass in this.policies:
                return this.resolvePolicy(this.policies[modelClass])
        if this.policyGuesser is not None:
            guessed = this.policyGuesser(subject)
            if guessed is not None:
                this.policies[subject] = guessed
                return this.resolvePolicy(guessed)
        return None

    def resolvePolicy(this, policyClass: type) -> Any:
        if policyClass not in this._policyInstances:
            this._policyInstances[policyClass] = this.policyResolver(policyClass)
        return this._policyInstances[policyClass]

    # Users ----------------------------------------------------------------------------------------

    def resolveUser(this) -> Any:
        return this.userResolver()

    def forUser(this, user: Any) -> "Gate":
        copy = Gate(lambda: user)
        copy.abilities = this.abilities
        copy.policies = this.policies
        copy.beforeCallbacks = this.beforeCallbacks
        copy.afterCallbacks = this.afterCallbacks
        copy.policyGuesser = this.policyGuesser
        copy.policyResolver = this.policyResolver
        copy._policyInstances = this._policyInstances
        return copy

    def abilitiesList(this) -> list[str]:
        return list(this.abilities)


def _asList(arguments: Any) -> list:
    if arguments is None:
        return []
    if isinstance(arguments, (list, tuple)):
        return list(arguments)
    return [arguments]


def _methodName(ability: str) -> str:
    """'update' stays 'update'; 'view-any' and 'view_any' become 'viewAny'."""
    parts = ability.replace("-", "_").split("_")
    return parts[0] + "".join(part[:1].upper() + part[1:] for part in parts[1:])


def _parameters(callback: Callable) -> list[inspect.Parameter] | None:
    try:
        return list(inspect.signature(callback).parameters.values())
    except (TypeError, ValueError):
        return None


def _arity(callback: Callable) -> int | None:
    parameters = _parameters(callback)
    if parameters is None:
        return None
    if any(parameter.kind is inspect.Parameter.VAR_POSITIONAL for parameter in parameters):
        return None
    return len([parameter for parameter in parameters if parameter.name != "this"])


def _acceptsGuest(callback: Callable) -> bool:
    """A callback whose first parameter is optional (default None or an Optional hint) wants to
    hear about guests too."""
    parameters = _parameters(callback)
    if not parameters:
        return False
    first = parameters[0]
    if first.default is None:
        return True
    annotation = first.annotation
    text = str(annotation)
    return "None" in text or "Optional" in text
