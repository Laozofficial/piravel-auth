"""What a user model needs so a guard can log it in.

    class User(Model, Authenticatable):
        fillable = ['name', 'email', 'password']
        hidden = ['password', 'remember_token']

It brings Authorizable along, so `user.can('update', post)` asks the Gate about that user.

The mixin only reads attributes a VenomORM model already has: the primary key, `password`
and `remember_token`. Override the getters when the columns are named differently.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any


class Authorizable:
    """Laravel's Authorizable: ask the Gate about this user, whoever is logged in.

        if user.can('update', post): ...
        user.cannot('delete', post)
        user.canAny(['update', 'delete'], post)
    """

    def can(this, abilities: str | list[str], arguments: Any = None) -> bool:
        return _gateFor(this).check(abilities, arguments)

    def canAny(this, abilities: list[str], arguments: Any = None) -> bool:
        return _gateFor(this).any(abilities, arguments)

    def cant(this, abilities: str | list[str], arguments: Any = None) -> bool:
        return not this.can(abilities, arguments)

    def cannot(this, abilities: str | list[str], arguments: Any = None) -> bool:
        return not this.can(abilities, arguments)


def _gateFor(user: Any):
    from venom_auth.manager import manager

    return manager.gate.forUser(user)


class Authenticatable(Authorizable):
    def getAuthIdentifierName(this) -> str:
        getKeyName = getattr(this, "getKeyName", None)
        return getKeyName() if callable(getKeyName) else "id"

    def getAuthIdentifier(this) -> Any:
        return getattr(this, this.getAuthIdentifierName(), None)

    def getAuthIdentifierForBroadcasting(this) -> Any:
        return this.getAuthIdentifier()

    def getAuthPasswordName(this) -> str:
        return "password"

    def getAuthPassword(this) -> str | None:
        return getattr(this, this.getAuthPasswordName(), None)

    def getRememberTokenName(this) -> str:
        return "remember_token"

    def getRememberToken(this) -> str | None:
        name = this.getRememberTokenName()
        return getattr(this, name, None) if name else None

    def setRememberToken(this, value: str | None) -> None:
        name = this.getRememberTokenName()
        if name:
            setattr(this, name, value)


class MustVerifyEmail:
    """Laravel's contract of the same name: the `verified` middleware asks hasVerifiedEmail()."""

    def hasVerifiedEmail(this) -> bool:
        return getattr(this, "email_verified_at", None) is not None

    def markEmailAsVerified(this) -> bool:
        this.email_verified_at = datetime.now()
        save = getattr(this, "save", None)
        return bool(save()) if callable(save) else True

    def getEmailForVerification(this) -> str | None:
        return getattr(this, "email", None)


class GenericUser(Authenticatable):
    """A user made from a dict, for the array provider, tests and tiny apps without a database."""

    def __init__(this, attributes: dict[str, Any]) -> None:
        object.__setattr__(this, "attributes", dict(attributes))

    def __getattr__(this, name: str) -> Any:
        attributes = object.__getattribute__(this, "attributes")
        if name in attributes:
            return attributes[name]
        raise AttributeError(name)

    def __setattr__(this, name: str, value: Any) -> None:
        this.attributes[name] = value

    def __getitem__(this, key: str) -> Any:
        return this.attributes[key]

    def __contains__(this, key: str) -> bool:
        return key in this.attributes

    def getKeyName(this) -> str:
        return "id"

    def getKey(this) -> Any:
        return this.attributes.get("id")

    def toDict(this) -> dict[str, Any]:
        return {key: value for key, value in this.attributes.items() if key not in ("password", "remember_token")}

    def __eq__(this, other: object) -> bool:
        return isinstance(other, GenericUser) and other.attributes.get("id") == this.attributes.get("id")

    def __hash__(this) -> int:
        return hash(("GenericUser", this.attributes.get("id")))

    def __repr__(this) -> str:
        return f"GenericUser({this.attributes!r})"
