"""User providers: how a guard finds users and checks their passwords.

The `model` provider is the normal one and talks to a SnakeORM model. The `array` provider
holds users in memory, for tests, prototypes and the first ten minutes of a tutorial.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Callable, Iterable

from piravel_auth.authenticatable import GenericUser
from piravel_auth.hashing import Hash, HashManager


class UserProvider:
    def retrieveById(this, identifier: Any) -> Any:
        raise NotImplementedError

    def retrieveByToken(this, identifier: Any, token: str) -> Any:
        raise NotImplementedError

    def updateRememberToken(this, user: Any, token: str) -> None:
        raise NotImplementedError

    def retrieveByCredentials(this, credentials: dict[str, Any]) -> Any:
        raise NotImplementedError

    def validateCredentials(this, user: Any, credentials: dict[str, Any]) -> bool:
        raise NotImplementedError

    def rehashPasswordIfRequired(this, user: Any, credentials: dict[str, Any], force: bool = False) -> None:
        return None


def credentialFilters(credentials: dict[str, Any]) -> dict[str, Any]:
    """Everything in the credentials that names a column. Passwords and callables are not columns:
    a password is checked by the hasher, a callable is applied to the query."""
    return {key: value for key, value in credentials.items()
            if "password" not in key and not callable(value)}


class ModelUserProvider(UserProvider):
    def __init__(this, model: type, hasher: HashManager | None = None) -> None:
        this.model = model
        this.hasher = hasher or Hash

    def createModel(this):
        return this.model()

    def newQuery(this):
        return this.model.query()

    def retrieveById(this, identifier: Any) -> Any:
        if identifier is None:
            return None
        return this.newQuery().where(this.model().getAuthIdentifierName(), identifier).first()

    def retrieveByToken(this, identifier: Any, token: str) -> Any:
        user = this.retrieveById(identifier)
        if user is None:
            return None
        remembered = user.getRememberToken()
        return user if remembered and hmac.compare_digest(str(remembered), str(token)) else None

    def updateRememberToken(this, user: Any, token: str) -> None:
        user.setRememberToken(token)
        timestamps = getattr(type(user), "timestamps", False)
        if timestamps:
            type(user).timestamps = False
        try:
            user.save()
        finally:
            if timestamps:
                type(user).timestamps = True

    def retrieveByCredentials(this, credentials: dict[str, Any]) -> Any:
        columns = credentialFilters(credentials)
        if not columns and not any(callable(value) for value in credentials.values()):
            return None
        query = this.newQuery()
        for column, value in columns.items():
            if isinstance(value, (list, tuple, set)):
                query = query.whereIn(column, list(value))
            else:
                query = query.where(column, value)
        for value in credentials.values():
            if callable(value):
                value(query)
        return query.first()

    def validateCredentials(this, user: Any, credentials: dict[str, Any]) -> bool:
        plain = credentials.get("password")
        if plain is None or user.getAuthPassword() is None:
            return False
        return this.hasher.check(plain, user.getAuthPassword())

    def rehashPasswordIfRequired(this, user: Any, credentials: dict[str, Any], force: bool = False) -> None:
        hashed = user.getAuthPassword()
        if not hashed or (not force and not this.hasher.needsRehash(hashed)):
            return
        setattr(user, user.getAuthPasswordName(), this.hasher.make(credentials["password"]))
        save = getattr(user, "save", None)
        if callable(save):
            save()


class ArrayUserProvider(UserProvider):
    """Users from a list of dicts. Passwords may be hashed already or plain text (they are hashed
    on load so check() works either way)."""

    def __init__(this, users: Iterable[dict[str, Any]] | Callable[[], Iterable[dict[str, Any]]] = (),
                 hasher: HashManager | None = None) -> None:
        this.hasher = hasher or Hash
        this._source = users
        this._users: list[GenericUser] | None = None

    def _all(this) -> list[GenericUser]:
        if this._users is None:
            rows = this._source() if callable(this._source) else this._source
            this._users = []
            for index, row in enumerate(rows, start=1):
                row = dict(row)
                row.setdefault("id", index)
                password = row.get("password")
                if password and not this.hasher.isHashed(password):
                    row["password"] = this.hasher.make(password)
                this._users.append(GenericUser(row))
        return this._users

    def add(this, attributes: dict[str, Any]) -> GenericUser:
        users = this._all()
        attributes = dict(attributes)
        attributes.setdefault("id", max([user.getKey() for user in users if isinstance(user.getKey(), int)] + [0]) + 1)
        if attributes.get("password") and not this.hasher.isHashed(attributes["password"]):
            attributes["password"] = this.hasher.make(attributes["password"])
        user = GenericUser(attributes)
        users.append(user)
        return user

    def retrieveById(this, identifier: Any) -> Any:
        return next((user for user in this._all() if str(user.getKey()) == str(identifier)), None)

    def retrieveByToken(this, identifier: Any, token: str) -> Any:
        user = this.retrieveById(identifier)
        remembered = user.getRememberToken() if user else None
        return user if remembered and hmac.compare_digest(str(remembered), str(token)) else None

    def updateRememberToken(this, user: Any, token: str) -> None:
        user.setRememberToken(token)

    def retrieveByCredentials(this, credentials: dict[str, Any]) -> Any:
        columns = credentialFilters(credentials)
        if not columns:
            return None
        for user in this._all():
            if all(key in user and user[key] == value for key, value in columns.items()):
                return user
        return None

    def validateCredentials(this, user: Any, credentials: dict[str, Any]) -> bool:
        plain = credentials.get("password")
        return plain is not None and this.hasher.check(plain, user.getAuthPassword())


def hashToken(plain: str) -> str:
    """API tokens are stored hashed, like passwords, so a leaked table leaks nothing usable."""
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


def randomToken(length: int = 40) -> str:
    return secrets.token_hex(length // 2 + 1)[:length]
