"""Sanctum: personal access tokens for APIs, mobile apps and SPAs.

    class User(Model, Authenticatable, HasApiTokens): ...

    token = user.createToken('phone', ['orders:read']).plainTextToken   # "3|k7Hd..."
    request.user().tokenCan('orders:read')

Tokens are random, stored hashed, optionally expire, and remember when they were last used.
The `sanctum` guard reads `Authorization: Bearer`, and, as in Laravel, falls back to the web
session so a first-party SPA needs no token at all.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from typing import Any

from snakeorm import Model

from piravel_auth.guards import Guard
from piravel_auth.providers import UserProvider, hashToken


class PersonalAccessToken(Model):
    table = "personal_access_tokens"
    fillable = ["name", "token", "abilities", "expires_at", "tokenable_type", "tokenable_id"]
    casts = {"abilities": "json", "expires_at": "datetime", "last_used_at": "datetime"}
    hidden = ["token"]

    def can(this, ability: str) -> bool:
        abilities = this.abilities or []
        return "*" in abilities or ability in abilities

    def cant(this, ability: str) -> bool:
        return not this.can(ability)

    def expired(this) -> bool:
        expiresAt = this.expires_at
        return expiresAt is not None and _asDatetime(expiresAt) <= datetime.now()

    @classmethod
    def findToken(cls, token: str) -> "PersonalAccessToken | None":
        """"<id>|<plain>" looks the row up by id; a bare string by its hash."""
        if "|" not in token:
            return cls.query().where("token", hashToken(token)).first()
        identifier, plain = token.split("|", 1)
        row = cls.find(identifier) if identifier.isdigit() else None
        if row is None:
            return None
        import hmac

        return row if hmac.compare_digest(row.token, hashToken(plain)) else None

    @classmethod
    def blueprint(cls, table: Any) -> None:
        """Columns for the create-migration: Sanctum.blueprint(table) inside Schema.create."""
        table.id()
        table.string("tokenable_type")
        table.unsignedBigInteger("tokenable_id")
        table.string("name")
        table.string("token", 64).unique()
        table.text("abilities").nullable()
        table.timestamp("last_used_at").nullable()
        table.timestamp("expires_at").nullable()
        table.timestamps()
        table.index(["tokenable_type", "tokenable_id"])


class NewAccessToken:
    def __init__(this, accessToken: PersonalAccessToken, plainTextToken: str) -> None:
        this.accessToken = accessToken
        this.plainTextToken = plainTextToken

    def toDict(this) -> dict[str, Any]:
        return {"accessToken": this.accessToken.toDict(), "plainTextToken": this.plainTextToken}

    def __str__(this) -> str:
        return this.plainTextToken


class HasApiTokens:
    """Mixin for the user model."""

    def tokens(this):
        return PersonalAccessToken.query().where("tokenable_type", _morphName(this)).where("tokenable_id", this.getKey())

    def createToken(this, name: str, abilities: list[str] | None = None, expiresAt: datetime | None = None) -> NewAccessToken:
        plain = secrets.token_urlsafe(30).replace("-", "a").replace("_", "b")[:40]
        row = PersonalAccessToken.create({
            "tokenable_type": _morphName(this), "tokenable_id": this.getKey(), "name": name,
            "token": hashToken(plain), "abilities": list(abilities or ["*"]),
            "expires_at": expiresAt.strftime("%Y-%m-%d %H:%M:%S") if expiresAt else None,
        })
        return NewAccessToken(row, f"{row.getKey()}|{plain}")

    def currentAccessToken(this) -> PersonalAccessToken | None:
        return this.__dict__.get("_accessToken")

    def withAccessToken(this, token: PersonalAccessToken | None):
        object.__setattr__(this, "_accessToken", token)
        return this

    def tokenCan(this, ability: str) -> bool:
        token = this.currentAccessToken()
        return token is not None and token.can(ability)

    def tokenCant(this, ability: str) -> bool:
        return not this.tokenCan(ability)

    def revokeTokens(this, name: str | None = None) -> int:
        query = this.tokens()
        if name is not None:
            query = query.where("name", name)
        return query.delete()


class SanctumGuard(Guard):
    def __init__(this, name: str, provider: UserProvider | None, request: Any = None, expiration: int | None = None,
                 fallback: Guard | None = None, tokenModel: type = PersonalAccessToken) -> None:
        super().__init__(name, provider, request)
        this.expiration = expiration
        this.fallback = fallback
        this.tokenModel = tokenModel

    def resolveUser(this) -> Any:
        if this.fallback is not None:
            user = this.fallback.user()
            if user is not None:
                return user
        bearer = this.bearerToken()
        if not bearer:
            return None
        token = this.tokenModel.findToken(bearer)
        if token is None or token.expired():
            return None
        if this.expiration and _asDatetime(token.created_at) + timedelta(minutes=this.expiration) <= datetime.now():
            return None
        user = this._tokenable(token)
        if user is None:
            return None
        if hasattr(user, "withAccessToken"):
            user.withAccessToken(token)
        token.forceFill({"last_used_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}).save()
        return user

    def _tokenable(this, token: PersonalAccessToken) -> Any:
        if this.provider is not None:
            user = this.provider.retrieveById(token.tokenable_id)
            if user is None or _morphName(user) == token.tokenable_type:
                return user
            return None
        for modelClass in Model.__subclasses__():
            if _morphName(modelClass) == token.tokenable_type:
                return modelClass.find(token.tokenable_id)
        return None


class Sanctum:
    """Static helpers, as in Laravel's Sanctum class."""

    personalAccessTokenModel: type = PersonalAccessToken

    @classmethod
    def usePersonalAccessTokenModel(cls, model: type) -> None:
        cls.personalAccessTokenModel = model

    @classmethod
    def blueprint(cls, table: Any) -> None:
        PersonalAccessToken.blueprint(table)

    @classmethod
    def actingAs(cls, user: Any, abilities: list[str] | None = None, guard: Any = None) -> Any:
        token = PersonalAccessToken({"name": "testing", "abilities": list(abilities or ["*"])})
        if hasattr(user, "withAccessToken"):
            user.withAccessToken(token)
        if guard is not None:
            guard.setUser(user)
        return user


def sanctumGuardFactory(name: str, settings: dict[str, Any], scope: Any, provider: UserProvider | None, manager: Any) -> SanctumGuard:
    fallbackName = settings.get("fallback", "web")
    fallback = None
    if fallbackName and fallbackName in manager.config["guards"] and fallbackName != name and scope.session is not None:
        fallback = scope.guard(fallbackName)
    return SanctumGuard(name, provider, scope.request, settings.get("expiration"), fallback, Sanctum.personalAccessTokenModel)


def _morphName(subject: Any) -> str:
    modelClass = subject if isinstance(subject, type) else type(subject)
    return getattr(modelClass, "morphClass", None) or modelClass.__name__


def _asDatetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", ""))
