"""Password resets, Laravel's PasswordBroker.

    status = Password.sendResetLink({'email': email}, lambda user, token: mail(user, token))
    status = Password.reset({'email': ..., 'token': ..., 'password': ...}, lambda user, password: ...)

Tokens are random, stored hashed in `password_reset_tokens`, expire, and are throttled so one
address cannot be flooded with emails.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from typing import Any, Callable

from piravel_auth.hashing import Hash, HashManager
from piravel_auth.providers import UserProvider

RESET_LINK_SENT = "passwords.sent"
PASSWORD_RESET = "passwords.reset"
INVALID_USER = "passwords.user"
INVALID_TOKEN = "passwords.token"
RESET_THROTTLED = "passwords.throttled"

MESSAGES = {
    RESET_LINK_SENT: "We have emailed your password reset link.",
    PASSWORD_RESET: "Your password has been reset.",
    INVALID_USER: "We can't find a user with that email address.",
    INVALID_TOKEN: "This password reset token is invalid.",
    RESET_THROTTLED: "Please wait before retrying.",
}


class TokenRepository:
    def create(this, user: Any) -> str:
        raise NotImplementedError

    def exists(this, user: Any, token: str) -> bool:
        raise NotImplementedError

    def recentlyCreatedToken(this, user: Any) -> bool:
        raise NotImplementedError

    def delete(this, user: Any) -> None:
        raise NotImplementedError

    def deleteExpired(this) -> None:
        raise NotImplementedError


class MemoryTokenRepository(TokenRepository):
    def __init__(this, hasher: HashManager | None = None, expires: int = 60, throttle: int = 60) -> None:
        this.hasher = hasher or Hash
        this.expires = expires
        this.throttle = throttle
        this.rows: dict[str, tuple[str, datetime]] = {}

    def _email(this, user: Any) -> str:
        return str(user.getEmailForPasswordReset() if hasattr(user, "getEmailForPasswordReset") else user.email)

    def create(this, user: Any) -> str:
        token = secrets.token_hex(32)
        this.rows[this._email(user)] = (this.hasher.make(token), datetime.now())
        return token

    def exists(this, user: Any, token: str) -> bool:
        row = this.rows.get(this._email(user))
        if row is None:
            return False
        hashed, createdAt = row
        return createdAt + timedelta(minutes=this.expires) > datetime.now() and this.hasher.check(token, hashed)

    def recentlyCreatedToken(this, user: Any) -> bool:
        row = this.rows.get(this._email(user))
        return bool(row and this.throttle and row[1] + timedelta(seconds=this.throttle) > datetime.now())

    def delete(this, user: Any) -> None:
        this.rows.pop(this._email(user), None)

    def deleteExpired(this) -> None:
        limit = datetime.now() - timedelta(minutes=this.expires)
        this.rows = {email: row for email, row in this.rows.items() if row[1] > limit}


class DatabaseTokenRepository(TokenRepository):
    """The `password_reset_tokens` table: email (primary), token, created_at."""

    def __init__(this, connection: Any, table: str = "password_reset_tokens", hasher: HashManager | None = None,
                 expires: int = 60, throttle: int = 60) -> None:
        this.connection = connection
        this.table = table
        this.hasher = hasher or Hash
        this.expires = expires
        this.throttle = throttle

    def _query(this):
        return this.connection.table(this.table)

    def _email(this, user: Any) -> str:
        return str(user.getEmailForPasswordReset() if hasattr(user, "getEmailForPasswordReset") else user.email)

    def create(this, user: Any) -> str:
        email = this._email(user)
        this._query().where("email", email).delete()
        token = secrets.token_hex(32)
        this._query().insert({"email": email, "token": this.hasher.make(token),
                              "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
        return token

    def exists(this, user: Any, token: str) -> bool:
        row = this._query().where("email", this._email(user)).first()
        if not row:
            return False
        return not this._expired(row["created_at"]) and this.hasher.check(token, row["token"])

    def recentlyCreatedToken(this, user: Any) -> bool:
        row = this._query().where("email", this._email(user)).first()
        if not row or not this.throttle:
            return False
        return _parse(row["created_at"]) + timedelta(seconds=this.throttle) > datetime.now()

    def delete(this, user: Any) -> None:
        this._query().where("email", this._email(user)).delete()

    def deleteExpired(this) -> None:
        limit = (datetime.now() - timedelta(minutes=this.expires)).strftime("%Y-%m-%d %H:%M:%S")
        this._query().where("created_at", "<", limit).delete()

    def _expired(this, createdAt: Any) -> bool:
        return _parse(createdAt) + timedelta(minutes=this.expires) <= datetime.now()


class PasswordBroker:
    RESET_LINK_SENT = RESET_LINK_SENT
    PASSWORD_RESET = PASSWORD_RESET
    INVALID_USER = INVALID_USER
    INVALID_TOKEN = INVALID_TOKEN
    RESET_THROTTLED = RESET_THROTTLED

    def __init__(this, tokens: TokenRepository, users: UserProvider, hasher: HashManager | None = None) -> None:
        this.tokens = tokens
        this.users = users
        this.hasher = hasher or Hash

    def sendResetLink(this, credentials: dict[str, Any], callback: Callable[[Any, str], Any] | None = None) -> str:
        user = this.getUser(credentials)
        if user is None:
            return INVALID_USER
        if this.tokens.recentlyCreatedToken(user):
            return RESET_THROTTLED
        token = this.createToken(user)
        if callback is not None:
            callback(user, token)
        elif hasattr(user, "sendPasswordResetNotification"):
            user.sendPasswordResetNotification(token)
        return RESET_LINK_SENT

    def reset(this, credentials: dict[str, Any], callback: Callable[[Any, str], Any]) -> str:
        user = this.validateReset(credentials)
        if isinstance(user, str):
            return user
        password = credentials["password"]
        callback(user, password)
        this.tokens.delete(user)
        return PASSWORD_RESET

    def validateReset(this, credentials: dict[str, Any]) -> Any:
        user = this.getUser(credentials)
        if user is None:
            return INVALID_USER
        token = credentials.get("token")
        if not token or not this.tokens.exists(user, token):
            return INVALID_TOKEN
        return user

    def getUser(this, credentials: dict[str, Any]) -> Any:
        columns = {key: value for key, value in credentials.items() if key not in ("token", "password", "password_confirmation")}
        return this.users.retrieveByCredentials(columns) if columns else None

    def createToken(this, user: Any) -> str:
        return this.tokens.create(user)

    def deleteToken(this, user: Any) -> None:
        this.tokens.delete(user)

    def tokenExists(this, user: Any, token: str) -> bool:
        return this.tokens.exists(user, token)

    def getRepository(this) -> TokenRepository:
        return this.tokens

    @staticmethod
    def message(status: str) -> str:
        return MESSAGES.get(status, status)


class PasswordBrokerManager:
    """`Password.broker('users')` from the `passwords` section of config/auth.py."""

    def __init__(this, auth: Any = None) -> None:
        this.auth = auth
        this.brokers: dict[str, PasswordBroker] = {}
        this.config: dict[str, dict] = {}
        this.default = "users"
        this.connectionResolver: Callable[[str | None], Any] | None = None

    def configure(this, passwords: dict[str, dict] | None, default: str | None = None) -> "PasswordBrokerManager":
        this.config = dict(passwords or {})
        this.default = default or (next(iter(this.config), "users"))
        this.brokers = {}
        return this

    def broker(this, name: str | None = None) -> PasswordBroker:
        name = name or this.default
        if name not in this.brokers:
            this.brokers[name] = this.resolve(name)
        return this.brokers[name]

    def resolve(this, name: str) -> PasswordBroker:
        settings = this.config.get(name)
        if settings is None:
            if this.auth is None:
                raise ValueError(f"Password resetter [{name}] is not defined.")
            settings = {"provider": None}
        provider = this.auth.createUserProvider(settings.get("provider")) if this.auth else settings["providerInstance"]
        if "repository" in settings:
            tokens = settings["repository"]
        elif this.connectionResolver is not None and settings.get("driver", "database") == "database":
            tokens = DatabaseTokenRepository(this.connectionResolver(settings.get("connection")),
                                             settings.get("table", "password_reset_tokens"),
                                             expires=int(settings.get("expire", 60)),
                                             throttle=int(settings.get("throttle", 60)))
        else:
            tokens = MemoryTokenRepository(expires=int(settings.get("expire", 60)), throttle=int(settings.get("throttle", 60)))
        return PasswordBroker(tokens, provider)

    def setDefaultDriver(this, name: str) -> None:
        this.default = name

    def __getattr__(this, name: str) -> Any:
        return getattr(this.broker(), name)


def _parse(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value).replace("Z", ""))
