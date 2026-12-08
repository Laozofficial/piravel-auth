"""Fakes for the three things a guard sees: the request, the session and the cookie jar. Plus an
in-memory SQLite database with a users table for the model-backed tests."""

from __future__ import annotations

import pytest

from snakeorm import DB, Model, Schema

from piravel_auth import Auth, Authenticatable, HasApiTokens, HasPassportTokens, Hash, Http, MustVerifyEmail
from piravel_auth.manager import AuthManager

# Fast hashes in tests, the way Laravel drops bcrypt to 4 rounds under phpunit
Hash.configure({"driver": "pbkdf2", "pbkdf2": {"iterations": 2000}})


class FakeRequest:
    def __init__(this, headers=None, query=None, body=None, cookies=None):
        this.headers = {key.lower(): value for key, value in (headers or {}).items()}
        this._query = dict(query or {})
        this._body = dict(body or {})
        this.cookies = dict(cookies or {})

    def header(this, name, default=None):
        return this.headers.get(name.lower(), default)

    def bearerToken(this):
        value = this.header("authorization", "")
        return value[7:] if value.lower().startswith("bearer ") else None

    def query(this, key=None, default=None):
        return dict(this._query) if key is None else this._query.get(key, default)

    def input(this, key=None, default=None):
        data = {**this._query, **this._body}
        return data if key is None else data.get(key, default)

    def all(this):
        return {**this._query, **this._body}

    def cookie(this, name, default=None):
        return this.cookies.get(name, default)


class FakeSession(dict):
    def __init__(this):
        super().__init__()
        this.regenerated = 0

    def put(this, key, value):
        this[key] = value

    def forget(this, key):
        this.pop(key, None)

    def pull(this, key, default=None):
        return this.pop(key, default)

    def regenerate(this, destroy=False):
        this.regenerated += 1


class FakeCookies:
    def __init__(this, request: FakeRequest | None = None):
        this.request = request
        this.queued = {}
        this.forgotten = []

    def get(this, name):
        if name in this.queued:
            return this.queued[name][0]
        return this.request.cookies.get(name) if this.request else None

    def queue(this, name, value, minutes):
        this.queued[name] = (value, minutes)

    def forget(this, name):
        this.forgotten.append(name)
        this.queued.pop(name, None)


class User(Model, Authenticatable, HasApiTokens, MustVerifyEmail):
    table = "users"
    fillable = ["name", "email", "password", "remember_token", "email_verified_at", "external_id", "is_admin"]
    hidden = ["password", "remember_token"]
    casts = {"is_admin": "bool"}
    attributesDefault = {"is_admin": False}


class PassportUser(Model, Authenticatable, HasPassportTokens):
    table = "users"
    fillable = ["name", "email", "password"]


@pytest.fixture(autouse=True)
def database():
    DB._connections.clear()
    DB.configure({"default": "sqlite", "connections": {"sqlite": {"driver": "sqlite", "database": ":memory:"}}})
    with Schema.create("users") as table:
        table.id()
        table.string("name")
        table.string("email").unique()
        table.string("password").nullable()
        table.string("remember_token", 100).nullable()
        table.string("external_id").nullable()
        table.boolean("is_admin").default(False)
        table.timestamp("email_verified_at").nullable()
        table.timestamps()
    yield
    for connection in list(DB._connections.values()):
        connection.disconnect()
    DB._connections.clear()


@pytest.fixture
def alice():
    return User.create({"name": "Alice", "email": "alice@example.com", "password": Hash.make("secret")})


@pytest.fixture
def manager():
    """A fresh AuthManager, swapped into the Auth facade for the test."""
    previous = Auth.getManager()
    fresh = AuthManager({
        "defaults": {"guard": "web", "passwords": "users"},
        "guards": {"web": {"driver": "session", "provider": "users"},
                   "api": {"driver": "token", "provider": "users"}},
        "providers": {"users": {"driver": "model", "model": User}},
        "passwords": {"users": {"provider": "users", "expire": 60, "throttle": 0}},
    })
    Auth.swap(fresh)
    yield fresh
    Auth.swap(previous)


@pytest.fixture
def scope(manager):
    """One request's auth: a request, a session and cookies, all fakes."""
    request = FakeRequest()
    cookies = FakeCookies(request)
    return manager.forRequest(request, FakeSession(), cookies)


@pytest.fixture
def http():
    yield Http.fake({})
    Http.restore()
