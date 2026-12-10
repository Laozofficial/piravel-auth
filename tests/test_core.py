"""Hash, the session and token guards, remember me, the manager, Gate and password resets."""

import pytest

from venom_auth import (
    ArrayUserProvider,
    Auth,
    AuthenticationException,
    AuthorizationException,
    Gate,
    GenericUser,
    Hash,
    Password,
    Policy,
)
from venom_auth.access import Gate as GateClass
from tests.conftest import FakeCookies, FakeRequest, FakeSession, User


def test_hash_make_check_and_rehash():
    hashed = Hash.make("secret")
    assert hashed.startswith("$pbkdf2-sha256$")
    assert Hash.check("secret", hashed) and not Hash.check("wrong", hashed)
    assert not Hash.needsRehash(hashed)
    assert Hash.needsRehash(Hash.make("secret", {"iterations": 1000}))
    assert Hash.isHashed(hashed) and not Hash.isHashed("secret")
    assert not Hash.check("secret", None)


def test_session_guard_attempt_login_logout(scope, alice):
    assert scope.guest() and scope.user() is None
    assert not scope.attempt({"email": "alice@example.com", "password": "nope"})
    assert scope.attempt({"email": "alice@example.com", "password": "secret"})
    assert scope.check() and scope.id() == alice.id
    assert scope.session.regenerated == 1
    assert scope.guard().getName() in scope.session

    # a new request with the same session finds the user again
    again = scope.manager.forRequest(FakeRequest(), scope.session, FakeCookies())
    assert again.user().email == "alice@example.com"

    again.logout()
    assert again.guest() and scope.guard().getName() not in scope.session


def test_remember_me_sets_cookie_and_logs_in_from_it(scope, alice):
    assert scope.attempt({"email": "alice@example.com", "password": "secret"}, remember=True)
    recaller = scope.guard().getRecallerName()
    value, minutes = scope.cookies.queued[recaller]
    assert minutes == scope.guard().REMEMBER_MINUTES
    assert User.find(alice.id).remember_token and value.startswith(f"{alice.id}|")

    request = FakeRequest(cookies={recaller: value})
    fresh = scope.manager.forRequest(request, FakeSession(), FakeCookies(request))
    assert fresh.user().id == alice.id and fresh.viaRemember()

    # a changed password invalidates the cookie
    User.find(alice.id).update({"password": Hash.make("other")})
    request = FakeRequest(cookies={recaller: value})
    stale = scope.manager.forRequest(request, FakeSession(), FakeCookies(request))
    assert stale.user() is None


def test_login_using_id_once_and_events(scope, alice):
    heard = []
    scope.manager.listen("login", lambda user, remember: heard.append(("login", user.id, remember)))
    scope.manager.listen("logout", lambda user: heard.append(("logout", user.id)))
    assert scope.loginUsingId(alice.id).id == alice.id
    assert scope.loginUsingId(999) is False
    scope.logout()
    assert heard == [("login", alice.id, False), ("logout", alice.id)]

    fresh = scope.manager.forRequest(FakeRequest(), FakeSession(), FakeCookies())
    assert fresh.once({"email": "alice@example.com", "password": "secret"}) and fresh.check()
    assert fresh.guard().getName() not in fresh.session


def test_http_basic(scope, alice):
    import base64

    good = base64.b64encode(b"alice@example.com:secret").decode()
    request = FakeRequest(headers={"Authorization": f"Basic {good}"})
    auth = scope.manager.forRequest(request, FakeSession(), FakeCookies(request))
    auth.basic()
    assert auth.user().id == alice.id

    bad = FakeRequest(headers={"Authorization": "Basic " + base64.b64encode(b"alice@example.com:x").decode()})
    with pytest.raises(AuthenticationException):
        scope.manager.forRequest(bad, FakeSession(), FakeCookies(bad)).basic()


def test_token_guard_reads_query_and_bearer(scope):
    User.create({"name": "Bot", "email": "bot@example.com", "password": None, "external_id": "tok-123"})
    scope.manager.config["guards"]["api"] = {"driver": "token", "provider": "users", "storage_key": "external_id"}
    byQuery = scope.manager.forRequest(FakeRequest(query={"api_token": "tok-123"}))
    assert byQuery.guard("api").user().email == "bot@example.com"
    byHeader = scope.manager.forRequest(FakeRequest(headers={"Authorization": "Bearer tok-123"}))
    assert byHeader.guard("api").check()
    assert scope.manager.forRequest(FakeRequest(headers={"Authorization": "Bearer nope"})).guard("api").guest()


def test_authenticate_raises_and_facade_proxies(scope):
    with pytest.raises(AuthenticationException) as refused:
        Auth.authenticate()
    assert refused.value.guards == ["web"]
    assert Auth.guest() and Auth.getDefaultDriver() == "web"


def test_array_provider_and_via_request(manager):
    manager.config["providers"]["memory"] = {"driver": "array", "users": [
        {"id": 7, "email": "mia@example.com", "password": "pw"}]}
    manager.config["guards"]["simple"] = {"driver": "session", "provider": "memory"}
    auth = manager.forRequest(FakeRequest(), FakeSession(), FakeCookies())
    assert auth.guard("simple").attempt({"email": "mia@example.com", "password": "pw"})
    assert isinstance(auth.guard("simple").user(), GenericUser) and auth.guard("simple").id() == 7

    Auth.viaRequest("header-key", lambda request, provider: provider.retrieveById(request.header("x-user")))
    manager.config["guards"]["custom"] = {"driver": "header-key", "provider": "memory"}
    auth = manager.forRequest(FakeRequest(headers={"X-User": "7"}))
    assert auth.guard("custom").user().email == "mia@example.com"
    assert manager.forRequest(FakeRequest()).guard("custom").guest()


class PostPolicy(Policy):
    def update(this, user, post):
        return user.id == post["user_id"] or this.deny("Only the author may edit this post.")

    def view(this, user=None, post=None):
        return bool(post["published"] or (user and user.id == post["user_id"]))

    def before(this, user, ability):
        return True if user.is_admin else None


def test_gate_abilities_policies_and_guests(scope, alice):
    gate = scope.manager.gate
    gate.define("edit-settings", lambda user: bool(user.is_admin))
    gate.policy(dict, PostPolicy)
    scope.login(alice)
    post = {"user_id": alice.id, "published": False}
    other = {"user_id": 99, "published": True}

    assert Gate.allows("update", post) and Gate.denies("update", other)
    assert Gate.inspect("update", other).message() == "Only the author may edit this post."
    assert Gate.denies("edit-settings")
    with pytest.raises(AuthorizationException) as refused:
        Gate.authorize("update", other)
    assert refused.value.status == 403
    assert Gate.any(["update", "view"], other) and not Gate.check(["update", "view"], other)

    admin = User.create({"name": "Root", "email": "root@example.com", "password": Hash.make("x"), "is_admin": True})
    assert Gate.forUser(admin).allows("update", other) and Gate.forUser(admin).allows("edit-settings")

    scope.logout()
    assert Gate.allows("view", other) and Gate.denies("view", post)   # guests reach view() because user=None
    assert Gate.denies("update", post)                                 # but not update()


def test_users_can_and_cannot(scope, alice):
    gate = scope.manager.gate
    gate.define("edit-settings", lambda user: bool(user.is_admin))
    gate.policy(dict, PostPolicy)
    bob = User.create({"name": "Bob", "email": "bob@example.com", "password": Hash.make("x")})
    post = {"user_id": alice.id, "published": False}

    # asked about the user it is called on, logged in or not
    assert alice.can("update", post) and not alice.cannot("update", post)
    assert bob.cannot("update", post) and bob.cant("update", post)
    assert bob.canAny(["update", "view"], {"user_id": 99, "published": True})
    assert not bob.can(["update", "view"], post)
    assert alice.cannot("edit-settings")

    scope.login(bob)
    assert alice.can("update", post) and Gate.denies("update", post)


def test_gate_before_after_and_resource():
    gate = GateClass(lambda: GenericUser({"id": 1}))
    gate.before(lambda user, ability: True if ability == "anything" else None)
    gate.after(lambda user, ability, result, *arguments: False if ability == "blocked" else None)
    gate.define("blocked", lambda user: True)
    assert gate.allows("anything") and gate.denies("blocked") and gate.denies("unknown")
    gate.resource("posts", PostPolicy, {"update": "update"})
    assert gate.has("posts.update")


def test_password_broker_flow(manager, alice):
    sent = []
    status = Password.sendResetLink({"email": "alice@example.com"}, lambda user, token: sent.append(token))
    assert status == Password.RESET_LINK_SENT and len(sent) == 1
    assert Password.sendResetLink({"email": "nobody@example.com"}) == Password.INVALID_USER
    assert Password.reset({"email": "alice@example.com", "token": "wrong", "password": "new"}, lambda user, password: None) == Password.INVALID_TOKEN

    changed = []
    status = Password.reset({"email": "alice@example.com", "token": sent[0], "password": "newpass"},
                            lambda user, password: changed.append((user.id, password)))
    assert status == Password.PASSWORD_RESET and changed == [(alice.id, "newpass")]
    assert not Password.broker().tokenExists(alice, sent[0])


def test_password_throttle(manager, alice):
    manager.config["passwords"]["users"]["throttle"] = 60
    manager.passwords.configure(manager.config["passwords"], "users")
    assert Password.sendResetLink({"email": "alice@example.com"}, lambda user, token: None) == Password.RESET_LINK_SENT
    assert Password.sendResetLink({"email": "alice@example.com"}, lambda user, token: None) == Password.RESET_THROTTLED


def test_array_provider_hashes_plain_passwords():
    provider = ArrayUserProvider([{"email": "a@b.c", "password": "pw"}])
    user = provider.retrieveByCredentials({"email": "a@b.c"})
    assert user.id == 1 and Hash.isHashed(user.password)
    assert provider.validateCredentials(user, {"password": "pw"})
    assert provider.retrieveByCredentials({"password": "pw"}) is None
