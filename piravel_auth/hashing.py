"""Hash: Laravel's facade for password hashing.

    Hash.make('secret')              # a PBKDF2-SHA256 hash, nothing to install
    Hash.check('secret', hashed)     # True
    Hash.needsRehash(hashed)         # True when the rounds went up or the driver changed

Drivers: `pbkdf2` (default, standard library), `bcrypt` (pip install piravel-auth[bcrypt]) and
`argon2` (pip install piravel-auth[argon2]). check() recognises every format by its prefix, so a
project can switch drivers and old passwords keep working until their next rehash.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Any


class Hasher:
    name = ""

    def make(this, value: str, options: dict[str, Any] | None = None) -> str:
        raise NotImplementedError

    def check(this, value: str, hashed: str) -> bool:
        raise NotImplementedError

    def needsRehash(this, hashed: str, options: dict[str, Any] | None = None) -> bool:
        raise NotImplementedError

    def owns(this, hashed: str) -> bool:
        raise NotImplementedError


class Pbkdf2Hasher(Hasher):
    """$pbkdf2-sha256$<iterations>$<salt>$<hash>, all base64 without padding."""

    name = "pbkdf2"
    PREFIX = "$pbkdf2-sha256$"

    def __init__(this, iterations: int = 600_000) -> None:
        this.iterations = iterations

    def make(this, value: str, options: dict[str, Any] | None = None) -> str:
        iterations = int((options or {}).get("iterations", this.iterations))
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), salt, iterations)
        return f"{this.PREFIX}{iterations}${_b64(salt)}${_b64(digest)}"

    def check(this, value: str, hashed: str) -> bool:
        try:
            iterations, salt, digest = hashed[len(this.PREFIX):].split("$")
            expected = _unb64(digest)
            actual = hashlib.pbkdf2_hmac("sha256", value.encode("utf-8"), _unb64(salt), int(iterations))
        except (ValueError, TypeError):
            return False
        return hmac.compare_digest(actual, expected)

    def needsRehash(this, hashed: str, options: dict[str, Any] | None = None) -> bool:
        if not this.owns(hashed):
            return True
        iterations = int((options or {}).get("iterations", this.iterations))
        try:
            return int(hashed[len(this.PREFIX):].split("$")[0]) != iterations
        except ValueError:
            return True

    def owns(this, hashed: str) -> bool:
        return isinstance(hashed, str) and hashed.startswith(this.PREFIX)


class BcryptHasher(Hasher):
    name = "bcrypt"

    def __init__(this, rounds: int = 12) -> None:
        this.rounds = rounds

    def _bcrypt(this):
        try:
            import bcrypt
        except ImportError as missing:
            raise ImportError("Bcrypt hashing needs the bcrypt package: pip install piravel-auth[bcrypt]") from missing
        return bcrypt

    def make(this, value: str, options: dict[str, Any] | None = None) -> str:
        bcrypt = this._bcrypt()
        rounds = int((options or {}).get("rounds", this.rounds))
        return bcrypt.hashpw(value.encode("utf-8"), bcrypt.gensalt(rounds)).decode("ascii")

    def check(this, value: str, hashed: str) -> bool:
        try:
            return this._bcrypt().checkpw(value.encode("utf-8"), hashed.encode("ascii"))
        except (ValueError, TypeError):
            return False

    def needsRehash(this, hashed: str, options: dict[str, Any] | None = None) -> bool:
        if not this.owns(hashed):
            return True
        rounds = int((options or {}).get("rounds", this.rounds))
        try:
            return int(hashed.split("$")[2]) != rounds
        except (IndexError, ValueError):
            return True

    def owns(this, hashed: str) -> bool:
        return isinstance(hashed, str) and hashed.startswith(("$2a$", "$2b$", "$2y$"))


class Argon2Hasher(Hasher):
    name = "argon2"

    def __init__(this, memory: int = 65536, time: int = 4, threads: int = 1) -> None:
        this.memory, this.time, this.threads = memory, time, threads

    def _hasher(this, options: dict[str, Any] | None = None):
        try:
            from argon2 import PasswordHasher
        except ImportError as missing:
            raise ImportError("Argon2 hashing needs argon2-cffi: pip install piravel-auth[argon2]") from missing
        options = options or {}
        return PasswordHasher(time_cost=int(options.get("time", this.time)),
                              memory_cost=int(options.get("memory", this.memory)),
                              parallelism=int(options.get("threads", this.threads)))

    def make(this, value: str, options: dict[str, Any] | None = None) -> str:
        return this._hasher(options).hash(value)

    def check(this, value: str, hashed: str) -> bool:
        try:
            return this._hasher().verify(hashed, value)
        except Exception:
            return False

    def needsRehash(this, hashed: str, options: dict[str, Any] | None = None) -> bool:
        if not this.owns(hashed):
            return True
        return this._hasher(options).check_needs_rehash(hashed)

    def owns(this, hashed: str) -> bool:
        return isinstance(hashed, str) and hashed.startswith("$argon2")


class HashManager:
    def __init__(this) -> None:
        this.drivers: dict[str, Hasher] = {"pbkdf2": Pbkdf2Hasher(), "bcrypt": BcryptHasher(), "argon2": Argon2Hasher()}
        this.drivers["argon2id"] = this.drivers["argon2"]
        this.default = "pbkdf2"

    def configure(this, config: dict[str, Any] | None) -> "HashManager":
        """config/hashing.py: {'driver': 'bcrypt', 'bcrypt': {'rounds': 12}, 'pbkdf2': {'iterations': ...}}"""
        config = config or {}
        this.default = config.get("driver", "pbkdf2")
        if "pbkdf2" in config:
            this.drivers["pbkdf2"] = Pbkdf2Hasher(int(config["pbkdf2"].get("iterations", 600_000)))
        if "bcrypt" in config:
            this.drivers["bcrypt"] = BcryptHasher(int(config["bcrypt"].get("rounds", 12)))
        if "argon" in config or "argon2" in config:
            argon = config.get("argon2", config.get("argon", {}))
            this.drivers["argon2"] = this.drivers["argon2id"] = Argon2Hasher(
                int(argon.get("memory", 65536)), int(argon.get("time", 4)), int(argon.get("threads", 1)))
        return this

    def driver(this, name: str | None = None) -> Hasher:
        name = name or this.default
        if name not in this.drivers:
            raise ValueError(f"Hash driver [{name}] is not supported. Choose pbkdf2, bcrypt or argon2.")
        return this.drivers[name]

    def extend(this, name: str, hasher: Hasher) -> "HashManager":
        this.drivers[name] = hasher
        return this

    def make(this, value: str, options: dict[str, Any] | None = None) -> str:
        return this.driver().make(value, options)

    def check(this, value: str, hashed: str | None) -> bool:
        if not hashed or value is None:
            return False
        for hasher in this.drivers.values():
            if hasher.owns(hashed):
                return hasher.check(value, hashed)
        return False

    def needsRehash(this, hashed: str, options: dict[str, Any] | None = None) -> bool:
        return this.driver().needsRehash(hashed, options)

    def isHashed(this, value: str | None) -> bool:
        return bool(value) and any(hasher.owns(value) for hasher in this.drivers.values())

    def info(this, hashed: str) -> dict[str, Any]:
        for hasher in this.drivers.values():
            if hasher.owns(hashed):
                return {"algoName": hasher.name}
        return {"algoName": "unknown"}


Hash = HashManager()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))
