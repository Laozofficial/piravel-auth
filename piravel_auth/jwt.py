"""JSON Web Tokens without a dependency.

    token = jwt.encode({'sub': 1}, secret)                       # HS256
    claims = jwt.decode(token, secret)                           # raises TokenException

HS256/384/512 sign and verify with the standard library. RS256/384/512 verify with the standard
library too (the public key is a JWK or a PEM); signing with RSA or ES256 needs the
`cryptography` package (pip install piravel-auth[rsa]). A JWKS fetched from a URL is cached and
refreshed once when it meets a key id it does not know.

The `jwt` guard issues tokens for your own users:

    'api': {'driver': 'jwt', 'provider': 'users', 'secret': env('JWT_SECRET'), 'ttl': 60}

    token = Auth.guard('api').attempt({'email': ..., 'password': ...})
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Callable

from piravel_auth.exceptions import TokenException
from piravel_auth.guards import Guard
from piravel_auth.http import Http
from piravel_auth.providers import UserProvider

HMAC_ALGORITHMS = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}
RSA_ALGORITHMS = {"RS256": "sha256", "RS384": "sha384", "RS512": "sha512"}
EC_ALGORITHMS = {"ES256": "sha256", "ES384": "sha384", "ES512": "sha512"}
DIGEST_INFO_PREFIX = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encode(payload: dict[str, Any], key: Any, algorithm: str = "HS256", headers: dict[str, Any] | None = None) -> str:
    header = {"alg": algorithm, "typ": "JWT", **(headers or {})}
    signingInput = f"{b64encode(_json(header))}.{b64encode(_json(payload))}".encode("ascii")
    return signingInput.decode("ascii") + "." + b64encode(sign(signingInput, key, algorithm))


def sign(signingInput: bytes, key: Any, algorithm: str) -> bytes:
    if algorithm in HMAC_ALGORITHMS:
        secret = key.encode("utf-8") if isinstance(key, str) else key
        return hmac.new(secret, signingInput, HMAC_ALGORITHMS[algorithm]).digest()
    if algorithm in RSA_ALGORITHMS or algorithm in EC_ALGORITHMS:
        return _signWithCryptography(signingInput, key, algorithm)
    raise TokenException(f"Unsupported JWT algorithm {algorithm}.")


def decode(token: str, key: Any = None, algorithms: list[str] | None = None, audience: str | list[str] | None = None,
           issuer: str | None = None, leeway: int = 0, verify: bool = True, jwks: "Jwks | None" = None,
           options: dict[str, bool] | None = None) -> dict[str, Any]:
    """The claims of a token, after checking its signature, exp, nbf, iss and aud."""
    header, payload, signature, signingInput = _split(token)
    algorithm = header.get("alg")
    if verify:
        allowed = algorithms or (["HS256"] if key is not None and jwks is None else list(RSA_ALGORITHMS) + list(EC_ALGORITHMS))
        if algorithm not in allowed:
            raise TokenException(f"The token is signed with {algorithm}, which this guard does not accept.")
        verificationKey = key
        if jwks is not None:
            verificationKey = jwks.keyFor(header.get("kid"), algorithm)
        if verificationKey is None:
            raise TokenException("No key to verify the token with.")
        if not verifySignature(signingInput, signature, verificationKey, algorithm):
            raise TokenException("The token signature is invalid.")
    options = {"verify_exp": True, "verify_nbf": True, "verify_iat": False, **(options or {})}
    now = time.time()
    if options["verify_exp"] and "exp" in payload and now > float(payload["exp"]) + leeway:
        raise TokenException("The token has expired.")
    if options["verify_nbf"] and "nbf" in payload and now < float(payload["nbf"]) - leeway:
        raise TokenException("The token is not valid yet.")
    if options["verify_iat"] and "iat" in payload and now < float(payload["iat"]) - leeway:
        raise TokenException("The token was issued in the future.")
    if issuer is not None and payload.get("iss") != issuer:
        raise TokenException("The token was issued by someone else.")
    if audience is not None:
        wanted = set(audience if isinstance(audience, (list, tuple, set)) else [audience])
        given = payload.get("aud")
        given = set(given if isinstance(given, list) else [given]) if given is not None else set()
        if not wanted & given:
            raise TokenException("The token was not meant for this application.")
    return payload


def header(token: str) -> dict[str, Any]:
    return _split(token)[0]


def unverified(token: str) -> dict[str, Any]:
    return _split(token)[1]


def verifySignature(signingInput: bytes, signature: bytes, key: Any, algorithm: str) -> bool:
    if algorithm in HMAC_ALGORITHMS:
        if isinstance(key, dict):
            key = b64decode(key["k"])
        return hmac.compare_digest(sign(signingInput, key, algorithm), signature)
    if algorithm in RSA_ALGORITHMS:
        modulus, exponent = _rsaPublicNumbers(key)
        return _rsaVerify(signingInput, signature, modulus, exponent, RSA_ALGORITHMS[algorithm])
    if algorithm in EC_ALGORITHMS:
        return _verifyWithCryptography(signingInput, signature, key, algorithm)
    raise TokenException(f"Unsupported JWT algorithm {algorithm}.")


# RSA verification with integers only -------------------------------------------------------------

def _rsaPublicNumbers(key: Any) -> tuple[int, int]:
    if isinstance(key, dict):
        if key.get("kty") != "RSA":
            raise TokenException("The key is not an RSA key.")
        return int.from_bytes(b64decode(key["n"]), "big"), int.from_bytes(b64decode(key["e"]), "big")
    if isinstance(key, tuple):
        return key
    text = key.decode("ascii") if isinstance(key, bytes) else str(key)
    if "BEGIN" in text:
        return _rsaNumbersFromPem(text)
    raise TokenException("Give an RSA public key as a JWK dict, a PEM string or (n, e).")


def _rsaNumbersFromPem(pem: str) -> tuple[int, int]:
    body = "".join(line for line in pem.strip().splitlines() if not line.startswith("-----"))
    der = base64.b64decode(body)
    sequence = _derSequence(der)
    if "RSA PUBLIC KEY" in pem:
        numbers = _derItems(sequence)
    else:
        # SubjectPublicKeyInfo: SEQUENCE { algorithm, BIT STRING { SEQUENCE { n, e } } }
        items = _derItems(sequence)
        bitString = items[1]
        numbers = _derItems(_derSequence(bitString[1:]))
    return int.from_bytes(numbers[0], "big"), int.from_bytes(numbers[1], "big")


def _derLength(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    count = first & 0x7F
    return int.from_bytes(data[offset + 1: offset + 1 + count], "big"), offset + 1 + count


def _derSequence(data: bytes) -> bytes:
    if data[0] != 0x30:
        raise TokenException("Malformed key: expected a DER sequence.")
    length, start = _derLength(data, 1)
    return data[start: start + length]


def _derItems(data: bytes) -> list[bytes]:
    items, offset = [], 0
    while offset < len(data):
        length, start = _derLength(data, offset + 1)
        items.append(data[start: start + length])
        offset = start + length
    return items


def _rsaVerify(signingInput: bytes, signature: bytes, modulus: int, exponent: int, hashName: str) -> bool:
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    decrypted = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
    digest = hashlib.new(hashName, signingInput).digest()
    padded = b"\x00\x01" + b"\xff" * (size - 3 - len(DIGEST_INFO_PREFIX[hashName]) - len(digest)) + b"\x00" \
        + DIGEST_INFO_PREFIX[hashName] + digest
    return hmac.compare_digest(decrypted, padded)


# Anything asymmetric that needs a private key goes through cryptography -----------------------------

def _cryptography():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    except ImportError as missing:
        raise ImportError("RSA and EC signing need the cryptography package: pip install piravel-auth[rsa]") from missing
    return hashes, serialization, ec, padding, rsa, utils


def _hashObject(hashes, algorithm: str):
    name = (RSA_ALGORITHMS | EC_ALGORITHMS)[algorithm]
    return {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}[name]


def _signWithCryptography(signingInput: bytes, key: Any, algorithm: str) -> bytes:
    hashes, serialization, ec, padding, rsa, utils = _cryptography()
    pem = key.encode("utf-8") if isinstance(key, str) else key
    private = serialization.load_pem_private_key(pem, password=None)
    if algorithm in RSA_ALGORITHMS:
        return private.sign(signingInput, padding.PKCS1v15(), _hashObject(hashes, algorithm))
    derSignature = private.sign(signingInput, ec.ECDSA(_hashObject(hashes, algorithm)))
    r, s = utils.decode_dss_signature(derSignature)
    size = {"ES256": 32, "ES384": 48, "ES512": 66}[algorithm]
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def _verifyWithCryptography(signingInput: bytes, signature: bytes, key: Any, algorithm: str) -> bool:
    hashes, serialization, ec, padding, rsa, utils = _cryptography()
    if isinstance(key, dict):
        curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}[key["crv"]]
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(b64decode(key["x"]), "big"),
                                               int.from_bytes(b64decode(key["y"]), "big"), curve).public_key()
    else:
        pem = key.encode("utf-8") if isinstance(key, str) else key
        public = serialization.load_pem_public_key(pem)
    half = len(signature) // 2
    derSignature = utils.encode_dss_signature(int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big"))
    try:
        public.verify(derSignature, signingInput, ec.ECDSA(_hashObject(hashes, algorithm)))
        return True
    except Exception:
        return False


# JWKS ----------------------------------------------------------------------------------------------

class Jwks:
    """A JSON Web Key Set, from a URL (cached) or given as a list of keys."""

    def __init__(this, url: str | None = None, keys: list[dict] | None = None, ttl: int = 3600, http: Any = None,
                 headers: dict[str, str] | None = None) -> None:
        this.url = url
        this.ttl = ttl
        this.http = http or Http
        this.headers = headers or {}
        this._keys: list[dict] = list(keys or [])
        this._fetchedAt: float = time.time() if keys else 0.0

    def keys(this) -> list[dict]:
        if this.url and (not this._keys or time.time() - this._fetchedAt > this.ttl):
            this.refresh()
        return this._keys

    def refresh(this) -> None:
        if not this.url:
            return
        reply = this.http.get(this.url, headers=this.headers)
        if not reply.ok:
            raise TokenException(f"Could not fetch the signing keys from {this.url} (HTTP {reply.status}).")
        this._keys = list(reply.json().get("keys", []))
        this._fetchedAt = time.time()

    def keyFor(this, kid: str | None, algorithm: str | None = None) -> dict:
        found = this._find(kid, algorithm)
        if found is None and this.url:
            this.refresh()
            found = this._find(kid, algorithm)
        if found is None:
            raise TokenException("The token was signed with a key this application does not know.")
        return found

    def _find(this, kid: str | None, algorithm: str | None) -> dict | None:
        keys = this.keys()
        if kid is not None:
            return next((key for key in keys if key.get("kid") == kid), None)
        if algorithm:
            kty = "RSA" if algorithm.startswith("RS") else "EC" if algorithm.startswith("ES") else "oct"
            matching = [key for key in keys if key.get("kty") == kty]
            return matching[0] if len(matching) == 1 else None
        return keys[0] if len(keys) == 1 else None


# The guard ----------------------------------------------------------------------------------------

class Blacklist:
    def add(this, jti: str, expiresAt: float) -> None:
        raise NotImplementedError

    def has(this, jti: str) -> bool:
        raise NotImplementedError


class MemoryBlacklist(Blacklist):
    def __init__(this) -> None:
        this.entries: dict[str, float] = {}

    def add(this, jti: str, expiresAt: float) -> None:
        this.entries[jti] = expiresAt
        now = time.time()
        this.entries = {key: value for key, value in this.entries.items() if value > now}

    def has(this, jti: str) -> bool:
        return jti in this.entries and this.entries[jti] > time.time()


class DatabaseBlacklist(Blacklist):
    """A `jwt_blacklist` table: jti (string, primary), expires_at (integer)."""

    def __init__(this, connection: Any, table: str = "jwt_blacklist") -> None:
        this.connection = connection
        this.table = table

    def add(this, jti: str, expiresAt: float) -> None:
        this.connection.table(this.table).where("expires_at", "<", int(time.time())).delete()
        this.connection.table(this.table).insert({"jti": jti, "expires_at": int(expiresAt)})

    def has(this, jti: str) -> bool:
        row = this.connection.table(this.table).where("jti", jti).first()
        return bool(row) and float(row["expires_at"]) > time.time()


class JwtGuard(Guard):
    def __init__(this, name: str, provider: UserProvider, request: Any = None, secret: Any = None,
                 algorithm: str = "HS256", ttl: int = 60, refreshTtl: int = 20160, issuer: str | None = None,
                 audience: str | None = None, blacklist: Blacklist | None = None, leeway: int = 0,
                 publicKey: Any = None, claimsResolver: Callable[[Any], dict] | None = None) -> None:
        super().__init__(name, provider, request)
        if not secret and not publicKey:
            raise ValueError(f"The jwt guard [{name}] needs a secret (or a public key for RS/ES tokens).")
        this.secret = secret
        this.publicKey = publicKey or secret
        this.algorithm = algorithm
        this.ttl = ttl
        this.refreshTtl = refreshTtl
        this.issuer = issuer
        this.audience = audience
        this.blacklist = blacklist or MemoryBlacklist()
        this.leeway = leeway
        this.claimsResolver = claimsResolver
        this.customClaims: dict[str, Any] = {}
        this._token: str | None = None
        this._payload: dict[str, Any] | None = None

    # Reading -----------------------------------------------------------------------------------

    def getToken(this) -> str | None:
        if this._token is None:
            this._token = this.bearerToken() or _tokenFromInput(this.request)
        return this._token

    def setToken(this, token: str) -> "JwtGuard":
        this._token = token
        this._payload = None
        return this.forgetUser()

    def payload(this) -> dict[str, Any] | None:
        if this._payload is None:
            token = this.getToken()
            if not token:
                return None
            this._payload = this.decode(token)
        return this._payload

    def decode(this, token: str, ignoreExpiry: bool = False) -> dict[str, Any]:
        claims = decode(token, this.publicKey, [this.algorithm], this.audience, this.issuer, this.leeway,
                        options={"verify_exp": not ignoreExpiry})
        if claims.get("jti") and this.blacklist.has(claims["jti"]):
            raise TokenException("The token has been invalidated.")
        return claims

    def resolveUser(this) -> Any:
        try:
            claims = this.payload()
        except TokenException:
            return None
        if not claims or "sub" not in claims:
            return None
        user = this.provider.retrieveById(claims["sub"])
        return user

    def check(this) -> bool:
        return this.user() is not None

    # Issuing ------------------------------------------------------------------------------------

    def attempt(this, credentials: dict[str, Any]) -> str | bool:
        this.fire("attempting", credentials, False)
        user = this.provider.retrieveByCredentials(credentials)
        if user is not None and this.provider.validateCredentials(user, credentials):
            this.provider.rehashPasswordIfRequired(user, credentials)
            return this.login(user)
        this.fire("failed", user, credentials)
        return False

    def login(this, user: Any) -> str:
        token = this.fromUser(user)
        this.setToken(token).setUser(user)
        this.fire("login", user, False)
        return token

    def fromUser(this, user: Any, claims: dict[str, Any] | None = None) -> str:
        return this.issue(user.getAuthIdentifier(), {**this.customClaims, **(this.claimsResolver(user) if this.claimsResolver else {}),
                                                     **(claims or {})})

    def issue(this, subject: Any, claims: dict[str, Any] | None = None, ttl: int | None = None) -> str:
        now = int(time.time())
        payload = {"sub": subject, "iat": now, "nbf": now, "exp": now + (ttl or this.ttl) * 60, "jti": secrets.token_hex(16)}
        if this.issuer:
            payload["iss"] = this.issuer
        if this.audience:
            payload["aud"] = this.audience
        payload.update(claims or {})
        return encode(payload, this.secret, this.algorithm)

    def claims(this, claims: dict[str, Any]) -> "JwtGuard":
        this.customClaims = {**this.customClaims, **claims}
        return this

    def refresh(this, forceForever: bool = False) -> str:
        """A new token for the same subject; the old one is blacklisted. Works until refreshTtl
        minutes after the original was issued, even when it has expired."""
        token = this.getToken()
        if not token:
            raise TokenException("No token to refresh.")
        claims = this.decode(token, ignoreExpiry=True)
        issuedAt = float(claims.get("iat", 0))
        if not forceForever and time.time() > issuedAt + this.refreshTtl * 60:
            raise TokenException("The token can no longer be refreshed.")
        this.invalidate(claims)
        kept = {key: value for key, value in claims.items() if key not in ("iat", "nbf", "exp", "jti", "sub", "iss", "aud")}
        fresh = this.issue(claims["sub"], kept)
        this.setToken(fresh)
        return fresh

    def invalidate(this, claims: dict[str, Any] | None = None) -> None:
        claims = claims or this.payload()
        if claims and claims.get("jti"):
            this.blacklist.add(claims["jti"], float(claims.get("exp", time.time() + this.refreshTtl * 60)))

    def logout(this) -> None:
        user = this._user
        try:
            this.invalidate()
        except TokenException:
            pass
        this._user, this._resolved, this._payload, this._token = None, True, None, None
        if user is not None:
            this.fire("logout", user)

    def once(this, credentials: dict[str, Any]) -> bool:
        user = this.provider.retrieveByCredentials(credentials)
        if user is not None and this.provider.validateCredentials(user, credentials):
            this.setUser(user)
            return True
        return False

    def tokenById(this, identifier: Any) -> str | bool:
        user = this.provider.retrieveById(identifier)
        return this.fromUser(user) if user is not None else False

    def factory(this) -> dict[str, Any]:
        return {"ttl": this.ttl, "refresh_ttl": this.refreshTtl, "algorithm": this.algorithm}


def jwtGuardFactory(name: str, settings: dict[str, Any], scope: Any, provider: UserProvider, manager: Any) -> JwtGuard:
    blacklist = settings.get("blacklist")
    if blacklist is None and settings.get("blacklist_table") and getattr(manager, "connectionResolver", None):
        blacklist = DatabaseBlacklist(manager.connectionResolver(settings.get("connection")), settings["blacklist_table"])
    if blacklist is None:
        blacklist = manager.__dict__.setdefault("_jwtBlacklists", {}).setdefault(name, MemoryBlacklist())
    return JwtGuard(name, provider, scope.request, settings.get("secret"), settings.get("algorithm", "HS256"),
                    int(settings.get("ttl", 60)), int(settings.get("refresh_ttl", 20160)), settings.get("issuer"),
                    settings.get("audience"), blacklist, int(settings.get("leeway", 0)), settings.get("public_key"),
                    settings.get("claims"))


def _tokenFromInput(request: Any) -> str | None:
    if request is None:
        return None
    for method in ("query", "input"):
        getter = getattr(request, method, None)
        if callable(getter):
            value = getter("token")
            if value:
                return str(value)
    return None


def _split(token: str) -> tuple[dict, dict, bytes, bytes]:
    if not isinstance(token, str) or token.count(".") != 2:
        raise TokenException("Malformed token.")
    headerPart, payloadPart, signaturePart = token.split(".")
    try:
        header = json.loads(b64decode(headerPart))
        payload = json.loads(b64decode(payloadPart))
        signature = b64decode(signaturePart)
    except (ValueError, UnicodeDecodeError) as broken:
        raise TokenException("Malformed token.") from broken
    return header, payload, signature, f"{headerPart}.{payloadPart}".encode("ascii")


def _json(data: dict[str, Any]) -> bytes:
    return json.dumps(data, separators=(",", ":"), sort_keys=False).encode("utf-8")
