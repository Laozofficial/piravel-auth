"""Exceptions every auth flavour raises, named as Laravel names them."""

from __future__ import annotations


class AuthenticationException(Exception):
    """Nobody is logged in where somebody had to be. Frameworks turn it into a 401 or a redirect
    to the login page."""

    def __init__(this, message: str = "Unauthenticated.", guards: list[str] | None = None,
                 redirectTo: str | None = None) -> None:
        super().__init__(message)
        this.guards = list(guards or [])
        this.redirectTo = redirectTo


class AuthorizationException(Exception):
    """The user is known but may not do this. Frameworks turn it into a 403."""

    def __init__(this, message: str = "This action is unauthorized.", code: str | int | None = None,
                 status: int = 403) -> None:
        super().__init__(message)
        this.code = code
        this.status = status
        this.response = None

    def hasStatus(this) -> bool:
        return this.status is not None

    def asNotFound(this) -> "AuthorizationException":
        this.status = 404
        return this

    def setResponse(this, response) -> "AuthorizationException":
        this.response = response
        return this


class TokenException(Exception):
    """A JWT, API token or OAuth token that cannot be trusted: bad signature, expired, revoked."""


class OAuthError(Exception):
    """An OAuth 2.0 error, serialised the way RFC 6749 wants it."""

    def __init__(this, error: str, description: str = "", status: int = 400, uri: str | None = None) -> None:
        super().__init__(description or error)
        this.error = error
        this.description = description
        this.status = status
        this.uri = uri

    def toDict(this) -> dict:
        payload = {"error": this.error}
        if this.description:
            payload["error_description"] = this.description
        if this.uri:
            payload["error_uri"] = this.uri
        return payload


class SocialiteException(Exception):
    """The OAuth dance with a social provider went wrong: state mismatch, denied, no code."""


class InvalidStateException(SocialiteException):
    def __init__(this) -> None:
        super().__init__("The OAuth state did not match. Start the login again.")
