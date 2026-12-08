"""The small HTTP client the OAuth and hosted-provider code talks through.

Standard library only. Tests swap the transport with Http.fake() and never touch the network.
"""

from __future__ import annotations

import base64
import json as jsonModule
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable


class HttpResponse:
    def __init__(this, status: int, body: bytes | str = b"", headers: dict[str, str] | None = None) -> None:
        this.status = status
        this.body = body.encode("utf-8") if isinstance(body, str) else body
        this.headers = {key.lower(): value for key, value in (headers or {}).items()}

    @property
    def ok(this) -> bool:
        return 200 <= this.status < 300

    def text(this) -> str:
        return this.body.decode("utf-8", errors="replace")

    def json(this) -> Any:
        text = this.text().strip()
        if not text:
            return {}
        try:
            return jsonModule.loads(text)
        except ValueError:
            # Some providers (Facebook once, GitHub's token endpoint) answer with a query string
            return {key: values[-1] for key, values in urllib.parse.parse_qs(text).items()}

    def __repr__(this) -> str:
        return f"HttpResponse({this.status}, {this.text()[:80]!r})"


Transport = Callable[[str, str, dict[str, str], bytes | None], HttpResponse]


class HttpClient:
    timeout = 15

    def __init__(this) -> None:
        this._fake: Transport | None = None
        this.recorded: list[dict[str, Any]] = []

    def fake(this, handler: Transport | dict[str, Any] | None = None) -> "HttpClient":
        """Route every request to `handler(method, url, headers, body)`; a dict maps URL prefixes
        to responses (an HttpResponse, a dict for JSON, or a callable)."""
        if isinstance(handler, dict):
            table = handler

            def fromTable(method: str, url: str, headers: dict[str, str], body: bytes | None) -> HttpResponse:
                for prefix, answer in table.items():
                    if url.startswith(prefix) or prefix == "*":
                        if callable(answer):
                            answer = answer(method, url, headers, body)
                        return answer if isinstance(answer, HttpResponse) else HttpResponse(200, jsonModule.dumps(answer))
                return HttpResponse(404, jsonModule.dumps({"error": f"no fake for {url}"}))

            this._fake = fromTable
        else:
            this._fake = handler or (lambda method, url, headers, body: HttpResponse(200, "{}"))
        this.recorded = []
        return this

    def restore(this) -> None:
        this._fake = None

    def request(this, method: str, url: str, headers: dict[str, str] | None = None, data: dict | None = None,
                json: Any = None, params: dict | None = None, auth: tuple[str, str] | None = None,
                bearer: str | None = None) -> HttpResponse:
        headers = {key: str(value) for key, value in (headers or {}).items()}
        headers.setdefault("Accept", "application/json")
        headers.setdefault("User-Agent", "piravel-auth")
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True)
        body: bytes | None = None
        if json is not None:
            body = jsonModule.dumps(json).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        if auth:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode("utf-8")).decode("ascii")
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        this.recorded.append({"method": method, "url": url, "headers": headers, "body": body})
        if this._fake is not None:
            return this._fake(method, url, headers, body)
        return this._send(method, url, headers, body)

    def _send(this, method: str, url: str, headers: dict[str, str], body: bytes | None) -> HttpResponse:
        if not url.lower().startswith("https://") and not url.startswith("http://localhost") \
                and not url.startswith("http://127.0.0.1"):
            raise ValueError(f"Refusing to send credentials over plain HTTP: {url}")
        requestObject = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(requestObject, timeout=this.timeout) as reply:
                return HttpResponse(reply.status, reply.read(), dict(reply.headers.items()))
        except urllib.error.HTTPError as failure:
            return HttpResponse(failure.code, failure.read(), dict(failure.headers.items()))

    def get(this, url: str, **options: Any) -> HttpResponse:
        return this.request("GET", url, **options)

    def post(this, url: str, **options: Any) -> HttpResponse:
        return this.request("POST", url, **options)

    def put(this, url: str, **options: Any) -> HttpResponse:
        return this.request("PUT", url, **options)

    def patch(this, url: str, **options: Any) -> HttpResponse:
        return this.request("PATCH", url, **options)

    def delete(this, url: str, **options: Any) -> HttpResponse:
        return this.request("DELETE", url, **options)


Http = HttpClient()
