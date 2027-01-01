from __future__ import annotations

from collections.abc import Callable, Mapping
from email.utils import parsedate_to_datetime
from hashlib import sha256
from http.client import IncompleteRead
import inspect
import json
import math
import os
import ssl
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

try:
    import certifi
except ImportError:
    certifi = None

HOSTS = frozenset({
    "api.crossref.org", "pub.orcid.org", "eutils.ncbi.nlm.nih.gov", "pmc.ncbi.nlm.nih.gov",
    "search.rcsb.org", "data.rcsb.org", "files.rcsb.org", "www.ebi.ac.uk", "ftp.ebi.ac.uk",
    "static-content.springer.com",
})
USER_AGENT = "QEDCheck/1.0 (+https://github.com/qedcheck/qedcheck)"
NOT_RETRIEVABLE = "T0_NOT_EXAMINABLE_NOT_RETRIEVABLE"
TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})
DEFAULT_MAX_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_MAX_RETRY_AFTER = 10.0


def resolve_mailto(mailto: str | None = None) -> str:
    val = str(mailto).strip() if mailto is not None else ""
    return val or str(os.environ.get("QEDCHECK_MAILTO") or "").strip()


def build_user_agent(mailto: str | None = None) -> str:
    email = resolve_mailto(mailto)
    return f"QEDCheck/1.0 (+https://github.com/qedcheck/qedcheck; mailto:{email})" if email else USER_AGENT


def blocked(url: str, reason: str, *, attempts: int = 1, transient: bool = False, **extra: Any) -> dict[str, Any]:
    return {"status": NOT_RETRIEVABLE, "url": url, "reason": reason, "attempts": attempts, "transient": transient, **extra}


def validate_url(url: str, *, redirect: bool = False) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOSTS or parts.username or parts.password:
        raise ValueError("REDIRECT_HOST_BLOCKED" if redirect else "E_OFFICIAL_HTTPS_HOST_REQUIRED")


class _AllowlistedRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Request | None:
        validate_url(newurl, redirect=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_opener() -> Any:
    context = ssl.create_default_context(cafile=certifi.where()) if certifi is not None else ssl.create_default_context()
    return build_opener(HTTPSHandler(context=context), _AllowlistedRedirectHandler())


def _header_value(headers: Any, name: str) -> str:
    if not headers:
        return ""
    if hasattr(headers, "get") and headers.get(name) is not None:
        return str(headers.get(name))
    if isinstance(headers, Mapping):
        target = name.casefold()
        for key, value in headers.items():
            if str(key).casefold() == target and value is not None:
                return str(value)
    return ""


def parse_retry_after(headers: Any, *, now: float | None = None) -> float | None:
    raw = _header_value(headers, "Retry-After").strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
        return max(0.0, seconds) if math.isfinite(seconds) else None
    except ValueError:
        pass
    try:
        target = parsedate_to_datetime(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if target is None:
        return None
    return max(0.0, target.timestamp() - (time.time() if now is None else now))


def _retry_delay(attempt: int, retry_after: float | None, backoff_base: float, max_retry_after: float) -> float:
    cap = max(0.0, float(max_retry_after))
    if retry_after is not None:
        return min(max(0.0, retry_after), cap)
    return min(max(0.0, float(backoff_base) * (2 ** (attempt - 1))), cap)


def _read_bounded(response: Any, max_bytes: int) -> bytes:
    try:
        params = inspect.signature(response.read).parameters.values()
        accepts_amt = any(p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.VAR_POSITIONAL) for p in params)
    except (TypeError, ValueError):
        accepts_amt = False
    if not accepts_amt:
        raw = response.read()
        if len(raw) > max_bytes:
            raise ValueError("RESPONSE_SIZE_EXCEEDED")
        return raw
    chunks, total, step = [], 0, min(65536, max_bytes + 1)
    while chunk := response.read(step):
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("RESPONSE_SIZE_EXCEEDED")
        chunks.append(chunk)
    return b"".join(chunks)


def is_challenge_response(raw: bytes, content_type: str = "") -> bool:
    sample = raw[:65536].decode("utf-8", errors="replace").casefold()
    challenge = "<title>client challenge</title>" in sample or ("cloudflare" in sample and "turnstile" in sample)
    challenge |= "captcha" in sample or "js-challenge" in sample or "cf-chl" in sample
    return challenge or ("text/html" in content_type.casefold() and "challenge" in sample)


def fetch_url(
    url: str, *, opener: Any = None, timeout: float = 30.0,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS, backoff_base: float = 0.5,
    max_retry_after: float = DEFAULT_MAX_RETRY_AFTER, max_bytes: int = DEFAULT_MAX_BYTES,
    sleep_fn: Callable[[float], Any] | None = None, method: str = "GET",
    data: bytes | None = None, headers: Mapping[str, str] | None = None,
    mailto: str | None = None,
) -> dict[str, Any]:
    validate_url(url)
    limit, pause = max(1, int(max_attempts)), sleep_fn or time.sleep
    req_headers = {"User-Agent": build_user_agent(mailto), "Accept": "application/json, application/xml, application/octet-stream"}
    if headers:
        req_headers.update({str(k): str(v) for k, v in headers.items()})
    open_fn = opener or default_opener()
    for attempt in range(1, limit + 1):
        request = Request(url, data=data, headers=req_headers, method=method)
        try:
            response = open_fn(request, timeout=timeout) if callable(open_fn) else open_fn.open(request, timeout=timeout)
            with response:
                validate_url(response.geturl() if hasattr(response, "geturl") else url, redirect=True)
                status = int(getattr(response, "status", 200))
                resp_headers = getattr(response, "headers", None)
                content_type = _header_value(resp_headers, "Content-Type")
                if status in TRANSIENT_HTTP_CODES:
                    ra = parse_retry_after(resp_headers)
                    if attempt < limit:
                        pause(_retry_delay(attempt, ra, backoff_base, max_retry_after))
                        continue
                    return blocked(url, f"HTTP_{status}", attempts=attempt, transient=True, http_status=status, retry_after=ra)
                if status >= 400:
                    return blocked(url, f"HTTP_{status}", attempts=attempt, transient=False, http_status=status)
                raw_len = _header_value(resp_headers, "Content-Length").strip()
                expected_len: int | None = None
                if raw_len:
                    try:
                        parsed_len = int(raw_len)
                        if parsed_len >= 0:
                            expected_len = parsed_len
                    except ValueError:
                        expected_len = None
                if expected_len is not None and expected_len > max_bytes:
                    return blocked(url, "RESPONSE_SIZE_EXCEEDED", attempts=attempt)
                try:
                    raw = _read_bounded(response, max_bytes)
                except ValueError as exc:
                    if str(exc) == "RESPONSE_SIZE_EXCEEDED":
                        return blocked(url, "RESPONSE_SIZE_EXCEEDED", attempts=attempt)
                    raise
                if method.upper() != "HEAD" and expected_len is not None and len(raw) < expected_len:
                    raise IncompleteRead(raw, expected_len - len(raw))
        except HTTPError as exc:
            code, ra = int(getattr(exc, "code", 0)), parse_retry_after(getattr(exc, "headers", None))
            if hasattr(exc, "close"):
                exc.close()
            if code in TRANSIENT_HTTP_CODES:
                if attempt < limit:
                    pause(_retry_delay(attempt, ra, backoff_base, max_retry_after))
                    continue
                return blocked(url, f"HTTP_{code}", attempts=attempt, transient=True, http_status=code, retry_after=ra)
            return blocked(url, f"HTTP_{code}", attempts=attempt, transient=False, http_status=code)
        except (URLError, TimeoutError, OSError, IncompleteRead) as exc:
            if attempt < limit:
                pause(_retry_delay(attempt, None, backoff_base, max_retry_after))
                continue
            return blocked(url, type(exc).__name__, attempts=attempt, transient=True)
        if is_challenge_response(raw, content_type):
            return blocked(url, "HTML_JS_ANTI_BOT_CHALLENGE", attempts=attempt)
        return {"status": "OK", "url": url, "bytes": raw, "sha256": sha256(raw).hexdigest(),
                "content_type": content_type, "attempts": attempt}
    return blocked(url, "RETRY_EXHAUSTED", attempts=limit, transient=True)


def fetch_safe(url: str, *, opener: Any = None, **kwargs: Any) -> dict[str, Any]:
    try:
        return fetch_url(url, opener=opener, **kwargs)
    except ValueError as exc:
        if str(exc) != "REDIRECT_HOST_BLOCKED":
            raise
        return blocked(url, str(exc), attempts=1)


def fetch_json(url: str, *, opener: Any = None, **kwargs: Any) -> dict[str, Any]:
    result = fetch_safe(url, opener=opener, **kwargs)
    if result["status"] != "OK":
        return result
    try:
        data = json.loads(result["bytes"])
    except (UnicodeDecodeError, json.JSONDecodeError):
        return blocked(url, "INVALID_OFFICIAL_JSON", attempts=result.get("attempts", 1))
    return {"status": "OK", "data": data, "bytes": result["bytes"], "sha256": result["sha256"], "attempts": result.get("attempts", 1)}


__all__ = ["DEFAULT_MAX_ATTEMPTS", "DEFAULT_MAX_BYTES", "DEFAULT_MAX_RETRY_AFTER", "HOSTS", "NOT_RETRIEVABLE",
           "TRANSIENT_HTTP_CODES", "USER_AGENT", "blocked", "build_user_agent", "default_opener", "fetch_json",
           "fetch_safe", "fetch_url", "is_challenge_response", "parse_retry_after", "resolve_mailto", "validate_url"]
