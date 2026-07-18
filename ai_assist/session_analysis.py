"""Deterministic session-management checks: cookie flags, fixation, entropy.

Unlike ai_assist.analysis (which calls an LLM), everything here is local,
free, and synchronous-fast — it runs on every exchange regardless of API
key/cost settings.
"""

import math
import re

from ai_assist.findings import Finding

_SESSION_NAME_HINTS = (
    "session", "sess", "sid", "token", "auth", "jwt", "jsessionid",
    "phpsessid", "connect.sid", "csrftoken", "xsrf",
)

# Minimum cookie-value length worth running entropy checks on; short values
# (flags, locale codes, etc.) are not session/auth tokens.
_MIN_TOKEN_LEN = 8

# Bits-per-character below which a token looks predictable/low-entropy.
_LOW_ENTROPY_BITS_PER_CHAR = 2.5

# Bounded per-host history of session-cookie values, used to detect fixation
# (the server accepting and continuing to honor a client-supplied session id
# across a state change instead of issuing a fresh one).
_MAX_TRACKED_HOSTS = 500


def looks_like_session_cookie(name):
    lowered = (name or "").lower()
    return any(hint in lowered for hint in _SESSION_NAME_HINTS)


def shannon_entropy(value):
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(value))
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log(p, 2)
    return entropy


_SET_COOKIE_RE = re.compile(r"^set-cookie\s*:\s*(.+)$", re.IGNORECASE)


def parse_set_cookie_headers(raw_response_headers):
    """raw_response_headers: list of 'Header: value' strings (as Burp gives)."""
    cookies = []
    for header in raw_response_headers or []:
        match = _SET_COOKIE_RE.match(header.strip())
        if not match:
            continue
        cookies.append(_parse_one_cookie(match.group(1)))
    return cookies


def _parse_one_cookie(cookie_str):
    parts = [p.strip() for p in cookie_str.split(";")]
    name, _, value = parts[0].partition("=")
    attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:] if "=" in p}
    flags = {p.strip().lower() for p in parts[1:] if "=" not in p}
    samesite = None
    for p in parts[1:]:
        if p.strip().lower().startswith("samesite="):
            samesite = p.split("=", 1)[1].strip()
    return {
        "name": name.strip(),
        "value": value.strip(),
        "secure": "secure" in flags,
        "httponly": "httponly" in flags,
        "samesite": samesite,
        "raw": cookie_str.strip(),
    }


def parse_request_cookies(cookie_header_value):
    """cookie_header_value: the raw value of a request 'Cookie:' header."""
    result = {}
    if not cookie_header_value:
        return result
    for part in cookie_header_value.split(";"):
        name, _, value = part.strip().partition("=")
        if name:
            result[name.strip()] = value.strip()
    return result


def _cookie_flag_findings(ctx, cookie):
    findings = []
    is_https = ctx["url"].lower().startswith("https://")
    is_session = looks_like_session_cookie(cookie["name"])

    if is_https and not cookie["secure"]:
        findings.append({
            "severity": "high" if is_session else "medium",
            "confidence": "high",
            "title": "Cookie missing Secure flag",
            "detail": (
                "Cookie '%s' is set over HTTPS without the Secure flag, so it "
                "may be sent over a future plaintext HTTP connection."
            ) % cookie["name"],
            "evidence": cookie["raw"],
        })

    if not cookie["httponly"] and is_session:
        findings.append({
            "severity": "high",
            "confidence": "high",
            "title": "Session cookie missing HttpOnly flag",
            "detail": (
                "Cookie '%s' looks like a session/auth token but lacks "
                "HttpOnly, so it is readable by JavaScript and exposed to "
                "theft via XSS."
            ) % cookie["name"],
            "evidence": cookie["raw"],
        })

    if cookie["samesite"] is None:
        findings.append({
            "severity": "low",
            "confidence": "medium",
            "title": "Cookie missing SameSite attribute",
            "detail": (
                "Cookie '%s' does not set SameSite, leaving its default "
                "browser behavior and offering no explicit CSRF mitigation."
            ) % cookie["name"],
            "evidence": cookie["raw"],
        })
    elif cookie["samesite"].lower() == "none" and not cookie["secure"]:
        findings.append({
            "severity": "medium",
            "confidence": "high",
            "title": "SameSite=None cookie without Secure",
            "detail": (
                "Cookie '%s' sets SameSite=None without Secure; modern "
                "browsers will reject or downgrade this cookie."
            ) % cookie["name"],
            "evidence": cookie["raw"],
        })

    return findings


def _entropy_findings(cookie):
    if not looks_like_session_cookie(cookie["name"]):
        return []
    value = cookie["value"]
    if len(value) < _MIN_TOKEN_LEN:
        return []
    bits_per_char = shannon_entropy(value)
    if bits_per_char < _LOW_ENTROPY_BITS_PER_CHAR:
        return [{
            "severity": "high",
            "confidence": "medium",
            "title": "Low-entropy session token",
            "detail": (
                "Session token '%s' has an estimated entropy of %.2f bits/char "
                "over %d characters, suggesting it may be predictable "
                "(sequential, timestamp-based, or otherwise non-random)."
            ) % (cookie["name"], bits_per_char, len(value)),
            "evidence": "%s=%s" % (cookie["name"], value),
        }]
    return []


class FixationTracker(object):
    """Tracks session-cookie values per host to flag fixation: a session id
    supplied by the client (or seen pre-auth) that the server continues to
    honor unchanged after what looks like an authentication request."""

    def __init__(self):
        self._last_value = {}  # (host, cookie_name) -> value

    def check(self, ctx, request_cookies, response_cookie):
        name = response_cookie["name"]
        if not looks_like_session_cookie(name):
            return []

        key = (ctx["host"], name)
        client_supplied = request_cookies.get(name)
        new_value = response_cookie["value"]
        findings = []

        looks_like_login = "login" in ctx["url"].lower() or ctx["method"] == "POST"

        if client_supplied and client_supplied == new_value and looks_like_login:
            findings.append({
                "severity": "high",
                "confidence": "low",
                "title": "Possible session fixation",
                "detail": (
                    "The server re-issued session cookie '%s' with the exact "
                    "same value the client supplied on a login-like request, "
                    "instead of rotating it. If this endpoint authenticates "
                    "the user, an attacker who pre-sets a victim's session id "
                    "could hijack the post-login session."
                ) % name,
                "evidence": "Client Cookie: %s=%s\n%s" % (
                    name, client_supplied, response_cookie["raw"],
                ),
            })

        if len(self._last_value) < _MAX_TRACKED_HOSTS:
            self._last_value[key] = new_value
        return findings


def analyze(ctx, response_headers, request_cookie_header, tracker):
    """Returns a list of Finding objects for one exchange.

    ctx: same dict shape used by ai_assist.analysis (method/status/host/url).
    response_headers: list of raw 'Header: value' strings from the response.
    request_cookie_header: raw value of the request's Cookie header, if any.
    tracker: a FixationTracker (kept alive across requests by the caller).
    """
    cookies = parse_set_cookie_headers(response_headers)
    if not cookies:
        return []

    request_cookies = parse_request_cookies(request_cookie_header)
    raw_items = []
    for cookie in cookies:
        raw_items.extend(_cookie_flag_findings(ctx, cookie))
        raw_items.extend(_entropy_findings(cookie))
        raw_items.extend(tracker.check(ctx, request_cookies, cookie))

    findings = []
    for item in raw_items:
        findings.append(Finding(
            severity=item["severity"],
            confidence=item["confidence"],
            title=item["title"],
            detail=item["detail"],
            evidence=item["evidence"],
            method=ctx["method"],
            status=ctx["status"],
            host=ctx["host"],
            url=ctx["url"],
        ))
    return findings
