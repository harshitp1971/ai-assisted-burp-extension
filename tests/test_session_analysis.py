"""Tests for the deterministic (non-LLM) session-management checks."""

from ai_assist import session_analysis as sa


# ----- entropy ------------------------------------------------------------

def test_entropy_of_uniform_string_is_zero():
    assert sa.shannon_entropy("aaaaaaaa") == 0.0


def test_entropy_of_empty_string_is_zero():
    assert sa.shannon_entropy("") == 0.0


def test_entropy_of_random_string_is_high():
    # A well-mixed token should exceed the low-entropy threshold.
    value = "aZ3kP9qL7mX2vB5n"
    assert sa.shannon_entropy(value) > sa._LOW_ENTROPY_BITS_PER_CHAR


# ----- name heuristic -----------------------------------------------------

def test_looks_like_session_cookie_matches_common_names():
    assert sa.looks_like_session_cookie("JSESSIONID")
    assert sa.looks_like_session_cookie("auth_token")
    assert sa.looks_like_session_cookie("PHPSESSID")


def test_looks_like_session_cookie_rejects_unrelated_names():
    assert not sa.looks_like_session_cookie("theme")
    assert not sa.looks_like_session_cookie("locale")
    assert not sa.looks_like_session_cookie(None)


# ----- Set-Cookie parsing -------------------------------------------------

def test_parse_set_cookie_extracts_flags_and_samesite():
    headers = ["Set-Cookie: session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"]
    cookies = sa.parse_set_cookie_headers(headers)
    assert len(cookies) == 1
    cookie = cookies[0]
    assert cookie["name"] == "session"
    assert cookie["value"] == "abc123"
    assert cookie["secure"] is True
    assert cookie["httponly"] is True
    assert cookie["samesite"] == "Lax"


def test_parse_set_cookie_ignores_non_set_cookie_headers():
    headers = ["Content-Type: text/html", "Server: nginx"]
    assert sa.parse_set_cookie_headers(headers) == []


def test_parse_set_cookie_defaults_when_flags_absent():
    cookies = sa.parse_set_cookie_headers(["Set-Cookie: id=1; Path=/"])
    cookie = cookies[0]
    assert cookie["secure"] is False
    assert cookie["httponly"] is False
    assert cookie["samesite"] is None


# ----- request cookie parsing ---------------------------------------------

def test_parse_request_cookies():
    parsed = sa.parse_request_cookies("a=1; session=abc; b=2")
    assert parsed == {"a": "1", "session": "abc", "b": "2"}


def test_parse_request_cookies_empty():
    assert sa.parse_request_cookies("") == {}
    assert sa.parse_request_cookies(None) == {}


# ----- end-to-end analyze() -----------------------------------------------

def _ctx(url="https://app.example.com/login", method="POST", status="200"):
    return {
        "url": url,
        "host": "app.example.com",
        "method": method,
        "status": status,
    }


def _titles(findings):
    return {f.title for f in findings}


def test_insecure_session_cookie_over_https_flags_secure_and_httponly():
    headers = ["Set-Cookie: session=abcdef123456; Path=/"]
    findings = sa.analyze(_ctx(), headers, None, sa.FixationTracker())
    titles = _titles(findings)
    assert "Cookie missing Secure flag" in titles
    assert "Session cookie missing HttpOnly flag" in titles
    assert "Cookie missing SameSite attribute" in titles


def test_fully_hardened_cookie_produces_no_flag_findings():
    headers = [
        "Set-Cookie: sessionid=aZ3kP9qL7mX2vB5nQ8wR; "
        "Path=/; Secure; HttpOnly; SameSite=Strict"
    ]
    findings = sa.analyze(_ctx(), headers, None, sa.FixationTracker())
    assert findings == []


def test_samesite_none_without_secure_is_flagged():
    headers = ["Set-Cookie: pref=dark; SameSite=None"]
    findings = sa.analyze(
        _ctx(url="https://app.example.com/x"), headers, None, sa.FixationTracker()
    )
    assert "SameSite=None cookie without Secure" in _titles(findings)


def test_low_entropy_session_token_is_flagged():
    headers = ["Set-Cookie: sessionid=11111111; Path=/; Secure; HttpOnly; SameSite=Lax"]
    findings = sa.analyze(_ctx(), headers, None, sa.FixationTracker())
    assert "Low-entropy session token" in _titles(findings)


def test_no_findings_when_no_set_cookie():
    findings = sa.analyze(_ctx(), ["Content-Type: text/html"], None, sa.FixationTracker())
    assert findings == []


# ----- fixation -----------------------------------------------------------

def test_fixation_detected_when_login_reissues_client_session_unchanged():
    tracker = sa.FixationTracker()
    request_cookie_header = "sessionid=client-set-value-123"
    headers = [
        "Set-Cookie: sessionid=client-set-value-123; "
        "Path=/; Secure; HttpOnly; SameSite=Lax"
    ]
    findings = sa.analyze(
        _ctx(url="https://app.example.com/login", method="POST"),
        headers, request_cookie_header, tracker,
    )
    assert "Possible session fixation" in _titles(findings)


def test_no_fixation_when_server_rotates_session():
    tracker = sa.FixationTracker()
    request_cookie_header = "sessionid=old-value"
    headers = [
        "Set-Cookie: sessionid=brand-new-rotated-value; "
        "Path=/; Secure; HttpOnly; SameSite=Lax"
    ]
    findings = sa.analyze(
        _ctx(url="https://app.example.com/login", method="POST"),
        headers, request_cookie_header, tracker,
    )
    assert "Possible session fixation" not in _titles(findings)
