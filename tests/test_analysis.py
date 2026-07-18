"""Tests for the LLM-analysis helpers (prompt building and traffic filtering)."""

from ai_assist import analysis


# ----- should_skip --------------------------------------------------------

def test_should_skip_static_asset_by_extension():
    assert analysis.should_skip("/assets/app.css", None)
    assert analysis.should_skip("/logo.png", None)
    assert analysis.should_skip("/bundle.js?v=3", None)


def test_should_skip_static_asset_by_mime():
    assert analysis.should_skip("/x", "text/css")
    assert analysis.should_skip("/y", "image/png")


def test_should_not_skip_api_response():
    assert not analysis.should_skip("/api/users/1", "application/json")
    assert not analysis.should_skip("/account", "text/html")


# ----- _truncate ----------------------------------------------------------

def test_truncate_leaves_short_text_untouched():
    assert analysis._truncate("hello", 100) == "hello"


def test_truncate_marks_long_text():
    result = analysis._truncate("x" * 50, 10)
    assert result.startswith("x" * 10)
    assert "truncated" in result


def test_truncate_handles_none():
    assert analysis._truncate(None, 10) == ""


# ----- build_user_text ----------------------------------------------------

def test_build_user_text_includes_request_and_response():
    ctx = {"request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK"}
    text = analysis.build_user_text(ctx, 8000)
    assert "=== REQUEST ===" in text
    assert "=== RESPONSE ===" in text
    assert "GET / HTTP/1.1" in text
    assert "HTTP/1.1 200 OK" in text
