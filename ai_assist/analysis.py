"""Prompt construction and the analysis task that runs on the worker pool."""

from ai_assist import llm
from ai_assist.findings import Finding

SYSTEM_PROMPT = (
    "You are an application security analyst reviewing a single HTTP "
    "request/response captured by an intercepting proxy during an AUTHORIZED "
    "penetration test. Identify concrete security issues that are evidenced by "
    "THIS exchange: injection indicators, authn/authz problems, sensitive data "
    "exposure, missing or misconfigured security headers, dangerous CORS, "
    "verbose errors / stack traces, insecure cookies, secrets or tokens in "
    "URLs or bodies, IDOR-style patterns, SSRF/redirect hints, and similar.\n\n"
    "Rules:\n"
    "- Report only issues actually supported by the provided exchange. Do not "
    "speculate about code you cannot see.\n"
    "- Prefer precision over recall: if nothing noteworthy is present, return an "
    "empty findings list.\n"
    "- Keep each 'detail' concise and actionable. Put the exact strings/headers "
    "you relied on in 'evidence'.\n"
    "- Set 'confidence' honestly (low/medium/high)."
)

# Content types that are not worth analyzing (static assets, media).
_SKIP_MIME_HINTS = (
    "image/", "font/", "video/", "audio/",
    "text/css", "application/javascript", "text/javascript",
    "application/font", "application/octet-stream",
)
_SKIP_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webp", ".map",
)


def should_skip(path, response_mime):
    lowered_path = (path or "").lower().split("?")[0]
    for ext in _SKIP_EXTENSIONS:
        if lowered_path.endswith(ext):
            return True
    mime = (response_mime or "").lower()
    for hint in _SKIP_MIME_HINTS:
        if hint in mime:
            return True
    return False


def _truncate(text, limit):
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    return text[:limit] + ("\n...[truncated %d chars]..." % (len(text) - limit))


def build_user_text(ctx, max_body_chars):
    return (
        "Analyze the following HTTP exchange.\n\n"
        "=== REQUEST ===\n%s\n\n"
        "=== RESPONSE ===\n%s\n"
    ) % (
        _truncate(ctx["request"], max_body_chars),
        _truncate(ctx["response"], max_body_chars),
    )


class AnalysisTask(object):
    """A Runnable-compatible callable submitted to the executor."""

    def __init__(self, extender, ctx):
        self._extender = extender
        self._ctx = ctx

    def __call__(self):
        self.run()

    def run(self):
        extender = self._extender
        config = extender.config
        ctx = self._ctx
        try:
            user_text = build_user_text(ctx, config.max_body_chars)
            raw_findings = llm.request_findings(config, SYSTEM_PROMPT, user_text)
        except llm.LLMError as exc:
            extender.log_error("Analysis failed for %s: %s" % (ctx["url"], exc))
            return
        except Exception as exc:
            extender.log_error("Unexpected analysis error for %s: %s" % (ctx["url"], exc))
            return

        threshold = config.confidence_rank(config.min_confidence)
        kept = 0
        for item in raw_findings:
            if config.confidence_rank(item.get("confidence", "low")) < threshold:
                continue
            finding = Finding(
                severity=item.get("severity"),
                confidence=item.get("confidence"),
                title=item.get("title"),
                detail=item.get("detail"),
                evidence=item.get("evidence"),
                method=ctx["method"],
                status=ctx["status"],
                host=ctx["host"],
                url=ctx["url"],
            )
            extender.add_finding(finding)
            kept += 1

        if kept:
            extender.log("Added %d finding(s) for %s %s" % (kept, ctx["method"], ctx["url"]))
