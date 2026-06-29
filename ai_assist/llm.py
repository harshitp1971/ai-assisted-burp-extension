"""Anthropic Messages API client for Jython.

Jython 2.7 cannot run the official `anthropic` Python SDK (Python 3 only), so we
call the REST endpoint directly over Java's HttpURLConnection. We request a
JSON-schema-constrained response via `output_config.format` so the model returns
parseable structured findings.
"""

import json

from java.net import URL
from java.io import BufferedReader, InputStreamReader, OutputStreamWriter

CONNECT_TIMEOUT_MS = 15000
READ_TIMEOUT_MS = 120000

# JSON schema the model must conform to. Keeps the response machine-readable.
FINDINGS_SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": ["info", "low", "medium", "high", "critical"],
                    },
                    "confidence": {
                        "type": "string",
                        "enum": ["low", "medium", "high"],
                    },
                    "title": {"type": "string"},
                    "detail": {"type": "string"},
                    "evidence": {"type": "string"},
                },
                "required": ["severity", "confidence", "title", "detail"],
                "additionalProperties": False,
            },
        }
    },
    "required": ["findings"],
    "additionalProperties": False,
}


class LLMError(Exception):
    pass


def _read_all(stream):
    if stream is None:
        return ""
    reader = BufferedReader(InputStreamReader(stream, "UTF-8"))
    builder = []
    try:
        line = reader.readLine()
        while line is not None:
            builder.append(line)
            line = reader.readLine()
    finally:
        reader.close()
    return "\n".join(builder)


def request_findings(config, system_prompt, user_text):
    """Call the Messages API and return a list of finding dicts.

    Raises LLMError on transport or API errors.
    """
    if not config.api_key:
        raise LLMError("No API key configured (set ANTHROPIC_API_KEY).")

    body = {
        "model": config.model,
        "max_tokens": config.max_tokens,
        "system": system_prompt,
        "messages": [{"role": "user", "content": user_text}],
        "output_config": {"format": {"type": "json_schema", "schema": FINDINGS_SCHEMA}},
    }
    payload = json.dumps(body)

    connection = URL(config.base_url).openConnection()
    connection.setRequestMethod("POST")
    connection.setRequestProperty("content-type", "application/json")
    connection.setRequestProperty("x-api-key", config.api_key)
    connection.setRequestProperty("anthropic-version", config.anthropic_version)
    connection.setConnectTimeout(CONNECT_TIMEOUT_MS)
    connection.setReadTimeout(READ_TIMEOUT_MS)
    connection.setDoOutput(True)

    writer = OutputStreamWriter(connection.getOutputStream(), "UTF-8")
    try:
        writer.write(payload)
        writer.flush()
    finally:
        writer.close()

    status = connection.getResponseCode()
    if status >= 400:
        error_text = _read_all(connection.getErrorStream())
        raise LLMError("API returned HTTP %d: %s" % (status, error_text[:500]))

    raw = _read_all(connection.getInputStream())
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise LLMError("Could not parse API response: %s" % exc)

    # A safety refusal yields stop_reason == "refusal" with empty/partial content.
    if data.get("stop_reason") == "refusal":
        return []

    parsed = _extract_json_object(data)
    findings = parsed.get("findings", []) if isinstance(parsed, dict) else []
    return findings if isinstance(findings, list) else []


def _extract_json_object(data):
    """Pull the first text content block and JSON-decode it."""
    for block in data.get("content", []):
        if block.get("type") == "text":
            text = block.get("text", "")
            try:
                return json.loads(text)
            except ValueError:
                return {}
    return {}


def ping(config):
    """Lightweight connectivity/auth check. Returns (ok, message)."""
    try:
        request_findings(
            config,
            "You are a connectivity check. Respond with an empty findings list.",
            "ping",
        )
        return True, "Connected to %s using model %s." % (config.base_url, config.model)
    except LLMError as exc:
        return False, str(exc)
    except Exception as exc:  # network stack throws Java exceptions
        return False, "Connection failed: %s" % exc
