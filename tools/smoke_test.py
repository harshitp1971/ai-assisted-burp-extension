#!/usr/bin/env python3
"""Connectivity / sanity check for the Anthropic Messages API.

This is a standalone CPython 3 helper (NOT part of the Burp/Jython runtime). It
uses the official `anthropic` SDK to confirm your API key works and that the
structured-findings request shape the extension relies on returns valid JSON.

Usage:
    pip install -r requirements-dev.txt
    export ANTHROPIC_API_KEY=sk-ant-...
    python tools/smoke_test.py            # uses a small built-in sample exchange
    python tools/smoke_test.py --model claude-sonnet-4-6
"""

import argparse
import json
import os
import sys

try:
    import anthropic
except ImportError:
    sys.exit("Missing dependency. Run: pip install -r requirements-dev.txt")

SYSTEM_PROMPT = (
    "You are an application security analyst reviewing a single HTTP "
    "request/response captured during an AUTHORIZED penetration test. Report "
    "only issues evidenced by this exchange; return an empty list if none."
)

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

SAMPLE_EXCHANGE = """\
=== REQUEST ===
GET /account?id=1003 HTTP/1.1
Host: demo.example.com
Cookie: session=abc123

=== RESPONSE ===
HTTP/1.1 200 OK
Content-Type: text/html
Set-Cookie: session=abc123; Path=/
Server: Apache/2.4.49 (Unix) PHP/5.6.40

<html><body>Welcome, admin. Your API token is sk_live_51H8...</body></html>
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="claude-opus-4-8")
    parser.add_argument("--max-tokens", type=int, default=2048)
    args = parser.parse_args()

    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("Set ANTHROPIC_API_KEY first.")

    client = anthropic.Anthropic()
    response = client.messages.create(
        model=args.model,
        max_tokens=args.max_tokens,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": "Analyze:\n\n" + SAMPLE_EXCHANGE}],
        output_config={"format": {"type": "json_schema", "schema": FINDINGS_SCHEMA}},
    )

    if response.stop_reason == "refusal":
        print("Model refused the request:", response.stop_details)
        return

    text = next((b.text for b in response.content if b.type == "text"), "")
    data = json.loads(text)
    findings = data.get("findings", [])
    print("Connection OK. Model %s returned %d finding(s):\n" % (args.model, len(findings)))
    for finding in findings:
        print("  [%s/%s] %s" % (
            finding.get("severity"), finding.get("confidence"), finding.get("title")))
        print("      %s" % finding.get("detail", ""))


if __name__ == "__main__":
    main()
