# AI-Assisted Burp Extension

[![CI](https://github.com/harshitp1971/ai-assisted-burp-extension/actions/workflows/ci.yml/badge.svg)](https://github.com/harshitp1971/ai-assisted-burp-extension/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> An AI-assisted [Burp Suite](https://portswigger.net/burp) extension that uses a
> Large Language Model (Anthropic Claude) to analyze proxied HTTP traffic in real
> time and surface security findings in a dedicated tab.

As you browse a target through Burp's proxy, each in-scope response (with its
request) is sent asynchronously to Claude, which acts as a security reviewer and
returns structured findings — severity, title, explanation, and evidence — that
appear live in a sortable table. Analysis runs on background threads so your
proxy never blocks.

---

## ⚠️ Authorized use only

This is an **offensive-security testing tool**. Only run it against systems you
own or are explicitly authorized to test (a signed pentest engagement, a bug
bounty program within its scope, your own lab, or a CTF). Sending another
party's traffic to a third-party LLM API may also have data-handling and legal
implications. You are responsible for staying within scope and within the law.

By default the extension analyzes **in-scope traffic only** — keep it that way
unless you have a reason not to.

---

## Features

- **Real-time analysis** of proxied request/response pairs as you browse.
- **LLM-backed findings** with severity (`info`→`critical`), confidence, a
  human-readable explanation, and the concrete evidence the model keyed on.
- **Session management checks** run locally (no API calls) on every response:
  missing `Secure`/`HttpOnly`/`SameSite` cookie flags, low-entropy session
  tokens, and possible session fixation (a client-supplied session id that
  the server re-issues unchanged on a login-like request).
- **Non-blocking**: a bounded background thread pool analyzes traffic; if the
  queue fills under heavy load, the oldest pending items are dropped rather than
  stalling the proxy.
- **Noise control**: in-scope-only filter, proxy-only filter, static-asset
  skipping (images/CSS/fonts/…), per-endpoint de-duplication, body truncation,
  and a minimum-confidence threshold.
- **Findings UI**: a sortable table plus a detail pane, in a native Burp tab.
- **Configurable** model, token budget, and filters, with a built-in
  "Test connection" button.

## Architecture

```
Burp Proxy ──response──▶ processHttpMessage (IHttpListener)
                              │  (snapshot req/resp on the proxy thread)
                              ▼
                       bounded ThreadPoolExecutor  ──▶ Claude Messages API
                              │                          (structured JSON findings)
                              ▼
                       Findings table (Swing, on the EDT)
```

| File | Responsibility |
|------|----------------|
| `BurpLLMExtension.py` | Entry point Burp loads — re-exports `BurpExtender`. |
| `ai_assist/extension.py` | `BurpExtender`: wires listeners, the worker pool, and the UI. |
| `ai_assist/analysis.py` | Builds the prompt, runs analysis tasks, filters/de-dupes. |
| `ai_assist/session_analysis.py` | Local cookie-flag, fixation, and token-entropy checks. |
| `ai_assist/llm.py` | Anthropic Messages API client over Java HTTP (Jython-safe). |
| `ai_assist/findings.py` | `Finding` model, Swing table model, severity renderer. |
| `ai_assist/ui.py` | The configuration + findings tab. |
| `ai_assist/config.py` | Settings, persisted via Burp + `ANTHROPIC_API_KEY`. |
| `tools/smoke_test.py` | CPython connectivity check using the official `anthropic` SDK. |

## Quick start

```bash
git clone https://github.com/harshitp1971/ai-assisted-burp-extension.git
cd ai-assisted-burp-extension
export ANTHROPIC_API_KEY="sk-ant-..."
```

Then in Burp Suite: **Extensions → Settings → Python environment**, set the
Jython JAR path and the module folder to this repo's root, and finally
**Extensions → Installed → Add → Python**, pointing at `BurpLLMExtension.py`.
Full details below.

## Requirements

- **Burp Suite** (Community or Professional).
- **Jython standalone 2.7.x** JAR, configured in Burp under
  *Extensions → Settings → Python environment*.
- An **Anthropic API key** with access to the Messages API. Get one at
  [console.anthropic.com](https://console.anthropic.com/).
- A [Jython standalone JAR](https://www.jython.org/download) (e.g. `jython-standalone-2.7.4.jar`)
  downloaded somewhere on disk — Burp doesn't bundle this for you.

> The extension talks to the Claude API over raw HTTPS (Java's
> `HttpURLConnection`) because Jython 2.7 cannot run the modern `anthropic`
> Python SDK. The optional `tools/smoke_test.py` is a normal CPython 3 script
> and *does* use the official SDK.

## Install

1. Install the Jython standalone JAR and point Burp at it
   (*Extensions → Settings → Python environment → Location of Jython
   standalone JAR file*).
2. Set the **module folder** to the root of this repository
   (*Extensions → Settings → Python environment → Folder for loading modules*).
   This lets the `ai_assist` package import correctly.
3. Export your API key before launching Burp (recommended), e.g.:
   ```bash
   export ANTHROPIC_API_KEY="sk-ant-..."
   ```
4. *Extensions → Installed → Add*, type **Python**, and select
   `BurpLLMExtension.py`.
5. Open the **AI Analyzer** tab, confirm the settings, and click
   **Test connection**.

If you'd rather not use the environment variable, you can paste the key into the
tab and click *Save settings* — note this stores it in Burp's extension
settings on disk.

## Configuration

All options live in the **AI Analyzer** tab:

| Setting | Default | Notes |
|---------|---------|-------|
| Enabled | on | Master switch for analysis. |
| Model | `claude-opus-4-8` | Editable. Use `claude-sonnet-4-6` or `claude-haiku-4-5` to trade quality for cost/latency on high-volume browsing. |
| Max tokens | `2048` | Output cap per analysis. |
| In-scope only | on | Strongly recommended. |
| Proxy only | on | Ignore Repeater/Scanner/etc. traffic. |
| Max body chars | `8000` | Request/response bodies are truncated to this length before sending. |
| Min confidence | `low` | Drop findings below this confidence. |

## Cost & privacy notes

- Every analyzed request/response pair is one API call. Browsing a busy app can
  generate a lot of calls — keep *in-scope only* on, lean on de-duplication, and
  consider a cheaper model for broad sweeps.
- Request and (truncated) response contents are sent to Anthropic's API. Do not
  point this at traffic you are not permitted to share with a third party.

## Development & tests

The Burp extension runs under **Jython 2.7**, but its pure-logic modules
(session-management checks, traffic filtering, prompt building) are covered by a
**CPython** test suite. `tests/conftest.py` stubs the Java/Swing imports so those
modules can be exercised without a JVM.

```bash
python -m pip install -r requirements-dev.txt

# Syntax-check every module (catches errors before loading into Burp)
python -m py_compile BurpLLMExtension.py ai_assist/*.py tools/smoke_test.py

# Run the unit tests
python -m pytest
```

Both steps run on every push and pull request via
[GitHub Actions](.github/workflows/ci.yml) across Python 3.9–3.12.

## License

[MIT](LICENSE)
