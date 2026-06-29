"""Configuration for the AI analyzer, persisted through Burp's settings store.

The API key is resolved from the ANTHROPIC_API_KEY environment variable first
(preferred), falling back to a value saved in Burp's extension settings.
"""

import os

ANTHROPIC_VERSION = "2023-06-01"
DEFAULT_BASE_URL = "https://api.anthropic.com/v1/messages"

DEFAULT_MODEL = "claude-opus-4-8"
MODEL_CHOICES = ["claude-opus-4-8", "claude-sonnet-4-6", "claude-haiku-4-5"]

CONFIDENCE_LEVELS = ["low", "medium", "high"]
SEVERITY_LEVELS = ["info", "low", "medium", "high", "critical"]


def _truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on")


class Config(object):
    def __init__(self, callbacks):
        self._callbacks = callbacks

        self.enabled = self._load_bool("enabled", True)
        self.in_scope_only = self._load_bool("in_scope_only", True)
        self.proxy_only = self._load_bool("proxy_only", True)
        self.model = self._load("model", DEFAULT_MODEL)
        self.max_tokens = self._load_int("max_tokens", 2048)
        self.max_body_chars = self._load_int("max_body_chars", 8000)
        self.min_confidence = self._load("min_confidence", "low")

        self.base_url = DEFAULT_BASE_URL
        self.anthropic_version = ANTHROPIC_VERSION
        self.api_key = self._resolve_api_key()

    # ----- loading helpers -------------------------------------------------

    def _load(self, key, default):
        value = self._callbacks.loadExtensionSetting(key)
        return value if value else default

    def _load_bool(self, key, default):
        value = self._callbacks.loadExtensionSetting(key)
        if value is None or value == "":
            return default
        return _truthy(value)

    def _load_int(self, key, default):
        value = self._callbacks.loadExtensionSetting(key)
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    def _resolve_api_key(self):
        env_key = os.environ.get("ANTHROPIC_API_KEY")
        if env_key:
            return env_key.strip()
        saved = self._callbacks.loadExtensionSetting("api_key")
        return saved.strip() if saved else ""

    @property
    def api_key_source(self):
        if os.environ.get("ANTHROPIC_API_KEY"):
            return "environment"
        if self.api_key:
            return "saved"
        return "missing"

    # ----- persistence -----------------------------------------------------

    def save(self):
        cb = self._callbacks
        cb.saveExtensionSetting("enabled", "true" if self.enabled else "false")
        cb.saveExtensionSetting("in_scope_only", "true" if self.in_scope_only else "false")
        cb.saveExtensionSetting("proxy_only", "true" if self.proxy_only else "false")
        cb.saveExtensionSetting("model", self.model)
        cb.saveExtensionSetting("max_tokens", str(self.max_tokens))
        cb.saveExtensionSetting("max_body_chars", str(self.max_body_chars))
        cb.saveExtensionSetting("min_confidence", self.min_confidence)
        # Only persist the key if it isn't supplied via the environment.
        if not os.environ.get("ANTHROPIC_API_KEY"):
            cb.saveExtensionSetting("api_key", self.api_key or "")

    def confidence_rank(self, value):
        try:
            return CONFIDENCE_LEVELS.index(value)
        except ValueError:
            return 0
