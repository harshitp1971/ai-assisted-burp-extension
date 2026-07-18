"""BurpExtender: wires the HTTP listener, worker pool, and UI together."""

from java.util.concurrent import (
    LinkedBlockingQueue, ThreadPoolExecutor, TimeUnit,
)
from javax.swing import SwingUtilities

from burp import IBurpExtender, IHttpListener, ITab, IExtensionStateListener

from ai_assist import __version__
from ai_assist.analysis import AnalysisTask, should_skip
from ai_assist.config import Config
from ai_assist.session_analysis import FixationTracker, analyze as analyze_session
from ai_assist.ui import AnalyzerTab

EXTENSION_NAME = "AI-Assisted Analyzer"

# Bounded pool: a couple of workers, a capped queue, and discard-oldest so a
# burst of traffic never blocks the proxy thread.
WORKER_THREADS = 2
QUEUE_CAPACITY = 100

# Cap the de-dup set so long sessions don't grow memory without bound.
MAX_SEEN_KEYS = 5000


class BurpExtender(IBurpExtender, IHttpListener, ITab, IExtensionStateListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName(EXTENSION_NAME)

        self.config = Config(callbacks)
        self._seen = set()
        self._fixation_tracker = FixationTracker()

        self._executor = ThreadPoolExecutor(
            WORKER_THREADS, WORKER_THREADS, 60, TimeUnit.SECONDS,
            LinkedBlockingQueue(QUEUE_CAPACITY),
            ThreadPoolExecutor.DiscardOldestPolicy(),
        )

        self._tab = AnalyzerTab(self)

        callbacks.registerHttpListener(self)
        callbacks.registerExtensionStateListener(self)
        callbacks.addSuiteTab(self)

        self.log("%s v%s loaded. API key source: %s"
                 % (EXTENSION_NAME, __version__, self.config.api_key_source))
        if self.config.api_key_source == "missing":
            self.log_error("No API key found. Set ANTHROPIC_API_KEY or enter a "
                           "key in the AI Analyzer tab.")

    # ----- IHttpListener ---------------------------------------------------

    def processHttpMessage(self, tool_flag, message_is_request, message_info):
        # Analyze on the response, once we have the full exchange.
        if message_is_request:
            return
        config = self.config
        if config.proxy_only and tool_flag != self._callbacks.TOOL_PROXY:
            return

        try:
            ctx = self._snapshot(message_info)
        except Exception as exc:
            self.log_error("Failed to capture message: %s" % exc)
            return
        if ctx is None:
            return

        if config.enabled and config.api_key:
            try:
                self._executor.submit(AnalysisTask(self, ctx))
            except Exception as exc:
                self.log_error("Failed to queue analysis: %s" % exc)

        try:
            for finding in analyze_session(
                ctx, ctx["response_headers"], ctx["request_cookie_header"],
                self._fixation_tracker,
            ):
                self.add_finding(finding)
        except Exception as exc:
            self.log_error("Session analysis failed for %s: %s" % (ctx["url"], exc))

    def _snapshot(self, message_info):
        """Extract everything we need on the proxy thread (message_info is
        reused by Burp after this call returns)."""
        config = self.config
        request_info = self._helpers.analyzeRequest(message_info)
        url = request_info.getUrl()

        if config.in_scope_only and not self._callbacks.isInScope(url):
            return None

        response_bytes = message_info.getResponse()
        if response_bytes is None:
            return None
        response_info = self._helpers.analyzeResponse(response_bytes)

        path = url.getPath()
        mime = response_info.getStatedMimeType() or response_info.getInferredMimeType()
        if should_skip(path, mime):
            return None

        method = request_info.getMethod()
        status = response_info.getStatusCode()

        # De-dup on method + path + status so refreshes don't re-spend tokens.
        dedup_key = "%s %s://%s%s %s" % (
            method, url.getProtocol(), url.getHost(), path, status,
        )
        if dedup_key in self._seen:
            return None
        if len(self._seen) < MAX_SEEN_KEYS:
            self._seen.add(dedup_key)

        request_cookie_header = None
        for header in request_info.getHeaders():
            if header.lower().startswith("cookie:"):
                request_cookie_header = header.split(":", 1)[1].strip()
                break

        return {
            "method": method,
            "status": str(status),
            "host": url.getHost(),
            "url": url.toString(),
            "request": self._helpers.bytesToString(message_info.getRequest()),
            "response": self._helpers.bytesToString(response_bytes),
            "response_headers": list(response_info.getHeaders()),
            "request_cookie_header": request_cookie_header,
        }

    # ----- ITab ------------------------------------------------------------

    def getTabCaption(self):
        return "AI Analyzer"

    def getUiComponent(self):
        return self._tab.component

    # ----- IExtensionStateListener -----------------------------------------

    def extensionUnloaded(self):
        try:
            self._executor.shutdownNow()
        except Exception:
            pass
        self.log("%s unloaded." % EXTENSION_NAME)

    # ----- helpers used by analysis tasks ----------------------------------

    def add_finding(self, finding):
        model = self._tab.table_model
        # Jython coerces this callable to a java.lang.Runnable for invokeLater.
        SwingUtilities.invokeLater(lambda: model.add(finding))

    def log(self, message):
        self._callbacks.printOutput(message)

    def log_error(self, message):
        self._callbacks.printError(message)
