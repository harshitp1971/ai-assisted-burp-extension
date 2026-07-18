"""Test bootstrap.

The extension runs under Jython 2.7 inside Burp, so several modules import
Java/Swing packages (``java.*``, ``javax.*``) and the Burp ``burp`` package.
Those don't exist under CPython, where the test suite runs. The pure-logic
modules we want to test (``ai_assist.session_analysis``, ``ai_assist.analysis``)
still transitively import ``ai_assist.findings`` / ``ai_assist.llm``, which pull
in those Java names at import time.

To test the real logic without a JVM, we install a lightweight import hook that
fabricates any ``java*`` / ``javax*`` / ``burp`` module on demand. Every name in
such a module resolves to ``_Any`` -- a class that is callable, instantiable,
subclassable, and answers any attribute access. That's enough for the Java names
used at module load (e.g. ``SimpleDateFormat("HH:mm:ss")`` and
``class FindingsTableModel(AbstractTableModel)``) without executing any real
Swing/JVM code.
"""

import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_STUBBED_ROOTS = ("java", "javax", "burp")


class _Any(object):
    """Stand-in for any Java class: callable, subclassable, attribute-tolerant."""

    def __init__(self, *args, **kwargs):
        pass

    def __call__(self, *args, **kwargs):
        return _Any()

    def __getattr__(self, name):
        return _Any()


class _FakeModule(types.ModuleType):
    def __getattr__(self, name):
        return _Any


class _JavaStubFinder(object):
    """Meta-path finder that fabricates java/javax/burp modules on import."""

    @staticmethod
    def _is_stubbed(name):
        root = name.split(".", 1)[0]
        return root in _STUBBED_ROOTS

    def find_module(self, name, path=None):  # Python 2/legacy import protocol
        return self if self._is_stubbed(name) else None

    def load_module(self, name):
        if name in sys.modules:
            return sys.modules[name]
        module = _FakeModule(name)
        module.__path__ = []  # mark as a package so submodules import
        sys.modules[name] = module
        return module

    # Python 3 import protocol
    def find_spec(self, name, path=None, target=None):
        if not self._is_stubbed(name):
            return None
        import importlib.machinery
        return importlib.machinery.ModuleSpec(name, self)

    def create_module(self, spec):
        module = _FakeModule(spec.name)
        module.__path__ = []
        return module

    def exec_module(self, module):
        pass


sys.meta_path.insert(0, _JavaStubFinder())
