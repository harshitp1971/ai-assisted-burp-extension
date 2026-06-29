# AI-Assisted Burp Extension — entry point.
#
# Burp loads this file and instantiates a class named `BurpExtender`. The actual
# implementation lives in the `ai_assist` package; set Burp's "Folder for
# loading modules" to this repository's root so the import below resolves.

from ai_assist.extension import BurpExtender  # noqa: F401  (Burp looks up this name)
