"""Reflex: an open-source responder for leaked and stolen cloud credentials."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("reflex-responder")
except PackageNotFoundError:  # running from a source tree that isn't installed
    __version__ = "0+unknown"

__all__ = ["__version__"]
