"""Independent, offline verification of a single Sigillum seal."""

from .format import InvalidSeal
from .verifier import Verified, verify

__all__ = ["InvalidSeal", "Verified", "verify"]
__version__ = "1.0.0"
