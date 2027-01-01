"""
WebRipper Recon 6.3 — Autonomous Security Reconnaissance, Scraping & Pentest Platform.
"""

__version__ = "6.3.0"
# Default product User-Agent, derived from __version__ (major.minor) so
# it can never drift from the release version. Import this instead of
# hardcoding a "WebRipper-Recon/X.Y" literal.
DEFAULT_USER_AGENT = f"WebRipper-Recon/{'.'.join(__version__.split('.')[:2])}"
__author__ = "WebRipper Team"
__all__ = ["__version__", "__author__", "DEFAULT_USER_AGENT"]
