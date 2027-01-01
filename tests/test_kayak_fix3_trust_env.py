"""All aiohttp sessions must respect proxy env (trust_env).

Regression: mundi.com/kayak.ai unreachable direct (connection reset on
redirect) while curl via HTTPS_PROXY succeeded; aiohttp defaults
trust_env=False, silently ignoring operator egress proxy.
"""
import pathlib
import re

APP = pathlib.Path(__file__).resolve().parents[1] / "app"


def test_all_client_sessions_trust_env():
    offenders = []
    for path in APP.rglob("*.py"):
        text = path.read_text(errors="ignore")
        for m in re.finditer(r"aiohttp\.ClientSession\(([^)]{0,40})", text):
            if "trust_env=True" not in m.group(1):
                offenders.append(f"{path.name}: {m.group(0)}")
    assert offenders == []
