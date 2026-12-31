"""Wave21 slice 1: templated cart/basket endpoints survive discovery.

Local fixtures only. Default consumers still drop every template;
the business lane opts in and keeps cart/basket templates, which are
only ever instantiated with the test account's own ids.
"""

from __future__ import annotations

import json

import pytest

from app.models import Finding, RipReport, RipperSettings, ScanResult, Severity
from app.scanners.business import BusinessLogicScanner
from app.scanners.discovery import (
    instantiate_template, is_templated_cart_path, iter_discovered,
    template_params,
)

BASE = "http://127.0.0.1:9"


def _recon(urls):
    report = RipReport(url=BASE)
    findings = [
        Finding(severity=Severity.INFO, category="endpoints",
                title=u, description="", url=u, metadata={"method": "GET"})
        for u in urls
    ]
    report.scan_results = [ScanResult(scanner_name="endpoints", findings=findings)]
    return report


URLS = [
    f"{BASE}/rest/basket/{{id}}",
    f"{BASE}/api/BasketItems/{{id}}",
    f"{BASE}/cart/items/:itemId",
    f"{BASE}/api/users/{{id}}",
    f"{BASE}/rest/basket/${{id}}",
    f"{BASE}/api/Products",
]


def test_iter_discovered_default_still_drops_templates():
    # Brace templates dropped by default; colon templates pass
    # through as they did pre-Wave21 (cold_proof probes :id routes).
    got = [e["url"] for e in iter_discovered(_recon(URLS), BASE)]
    assert got == [f"{BASE}/cart/items/:itemId", f"{BASE}/api/Products"]


def test_iter_discovered_optin_keeps_only_cart_templates():
    entries = iter_discovered(_recon(URLS), BASE, include_templated_cart=True)
    by_url = {e["url"]: e for e in entries}
    assert f"{BASE}/api/users/{{id}}" not in by_url
    assert not any("${" in u for u in by_url)
    for url in (f"{BASE}/rest/basket/{{id}}",
                f"{BASE}/api/BasketItems/{{id}}",
                f"{BASE}/cart/items/:itemId"):
        assert by_url[url]["templated"] is True
        assert by_url[url]["url_template"] == url
        assert by_url[url]["template_params"]
    assert by_url[f"{BASE}/api/Products"]["templated"] is False


def test_template_helpers():
    assert template_params("/rest/basket/{id}") == ["id"]
    assert template_params("/cart/items/:itemId") == ["itemId"]
    assert template_params("/api/Products") == []
    assert is_templated_cart_path("/api/BasketItems/{id}")
    assert not is_templated_cart_path("/api/users/{id}")
    assert not is_templated_cart_path("/rest/basket/${id}")
    assert instantiate_template(f"{BASE}/rest/basket/{{id}}", 42) == \
        f"{BASE}/rest/basket/42"
    assert instantiate_template(f"{BASE}/cart/items/:itemId",
                                {"itemId": "a-1"}) == \
        f"{BASE}/cart/items/a-1"
    for bad in ("../1", "1/2", "", "a b", "{id}", ".."):
        with pytest.raises(ValueError):
            instantiate_template(f"{BASE}/rest/basket/{{id}}", bad)
    with pytest.raises(ValueError):
        instantiate_template(f"{BASE}/rest/basket/{{id}}", {"other": 1})


def test_business_candidates_keep_cart_templates_only():
    report = _recon(URLS)
    report.captured_requests = [{
        "method": "PUT", "url": f"{BASE}/api/BasketItems/{{id}}",
        "post_data": json.dumps({"quantity": 1}),
    }, {
        "method": "PUT", "url": f"{BASE}/api/users/{{id}}",
        "post_data": json.dumps({"quantity": 1}),
    }]
    settings = RipperSettings(url=BASE, delay=0.0, timeout=5)
    scanner = BusinessLogicScanner(report, settings)
    scanner._recon = report  # worker injects recon before scan
    cands = scanner._collect_candidates()
    templated = [c for c in cands if c.template]
    assert {c.template for c in templated} == {
        f"{BASE}/rest/basket/{{id}}",
        f"{BASE}/api/BasketItems/{{id}}",
        f"{BASE}/cart/items/:itemId",
    }
    assert not any("users" in c.url for c in cands)
    assert all(scanner._is_checkout(c) for c in templated)
