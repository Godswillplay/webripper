from app.scanners.paths import PathScanner
from app.scanners.portscan import PortScanner


def test_canonical_redirect_www_to_apex_same_path():
    assert PathScanner._is_canonical_redirect(
        "https://example.com/actuator/env", "https://www.example.com/actuator/env")


def test_canonical_redirect_http_upgrade():
    assert PathScanner._is_canonical_redirect(
        "https://example.com/admin", "http://example.com/admin")


def test_meaningful_redirect_kept():
    assert not PathScanner._is_canonical_redirect(
        "https://example.com/admin/login", "https://www.example.com/admin")
    assert not PathScanner._is_canonical_redirect(
        "https://other.example.net/admin", "https://www.example.com/admin")


def test_tarpit_many_ports_no_banners():
    ports = [(p, "Unknown", "") for p in range(1000, 1090)]
    assert PortScanner._looks_like_tarpit(ports)


def test_normal_few_ports_not_tarpit():
    ports = [(22, "SSH", "SSH-2.0-OpenSSH"), (443, "HTTPS", "")]
    assert not PortScanner._looks_like_tarpit(ports)
