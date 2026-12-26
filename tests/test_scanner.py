import socket

import pytest

from app.demo import demo_report
from app.scanner import BoundedFetcher, Page, ScopeError, analyze, crawl, normalize_url, public_ip, same_host_url


@pytest.mark.parametrize("raw, expected", [
    ("example.com", "https://example.com/"),
    ("https://EXAMPLE.COM/about#details", "https://example.com/about"),
    ("http://example.com:80/", "http://example.com/"),
])
def test_normalize(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "ftp://example.com", "http://127.0.0.1", "http://localhost",
    "https://user:password@example.com", "https://example.com:8443",
    "https://example.com/?action=delete", "https://exa mple.com",
])
def test_invalid_urls(raw):
    with pytest.raises(ScopeError):
        normalize_url(raw)


def test_scope_is_exact():
    with pytest.raises(ScopeError):
        same_host_url("https://other.example.com", "example.com")


def test_dns_rejects_private_ip(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("10.0.0.4", 443))])
    with pytest.raises(ScopeError):
        public_ip("example.com", 443)


def test_fetcher_rejects_private_dns_before_opening_connection(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [(2, 1, 6, "", ("10.0.0.4", 443))])
    def forbid_connection(*args, **kwargs):
        pytest.fail("Private host must not be contacted")
    monkeypatch.setattr(socket, "create_connection", forbid_connection)
    with pytest.raises(ScopeError):
        BoundedFetcher("private.example")("https://private.example/")


def test_dns_rejects_mixed_public_and_private(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [
        (2, 1, 6, "", ("8.8.8.8", 443)), (2, 1, 6, "", ("127.0.0.1", 443))
    ])
    with pytest.raises(ScopeError):
        public_ip("example.com", 443)


def test_secure_headers_do_not_trigger_false_missing_findings():
    page = Page("https://example.com/", 200, [
        ("Content-Type", "text/html"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Set-Cookie", "session=secret; Secure; HttpOnly; SameSite=Lax"),
    ], '<form action="/login"></form>')
    assert analyze(page) == []


def test_insecure_form_and_cookie():
    findings = analyze(Page("https://example.com/", 200, [
        ("Content-Type", "text/html"), ("Set-Cookie", "session=private-token"),
    ], '<form action="http://example.com/login"></form>'))
    assert any(f.title == "Form submits over HTTP" for f in findings)
    assert any(f.category == "Cookies" for f in findings)
    assert "private-token" not in str(findings)


def test_crawl_scope_and_limits():
    requests = []
    def fetch(url):
        requests.append(url)
        html = '<a href="https://external.example/">external</a><a href="/logout">log out</a>'
        html += '<a href="/page?destroy=1">query</a>'
        html += "".join(f'<a href="/{i}">Page {i}</a>' for i in range(10))
        return Page(url, 200, [("Content-Type", "text/html")], html)
    report = crawl("example.com", fetch=fetch)
    assert len(requests) == 5
    assert all(url.startswith("https://example.com/") for url in requests)
    assert not any("logout" in url or "?" in url for url in requests)
    assert report["coverage"]["pages_checked"] == 5


def test_demo_has_broken_link_and_report_counts():
    report = demo_report()
    assert report["coverage"]["pages_checked"] == 3
    assert any(f["category"] == "Links" for f in report["findings"])
    assert sum(report["counts"].values()) == len(report["findings"])
