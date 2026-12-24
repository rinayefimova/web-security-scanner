"""Deterministic fictional website for offline demonstrations."""
from .scanner import Page, crawl


def demo_report():
    root = "https://demo.example/"
    pages = {
        root: Page(root, 200, [
            ("Content-Type", "text/html"), ("Server", "Demo"),
            ("Set-Cookie", "fictional_session=redacted; HttpOnly"),
        ], '<a href="/about">About</a><a href="/old">Old page</a><form action="http://demo.example/login"></form>'),
        root + "about": Page(root + "about", 200, [
            ("Content-Type", "text/html"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")
        ], "<h1>About the demonstration</h1>"),
        root + "old": Page(root + "old", 404, [("Content-Type", "text/html")], ""),
    }
    return crawl(root, {"demo.example"}, pages.__getitem__)
