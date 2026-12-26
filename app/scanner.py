"""Bounded, read-only HTTP auditing of user-selected public hosts."""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_PAGES = 5
MAX_BYTES = 512_000
MAX_REDIRECTS = 2
REQUEST_INTERVAL = 1.0
REQUEST_TIMEOUT = 5
SCAN_SECONDS = 45
USER_AGENT = "SecureWebScanner/1.0 (authorized passive audit)"


class ScopeError(ValueError):
    """A URL is invalid or outside the current scan scope."""


def normalize_url(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 2048 or any(c.isspace() or ord(c) < 32 for c in value):
        raise ScopeError("Enter a valid HTTP(S) URL.")
    if "://" not in value:
        value = "https://" + value
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").encode("idna").decode("ascii").lower().rstrip(".")
        port = parts.port
    except (ValueError, UnicodeError) as exc:
        raise ScopeError("Invalid URL.") from exc
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        raise ScopeError("Use an HTTP(S) URL without credentials.")
    if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host:
        raise ScopeError("Use a fully qualified public hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScopeError("IP-literal targets are not supported.")
    if port not in (None, 443 if parts.scheme == "https" else 80):
        raise ScopeError("Only standard HTTP(S) ports are supported.")
    if parts.query:
        raise ScopeError("Query strings are not scanned.")
    return urlunsplit((parts.scheme, host, parts.path or "/", "", ""))


def same_host_url(value: str, host: str) -> str:
    """Keep redirects and discovered links on the original scan hostname."""
    normalized = normalize_url(value)
    if urlsplit(normalized).hostname != host:
        raise ScopeError("URL is outside the current scan hostname.")
    return normalized


def public_ip(host: str, port: int) -> str:
    """Resolve once, reject non-public addresses, and pin the connection."""
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(answer[4][0]) for answer in answers]
    if not addresses or any(not a.is_global or a.is_multicast or a.is_reserved for a in addresses):
        raise ScopeError("The hostname must resolve exclusively to public IP addresses.")
    return str(addresses[0])


class PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.ip = ip

    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), self.timeout)


class PinnedHTTPS(PinnedHTTP):
    def connect(self):
        super().connect()
        try:
            self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)
        except Exception:
            self.sock.close()
            raise


@dataclass
class Page:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: str

    def values(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name.lower()]

    def header(self, name: str) -> str:
        return ", ".join(self.values(name))


@dataclass
class Finding:
    category: str
    severity: str
    title: str
    url: str
    evidence: str
    recommendation: str


class BoundedFetcher:
    def __init__(self, host: str):
        self.host = host
        self.deadline = time.monotonic() + SCAN_SECONDS
        self.last_request = 0.0
        self.requests = 0

    def __call__(self, url: str) -> Page:
        for _ in range(MAX_REDIRECTS + 1):
            url = same_host_url(url, self.host)
            remaining = self.deadline - time.monotonic()
            if remaining <= 0 or self.requests >= MAX_PAGES * (MAX_REDIRECTS + 1):
                raise TimeoutError("Scan budget exhausted.")
            time.sleep(max(0, REQUEST_INTERVAL - (time.monotonic() - self.last_request)))
            p = urlsplit(url)
            port = 443 if p.scheme == "https" else 80
            ip = public_ip(self.host, port)
            cls = PinnedHTTPS if p.scheme == "https" else PinnedHTTP
            conn = cls(self.host, ip, port, min(REQUEST_TIMEOUT, max(0.1, self.deadline - time.monotonic())))
            try:
                self.last_request = time.monotonic()
                self.requests += 1
                conn.request("GET", p.path or "/", headers={
                    "User-Agent": USER_AGENT, "Accept": "text/html, */*;q=0.1",
                    "Accept-Encoding": "identity", "Connection": "close",
                })
                response = conn.getresponse()
                headers = response.getheaders()
                location = response.getheader("Location")
                if response.status in {301, 302, 303, 307, 308} and location:
                    url = same_host_url(urljoin(url, location), self.host)
                    continue
                body = b""
                if "text/html" in (response.getheader("Content-Type") or "").lower():
                    # Read a limited amount and do not execute scripts or decompress data.
                    while len(body) < MAX_BYTES and time.monotonic() < self.deadline:
                        chunk = response.read1(min(16384, MAX_BYTES - len(body)))
                        if not chunk:
                            break
                        body += chunk
                return Page(url, response.status, headers, body.decode("utf-8", errors="replace"))
            finally:
                conn.close()
        raise ScopeError("Redirect limit exceeded.")


class HTMLLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[str] = []
        self.base: str | None = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href") and len(self.links) < 200:
            self.links.append(attrs["href"])
        if tag == "form" and len(self.forms) < 100:
            self.forms.append(attrs.get("action") or "")
        if tag == "base" and self.base is None and attrs.get("href"):
            self.base = attrs["href"]


def analyze(page: Page) -> list[Finding]:
    findings: list[Finding] = []

    def add(category, severity, title, evidence, recommendation):
        findings.append(Finding(category, severity, title, page.url, evidence, recommendation))

    if urlsplit(page.url).scheme != "https":
        add("Transport", "high", "Unencrypted HTTP", "Final URL uses HTTP.", "Serve pages over HTTPS.")
    if page.status >= 400:
        return findings
    html = "text/html" in page.header("Content-Type").lower()
    if urlsplit(page.url).scheme == "https":
        hsts = page.header("Strict-Transport-Security")
        match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.I)
        if not match or not match.group(1).strip("0"):
            add("Headers", "medium", "HSTS absent or disabled", "No positive HSTS max-age.", "Configure Strict-Transport-Security after verifying HTTPS readiness.")

    csp = page.header("Content-Security-Policy")
    if html and not csp.strip():
        add("Headers", "medium", "Content Security Policy missing", "No enforcing CSP response header.", "Define a restrictive, application-specific CSP.")
    frame_protected = (
        page.header("X-Frame-Options").strip().upper() in {"DENY", "SAMEORIGIN"}
        or bool(re.search(r"(?:^|;)\s*frame-ancestors\s+[^;]+", csp, re.I))
    )
    if html and not frame_protected:
        add("Headers", "medium", "Framing protection missing", "No recognized X-Frame-Options or CSP frame-ancestors directive.", "Set an appropriate frame-ancestors policy.")
    if page.header("X-Content-Type-Options").strip().lower() != "nosniff":
        add("Headers", "low", "MIME sniffing protection missing", "X-Content-Type-Options is not nosniff.", "Set X-Content-Type-Options: nosniff.")
    if html and not page.header("Referrer-Policy").strip():
        add("Headers", "low", "Explicit referrer policy missing", "No Referrer-Policy header.", "Choose a privacy-preserving Referrer-Policy.")
    if page.header("Access-Control-Allow-Origin").strip() == "*":
        add("Headers", "info", "Wildcard CORS policy", "Access-Control-Allow-Origin is wildcard.", "Confirm public cross-origin access is intentional.")
    banner_names = [h for h in ("Server", "X-Powered-By") if page.header(h)]
    if banner_names:
        add("Disclosure", "info", "Server identification header exposed", ", ".join(banner_names) + " present; values omitted.", "Review whether these headers need to be exposed.")

    for index, raw in enumerate(page.values("Set-Cookie"), 1):
        attrs = {part.strip().split("=", 1)[0].lower(): part.strip().partition("=")[2] for part in raw.split(";")[1:]}
        missing = []
        if "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if attrs.get("samesite", "").lower() not in {"lax", "strict", "none"}:
            missing.append("SameSite")
        if missing:
            add("Cookies", "medium", "Cookie flags need review", f"Cookie #{index}: {', '.join(missing)} absent or invalid. Cookie values never stored.", "Apply flags as appropriate for the cookie's purpose; review session cookies first.")
    if html:
        parsed = HTMLLinks()
        parsed.feed(page.body)
        try:
            base = urljoin(page.url, parsed.base) if parsed.base else page.url
        except ValueError:
            base = page.url
        for i, action in enumerate(parsed.forms, 1):
            try:
                target = urljoin(base if action else page.url, action)
                scheme = urlsplit(target).scheme.lower()
            except ValueError:
                continue
            if scheme == "http":
                add("Forms", "high", "Form submits over HTTP", f"Form #{i} uses an HTTP action. No form was submitted.", "Use an HTTPS form action and HTTPS page.")
    return findings


def crawl(start: str, *, fetch=None) -> dict:
    start = normalize_url(start)
    host = urlsplit(start).hostname
    fetch = fetch or BoundedFetcher(host)
    queue = deque([start])
    queued = {start}
    pages = []
    findings = []
    while queue and len(pages) < MAX_PAGES:
        url = queue.popleft()
        try:
            page = fetch(url)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            pages.append({"url": url, "status": None, "error": type(exc).__name__, "response_headers": []})
            if isinstance(exc, ssl.SSLCertVerificationError):
                findings.append(Finding("Transport", "high", "TLS certificate verification failed", url, "TLS certificate could not be verified.", "Review certificate validity and trust chain. Do not disable certificate verification."))
            else:
                findings.append(Finding("Availability", "info", "Page could not be retrieved", url, type(exc).__name__, "Check reachability, TLS, and authorized scope."))
            continue
        pages.append({"url": page.url, "status": page.status, "error": None,
                      "response_headers": sorted({k.lower() for k, _ in page.headers})})
        findings.extend(analyze(page))
        if page.status in (404, 410):
            findings.append(Finding("Links", "low", "Broken or removed page", page.url, f"HTTP {page.status}", "Update or remove the link."))
        elif page.status >= 500:
            findings.append(Finding("Availability", "info", "Server returned an error", page.url, f"HTTP {page.status}", "Review server logs or retry manually."))
        elif page.status < 400 and "text/html" in page.header("Content-Type").lower():
            parser = HTMLLinks()
            parser.feed(page.body)
            try:
                base = urljoin(page.url, parser.base) if parser.base else page.url
            except ValueError:
                base = page.url
            for href in parser.links:
                try:
                    link = same_host_url(urljoin(base, href), host)
                except (ValueError, UnicodeError):
                    continue
                # Avoid obvious action endpoints and non-page downloads.
                path = urlsplit(link).path.lower()
                if re.search(r"(?:^|[/_-])(logout|signout|delete|remove|unsubscribe|checkout|reset)(?:$|[/_.-])", path):
                    continue
                if re.search(r"\.(zip|pdf|exe|png|jpg|jpeg|gif|svg|mp4|css|js|woff2?)$", path):
                    continue
                if link not in queued and len(queued) < MAX_PAGES:
                    queued.add(link)
                    queue.append(link)
    counts = {severity: sum(f.severity == severity for f in findings) for severity in ("high", "medium", "low", "info")}
    # No numeric "security score": absence of findings is not proof of safety.
    return {"url": start, "pages": pages, "findings": [asdict(f) for f in findings], "counts": counts,
            "coverage": {"pages_checked": len(pages), "page_limit": MAX_PAGES,
                         "successful_pages": sum(p["status"] is not None and 200 <= p["status"] < 400 for p in pages)}}
