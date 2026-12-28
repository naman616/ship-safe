"""Every safety rule lives here: which addresses, which actions, what gets printed."""
import html
import ipaddress
import os
import re
from urllib.parse import unquote_plus, urljoin, urlsplit

from mcp.server.mcpserver.exceptions import ToolError

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def is_local(url):
    host = urlsplit(url).hostname or ""
    return host in LOCAL_HOSTS or host.endswith(".localhost")


def origin(url):
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)


def plain_host(host):
    """Only the usual spelling: 127.1, 0x7f.0.0.1 and localhost. mean something else to Chromium."""
    try:
        return bool(ipaddress.ip_address(host)) and "%" not in host
    except ValueError:
        pass
    last = host.rsplit(".", 1)[-1]
    return bool(re.fullmatch(r"[a-z0-9_.-]+", host)) and bool(last) and not re.fullmatch(r"\d+|0x[0-9a-f]*", last)


def plain_http(url):
    """True only for URLs that Python and Chromium read the same way."""
    # Backslashes, '@', whitespace and unusual host characters make the two disagree about the host.
    if re.search(r"[\\\s\x00-\x1f]", url):
        return False
    try:
        p = urlsplit(url)
        p.port  # raises on a bad port
    except ValueError:
        return False
    return (p.scheme in ("http", "https") and bool(p.hostname) and p.netloc.isascii()
            and "@" not in p.netloc and "%" not in p.netloc and plain_host(p.hostname))


def check_url(url):
    """Refuse anything that is not localhost or listed in SHIP_SAFE_ALLOWED."""
    if not plain_http(url):
        raise ToolError("Refused: give a plain http(s) URL, without spaces, backslashes, a username or a password.")
    p = urlsplit(url)
    allowed = {h.strip().lower() for h in os.environ.get("SHIP_SAFE_ALLOWED", "").split(",") if h.strip()}
    if not is_local(url) and p.hostname not in allowed:
        raise ToolError(f"Refused: {p.hostname} is not localhost. Add it to SHIP_SAFE_ALLOWED if it is yours to test.")
    return url


# ponytail: English keyword list. It skips too much rather than too little; it cannot
# read other languages or an icon with no label.
DANGER = re.compile(
    r"\b(?:(?:delete|remove|destroy|logout|signout|checkout|unsubscribe|deactivate|purchase)\w*"
    r"|erase|wipe|terminate|pay|payments?|buy|orders?|log out|log off|logoff|sign out|check out"
    r"|card ?number|cvv|cvc|cc (?:number|exp|csc)|donate|transfer|withdraw|refund|close account|cancel account)\b"
)


def dangerous(*texts):
    """Return the word that makes this link/form/request risky, or None."""
    text = " ".join(t for t in texts if t)
    for _ in range(5):  # /%64elete and double encoding mean "delete" to the server
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    match = DANGER.search(re.sub(r"[^a-z0-9]+", " ", text.lower()))
    return match.group(0) if match else None


# (name, pattern, severity)
SECRETS = [
    ("private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Critical"),
    ("AWS access key", r"\bAKIA[0-9A-Z]{16}\b", "Critical"),
    ("Stripe secret key", r"\b[sr]k_live_[0-9A-Za-z]{16,}", "Critical"),
    ("Stripe test secret key", r"\b[sr]k_test_[0-9A-Za-z]{16,}", "Fix soon"),
    ("Anthropic API key", r"\bsk-ant-[0-9A-Za-z_-]{20,}", "Critical"),
    ("OpenAI API key", r"\bsk-(?:proj-)?(?!ant-)[0-9A-Za-z_-]{20,}", "Critical"),
    ("GitHub token", r"\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,})", "Critical"),
    ("Slack token", r"\bxox[abprs]-[0-9A-Za-z-]{10,}", "Critical"),
    ("Google API key (check it is restricted)", r"\bAIza[0-9A-Za-z_-]{35}", "Fix soon"),
    ("login token (JWT)", r"\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}", "Fix soon"),
    ("possible hard-coded secret",
     r"""(?i)(?:api[_-]?key|secret|passw(?:or)?d|token)["']?\s*[:=]\s*["'][^"'\s]{12,}["']""", "Fix soon"),
]
_URL_SECRET = re.compile(r"(?i)([?&](?:[\w-]*(?:token|key|secret|passw|session|auth)[\w-]*)=)[^&\s]+")


def redact(text):
    for name, pattern, _ in SECRETS:
        text = re.sub(pattern, f"[hidden {name}]", text)
    return _URL_SECRET.sub(r"\1[hidden]", text)


def clean(text, limit=200):
    """Text from a tested site is data: one line, short, no secrets, no markup."""
    text = re.sub(r"[\x00-\x1f`<>\[\]|]+", " ", redact(str(text))).strip()
    return text[:limit] + ("..." if len(text) > limit else "")


def finding(severity, title, url, evidence):
    return {"severity": severity, "title": title, "url": redact(url), "evidence": clean(evidence)}


# The only headers that follow a redirect to another host. Anything else may be a credential.
SAFE_HEADER = re.compile(r"(?i)(?:accept|accept-language|user-agent|range|sec-fetch-[a-z]+|sec-ch-ua[a-z-]*)$")


BLOCKED = "blocked by the site"


def is_blocked(status, headers):
    """A rate limit or firewall challenge. A plain 403 is a normal refusal and does not count."""
    names = {name.lower() for name in headers}
    return status >= 400 and (status == 429 or bool(names & {"cf-mitigated", "x-vercel-mitigated"}))


class Guard:
    """Sits between the browser and the network. Records responses and blocks unsafe requests."""

    def __init__(self, start_url, allow_posts):
        self.origin = origin(start_url)
        self.allow_posts = allow_posts
        self.responses = {}  # url -> (status, [headers])
        self.server_errors = []  # (method, url, status)
        self.firewalled = set()  # urls whose stored response is a refusal
        self.refusals = []  # every refusal, in order
        self.blocked = []  # (url, reason)

    def refusal(self, url, method, resource_type, navigation, redirected):
        """Why this request (or redirect hop) must not be sent, or None."""
        same = origin(url) == self.origin
        if not same and (navigation or method != "GET"):
            return "goes to another site"
        if method != "GET" and (not self.allow_posts or method == "DELETE"):
            return f"{method} not allowed in this check"
        if redirected or (same and (method != "GET" or resource_type in ("document", "xhr", "fetch"))):
            word = dangerous(urlsplit(url).path, urlsplit(url).query)
            if word:
                return f"looks like a '{word}' action"
        return None

    async def handle(self, route):
        request = route.request
        url, method, navigation = request.url, request.method, request.is_navigation_request()
        reason = self.refusal(url, method, request.resource_type, navigation, False)
        changes = {}
        # The browser does not ask again when it follows a redirect, so every hop is followed here.
        for _ in range(8):
            if reason:
                break
            try:
                response = await route.fetch(max_redirects=0, timeout=15000, **changes)
            except Exception:
                return await route.abort()
            same = origin(url) == self.origin
            if same:
                if is_blocked(response.status, response.headers):
                    self.refusals.append(url)
                    if url not in self.responses or url in self.firewalled:  # keep a real answer we already have
                        self.responses[url] = (response.status, response.headers_array)
                        self.firewalled.add(url)
                else:
                    self.responses[url] = (response.status, response.headers_array)
                    self.firewalled.discard(url)
                    if response.status >= 500:
                        self.server_errors.append((method, url, response.status))
            location = response.headers.get("location")
            if not (300 <= response.status < 400 and location):
                headers = response.headers
                if origin(request.url) != self.origin and "access-control-allow-origin" not in headers:
                    # Otherwise Playwright adds a permissive one and the page could read another site.
                    headers = {**headers, "access-control-allow-origin": "https://blocked.invalid"}
                return await route.fulfill(response=response, headers=headers)
            if not plain_http(urljoin(url, location)) or "\\" in location:
                reason = "redirects to an address that cannot be checked safely"
                break
            target = urljoin(url, location)
            if response.status == 303 or (response.status in (301, 302) and method == "POST"):
                method, changes["post_data"] = "GET", b""
            if (origin(target) == self.origin) != same:
                url, reason = target, "redirects to another site" if same else "redirects into the tested site"
                break
            if origin(target) != origin(url):  # never carry credentials to another host
                changes["headers"] = {k: v for k, v in request.headers.items() if SAFE_HEADER.match(k)}
            url = target
            reason = self.refusal(url, method, request.resource_type, navigation, True)
            changes.update(url=url, method=method)
            if navigation and not reason:
                # A fresh navigation, so the address bar is right and this guard sees it again.
                safe = html.escape(url.replace("'", "%27"))
                return await route.fulfill(
                    status=200, content_type="text/html",
                    body=f"<meta http-equiv=\"refresh\" content=\"0;url='{safe}'\">",
                )
        self.blocked.append((url, reason or "too many redirects"))
        await route.abort()

    def handle_socket(self, socket):
        """WebSocket messages can change data, so the browser's messages are never passed on."""
        url = socket.url.replace("ws", "http", 1)
        if origin(url) != self.origin or dangerous(urlsplit(url).path, urlsplit(url).query):
            self.blocked.append((url, "WebSocket not allowed"))
            return socket.close()
        socket.connect_to_server()
        socket.on_message(lambda message: None)
        return None
