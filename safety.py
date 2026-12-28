"""Every safety rule lives here: which addresses, which actions, what gets printed."""
import html
import os
import re
from urllib.parse import urljoin, urlsplit

from mcp.server.mcpserver.exceptions import ToolError

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def is_local(url):
    host = urlsplit(url).hostname or ""
    return host in LOCAL_HOSTS or host.endswith(".localhost")


def origin(url):
    p = urlsplit(url)
    return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)


def check_url(url):
    """Refuse anything that is not localhost or listed in SHIP_SAFE_ALLOWED."""
    # Backslashes, '@' and whitespace make Python and Chromium disagree about the host.
    if re.search(r"[\\\s\x00-\x1f]", url):
        raise ToolError("Refused: the URL contains spaces, backslashes or control characters.")
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname or "@" in p.netloc:
        raise ToolError("Refused: give a plain http(s) URL, without a username or password.")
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
    text = re.sub(r"([a-z])([A-Z])", r"\1 \2", " ".join(t for t in texts if t))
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


class Guard:
    """Sits between the browser and the network. Records responses and blocks unsafe requests."""

    def __init__(self, start_url, allow_posts):
        self.origin = origin(start_url)
        self.allow_posts = allow_posts
        self.responses = {}  # url -> (status, [headers])
        self.server_errors = []  # (method, url, status)
        self.blocked = []  # (url, reason)

    async def handle(self, route):
        request = route.request
        url, method = request.url, request.method
        navigation = request.is_navigation_request()
        same = origin(url) == self.origin
        reason = None
        if not same and (navigation or method != "GET"):
            reason = "goes to another site"
        elif method != "GET" and (not self.allow_posts or method == "DELETE"):
            reason = f"{method} not allowed in this check"
        elif same and (method != "GET" or request.resource_type in ("document", "xhr", "fetch")):
            word = dangerous(urlsplit(url).path, urlsplit(url).query)
            if word:
                reason = f"looks like a '{word}' action"
        if reason:
            self.blocked.append((url, reason))
            return await route.abort()
        if not same:
            return await route.continue_()
        try:
            # Redirects are followed one hop at a time so every hop passes this guard.
            response = await route.fetch(max_redirects=0, timeout=15000)
        except Exception:
            return await route.abort()
        self.responses[url] = (response.status, response.headers_array)
        if response.status >= 500:
            self.server_errors.append((method, url, response.status))
        location = response.headers.get("location")
        if 300 <= response.status < 400 and location:
            target = urljoin(url, location)
            if origin(target) != self.origin:
                self.blocked.append((target, "redirects to another site"))
                return await route.abort()
            if not navigation:
                return await route.fulfill(response=response)
            safe = html.escape(target.replace("'", "%27"))
            return await route.fulfill(
                status=200, content_type="text/html",
                body=f"<meta http-equiv=\"refresh\" content=\"0;url='{safe}'\">",
            )
        await route.fulfill(response=response)
