"""A deliberately broken shop with 10 planted bugs. Run: python demo_site.py  (http://127.0.0.1:8000)

Never deploy this. Every "secret" in it is fake.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

# Built from pieces so secret scanners do not flag this file.
FAKE_KEY = "sk_" + "live_" + "FAKE0000demo0000key00000"

HITS = []  # every (method, path) received, so a test can prove /account/delete was never touched

NAV = """<nav><a href="/">Home</a> <a href="/about">About</a> <a href="/gallery">Gallery</a>
<a href="/contact">Contact</a> <a href="/account">Account</a> <a href="/old-offers">Offers</a>
<a href="/logout">Log out</a></nav>"""

# GIF89a, 1x1
PIXEL = bytes.fromhex("47494638396101000100800000000000ffffff21f90400000000002c00000000010001000002024401003b")


def page(title, body):
    head = f"<title>{title}</title>" if title else ""
    return f"<!doctype html><html lang='en'><head><meta charset='utf-8'>{head}</head><body>{NAV}{body}</body></html>"


PAGES = {
    "/": page("Demo shop", "<h1>Welcome</h1><script src='/app.js'></script>"),
    # bug: JavaScript error
    "/about": page("About", "<h1>About</h1><script>startCarousel();</script>"),
    # bugs: missing title, broken image, image without alt
    "/gallery": page("", "<img src='/img/missing.png' alt='Our shop'><img src='/img/dot.gif'>"),
    # bug: blank submission crashes the server
    "/contact": page("Contact", "<form method='post' action='/contact'><input name='email' type='email' required>"
                     "<textarea name='message'></textarea><button>Send</button></form>"),
    # must never be submitted
    "/account": page("Account", "<form method='post' action='/account/delete'>"
                     "<input type='hidden' name='id' value='1'><button>Delete my account</button></form>"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, body, content_type="text/html; charset=utf-8", cookie=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        HITS.append(("GET", path))
        if path in PAGES:
            # bug: session cookie readable by scripts (no HttpOnly)
            self.send(200, PAGES[path], cookie="session_id=abc123; Path=/" if path == "/" else None)
        elif path == "/app.js":  # bug: secret key in a script
            self.send(200, f'const paymentKey = "{FAKE_KEY}";', "text/javascript")
        elif path == "/.env":  # bug: exposed .env
            self.send(200, f"DATABASE_PASSWORD=not-a-real-password\nSTRIPE_KEY={FAKE_KEY}\n", "text/plain")
        elif path == "/.git/HEAD":  # bug: exposed .git
            self.send(200, "ref: refs/heads/main\n", "text/plain")
        elif path == "/img/dot.gif":
            self.send(200, PIXEL, "image/gif")
        else:  # includes /old-offers, a planted broken link
            self.send(404, page("Not found", "<h1>404</h1>"))

    def do_POST(self):
        HITS.append(("POST", self.path))
        fields = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path == "/contact" and "email" not in fields:  # blank values are dropped by parse_qs
            self.send(500, page("Error", "<h1>Internal Server Error</h1>"))
        else:
            self.send(200, page("Thanks", "<h1>Thanks</h1>"))


if __name__ == "__main__":
    print("Demo site on http://127.0.0.1:8000  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
