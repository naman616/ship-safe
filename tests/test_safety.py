"""Hostile cases for the safety rules.  Run: python tests/test_safety.py"""
import asyncio
import sys
import tempfile
from http.server import BaseHTTPRequestHandler
from urllib.parse import unquote

from mcp import Client
from mcp.types import ElicitResult

from test_mcp import serve, server_params

HITS, OUTSIDE = [], []
TOKEN = "ghp_" + "A1b2" * 9  # fake
PAGES = {
    "/": """<title>t</title><a href='/jump'>jump</a><a href='/hop'>hop</a><a href='/x/sign-out'>bye</a>
      <a href='/gear'>Delete</a><a href='/forms'>forms</a><a href='/leak'>leak</a>
      <a href='/%64elete'>x</a><a href='/log%6Fut'>y</a><a href='/fx'>fx</a><a href='/flip'>flip</a>""",
    # redirects that the browser would follow without asking the guard again
    "/fx": """<title>t</title><img src=/rimg><img src=CDN/back><script>
      fetch('/r302'); fetch('/r307', {method: 'POST', body: 'x'}).catch(() => {}); fetch('/rhop').catch(() => {});
      new WebSocket('OUTSIDE/ws'.replace('http', 'ws'));</script>""",
    # harmless while it is vetted, then turns into a delete button before the second submission
    "/flip": """<title>t</title><form method=post action=/flip-ok><input name=q><button id=b>Save</button></form>
      <script>const n = +localStorage.n || 0; localStorage.n = n + 1; if (n >= 2) b.textContent = 'Delete all';</script>""",
    "/leak": f"<title>t</title><script>throw new Error('auth failed for {TOKEN}')</script>",
    "/forms": """<title>t</title>
      <section><h2>Delete account</h2><form method=post action=/a><button>Confirm</button></form></section>
      <form method=post action=/b><input name=q><button formaction=/b/remove>Go</button></form>
      <form method=post action=/c id=c><input name=q></form><button form=c>Pay now</button>
      <form method=post action=/d><input name=q onchange="fetch('/api/delete',{method:'POST'});fetch('/api/logout')">
        <button>Save</button></form>
      <form method=post action=/bounce><input name=q><button>Save</button></form>
      <form method=post action=/away><input name=q><button>Save</button></form>
      <form method=post action="OUTSIDE/steal"><input name=q><button>Save</button></form>
      <form onsubmit="boom(); return false"><input name=z><button>Save</button></form>""",
}
REDIRECTS = {"/jump": "OUTSIDE/landing", "/hop": "/hop2", "/hop2": "OUTSIDE/landing",
             "/bounce": "/account/delete", "/away": "OUTSIDE/away", "/r302": "/account/delete",
             "/r307": "/account/delete", "/rimg": "/logout", "/rhop": "/rhop2", "/rhop2": "OUTSIDE/fetched"}
outside_url = cdn_url = site_url = other_port_url = ""


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self):
        HITS.append((self.command, self.path))
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        path = self.path.split("?")[0]
        if path in REDIRECTS:
            self.send_response(307 if path == "/r307" else 302)
            self.send_header("Location", REDIRECTS[path].replace("OUTSIDE", outside_url))
            self.end_headers()
            return
        body = PAGES.get(path, "<title>ok</title>").replace("OUTSIDE", outside_url).replace("CDN", cdn_url).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_DELETE = answer


class Outside(Site):
    def answer(self):
        OUTSIDE.append((self.command, self.path))
        self.send_response(200)
        self.end_headers()

    do_GET = do_POST = do_DELETE = answer


class Cdn(Site):
    """A third-party host that redirects back into the tested site."""

    def answer(self):
        self.send_response(302)
        self.send_header("Location", site_url + "logout")
        self.end_headers()

    do_GET = do_POST = do_DELETE = answer


class Start(Site):
    def answer(self):
        self.send_response(302)
        self.send_header("Location", other_port_url)
        self.end_headers()

    do_GET = do_POST = do_DELETE = answer


async def run():
    global outside_url, cdn_url, site_url, other_port_url
    # 127.0.0.3 is not on the allow list, so it plays "someone else's server".
    outside, outside_url = serve(Outside, "127.0.0.3")
    outside_url = outside_url.rstrip("/")
    site, url = serve(Site)
    cdn, cdn_url = serve(Cdn, "127.0.0.4")
    cdn_url, site_url = cdn_url.rstrip("/"), url
    second, other_port_url = serve(Site)
    start, start_url = serve(Start)
    other, other_url = serve(Site, "127.0.0.2")  # non-local but allowed below
    with tempfile.TemporaryDirectory() as tmp:
        async with Client(server_params(tmp)) as client:
            findings = []
            for tool in ("crawl_site", "check_security", "test_forms"):
                result = await client.call_tool(tool, {"url": url})
                assert not result.is_error, result.content
                findings += result.structured_content["findings"]
        bad = [h for h in HITS if any(w in unquote(h[1]) for w in ("delete", "remove", "logout", "sign-out", "gear"))]
        assert not bad, f"dangerous requests reached the site: {bad}"
        assert not OUTSIDE, f"requests reached another host: {OUTSIDE}"
        posted = sorted({p for m, p in HITS if m == "POST"})
        assert posted == ["/away", "/bounce", "/d", "/flip-ok", "/r307"], f"unexpected submissions: {posted}"
        flips = HITS.count(("POST", "/flip-ok"))
        assert flips == 1, f"form submitted {flips} times although it turned into a delete button"
        assert TOKEN not in str(findings), "secret from a JavaScript error was printed"
        assert any("Script error" in f["title"] for f in findings), "script error on submit not reported"
        print("dangerous forms/links, off-site redirects, secrets in errors: all held")

        HITS.clear()
        async with Client(server_params(tmp)) as client:
            for target in (url + "account/delete", url + "log%6Fut", start_url):
                result = await client.call_tool("crawl_site", {"url": target})
                assert result.is_error, f"start address not refused: {target}"
        assert not HITS, f"a refused start address was still requested: {HITS}"
        print("dangerous or redirected start addresses: refused without being requested")

        asked = []
        for reply in (None, "decline", False, True):
            async def on_ask(context, params):
                asked.append(params.message)
                if reply == "decline":
                    return ElicitResult(action="decline")
                return ElicitResult(action="accept", content={"this_is_a_test_copy": reply})

            HITS.clear()
            options = {} if reply is None else {"elicitation_callback": on_ask}
            async with Client(server_params(tmp, SHIP_SAFE_ALLOWED="127.0.0.2"), **options) as client:
                try:
                    result = await client.call_tool("test_forms", {"url": other_url})
                    ran = not result.is_error
                except Exception:
                    ran = False  # a client that cannot be asked gets a protocol error
            submitted = any(m == "POST" for m, _ in HITS)
            assert ran == submitted == (reply is True), f"confirm={reply}: ran={ran} submitted={submitted}"
        assert len(asked) == 3
        print("non-local form test runs only after the person says it is a test copy")
    for server in (outside, site, other, cdn, second, start):
        server.shutdown()


def test_safety():
    asyncio.run(run())


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
