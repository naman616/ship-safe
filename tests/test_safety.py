"""Hostile cases for the safety rules.  Run: python tests/test_safety.py"""
import asyncio
import sys
import tempfile
from http.server import BaseHTTPRequestHandler

from mcp import Client
from mcp.types import ElicitResult

from test_mcp import serve, server_params

HITS, OUTSIDE = [], []
TOKEN = "ghp_" + "A1b2" * 9  # fake
PAGES = {
    "/": """<title>t</title><a href='/jump'>jump</a><a href='/hop'>hop</a><a href='/x/sign-out'>bye</a>
      <a href='/gear'>Delete</a><a href='/forms'>forms</a><a href='/leak'>leak</a>""",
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
             "/bounce": "/account/delete", "/away": "OUTSIDE/away"}
outside_url = ""


class Site(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self):
        HITS.append((self.command, self.path))
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        path = self.path.split("?")[0]
        if path in REDIRECTS:
            self.send_response(302)
            self.send_header("Location", REDIRECTS[path].replace("OUTSIDE", outside_url))
            self.end_headers()
            return
        body = PAGES.get(path, "<title>ok</title>").replace("OUTSIDE", outside_url).encode()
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


async def run():
    global outside_url
    # 127.0.0.3 is not on the allow list, so it plays "someone else's server".
    outside, outside_url = serve(Outside, "127.0.0.3")
    outside_url = outside_url.rstrip("/")
    site, url = serve(Site)
    other, other_url = serve(Site, "127.0.0.2")  # non-local but allowed below
    with tempfile.TemporaryDirectory() as tmp:
        async with Client(server_params(tmp)) as client:
            findings = []
            for tool in ("crawl_site", "check_security", "test_forms"):
                result = await client.call_tool(tool, {"url": url})
                assert not result.is_error, result.content
                findings += result.structured_content["findings"]
        bad = [h for h in HITS if any(w in h[1] for w in ("delete", "remove", "logout", "sign-out", "gear"))]
        assert not bad, f"dangerous requests reached the site: {bad}"
        assert not OUTSIDE, f"requests reached another host: {OUTSIDE}"
        posted = sorted({p for m, p in HITS if m == "POST"})
        assert posted == ["/away", "/bounce", "/d"], f"unexpected submissions: {posted}"
        assert TOKEN not in str(findings), "secret from a JavaScript error was printed"
        assert any("Script error" in f["title"] for f in findings), "script error on submit not reported"
        print("dangerous forms/links, off-site redirects, secrets in errors: all held")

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
    for server in (outside, site, other):
        server.shutdown()


def test_safety():
    asyncio.run(run())


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
