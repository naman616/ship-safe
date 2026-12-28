"""A firewall or rate limit must show as "not tested", never as "nothing found".  Run: python tests/test_blocked.py"""
import asyncio
import sys
import tempfile
from http.server import BaseHTTPRequestHandler

from mcp import Client

from test_mcp import serve, server_params


class Site(BaseHTTPRequestHandler):
    """Lets the home page through, then challenges everything else (like Vercel or Cloudflare)."""

    open_paths = {"/"}

    def log_message(self, *args):
        pass

    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.command == "GET" and self.path in self.open_paths:
            status, body = 200, (b"<title>t</title><a href=/two>two</a><a href=/three>three</a><script src=/app.js></script>"
                                 b"<form method=post action=/send><input name=q><button>Send</button></form>")
        else:
            status, body = (429 if self.path == "/three" else 403), b"<script>challenge()</script>"
        self.send_response(status)
        if status == 403:
            self.send_header("x-vercel-mitigated", "challenge")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = answer


class AllBlocked(Site):
    open_paths = set()


async def run():
    for handler in (Site, AllBlocked):
        server, url = serve(handler)
        with tempfile.TemporaryDirectory() as tmp:
            async with Client(server_params(tmp)) as client:
                results = {}
                for tool in ("crawl_site", "check_security", "test_forms"):
                    result = await client.call_tool(tool, {"url": url})
                    assert not result.is_error, result.content
                    results[tool] = result.structured_content
                report = (await client.call_tool("write_report", {"url": url})).structured_content["report"]
        server.shutdown()

        for tool, result in results.items():
            # The open home page of `Site` really does lack headers; nothing else may be judged.
            wrong = [f for f in result["findings"] if not (handler is Site and "security header" in f["title"])]
            assert not wrong, f"{tool} judged a blocked response: {wrong}"
            assert any(i.startswith("blocked by the site") for i in result["not_tested"]) or (
                tool == "test_forms" and handler is AllBlocked), f"{tool} hid the block: {result['not_tested']}"
        security = " ".join(results["check_security"]["not_tested"])
        assert ".env" in security and ".git/HEAD" in security, "private files were not marked as unchecked"
        assert "**Incomplete:**" in report, "the report does not warn that checks were blocked"
        if handler is Site:
            assert any("/send" in i or "form 1" in i for i in results["test_forms"]["not_tested"]), \
                "the blocked form submission was hidden"
        else:
            assert "security headers" in security, "headers of a challenge page were judged"
        print(f"{handler.__name__}: blocked checks reported as not tested")


def test_blocked():
    asyncio.run(run())


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
