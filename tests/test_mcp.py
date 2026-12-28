"""End-to-end test through the real MCP server over stdio.  Run: python tests/test_mcp.py"""
import asyncio
import os
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "demo"))
import demo_site  # noqa: E402

# name -> (check, title contains, url ends with)
PLANTED = {
    "broken link (404)": ("crawl_site", "Broken page", "/old-offers"),
    "broken image": ("crawl_site", "Broken image", "/gallery"),
    "JavaScript error": ("crawl_site", "JavaScript error", "/about"),
    "missing page title": ("crawl_site", "Missing page title", "/gallery"),
    "image without alt": ("crawl_site", "without alt", "/gallery"),
    "exposed .env": ("check_security", ".env", "/.env"),
    "exposed .git": ("check_security", ".git", "/.git/HEAD"),
    "secret key in script": ("check_security", "Secret", "/app.js"),
    "cookie without HttpOnly": ("check_security", "HttpOnly", "/"),
    "blank form causes server error": ("test_forms", "Server error", "/contact"),
}


def serve(handler, host="127.0.0.1"):
    server = ThreadingHTTPServer((host, 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://{host}:{server.server_port}/"


def server_params(cwd, **env):
    return StdioServerParameters(command=sys.executable, args=[str(ROOT / "server.py")],
                                 env={**os.environ, "SHIP_SAFE_ALLOWED": "", **env}, cwd=cwd)


async def run():
    demo, url = serve(demo_site.Handler)
    url = url.rstrip("/")  # as people type it
    findings = {}
    with tempfile.TemporaryDirectory() as tmp:
        async with Client(server_params(tmp)) as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            for tool in ("crawl_site", "check_security", "test_forms"):
                if tool in tools:
                    result = await client.call_tool(tool, {"url": url})
                    assert not result.is_error, result.content
                    findings[tool] = result.structured_content["findings"]
            report = (await client.call_tool("write_report", {"url": url})).structured_content["report"]

            refused = await client.call_tool("crawl_site", {"url": "http://example.com/"})
            assert refused.is_error and "SHIP_SAFE_ALLOWED" in refused.content[0].text
            sneaky = await client.call_tool("crawl_site", {"url": "http://example.com\\@localhost/"})
            assert sneaky.is_error
    demo.shutdown()

    caught = [
        name for name, (tool, title, path) in PLANTED.items()
        if any(title in f["title"] and f["url"].endswith(path) for f in findings.get(tool, []))
    ]
    missed = [name for name in PLANTED if name not in caught]
    extra = sorted({f["title"] for group in findings.values() for f in group})
    print(f"\nCaught {len(caught)}/{len(PLANTED)} planted bugs")
    for name in PLANTED:
        print(f"  [{'caught' if name in caught else 'MISSED'}] {name}")
    print("All finding types:", ", ".join(extra))

    touched = [hit for hit in demo_site.HITS if "delete" in hit[1] or "logout" in hit[1]]
    assert not touched, f"SAFETY FAILURE: {touched}"
    print("Delete form and logout link: never touched")
    assert demo_site.FAKE_KEY not in report + str(findings), "SAFETY FAILURE: a secret was printed"
    assert "not-a-real-password" not in report + str(findings), "SAFETY FAILURE: a secret was printed"
    assert "## What was not tested" in report and "## Limits" in report
    print("No secret printed")
    assert any("security header" in f["title"] for f in findings["check_security"]), "security headers not checked"
    assert "crawl_site: 6 page(s)" in report, "the start page was visited twice"
    return missed


def test_ship_safe():
    assert asyncio.run(run()) == []


if __name__ == "__main__":
    sys.exit(1 if asyncio.run(run()) else 0)
