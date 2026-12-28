"""The checks. crawl() visits pages once; the other checks reuse what it collects."""
import base64
import json
import re
from contextlib import asynccontextmanager
from urllib.parse import urldefrag, urljoin, urlsplit

from mcp.server.mcpserver.exceptions import ToolError
from playwright.async_api import async_playwright

from safety import BLOCKED, SECRETS, Guard, check_url, dangerous, finding, is_blocked, is_local, origin, redact

PAGE_FACTS = """() => ({
  title: document.title.trim(),
  links: [...document.querySelectorAll('a[href], area[href]')].map(a => ({
    url: a.href,
    label: [a.innerText, a.title, a.getAttribute('aria-label'),
            ...[...a.querySelectorAll('img')].map(i => i.alt)].join(' ')})),
  broken: [...document.images].filter(i => i.getAttribute('src') && i.complete && i.naturalWidth === 0)
            .map(i => i.src),
  noAlt: [...document.querySelectorAll('img:not([alt])')].map(i => i.src),
  scripts: [...document.scripts].map(s => ({src: s.src, text: s.src ? '' : s.text})),
  forms: document.forms.length,
})"""


async def settle(page):
    try:
        await page.wait_for_load_state("networkidle", timeout=3000)
    except Exception:
        pass  # pages that poll never go idle


def address(url):
    """Host only: the path of a redirect is the site's own text and stays out of error messages."""
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


async def start_url(context, url):
    """Follow redirects of the first address, but never to a different hostname."""
    if not urlsplit(url).path:
        url = urlsplit(url)._replace(path="/").geturl()  # the browser adds it, so lookups must too
    scheme, host, port = origin(url)
    for _ in range(5):
        word = dangerous(urlsplit(url).path, urlsplit(url).query)
        if word:
            raise ToolError(f"Refused: the address at {address(url)} looks like a delete, pay, order or logout action.")
        try:
            response = await context.request.get(url, max_redirects=0, timeout=15000)
        except Exception as error:
            raise ToolError(f"Could not reach {address(url)}. Is the site running? ({type(error).__name__})")
        location = response.headers.get("location")
        if not (300 <= response.status < 400 and location):
            return url
        try:
            url = check_url(urljoin(url, location))
        except (ToolError, ValueError):  # the site chose that address, so none of it is repeated
            raise ToolError("Refused: the site redirects to an address that is not allowed. "
                            "Open the site in your browser to see where it goes.")
        upgrade = (scheme, port) == ("http", 80) and origin(url) == ("https", host, 443)
        if origin(url) != (scheme, host, port) and not upgrade:
            raise ToolError("Refused: the site redirects to another address. Open it in your browser "
                            "to see where it goes, then test that URL directly.")
    raise ToolError("Too many redirects at the start URL.")


@asynccontextmanager
async def browser_session(url, allow_posts=False):
    check_url(url)
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch()
        try:
            # Service workers would let requests slip past the guard.
            context = await browser.new_context(service_workers="block", accept_downloads=False)
            url = await start_url(context, url)
            guard = Guard(url, allow_posts)
            await context.route("**/*", guard.handle)
            await context.route_web_socket("**/*", guard.handle_socket)
            yield context, guard, url
        finally:
            await browser.close()


async def crawl(context, guard, url, max_pages):
    """Visit pages of the same site, breadth first. Returns (pages, skipped, unvisited)."""
    queue, seen, pages, skipped = [(url, "start")], {url}, [], {}
    while queue and len(pages) < max(1, min(max_pages, 100)):
        target, linked_from = queue.pop(0)
        page = await context.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        blocked_before, refused_before = len(guard.blocked), len(guard.refusals)
        info = {"url": target, "linked_from": linked_from, "errors": errors, "status": None, "load_error": None}
        try:
            await page.goto(target, timeout=20000)
            await settle(page)
            refused = set(guard.refusals[refused_before:])
            info["firewalled"] = urldefrag(page.url)[0] in refused
            if not info["firewalled"]:  # a challenge page is not the site: judge nothing on it
                info.update(await page.evaluate(PAGE_FACTS))
                info["broken"] = [src for src in info["broken"] if src not in refused]  # listed by coverage()
            info["status"] = guard.responses.get(urldefrag(page.url)[0], (None,))[0]
        except Exception as error:
            info["status"] = guard.responses.get(target, (None,))[0]
            info["load_error"] = str(error).split("\n")[0]
        info["blocked"] = len(guard.blocked) - blocked_before
        pages.append(info)
        await page.close()
        for link in info.get("links", []):
            next_url = urldefrag(link["url"])[0]
            if next_url in seen or not next_url.startswith("http") or origin(next_url) != guard.origin:
                continue
            word = dangerous(urlsplit(next_url).path, urlsplit(next_url).query, link["label"])
            if word:
                skipped[next_url] = f"link not followed, looks like a '{word}' action: {redact(next_url)}"
                continue
            seen.add(next_url)
            queue.append((next_url, target))
    return pages, list(skipped.values()), len(queue)


def coverage(pages, skipped, unvisited, guard):
    not_tested = list(skipped)
    refused = [p["url"] for p in pages if p.get("firewalled")]
    if refused:
        not_tested.append(f"{BLOCKED}: {len(refused)} page(s), first: {redact(refused[0])}")
    others = [u for u in dict.fromkeys(guard.refusals) if u not in refused]
    if others:
        not_tested.append(f"{BLOCKED}: {len(others)} other request(s) not judged, first: {redact(others[0])}")
    if unvisited:
        not_tested.append(f"{unvisited} more page(s): the page limit of {len(pages)} was reached")
    return not_tested


async def crawl_site(url, max_pages=30):
    async with browser_session(url) as (context, guard, url):
        pages, skipped, unvisited = await crawl(context, guard, url, max_pages)
    found = []
    for p in pages:
        where, status = p["url"], p["status"]
        if p.get("firewalled"):
            continue
        if status and status >= 400:
            severity = "Critical" if status >= 500 else "Fix soon"
            found.append(finding(severity, "Broken page", where, f"HTTP {status}, linked from {p['linked_from']}"))
            continue
        if p["load_error"]:
            if "Download is starting" not in p["load_error"]:
                found.append(finding("Fix soon", "Page did not load", where, p["load_error"]))
            continue
        note = f" (we blocked {p['blocked']} request(s) on this page, which may cause this)" if p["blocked"] else ""
        for error in dict.fromkeys(p["errors"]):
            found.append(finding("Fix soon", "JavaScript error", where, error + note))
        for src in dict.fromkeys(p["broken"]):
            found.append(finding("Fix soon", "Broken image", where, f"image did not load: {src}"))
        if not p["title"]:
            found.append(finding("Minor", "Missing page title", where, "the page title is empty or absent"))
        if p["noAlt"]:
            found.append(finding("Minor", "Image without alt text", where,
                                 f"{len(p['noAlt'])} image(s), first: {p['noAlt'][0]}"))
    return {
        "checked": f"{sum(not p.get('firewalled') for p in pages)} page(s)",
        "findings": found,
        "not_tested": coverage(pages, skipped, unvisited, guard) + ["links to other sites", "anything behind a login"],
    }


ENV_FILES = (".env", ".env.local", ".env.production", ".env.backup")


async def exposed_files(context, url):
    """Read-only GETs for files that must never be public. Contents are never reported."""
    found, refused = [], set()
    bases = {urljoin(url, "/"), urljoin(url, ".")}
    for base in bases:
        for name in ENV_FILES + (".git/HEAD", ".git/config"):
            target = base + name
            try:
                response = await context.request.get(target, max_redirects=0, timeout=10000)
                if is_blocked(response.status, response.headers):
                    refused.add(name)
                if response.status != 200 or "text/html" in response.headers.get("content-type", ""):
                    continue
                body = await response.text()
            except Exception:
                continue  # binary or unreachable: not one of the text files we look for
            if name in ENV_FILES:
                names = re.findall(r"(?m)^\s*(?:export\s+)?[A-Za-z_]\w*\s*=", body)
                if names and not body.lstrip().startswith("<"):
                    found.append(finding("Critical", f"Exposed {name} file", target,
                                         f"HTTP 200 with {len(names)} setting(s). Values not shown. Rotate them all."))
            elif re.match(r"ref: refs/|[0-9a-f]{40}\s*$", body) or body.lstrip().startswith("[core]"):
                found.append(finding("Critical", "Exposed .git folder", target,
                                     "HTTP 200, git data is downloadable, so your source code and history may be too"))
    return found, sorted(refused)


def jwt_is_admin(token):
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("role") == "service_role"
    except Exception:
        return False


def secrets_in(text, where):
    found = []
    for name, pattern, severity in SECRETS:
        match = re.search(pattern, text)
        if not match:
            continue
        if name == "login token (JWT)" and jwt_is_admin(match.group(0)):
            name, severity = "database admin key (service_role JWT)", "Critical"
        line = text.count("\n", 0, match.start()) + 1
        found.append(finding(severity, f"Secret in page code: {name}", where,
                             f"{len(match.group(0))} characters on line {line}. Value not shown."))
        text = re.sub(pattern, "", text)  # so the generic pattern does not report it twice
    return found


def check_cookies(responses, https):
    found, done = [], set()
    for url, (_, headers) in responses.items():
        for header in headers:
            if header["name"].lower() != "set-cookie":
                continue
            for line in header["value"].split("\n"):
                name = line.split("=", 1)[0].strip()
                flags = {part.split("=")[0].strip().lower() for part in line.split(";")[1:]}
                if not name or name in done:
                    continue
                done.add(name)
                login = re.search(r"(?i)sess|auth|token|sid|jwt|login", name)
                if "httponly" not in flags:
                    found.append(finding("Fix soon" if login else "Minor", "Cookie without HttpOnly", url,
                                         f"cookie '{name}' can be read by page scripts"))
                if "secure" not in flags:
                    found.append(finding("Fix soon" if https else "Minor", "Cookie without Secure", url,
                                         f"cookie '{name}' can be sent over plain HTTP"))
                if "samesite" not in flags:
                    found.append(finding("Minor", "Cookie without SameSite", url, f"cookie '{name}'"))
    return found


def check_headers(headers, url, https):
    have = {h["name"].lower(): h["value"].lower() for h in headers}
    wanted = {"content-security-policy": "Fix soon", "x-content-type-options": "Minor", "referrer-policy": "Minor"}
    if "frame-ancestors" not in have.get("content-security-policy", ""):
        wanted["x-frame-options"] = "Minor"
    if https:
        wanted["strict-transport-security"] = "Fix soon"
    return [finding(severity, f"Missing security header: {name}", url, "not sent with the start page")
            for name, severity in wanted.items() if name not in have]


async def check_security(url, max_pages=30):
    async with browser_session(url) as (context, guard, url):
        pages, skipped, unvisited = await crawl(context, guard, url, max_pages)
        https = url.startswith("https://")
        found, refused_files = await exposed_files(context, url)
        if refused_files:
            skipped.append(f"{BLOCKED}: could not check for {', '.join(refused_files)}")
        scripts, third_party = {}, set()
        for p in pages:
            for script in p.get("scripts", []):
                src = script["src"]
                if not src:
                    found += secrets_in(script["text"], p["url"])
                elif origin(src) == guard.origin:
                    scripts[src] = True
                else:
                    third_party.add(urlsplit(src).hostname)
        for src in scripts:
            try:
                response = await context.request.get(src, max_redirects=0, timeout=10000)
                if is_blocked(response.status, response.headers):
                    skipped.append(f"{BLOCKED}: script not read: {redact(src)}")
                else:
                    found += secrets_in(await response.text(), src)
            except Exception:
                skipped.append(f"script could not be read: {redact(src)}")
        found += check_cookies({u: r for u, r in guard.responses.items() if u not in guard.firewalled}, https)
        start = guard.responses.get(url)
        if url in guard.firewalled:
            skipped.append(f"{BLOCKED}: security headers and cookies of the start page not checked")
        elif start:
            found += check_headers(start[1], url, https)
        not_tested = coverage(pages, skipped, unvisited, guard)
        if is_local(url):
            not_tested.append("HTTPS: cannot be judged on localhost, check the live address")
        elif not https:
            found.append(finding("Critical", "No HTTPS", url, "the site is served over plain HTTP"))
        else:
            try:
                plain = await context.request.get("http" + url[5:], max_redirects=0, timeout=10000)
                if not plain.headers.get("location", "").startswith("https://"):
                    found.append(finding("Fix soon", "HTTP does not redirect to HTTPS", url,
                                         f"plain HTTP answered {plain.status}"))
            except Exception:
                pass  # port 80 closed is fine
    unique = {(f["title"], f["url"], f["evidence"]): f for f in found}
    return {
        "checked": f"{len(pages)} page(s), {len(scripts)} script file(s)",
        "findings": list(unique.values()),
        "not_tested": not_tested
        + [f"scripts from other sites ({', '.join(sorted(map(str, third_party)))})"] * bool(third_party)
        + ["backend code, database rules, dependencies"],
    }


# Everything that could say what a form does. form.elements includes controls linked with form="id".
FORM_FACTS = """f => {
  const attrs = (e, names) => names.map(n => e.getAttribute(n) || '');
  const heading = f.closest('section, dialog, article, fieldset')?.querySelector('h1,h2,h3,h4,legend');
  const controls = [...f.elements];
  return {
    action: f.getAttribute('action') ? new URL(f.getAttribute('action'), document.baseURI).href : location.href,
    method: (f.getAttribute('method') || 'get').toLowerCase(),
    fields: controls.map(e => e.name).filter(Boolean).sort().join(','),
    words: [...attrs(f, ['id', 'name', 'aria-label', 'title']), f.innerText, heading?.innerText,
      ...controls.flatMap(e => [...attrs(e, ['name', 'id', 'formaction', 'aria-label', 'title', 'autocomplete', 'placeholder']),
        e.type !== 'text' ? e.getAttribute('value') : '', e.tagName === 'BUTTON' ? e.innerText : '',
        ...[...e.querySelectorAll('img')].map(i => i.alt)]),
      ...[...f.querySelectorAll('input[type=image]')].map(i => i.alt + ' ' + i.src)],
  };
}"""

# Fill (or empty) the fields, switch off browser validation so the server is tested, then submit.
SUBMIT = """(f, blank) => {
  const dummy = {email: 'test@example.com', number: '1', range: '1', tel: '5550100', url: 'http://localhost',
                 password: 'Test1234!', date: '2000-01-01', month: '2000-01', time: '12:00', week: '2000-W01',
                 'datetime-local': '2000-01-01T12:00', color: '#000000'};
  const skip = ['hidden', 'submit', 'button', 'reset', 'image', 'file'];
  for (const e of f.elements) {
    if (skip.includes(e.type) || e.tagName === 'BUTTON' || e.tagName === 'FIELDSET') continue;
    if (e.type === 'checkbox' || e.type === 'radio') { if (e.checked === blank) e.click(); continue; }
    if (e.tagName === 'SELECT') { if (!blank && e.options.length > 1) e.selectedIndex = 1; }
    else {
      const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement : HTMLInputElement;
      Object.getOwnPropertyDescriptor(proto.prototype, 'value').set.call(e, blank ? '' : (dummy[e.type] ?? 'test'));
    }
    e.dispatchEvent(new Event('input', {bubbles: true}));
    e.dispatchEvent(new Event('change', {bubbles: true}));
  }
  f.noValidate = true;
  const button = [...f.elements].find(e => e.type === 'submit' || e.type === 'image');
  setTimeout(() => f.requestSubmit(button), 0);
}"""


async def test_forms(url, max_pages=30, max_forms=20):
    found, skipped_forms, tested, seen = [], [], 0, set()
    async with browser_session(url, allow_posts=True) as (context, guard, url):
        pages, skipped, unvisited = await crawl(context, guard, url, max_pages)
        for info in pages:
            for index in range(info.get("forms", 0)):
                vetted = None
                for blank in (True, False):
                    page = await context.new_page()
                    errors = []
                    page.on("pageerror", lambda e: errors.append(str(e)))
                    try:
                        refused = len(guard.refusals)
                        await page.goto(info["url"], timeout=20000)
                        await settle(page)
                        if urldefrag(page.url)[0] in guard.refusals[refused:]:
                            skipped_forms.append(f"{BLOCKED}: form {index + 1} on {redact(info['url'])} not tested")
                            break
                        form = page.locator("form").nth(index)
                        facts = await form.evaluate(FORM_FACTS, timeout=5000)
                        key = (facts["action"], facts["method"], facts["fields"])
                        label = f"form {index + 1} on {redact(info['url'])}"
                        if blank and key in seen:
                            break
                        # Both submissions are checked on the page as loaded right now: it may have changed.
                        word = dangerous(urlsplit(info["url"]).path, urlsplit(facts["action"]).path,
                                         urlsplit(facts["action"]).query, *map(str, facts["words"]))
                        reason = (f"looks like a '{word}' action" if word
                                  else "sends to another site" if origin(facts["action"]) != guard.origin
                                  else "the form changed between loads" if not blank and key != vetted
                                  else "page limit of forms reached" if blank and tested >= max_forms else None)
                        if reason:
                            skipped_forms.append(f"{label} not submitted: {reason}")
                            break
                        if blank:
                            seen.add(key)
                            vetted, tested = key, tested + 1
                        errors.clear()
                        failures, blocked = len(guard.server_errors), len(guard.blocked)
                        refused = len(guard.refusals)
                        await form.evaluate(SUBMIT, blank)
                        await page.wait_for_timeout(1000)
                        await settle(page)
                        kind = "blank" if blank else "dummy"
                        # Only a refusal of the form itself hides its result, not of some background request.
                        own = {facts["action"].split("?")[0], urldefrag(page.url)[0].split("?")[0]}
                        unjudged = any(u.split("?")[0] in own for u in guard.refusals[refused:])
                        if unjudged:
                            skipped_forms.append(f"{BLOCKED}: {kind} submission of {label} was not judged")
                            errors.clear()
                        for method, target, status in guard.server_errors[failures:]:
                            found.append(finding("Critical", f"Server error on {kind} form submission", facts["action"],
                                                 f"{method} {target} returned HTTP {status} ({label})"))
                        for error in dict.fromkeys(errors):
                            found.append(finding("Fix soon", f"Script error on {kind} form submission", info["url"],
                                                 f"{error} ({label})"))
                        if not unjudged and "Traceback (most recent call last)" in await page.content():
                            found.append(finding("Fix soon", "Error details shown to visitors", facts["action"],
                                                 f"a stack trace appears after a {kind} submission ({label})"))
                        for target, reason in guard.blocked[blocked:]:
                            skipped_forms.append(f"request from {label} blocked: {reason}: {redact(target)}")
                    except Exception as error:
                        skipped_forms.append(f"form {index + 1} on {redact(info['url'])} failed to run: "
                                             f"{str(error).splitlines()[0]}")
                    finally:
                        await page.close()
    return {
        "checked": f"{tested} form(s) on {len(pages)} page(s), each blank and with dummy data",
        "findings": found,
        "not_tested": coverage(pages, skipped, unvisited, guard) + skipped_forms
        + ["whether emails are sent or data is saved correctly", "file uploads and multi-step forms"],
    }
