# ship-safe

A Claude Code plugin, with its own MCP server, that tests a web app before it goes live: **find a bug, show evidence, fix it, retest.**

It is deliberately narrow. It opens your app in a real browser (Playwright + Chromium), runs a few checks, and writes one report ordered **Critical**, **Fix soon**, **Minor**.

## What it checks

| Tool | Checks |
|---|---|
| `crawl_site` | Broken pages and images, JavaScript errors, missing titles and alt text. Same site only, with a page limit |
| `test_forms` | Blank and dummy submissions; server errors and script errors |
| `check_security` | Read-only: exposed `.env` and `.git`, secret keys in page scripts, cookie flags, HTTPS, security headers |
| `write_report` | One report with evidence, what was not tested, and the limits of the checks |

## Install

You need Claude Code and Python 3.10+ available as `python`.

```powershell
python -m pip install "mcp>=2.4,<3" "playwright>=1.60,<2"
```

```powershell
python -m playwright install chromium
```

```powershell
claude plugin marketplace add naman616/ship-safe
```

```powershell
claude plugin install ship-safe@ship-safe
```

Then start a new Claude Code session.

Tested on Windows only. If your system has `python3` but no `python`, change `"command"` in `.mcp.json`.

## Use

Start your app, then in Claude Code:

| Command | What it does |
|---|---|
| `/ship-safe:test-site http://localhost:3000` | All checks and a report |
| `/ship-safe:security-check <url>` | Read-only security check |
| `/ship-safe:fix <finding>` | Reproduce, smallest change, rerun the check |
| `/ship-safe:deploy-check <url>` | Ready or not. Never deploys |
| `/ship-safe:explain` | The report in plain words |

The report is saved as `ship-safe-report.md` in your project folder. Example:

```markdown
## Critical

- **Exposed .env file** - http://127.0.0.1:8000/.env
  - Evidence: `HTTP 200 with 2 setting(s). Values not shown. Rotate them all.`
```

## Safety

- Only localhost is tested by default. For another site you own, set its host name before starting Claude Code:

```powershell
$env:SHIP_SAFE_ALLOWED = "staging.example.com"
```

- Before forms are sent to a non-local site, you are asked to confirm it is a test copy.
- Payment, delete, order, logout and similar forms and links are skipped. This relies on **English words**: an icon-only button, or one in another language, may not be recognised. Test forms against a copy of your data.
- Form testing really submits. It can create records and send emails.
- Secrets are never printed.
- Text from a tested site is treated as data, never as instructions.

## What it does not check

Logins and anything behind them, SQL injection, cross-site scripting, access control, backend code, dependencies, speed, mobile layout. It is a quick check, not a security audit, and a clean report does not mean the site is safe.

The checks block dangerous requests and requests that leave the site with data, so a page that needs them may show errors it would not normally show. Messages the page sends over WebSockets are dropped.

If the site's firewall or rate limit blocks the checker, the report is marked **Incomplete** and lists what was not checked. ship-safe does not try to get around it.

## Proof

The repo has a demo shop with 10 planted bugs, including a delete form that must never be submitted.

```powershell
git clone https://github.com/naman616/ship-safe
```

```powershell
cd ship-safe
```

```powershell
python tests/test_mcp.py
```

It runs through the real MCP server and prints which bugs were caught and which were missed. At the time of writing: **10 of 10 caught**. That shows the checks work on these bugs, not that they find every bug.

`python tests/test_safety.py` attacks the safety rules: disguised delete buttons, redirects off the site, background delete requests, secrets inside error messages.

To poke at the demo yourself, run `python demo/demo_site.py` and open http://127.0.0.1:8000. Every "secret" in it is fake.

## Licence

[MIT](LICENSE)
