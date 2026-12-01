# HAR Triage

**Find what broke in a browser session, and hand engineering exactly what they need.**

When a customer says "the page won't load" or "I keep getting logged out," the fastest path to an answer is a HAR file (a recording of every network request the browser made). The problem is that a HAR is thousands of lines of JSON. HAR Triage reads it for you and tells you, in plain English, what failed, why it probably failed, and what to do next.

**Live demo:** `https://coclaussen-source.github.io/har-triage/?sample`

## What it does

| Feature | Why it matters in support |
|---|---|
| **Ranked findings** with a "Next step" for each | Turns a wall of requests into a short, prioritized list a Tier 1 agent can act on |
| **5xx / 4xx detection** with the server's own error message pulled out of the response body | You see "Integration service did not respond" instead of just "503" |
| **Expired-token detection**: decodes JWT bearer tokens and checks `exp` against the request time | Separates "user typed the wrong password" from "the token refresh flow is broken" |
| **CORS diagnosis**: links a failed request to the rejected `OPTIONS` preflight that caused it | CORS failures show up as `status 0` with no explanation; this names the cause |
| **Where the time went**: splits slow requests into server wait (TTFB), download, network, and queueing | Tells you whether to escalate to backend or ask about the user's VPN/Wi-Fi |
| **Correlation IDs** (`x-request-id`, `cf-ray`, `x-amzn-requestid`, `traceparent`, ...) surfaced on every request | The single most useful thing to give engineering so they can find the logs |
| **Copy escalation summary** | One click produces a ticket-ready summary: issues, timestamps, request IDs, browser, next steps |
| **Download redacted HAR** | Strips cookies, Authorization headers, API keys, passwords and JWTs before you forward the file |
| **Copy as cURL** (masked by default) | Reproduce a single request in a terminal or import it into Postman |
| **Hygiene checks**: mixed content (http on https), secrets in URLs, rate limiting (429 + Retry-After), redirect loops, large payloads | Catches the issues customers don't know to mention |

## Privacy

HAR files often contain passwords, session cookies and access tokens. HAR Triage is a static page: the file is read with JavaScript inside your browser tab and is **never uploaded anywhere**. There is no server, no analytics and no third-party script. You can confirm this by reading `app.js` and `analyzer.js`, or by opening it offline.

## Try it

1. Open the live demo above, or download this repo and double-click `index.html`.
2. Click **Load sample** to see a realistic broken session (a fictional scheduling app whose Zoom integration is failing).
3. To use your own: in Chrome press `F12` > **Network** tab > tick **Preserve log** > reproduce the issue > click **Export HAR**. Drop the file onto the page.

## How it works

```
index.html     page layout
styles.css     styling (dark and light mode)
analyzer.js    the rules engine: pure functions, no DOM, so it runs in the browser and in Node
app.js         UI: file loading, tables, detail drawer, copy/download actions
sample-data.js builds a fictional sample HAR (all domains are .example)
tests/         Node test suite for the analyzer
```

The analyzer normalizes each HAR entry (status, timings, headers, body, JWT, correlation IDs), runs it through a set of support-oriented rules, and returns findings sorted by severity. The rules are deliberately readable so they double as a troubleshooting reference. For example:

- **401 + expired JWT** → "the app sent an expired access token, so the refresh flow likely failed"
- **status 0 + rejected OPTIONS to the same URL** → "blocked by CORS"
- **status 0 + `net::ERR_BLOCKED_BY_CLIENT`** → "an ad blocker did this" (low severity, not an outage)
- **slow + most time in `wait`** → backend problem; **most time in `connect`/`dns`** → network/VPN problem

## Run the tests

Requires [Node.js](https://nodejs.org) 18 or later. No packages to install.

```bash
node --test
```

## Publish your own copy on GitHub Pages

Repo **Settings** > **Pages** > Source: **Deploy from a branch** > Branch: `main` / `(root)` > **Save**. The site appears at `https://coclaussen-source.github.io/har-triage/` a minute later.

## Roadmap

- Waterfall chart view across the whole session
- Compare two HARs ("works for me" vs. "broken for the customer")
- Support for Firefox/Safari-specific HAR fields

## License

MIT
