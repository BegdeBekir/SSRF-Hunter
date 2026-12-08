<div align="center">

# SSRF-Hunter

**Out-of-band SSRF hunter powered by Burp Collaborator — parameters, headers and open redirects.**

[![build](https://github.com/BegdeBekir/SSRF-Hunter/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/SSRF-Hunter/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/SSRF-Hunter?label=release&color=orange)](https://github.com/BegdeBekir/SSRF-Hunter/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

SSRF Hunter injects **Burp Collaborator** (or your own OAST domain) payloads into URL-like parameters, all parameters
and 20+ headers, then polls for **DNS and HTTP interactions** and ties every callback back to the exact request and parameter that
caused it. It also detects **open redirects** found along the way.

## Features

- **Smart candidate selection**: values that look like URLs/hosts and parameter names like `url`, `uri`, `dest`, `redirect`, `callback`, `webhook`, `feed`, `image`, `proxy` … (file names like `report.pdf` are ignored).
- **Payload shapes** matching the original value: full URL, bare host, `//host`, URL-encoded, `@`-confusion variants.
- **Header injection**: `Referer`, `X-Forwarded-Host`, `X-Forwarded-For`, `True-Client-IP`, `Contact`, `From`, `X-Wap-Profile`, `Forwarded` and more.
- **Interaction correlation**: each payload has its own Collaborator id → the table shows *which request / which parameter* triggered *which* DNS or HTTP interaction, with the raw interaction.
- **Severity by interaction type**: DNS only → External service interaction; HTTP → **SSRF**.
- **Open redirect** detection when the injected URL is echoed in `Location`.
- **Community-friendly**: a custom OAST domain (e.g. interactsh) can replace Collaborator.
- Background poller every 15 s; works for scanner and manual tests.
- **In-band SSRF without Collaborator** (new in 1.2): URL-like parameters are pointed at internal targets — AWS/Alibaba/DigitalOcean metadata (also as decimal IP), `file:///etc/passwd`, `win.ini`, Redis, Elasticsearch, Docker API, SSH — and the response is checked for each target's signature that the baseline does not contain.
- **Protocol smuggling** (new in 1.3): `gopher://` and `dict://` payloads against local Redis and Memcached prove that the fetcher speaks raw TCP to internal services.
- **Deny-list bypasses** (new in 1.3): when an internal address is blocked, its other spellings are tried — IPv4-mapped IPv6 (`[::ffff:a9fe:a9fe]`), hex / octal IPs, `127.1`, `[::1]`, `0`, wildcard DNS (`nip.io`, `localtest.me`) and `instance-data`. The issue says which spelling got through.
- **HTML renderer SSRF** (new in 1.4): free-text parameters (titles, comments, addresses, invoice notes — not numbers, booleans or ids) receive `"'><img src>`, `<link href>`, `<iframe src>` and a Markdown image, each pointing at its own Collaborator host. This catches **PDF generators, headless browsers, link previews and HTML e-mail** that fetch resources server-side; the issue explains how to read internal URLs and files through the renderer.
- **Reports & saved results** (new in 1.3): *Export report…* (HTML / Markdown with evidence) and results that survive a Burp restart.

## Compared with similar extensions

Collaborator Everywhere adds Collaborator payloads to headers. SSRF Hunter targets SSRF itself:

- **Parameter-aware payloads**: only URL-like values are replaced, in the same shape as the original (full URL, bare host, `//host`, encoded).
- **Per-payload correlation** — every interaction tells you which request and parameter triggered it, even when it arrives late.
- **In-band checks without Collaborator**: cloud metadata, internal services, `gopher://` / `dict://` protocol smuggling and deny-list bypass spellings.
- **HTML renderer SSRF**: HTML payloads in free-text parameters catch PDF generators and headless browsers.

## How it works

Every payload host is `<unique-id>.<collaborator-domain>`. The poller fetches interactions for all pending ids and upgrades
a finding from DNS (level 1) to HTTP (level 2) when a later interaction arrives, so each sink is reported once at its highest level.

## Installation

### Prebuilt JAR (recommended)

1. Download **`SSRF-Hunter.jar`** from the [latest release](https://github.com/BegdeBekir/SSRF-Hunter/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **SSRF Hunter** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

- Right-click a request → **SSRF Hunter: inject into URL-like parameters** / **ALL parameters** / **headers** / **inject HTML into text parameters (PDF / headless-browser renderers)**.
- Or run an active scan: parameters are tested per insertion point and headers once per host.
- Watch the **Interactions** table — each row links the callback to the sent request.

## Settings

| Setting | Description |
|---|---|
| Custom OAST domain | Use your own interaction server instead of Collaborator (no automatic polling) |
| Active scan: only URL-like parameters | Limit scanner noise to likely sinks |
| HTML into text parameters | Renderer payloads for free-text parameters in the active scan (default on) |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Server-side request forgery (out-of-band, *where*) | High |
| External service interaction (DNS, *where*) | Medium |
| Open redirect (*param*) | Low |
| Server-side request forgery (in-band: …) | High |
| Server-side request forgery via HTML renderer (*param*) | High (HTTP) / Medium (DNS) |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| SSRF Hunter tab and context-menu actions | ✅ | ✅ |
| Active scan check (Collaborator, in-band and renderer payloads per insertion point) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |
| Burp Collaborator payloads | ✅ | custom OAST domain |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/SSRF-Hunter.jar`.

```bash
git clone https://github.com/BegdeBekir/SSRF-Hunter.git
cd SSRF-Hunter
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/SSRF-Hunter.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.ssrfhunter` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/SSRF-Hunter/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/ssrfhunter/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| **SSRF-Hunter** (this one) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
