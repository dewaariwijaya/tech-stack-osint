#!/usr/bin/env python3
"""Tech Stack OSINT — identify a website's public technology signals.

Reads only what a normal browser visit already reveals: response headers,
cookie *names* (never values), the page's meta tags, and the script/style
URLs referenced in the HTML, plus the TLS handshake details for HTTPS.
It turns those public signals into a tidy report: server / CDN, language
and framework, CMS, JavaScript libraries, analytics, and TLS — each with
the evidence it was inferred from and a confidence level.

It also flags version-disclosure headers (``Server: Apache/2.4.49``,
``X-Powered-By: PHP/7.4`` ...), because advertising exact versions makes
life easier for anyone matching your site against known-vulnerability
lists. Hiding them is not a security control by itself, but there is no
reason to hand the information out for free.

Standard library only. Nothing to install.

Authorised use only: run this against sites you own or are authorised
to test. It sends a single ordinary GET request, the same as a browser
visiting the page, and only reads public signals.
"""

import argparse
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser

USER_AGENT = "tech-stack-osint/1.0 (+https://github.com/dewaariwijaya/tech-stack-osint)"
MAX_BODY_BYTES = 512 * 1024
MAX_REDIRECTS = 5


# --------------------------------------------------------------------------
# Signal detection
# --------------------------------------------------------------------------

class Signal:
    """One detected technology, with the evidence behind it."""

    def __init__(self, category, name, evidence, confidence="high"):
        self.category = category
        self.name = name
        self.evidence = evidence
        self.confidence = confidence

    def as_dict(self):
        return {
            "category": self.category,
            "name": self.name,
            "evidence": self.evidence,
            "confidence": self.confidence,
        }


# Cookie names that betray the backend. Values are never read or printed.
# (cookie-name needle, category, display name, evidence)
COOKIE_HINTS = [
    ("PHPSESSID", "Language / framework", "PHP", "cookie name PHPSESSID"),
    ("JSESSIONID", "Language / framework", "Java (servlet container)", "cookie name JSESSIONID"),
    ("ASP.NET_SessionId", "Language / framework", "ASP.NET", "cookie name ASP.NET_SessionId"),
    (".AspNetCore.", "Language / framework", "ASP.NET Core", "cookie name starts with .AspNetCore."),
    ("connect.sid", "Language / framework", "Node.js / Express", "cookie name connect.sid"),
    ("laravel_session", "Framework", "Laravel (PHP)", "cookie name laravel_session"),
    ("ci_session", "Framework", "CodeIgniter (PHP)", "cookie name ci_session"),
    ("_shopify", "CMS / platform", "Shopify", "cookie name starts with _shopify"),
    ("wordpress_logged_in", "CMS", "WordPress", "cookie name wordpress_logged_in_*"),
    ("wp-settings", "CMS", "WordPress", "cookie name wp-settings-*"),
    ("django", "Framework", "Django (Python)", "cookie name mentions django"),
    ("csrftoken", "Framework", "Django (Python)", "cookie name csrftoken"),
    ("rack.session", "Language / framework", "Ruby / Rack", "cookie name rack.session"),
    ("_rails", "Framework", "Ruby on Rails", "cookie name mentions _rails"),
    ("CFID", "Language / framework", "ColdFusion", "cookie name CFID"),
    ("__cf_bm", "CDN / proxy", "Cloudflare bot management", "cookie name __cf_bm"),
    ("_cfuvid", "CDN / proxy", "Cloudflare", "cookie name _cfuvid"),
]

# (regex over header value, display name) for Server / Via style headers.
SERVER_HINTS = [
    (r"cloudflare", "Cloudflare (CDN / reverse proxy)"),
    (r"nginx", "nginx"),
    (r"apache", "Apache HTTP Server"),
    (r"microsoft-iis", "Microsoft IIS"),
    (r"litespeed", "LiteSpeed"),
    (r"openresty", "OpenResty (nginx + Lua)"),
    (r"caddy", "Caddy"),
    (r"gunicorn", "Gunicorn (Python WSGI)"),
    (r"uvicorn", "Uvicorn (Python ASGI)"),
    (r"werkzeug", "Werkzeug / Flask dev server (Python)"),
    (r"tomcat", "Apache Tomcat (Java)"),
    (r"jetty", "Eclipse Jetty (Java)"),
    (r"express", "Express (Node.js)"),
    (r"varnish", "Varnish cache"),
    (r"amazon|cloudfront", "Amazon CloudFront (CDN)"),
    (r"akamai", "Akamai (CDN)"),
    (r"fastly", "Fastly (CDN)"),
    (r"google frontend|gws|gse", "Google frontend"),
    (r"github\.com", "GitHub frontend"),
    (r"netlify", "Netlify"),
    (r"vercel", "Vercel"),
]

# Header name -> (category, what its presence means). Value is shown as
# evidence, truncated; these headers are public by design.
HEADER_SIGNALS = [
    ("x-powered-by", "Language / framework", None),
    ("x-generator", "CMS / generator", None),
    ("x-drupal-cache", "CMS", "Drupal"),
    ("x-drupal-dynamic-cache", "CMS", "Drupal"),
    ("x-shopify-stage", "CMS / platform", "Shopify"),
    ("x-shopid", "CMS / platform", "Shopify"),
    ("x-wix-request-id", "CMS / platform", "Wix"),
    ("x-squarespace-request-id", "CMS / platform", "Squarespace"),
    ("cf-ray", "CDN / proxy", "Cloudflare"),
    ("x-amz-cf-id", "CDN / proxy", "Amazon CloudFront"),
    ("x-cache", "CDN / proxy", None),          # value names the cache
    ("x-served-by", "CDN / proxy", None),
    ("x-vercel-id", "Hosting", "Vercel"),
    ("x-nf-request-id", "Hosting", "Netlify"),
    ("x-github-request-id", "Hosting", "GitHub frontend"),
    ("x-aspnet-version", "Language / framework", "ASP.NET"),
    ("x-aspnetmvc-version", "Language / framework", "ASP.NET MVC"),
    ("x-runtime", "Language / framework", "Ruby on Rails (X-Runtime)"),
    ("x-turbo-charged-by", "Hosting", "LiteSpeed cache"),
]

# Patterns searched in the HTML (script/link/img URLs and inline markers).
HTML_HINTS = [
    (r"wp-content/|wp-includes/", "CMS", "WordPress", "wp-content / wp-includes asset paths"),
    (r"/sites/default/files/|drupal\.settings|Drupal\.settings", "CMS", "Drupal", "Drupal asset paths / settings"),
    (r"joomla|/media/jui/", "CMS", "Joomla", "Joomla asset paths"),
    (r"cdn\.shopify\.com|Shopify\.theme", "CMS / platform", "Shopify", "Shopify CDN assets"),
    (r"static\.wixstatic\.com|wix\.com", "CMS / platform", "Wix", "Wix static assets"),
    (r"squarespace\.com|static1\.squarespace", "CMS / platform", "Squarespace", "Squarespace assets"),
    (r"ghost\.io|/ghost/api/", "CMS", "Ghost", "Ghost asset / API paths"),
    (r"_next/static/|__NEXT_DATA__", "Framework", "Next.js (React)", "_next/static assets / __NEXT_DATA__"),
    (r"_nuxt/|__NUXT__", "Framework", "Nuxt (Vue)", "_nuxt assets / __NUXT__"),
    (r"__remixContext|/build/_shared/", "Framework", "Remix (React)", "Remix context / build assets"),
    (r"ng-version=", "Framework", "Angular", "ng-version attribute"),
    (r"data-reactroot|react-dom|react\.production", "Framework", "React", "React markers in markup/assets"),
    (r"vue(\.min)?\.js|vue@|__VUE__", "Framework", "Vue.js", "Vue asset / marker"),
    (r"svelte", "Framework", "Svelte", "Svelte markers in markup/assets"),
    (r"jquery[-/]", "JavaScript library", "jQuery", "jQuery asset URL"),
    (r"bootstrap(\.min)?\.(css|js)", "CSS / JS library", "Bootstrap", "Bootstrap asset URL"),
    (r"tailwindcss|tailwind\.config", "CSS library", "Tailwind CSS", "Tailwind asset / config"),
    (r"googletagmanager\.com/gtm\.js", "Analytics", "Google Tag Manager", "GTM script"),
    (r"google-analytics\.com|gtag\(|googletagmanager\.com/gtag", "Analytics", "Google Analytics", "GA / gtag script"),
    (r"plausible\.io/js", "Analytics", "Plausible Analytics", "Plausible script"),
    (r"static\.cloudflareinsights\.com", "Analytics", "Cloudflare Web Analytics", "Cloudflare Insights beacon"),
    (r"connect\.facebook\.net|fbq\(", "Analytics", "Meta Pixel", "Meta Pixel script"),
    (r"fonts\.googleapis\.com", "Fonts", "Google Fonts", "Google Fonts stylesheet"),
    (r"use\.fontawesome\.com|font-awesome", "Icons", "Font Awesome", "Font Awesome asset"),
    (r"cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com", "Assets", "Public CDN-hosted libraries", "jsDelivr / unpkg / cdnjs asset URLs"),
]

VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")


def header_map(pairs):
    """Lower-cased header dict; repeated headers joined with ', ' except
    Set-Cookie, whose names are collected separately."""
    headers = {}
    cookie_names = []
    for name, value in pairs:
        key = name.strip().lower()
        if key == "set-cookie":
            cookie = value.split(";", 1)[0].strip()
            if "=" in cookie:
                cookie_names.append(cookie.split("=", 1)[0].strip())
            continue
        if key in headers:
            headers[key] = headers[key] + ", " + value.strip()
        else:
            headers[key] = value.strip()
    return headers, cookie_names


class PageParser(HTMLParser):
    """Collect meta tags and asset URLs from a page, nothing else."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.metas = {}
        self.assets = []
        self.title = None
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "meta":
            key = (attr.get("name") or attr.get("property") or "").strip().lower()
            if key and attr.get("content"):
                self.metas.setdefault(key, attr["content"].strip())
        elif tag in ("script", "link", "img"):
            url = attr.get("src") or attr.get("href")
            if url:
                self.assets.append(url.strip())
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title and data.strip() and self.title is None:
            self.title = data.strip()


def analyse(headers, cookie_names, html):
    """Return (signals, findings). Findings are disclosure notes."""
    signals = []
    findings = []

    def base_name(name):
        """'WordPress 6.4.2' / 'PHP/7.4.3' / 'Cloudflare (CDN)' -> base."""
        base = re.sub(r"\s*\([^)]*\)", "", name)
        base = re.split(r"[/ ]\d", base)[0]
        return base.strip().lower()

    def add(category, name, evidence, confidence="high"):
        # The same technology often shows up in several places (a cookie
        # name, asset paths and a meta tag all say "WordPress"). Merge
        # those into one entry, keeping every piece of evidence, instead
        # of listing the same name three times.
        for existing in signals:
            if base_name(existing.name) == base_name(name):
                if evidence not in existing.evidence:
                    existing.evidence += "; also " + evidence
                if confidence == "high":
                    existing.confidence = "high"
                # Prefer the more specific (versioned) display name.
                if len(name) > len(existing.name):
                    existing.name = name
                return
        signals.append(Signal(category, name, evidence, confidence))

    # --- Server / Via headers -------------------------------------------
    for header in ("server", "via"):
        value = headers.get(header)
        if not value:
            continue
        matched = False
        for pattern, name in SERVER_HINTS:
            if re.search(pattern, value, re.IGNORECASE):
                add("Server / CDN", name, "%s: %s" % (header.title(), value))
                matched = True
        if not matched and header == "server":
            add("Server / CDN", value.split("/")[0].strip() or value,
                "Server: %s" % value, confidence="medium")
        if VERSION_RE.search(value):
            findings.append(
                "%s header discloses a version number (%s). Consider "
                "removing the version; it helps attackers match known "
                "vulnerabilities to your stack." % (header.title(), value))

    # --- Known technology headers ---------------------------------------
    for header, category, fixed_name in HEADER_SIGNALS:
        value = headers.get(header)
        if not value:
            continue
        name = fixed_name or value
        add(category, name, "%s: %s" % (header, value[:80]))
        if header in ("x-powered-by", "x-aspnet-version",
                      "x-aspnetmvc-version") and VERSION_RE.search(value):
            findings.append(
                "%s header discloses a version (%s). Consider removing "
                "it; it is free reconnaissance for an attacker."
                % (header, value))

    # --- Cookie names ----------------------------------------------------
    for cookie in cookie_names:
        for needle, category, name, evidence in COOKIE_HINTS:
            if needle.lower() in cookie.lower():
                add(category, name, evidence, confidence="medium")

    # --- HTML: meta generator + asset patterns --------------------------
    parser = PageParser()
    try:
        parser.feed(html or "")
    except Exception:
        pass  # malformed HTML: keep whatever was collected before the error

    generator = parser.metas.get("generator")
    if generator:
        add("CMS / generator", generator, '<meta name="generator" content="%s">'
            % generator)
        if VERSION_RE.search(generator):
            findings.append(
                "Meta generator tag discloses a version (%s). Most CMSs "
                "can remove it; it advertises exactly what to attack."
                % generator)

    haystack = html or ""
    for pattern, category, name, evidence in HTML_HINTS:
        match = re.search(pattern, haystack, re.IGNORECASE)
        if match:
            # jQuery / Bootstrap often carry their version in the URL.
            version_note = ""
            if name in ("jQuery", "Bootstrap"):
                window = haystack[max(0, match.start() - 40):match.start() + 80]
                version = VERSION_RE.search(window)
                if version:
                    version_note = " %s" % version.group(0)
            add(category, name + version_note, evidence,
                confidence="medium" if name in ("React", "Vue.js", "Svelte")
                else "high")

    return signals, findings, parser


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # hand redirects back to us so we can record each hop


def fetch(url, timeout=15):
    """GET url, following redirects manually. Returns a dict with the final
    URL, status, header pairs, cookie names, body text and redirect chain."""
    opener = urllib.request.build_opener(NoRedirect)
    chain = []
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        request = urllib.request.Request(
            current, headers={"User-Agent": USER_AGENT,
                              "Accept": "text/html,*/*;q=0.8"})
        try:
            response = opener.open(request, timeout=timeout)
            status = response.getcode()
            pairs = list(response.headers.items())
            body = response.read(MAX_BODY_BYTES)
        except urllib.error.HTTPError as exc:
            status = exc.code
            pairs = list(exc.headers.items()) if exc.headers else []
            body = exc.read(MAX_BODY_BYTES) if exc.fp else b""
        headers, cookie_names = header_map(pairs)
        location = headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            nxt = urllib.parse.urljoin(current, location)
            chain.append({"url": current, "status": status, "to": nxt})
            current = nxt
            continue
        charset = "utf-8"
        match = re.search(r"charset=([\w-]+)", headers.get("content-type", ""))
        if match:
            charset = match.group(1)
        try:
            text = body.decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError):
            text = body.decode("utf-8", errors="replace")
        return {
            "url": current, "status": status, "headers": headers,
            "cookie_names": cookie_names, "html": text, "chain": chain,
        }
    raise ValueError("too many redirects (more than %d)" % MAX_REDIRECTS)


def _connect(hostname, port, timeout):
    """TCP connection to hostname:port, honouring an HTTPS proxy from the
    environment (https_proxy) via HTTP CONNECT when one is configured."""
    proxy = urllib.request.getproxies().get("https")
    if not proxy:
        return socket.create_connection((hostname, port), timeout=timeout)
    parsed = urllib.parse.urlparse(proxy if "://" in proxy
                                  else "http://" + proxy)
    sock = socket.create_connection(
        (parsed.hostname, parsed.port or 8080), timeout=timeout)
    sock.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                  % (hostname, port, hostname, port)).encode("ascii"))
    response = b""
    while b"\r\n\r\n" not in response and len(response) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
    status_line = response.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if " 200" not in status_line:
        sock.close()
        raise OSError("proxy CONNECT failed: %s" % status_line)
    return sock


def tls_info(hostname, port=443, timeout=10):
    """TLS version, cipher and certificate issuer/expiry for an HTTPS host."""
    context = ssl.create_default_context()
    with _connect(hostname, port, timeout) as sock:
        with context.wrap_socket(sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert() or {}
            info = {"version": tls.version(), "cipher": None,
                    "issuer": None, "expires": None, "days_left": None}
            cipher = tls.cipher()
            if cipher:
                info["cipher"] = cipher[0]
            issuer = dict(part for group in cert.get("issuer", ())
                          for part in group)
            info["issuer"] = (issuer.get("organizationName")
                              or issuer.get("commonName"))
            not_after = cert.get("notAfter")
            if not_after:
                expiry = datetime.strptime(
                    not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc)
                info["expires"] = expiry.date().isoformat()
                info["days_left"] = (expiry - datetime.now(timezone.utc)).days
            return info


# --------------------------------------------------------------------------
# Built-in samples (offline, synthetic)
# --------------------------------------------------------------------------

SAMPLE_HEADERS = [
    ("Server", "Apache/2.4.49 (Ubuntu)"),
    ("X-Powered-By", "PHP/7.4.3"),
    ("Set-Cookie", "PHPSESSID=samplevalue; path=/"),
    ("Set-Cookie", "wordpress_logged_in_a1b2=samplevalue; path=/"),
    ("Content-Type", "text/html; charset=UTF-8"),
]
SAMPLE_HTML = """<!DOCTYPE html>
<html><head><title>Sample Bakery</title>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/bakery/style.css">
<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>
<script src="https://www.googletagmanager.com/gtag/js?id=G-SAMPLE"></script>
<link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">
</head><body><h1>Sample Bakery</h1></body></html>"""

SAMPLE_MINIMAL_HEADERS = [
    ("Server", "cloudflare"),
    ("CF-Ray", "sample-ray-id"),
    ("Content-Type", "text/html; charset=utf-8"),
]
SAMPLE_MINIMAL_HTML = """<!DOCTYPE html>
<html><head><title>Quiet Page</title></head>
<body><h1>Quiet Page</h1><p>Nothing to see here.</p></body></html>"""


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

CATEGORY_ORDER = [
    "Server / CDN", "CDN / proxy", "Hosting", "Language / framework",
    "Framework", "CMS", "CMS / platform", "CMS / generator",
    "JavaScript library", "CSS / JS library", "CSS library", "Fonts",
    "Icons", "Analytics", "Assets", "TLS",
]


def build_report(source, fetched, tls=None):
    signals, findings, parser = analyse(
        fetched["headers"], fetched["cookie_names"], fetched["html"])
    if tls:
        evidence = tls["version"] or "TLS"
        if tls.get("cipher"):
            evidence += ", cipher " + tls["cipher"]
        if tls.get("issuer"):
            evidence += ", certificate issued by " + tls["issuer"]
        if tls.get("days_left") is not None:
            evidence += ", expires in %d day%s (%s)" % (
                tls["days_left"], "" if tls["days_left"] == 1 else "s",
                tls["expires"])
            if tls["days_left"] < 14:
                findings.append(
                    "TLS certificate expires in %d day%s (%s). Renew it "
                    "before visitors start seeing browser warnings."
                    % (tls["days_left"],
                       "" if tls["days_left"] == 1 else "s", tls["expires"]))
        signals.append(Signal("TLS", tls["version"] or "TLS", evidence))
    return {
        "source": source,
        "final_url": fetched["url"],
        "status": fetched["status"],
        "title": parser.title,
        "redirects": fetched["chain"],
        "signals": [s.as_dict() for s in signals],
        "findings": findings,
        "tls": tls,
    }


def print_report(report):
    print("Tech stack report: %s" % report["source"])
    if report["final_url"] != report["source"]:
        print("Final URL: %s" % report["final_url"])
    for hop in report["redirects"]:
        print("  redirect %d: %s -> %s" % (hop["status"], hop["url"], hop["to"]))
    if report["status"]:
        print("HTTP status: %d" % report["status"])
    if report["title"]:
        print("Page title: %s" % report["title"])
    print()

    if not report["signals"]:
        print("No technology signals detected. The site reveals very little "
              "in its public headers and markup — that is good hygiene.")
    else:
        by_category = {}
        for signal in report["signals"]:
            by_category.setdefault(signal["category"], []).append(signal)
        ordered = [c for c in CATEGORY_ORDER if c in by_category]
        ordered += [c for c in by_category if c not in ordered]
        for category in ordered:
            print("%s:" % category)
            for signal in by_category[category]:
                print("  - %s (%s confidence)" % (signal["name"],
                                                  signal["confidence"]))
                print("      evidence: %s" % signal["evidence"])
    print()
    if report["findings"]:
        print("Disclosure findings (%d):" % len(report["findings"]))
        for finding in report["findings"]:
            print("  ! %s" % finding)
    else:
        print("Disclosure findings: none. No version numbers advertised in "
              "the signals checked.")


def parse_saved_headers(text):
    pairs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        pairs.append((name.strip(), value.strip()))
    return pairs


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Identify a website's public tech-stack signals "
                    "(headers, meta generator, asset URLs, TLS).")
    parser.add_argument("url", nargs="?",
                        help="URL to inspect, e.g. https://example.com")
    parser.add_argument("--sample", action="store_true",
                        help="run on a built-in synthetic WordPress sample "
                             "(no network)")
    parser.add_argument("--sample-minimal", action="store_true",
                        help="run on a built-in minimal sample that reveals "
                             "almost nothing (no network)")
    parser.add_argument("--file", metavar="HTML",
                        help="analyse a saved HTML file instead of fetching")
    parser.add_argument("--headers", metavar="TXT",
                        help="saved response headers to analyse with --file "
                             "(one 'Name: value' per line)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    args = parser.parse_args(argv)

    modes = sum([bool(args.url), args.sample, args.sample_minimal,
                 bool(args.file)])
    if modes != 1:
        parser.error("give exactly one of: a URL, --sample, "
                     "--sample-minimal, or --file")
    if args.headers and not args.file:
        parser.error("--headers only makes sense together with --file")

    tls = None
    if args.sample or args.sample_minimal:
        if args.sample:
            pairs, html = SAMPLE_HEADERS, SAMPLE_HTML
            source = "built-in WordPress sample"
        else:
            pairs, html = SAMPLE_MINIMAL_HEADERS, SAMPLE_MINIMAL_HTML
            source = "built-in minimal sample"
        headers, cookie_names = header_map(pairs)
        fetched = {"url": source, "status": None, "headers": headers,
                   "cookie_names": cookie_names, "html": html, "chain": []}
    elif args.file:
        try:
            with open(args.file, "r", encoding="utf-8",
                      errors="replace") as handle:
                html = handle.read(MAX_BODY_BYTES)
            pairs = []
            if args.headers:
                with open(args.headers, "r", encoding="utf-8",
                          errors="replace") as handle:
                    pairs = parse_saved_headers(handle.read())
        except OSError as exc:
            print("error: cannot read input: %s" % exc, file=sys.stderr)
            return 2
        headers, cookie_names = header_map(pairs)
        fetched = {"url": args.file, "status": None, "headers": headers,
                   "cookie_names": cookie_names, "html": html, "chain": []}
        source = args.file
    else:
        url = args.url
        if "://" not in url:
            url = "https://" + url
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            print("error: %r is not a valid http(s) URL" % args.url,
                  file=sys.stderr)
            return 2
        try:
            fetched = fetch(url)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print("error: could not fetch %s: %s" % (url, exc),
                  file=sys.stderr)
            return 2
        source = url
        final = urllib.parse.urlparse(fetched["url"])
        if final.scheme == "https" and final.hostname:
            try:
                tls = tls_info(final.hostname, final.port or 443)
            except (OSError, ssl.SSLError) as exc:
                print("note: TLS details unavailable (%s)" % exc,
                      file=sys.stderr)

    report = build_report(source, fetched, tls)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
