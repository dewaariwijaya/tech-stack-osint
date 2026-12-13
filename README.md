# Tech Stack OSINT

What does your website tell the world about how it is built? This tool
reads only the signals a normal browser visit already reveals — response
headers, cookie *names* (never values), meta tags, script/style URLs,
and the TLS handshake — and turns them into a tidy report: server / CDN,
language and framework, CMS, JavaScript libraries, analytics, and TLS.
Every detection shows its evidence and a confidence level, so you can
see exactly *why* it thinks your site runs WordPress or sits behind
Cloudflare.

It also flags version disclosure: `Server: Apache/2.4.49`,
`X-Powered-By: PHP/7.4.3`, a meta generator tag with a version number.
Hiding versions is not a security control by itself, but advertising
them hands attackers a free shortlist of known vulnerabilities to try.

One Python 3 file, standard library only. Nothing to install.

## What it detects

- **Server / CDN** — nginx, Apache, IIS, Cloudflare, CloudFront, Akamai,
  Fastly, Vercel, Netlify, GitHub, and more, from `Server` / `Via` and
  CDN headers such as `CF-Ray`
- **Language / framework** — `X-Powered-By`, ASP.NET headers, and cookie
  names (`PHPSESSID`, `JSESSIONID`, `connect.sid`, `laravel_session` ...)
- **CMS / platform** — WordPress, Drupal, Joomla, Shopify, Wix,
  Squarespace, Ghost, from the meta generator tag and asset paths
- **Frameworks & libraries** — Next.js, Nuxt, Remix, Angular, React,
  Vue, Svelte, jQuery and Bootstrap (with version when the asset URL
  carries one), Tailwind CSS
- **Analytics & assets** — Google Analytics / Tag Manager, Plausible,
  Cloudflare Web Analytics, Meta Pixel, Google Fonts, Font Awesome,
  public CDN-hosted libraries
- **TLS** — protocol version, cipher, certificate issuer and expiry
  countdown (HTTPS only; honours an `https_proxy` if one is configured)

The same technology found in several places (a cookie name, asset paths
and a meta tag all saying "WordPress") is merged into one entry with all
the evidence attached.

## Usage

```bash
# Inspect a live site (redirects are followed and shown)
python3 tech_stack_osint.py https://example.com
python3 tech_stack_osint.py example.com          # https:// assumed

# Built-in samples, no network needed
python3 tech_stack_osint.py --sample             # synthetic WordPress site
python3 tech_stack_osint.py --sample-minimal     # a site that reveals ~nothing

# Analyse saved files instead of fetching
python3 tech_stack_osint.py --file samples/sample_page.html \
    --headers samples/sample_headers.txt

# Machine-readable output
python3 tech_stack_osint.py --sample --json
```

Exit codes: `0` = no disclosure findings, `1` = version-disclosure (or
soon-to-expire certificate) findings, `2` = usage or fetch error — handy
in CI.

## Example run

```
$ python3 tech_stack_osint.py --sample
Tech stack report: built-in WordPress sample
Page title: Sample Bakery

Server / CDN:
  - Apache HTTP Server (high confidence)
      evidence: Server: Apache/2.4.49 (Ubuntu)
Language / framework:
  - PHP/7.4.3 (high confidence)
      evidence: x-powered-by: PHP/7.4.3; also cookie name PHPSESSID
CMS:
  - WordPress 6.4.2 (high confidence)
      evidence: cookie name wordpress_logged_in_*; also <meta name="generator" content="WordPress 6.4.2">; also wp-content / wp-includes asset paths
JavaScript library:
  - jQuery 3.7.1 (high confidence)
      evidence: jQuery asset URL
Fonts:
  - Google Fonts (high confidence)
      evidence: Google Fonts stylesheet
Analytics:
  - Google Analytics (high confidence)
      evidence: GA / gtag script

Disclosure findings (3):
  ! Server header discloses a version number (Apache/2.4.49 (Ubuntu)). ...
  ! x-powered-by header discloses a version (PHP/7.4.3). ...
  ! Meta generator tag discloses a version (WordPress 6.4.2). ...
```

Against a quiet site it says so, too: a live run on `https://example.com`
detected Cloudflare and TLS 1.3 with no disclosure findings, and
`--sample-minimal` shows the same shape offline.

## Reducing what your site reveals

- nginx: `server_tokens off;` — Apache: `ServerTokens Prod`
- PHP: `expose_php = Off` in `php.ini` (removes `X-Powered-By`)
- WordPress: remove the generator tag, e.g.
  `remove_action('wp_head', 'wp_generator');` in your theme
- Remember this is hygiene, not a defence: keep the software patched
  whether or not its version is visible.

## Authorised use only

Run this against sites you own or are authorised to test. It sends a
single ordinary GET request, the same as a browser visiting the page,
and only reads public signals. Do not use it to probe systems you have
no permission to test.

## License

MIT — see [LICENSE](LICENSE).
