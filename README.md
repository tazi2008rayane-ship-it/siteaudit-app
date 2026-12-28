# SiteAudit

SiteAudit checks the security of a website and grades it from A to F. Enter an address, watch the scan run, read what was found and how to fix it, and download the report as a text file.

It runs on Netlify without paid services: a page in plain HTML, CSS and JavaScript, and functions in TypeScript. Every finding comes from a real response of the scanned site.

**Only scan sites that you own or have permission to test.** Read [Responsible use](#responsible-use) first.

## Features

- **Passive scan** of any public site, with a few normal page requests. It checks HTTPS and the certificate, TLS versions, security headers, cookies, mixed content, forms that send data over HTTP, revealed version numbers, external scripts without Subresource Integrity, and `security.txt`.
- **Active scan** of a hostname that you have proved is yours. It looks for exposed files (such as `.env`, `.git/HEAD`, backups, database dumps and logs, confirmed by their content), directory listings, error pages that reveal too much, CORS that lets any site use a visitor's session, possible XSS and possible SQL injection.
- **DDoS readiness**, estimated from the responses that the scan has anyway. It is not a load test.
- **61 rules, one YAML file each**, in [`templates`](templates). You can add your own without changing the engine.
- **A text report** with the evidence, the reason why it matters and the fix for every finding.
- **No false reassurance.** A check that could not be completed is listed as not completed, never as passed.

The scanner sends only GET requests. It never submits forms, guesses passwords, extracts data or changes anything on the scanned site.

## Run it on your computer

You need [Node.js](https://nodejs.org) 22.18 or newer.

```bash
npm ci
cp .env.example .env
```

Open `.env` and set `VERIFY_SECRET`. This command prints a good value:

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Then start the app. The first start offers to download the Netlify CLI. You do not need a Netlify account for this.

```bash
npm run dev
```

The app opens at `http://localhost:8888`.

### Try it on the demo shop

The repository contains a deliberately vulnerable shop with fake data. Only your own computer can reach it. Start it in a second terminal:

```bash
npm run demo
```

1. Scan `http://localhost:4000`. This works because `.env` contains `ALLOW_LOCAL_TARGETS=true`.
2. Under "Active scan", choose **Get token**, and save the token in the file `demo/siteaudit.txt`. The shop then shows it at `/.well-known/siteaudit.txt`.
3. Start the active scan. After about 35 seconds it lists 27 kinds of problems, 4 of them critical.

### Tests

```bash
npm test        # all tests, about 20 seconds
npm run check   # TypeScript types
npm run build   # checks every rule file
```

## Put it online

### 1. GitHub

Create an empty **public** repository. It has to be public because the scanner's User-Agent links to it, so that the owners of scanned sites can see what visited them. Then run this in the project folder, with your own address:

```bash
git init -b main
git add .
git status
git commit -m "Add SiteAudit"
git remote add origin https://github.com/YOUR-NAME/siteaudit.git
git push -u origin main
```

`.gitignore` keeps `.env` and the demo token out of the repository. Make sure that `git status` does not list them before you commit.

### 2. Netlify

**Before you open the app to everyone,** read Netlify's [acceptable use policy](https://www.netlify.com/legal/acceptable-use-policy/). It bans "scanning or probing of systems" that belong to others. SiteAudit tests a site only after its owner has proved control, and its passive scan makes the same requests as a visitor, but Netlify decides how it applies its policy. Ask their support, or keep the project private.

1. In Netlify, choose **Add new project**, then **Import a Git repository**, and pick your repository. The settings come from `netlify.toml`, so leave the fields as they are and confirm with **Publish**.
2. Under **Project configuration > Environment variables**, add `VERIFY_SECRET` with a new random value, different from the one on your computer. Mark it as **Contains secret values**.
3. Deploy again, because Netlify uses new variables only in new deploys. Until then the app answers "This app is not set up yet".
4. Scan your own site to see that it works. New projects can start private, so that only your team can open them. You can change that in Netlify.

| Variable | Needed | Meaning |
| --- | --- | --- |
| `VERIFY_SECRET` | Yes | Signs the ownership tokens. At least 32 characters. If you change it, all tokens and running scans become invalid. |
| `REPO_URL` | Only if the app asks for it | The public address of your repository, for the User-Agent. Netlify normally tells the build which repository it is linked to. |
| `ALLOW_LOCAL_TARGETS` | No | For local tests. It has no effect on Netlify. |

At the time of writing, Netlify's free plan has 300 credits per month. A deploy uses 15 of them, and a scan less than one.

## Unlock the active scan

The app gives you a token that belongs to one hostname and to your browser. Put it in one of these places:

- a text file at `https://your-site.example/.well-known/siteaudit.txt`
- a DNS TXT record named `_siteaudit.your-site.example`

The token is valid for 24 hours, for exactly this hostname and not for its subdomains. The server looks it up again before every batch of tests. If it is gone, the scan ends.

## How the grade works

Every site starts with 100 points. Each kind of problem costs points once, however many pages show it. The worst problem also limits the result, so that good settings elsewhere cannot hide one serious flaw.

| Severity | Confirmed: points lost | Best possible grade | Possible: points lost | Best possible grade |
| --- | --- | --- | --- | --- |
| Critical | 40 | F (39 points) | 20 | C (74 points) |
| High | 20 | C (74 points) | 10 | B (89 points) |
| Medium | 10 | B (89 points) | 5 | A |
| Low | 4 | A | 2 | A |
| Info | 0 | A | 0 | A |

The grades are A from 90 points, B from 75, C from 60, D from 40, and F below that.

For example, 4 confirmed medium problems and 3 low ones leave 100 − 40 − 12 = 48 points, which is a D.

Checks that were not completed do not count, and the report says so. If the page could not be read at all, there is no grade. An active scan looks deeper, so it can give the same site a lower grade than a passive one.

### DDoS readiness

The rating is separate from the grade and uses only what the responses reveal.

- **Good signs:** a CDN or protection service, and at least two of these: cache hits, caching headers, compression, rate limit headers, quick answers.
- **Partial:** a protection service with fewer other signs, or no such service but cache hits or rate limit headers.
- **No visible protection:** anything else. If the site never answered, it is not assessed.

This is an estimate from outside. It cannot prove that a site is safe from DDoS attacks.

## Write your own rule

A rule is one YAML file. This one looks for a file that lists every PHP library of a site:

```yaml
id: exposed-composer-lock       # the same as the file name
scan: active                    # passive, active or ddos
on: path                        # what the rule looks at, see below
name: Composer lock file is public
check: The Composer lock file is not public   # what is true when nothing is found
severity: low                   # critical, high, medium, low or info
confidence: confirmed           # confirmed or possible
why: The file lists every PHP library with its exact version, so known flaws are easy to look up.
fix: Block the file in the server settings, or keep it outside the web root.
reference: https://getcomposer.org/doc/01-basic-usage.md   # optional
paths: [/composer.lock]
max-bytes: 65536
matchers:
  - part: status
    is: 200
  - part: body
    regex: ['"content-hash": "[0-9a-f]{32}"']
evidence: 'The file contains {{match}}'
```

1. Save it as `templates/active/exposed-composer-lock.yaml`.
2. Run `npm run build`. It names the mistake if the file has one.
3. In `test/rules.test.ts`, add a sample that the rule must report and one that it must not. Then run `npm test`, which also tries every pattern on hostile input, because a slow pattern can hold up a scan.

Judge the content of an answer and not only its status, because many sites answer every address with status 200. A rule must never contain a request that could change something on the scanned site.

### What a rule can look at

| `on` | `scan` | It judges | Parts |
| --- | --- | --- | --- |
| `page` | passive | the page after redirects | response, `csp` (header and meta tag), `hsts-max-age`, `generator`, `comments` |
| `http` | passive | the answer to plain HTTP | `answered`, `upgrades`, `status`, `location` |
| `tls` | passive | the encrypted connection | `available`, `problem`, `trusted`, `expired`, `protocol`, `issuer`, `valid-to`, `days-left`, `lifetime-days` |
| `tls-legacy` | passive | a connection that offers only TLS 1.0 and 1.1 | `accepted`, `protocol` |
| `cookie` | passive | each cookie | `name`, `secure`, `http-only`, `same-site`, `session`, `csrf` |
| `form` | passive | each form | `action`, `scheme`, `password` |
| `resource` | passive | each script, style, frame, image or media file | `src`, `tag`, `mixed`, `external`, `active`, `integrity` |
| `security-txt` | passive | `/.well-known/security.txt` | response |
| `path` | active | each address in `paths` | response |
| `directory` | active | the folders of known addresses | response |
| `crawled` | active | each page that was found; with `headers`, up to 5 pages are requested again with them | response |
| `parameter` | active | each GET parameter that was found, with `value` as its new value | response, `parameter`, `original`, `marker` |
| `response` | ddos | every response | response |
| `timing` | ddos | the response times | `median-ms`, `samples` |

"Response" stands for `url`, `status`, `html` (true or false), `body`, `bytes` (the first 64 bytes in hexadecimal), `headers` (one `name: value` per line, names in lower case) and `header.<name>` for a single header.

### Matchers

Each matcher names a `part` and exactly one of these tests:

| Test | True when the part |
| --- | --- |
| `exists: true` | is there and not empty; `false` for the opposite |
| `is: 200` | is exactly this value |
| `in: [200, 206]` | is one of these values |
| `below: 14` or `above: 399` | is a smaller or a larger number |
| `words: [...]` | contains one of these texts, in upper or lower case |
| `regex: [...]` | fits one of these JavaScript patterns; `^` and `$` work on every line |

- `not: true` turns a matcher around. `ignore-case: true` makes a pattern ignore case.
- All matchers must be true. With `match: any`, one is enough.
- `new: true` ignores text that the normal page already contains. It only works with `on: parameter`.

### Evidence and other keys

- `{{part}}` in `evidence` inserts a part, and `{{match}}` the text that was found. If a pattern has a group named `show`, only that group appears. Use it to show the name of a secret and never its value: `^(?<show>[A-Z_]+)=`.
- `paths` can contain `{{host}}` and `{{random}}`, `headers` can contain `{{random}}`, and `value` can contain `{{original}}` and `{{marker}}`.
- `needs: header.x` skips the rule when that part is missing. The report then says "nothing to test".
- `watch: true` also judges every other response of the active scan.
- Rules with `scan: ddos` have a `group` instead of severity, confidence, check, why and fix: `protection`, `caching`, `cache-hit`, `compression`, `rate-limit` or `response-time`.

## How it works

The page asks for one batch of work after another. Each batch ends within 8 seconds, and Netlify Blobs keeps the state in between. If you close the page, the scan stops, and after a minute another one can start.

- **Addresses.** Only http and https on ports 80 and 443. The hostname is resolved, and the scan is refused if any of its addresses is private, loopback, link-local, reserved or a cloud metadata address, in IPv4 or IPv6. The connection goes to exactly the address that was checked, which stops DNS rebinding. Every redirect goes through the same checks. An active scan never leaves the verified hostname.
- **Limits.** 5 seconds and 1 MB per response, 3 redirects, 2 requests per second, 150 requests and 20 minutes per scan, one scan at a time per hostname, and 30 scans per hour for each IP address.
- **Scanned content is not trusted.** The page shows it as text only and has a strict Content-Security-Policy. The report writes unusual characters as codes, so nobody can forge a line in it. Passwords, keys, tokens and email addresses are masked before anything is saved.
- **Tokens** are an HMAC-SHA256 over hostname, session and expiry. The random session ID is in a cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`.

```
netlify/functions/   the API, and a daily job that deletes old data
public/              the page
src/net/             the HTTP client with the address checks and limits
src/rules/           reads the rules and applies them
src/scan/            the steps of a scan, the grade and the masking of secrets
src/                 the API, ownership check, storage, report and settings
templates/           the rules
demo/                the vulnerable demo shop
test/                the tests
```

### What is stored

The state of each scan is stored in Netlify Blobs: the address, the findings with masked evidence, and the addresses of the pages that were found. The content of pages is not stored. If an address contains a parameter whose name suggests a secret, its value is kept only until the scan has opened that address. Session IDs and IP addresses are stored only as keyed hashes. Results can be opened for 24 hours, only in the browser that started the scan, and a daily job deletes them after that.

## Limitations

Automated scans miss business logic and access control flaws, so SiteAudit does not replace a manual penetration test. A good grade means that these checks found little. It does not mean that a site is secure.

- It does not run JavaScript. Sites that are built in the browser show it few links, and XSS in scripts is not found.
- A passive scan reads one page. An active scan reads up to 30 pages, at most 2 links away from the start, and tests up to 15 GET parameters, 10 folders and 5 pages for cross-origin access. The report says when such a limit was reached.
- It does not sign in, and it does not test forms, POST requests, cookies or JSON input.
- It leaves GET parameters whose names suggest a secret, such as `token` or `email`, out of the links that it follows. They are not tested, and pages that need them are not seen.
- "Possible" findings need a check by hand. XSS is reported only when `<` and `>` come back unchanged, so other forms of it are missed.
- For TLS it checks the certificate and the versions, not the ciphers or whether a certificate was revoked.
- Firewalls and CDNs may block the scanner. The affected checks are then listed as not completed.
- It does not read `robots.txt`.
- `example.com` and `www.example.com` are two hostnames. Each needs its own token, and both can be scanned at the same time.
- Limits per IP address slow abuse down. They cannot stop someone who has many addresses.

## Responsible use

- Scan only sites that you own or have clear permission to test. In many countries, testing other systems without permission is a crime, even without damage.
- Do not remove or weaken the ownership check, the limits, the address checks or the User-Agent.
- Do not use the DDoS readiness estimate as a reason to try an attack. Load tests need the agreement of the owner and of the hosting provider.
- If you notice a flaw in a site that is not yours, do not test further. Report it privately to the owner. The site's `/.well-known/security.txt` often says how.
- If you run SiteAudit for others, you are responsible for what is scanned with it. Give people a way to contact you, and act on complaints.

Owners of scanned sites can recognise the scanner by its User-Agent, `SiteAudit/1.0 (+address of the repository)`, and block it.

## License

[MIT](LICENSE)
