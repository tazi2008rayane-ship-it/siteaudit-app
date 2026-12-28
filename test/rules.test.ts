import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import type { Reply } from "../src/net/client.ts";
import { evaluate, type Facts, fill, knownPatterns, loadRules, type Rule, toRule } from "../src/rules/rules.ts";
import { cookieFacts, formFacts, pageFacts, replyFacts, resourceFacts } from "../src/scan/facts.ts";
import { readHtml } from "../src/scan/html.ts";

const rules = loadRules();
const ruleOf = (id: string): Rule => rules.find((rule) => rule.id === id) ?? assert.fail(`no rule ${id}`);

type Sample = { status?: number; type?: string; headers?: Record<string, string>; body?: string | Buffer; url?: string };
const reply = ({ status = 200, type = "text/plain", headers = {}, body = "", url = "https://example.com/" }: Sample = {}): Reply => ({
  url, status, body: Buffer.from(body), truncated: false, ms: 5,
  headers: [["content-type", type], ...Object.entries(headers).map(([name, value]): [string, string] => [name.toLowerCase(), value])],
});
const page = (sample: Sample): Facts => {
  const answer = reply({ type: "text/html", ...sample });
  return pageFacts(answer, readHtml(answer.body.toString(), answer.url));
};
const header = (name: string, value: string, status = 200) => replyFacts(reply({ status, headers: { [name]: value } }));
const cookie = (line: string) => cookieFacts(reply({ headers: { "set-cookie": line } }))[0] ?? assert.fail("no cookie");
const resource = (html: string, url = "https://example.com/") => resourceFacts(url, readHtml(html, url))[0] ?? assert.fail("no resource");
const form = (html: string, url = "https://example.com/") => formFacts(url, readHtml(html, url))[0] ?? assert.fail("no form");
const tls = (facts: object): Facts => ({ url: "https://example.com/", available: true, problem: "", trusted: true, expired: false, protocol: "TLSv1.3", issuer: "CA", "valid-to": "2030-01-01", "days-left": 60, "lifetime-days": 90, ...facts });
const text = (body: string | Buffer, more: Sample = {}) => replyFacts(reply({ body, ...more }));
const html = (body: string, more: Sample = {}) => replyFacts(reply({ body, type: "text/html", ...more }));
const probe = (body: string, more: Sample = {}): Facts => ({ ...html(body, more), marker: "sa0123456789", parameter: "q", original: "x" });
const GOOD_HEADERS = {
  "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=()",
  Server: "nginx",
};

/** For every rule: things it must report, and things it must leave alone. */
const SAMPLES: Record<string, { hit: Facts[]; miss: Facts[] }> = {
  // Passive
  "clickjacking": {
    hit: [page({}), page({ headers: { "X-Frame-Options": "ALLOWALL" } }), page({ headers: { "Content-Security-Policy": "frame-ancestors *" } }), page({ body: `<meta http-equiv="Content-Security-Policy" content="frame-ancestors 'none'">` })],
    miss: [page({ headers: GOOD_HEADERS }), page({ headers: { "X-Frame-Options": "sameorigin" } }), page({ headers: { "X-Frame-Options": "DENY" } }), page({ headers: { "Content-Security-Policy": "frame-ancestors https://partner.example" } })],
  },
  "content-type-options-missing": { hit: [page({}), page({ headers: { "X-Content-Type-Options": "sniff" } })], miss: [page({ headers: GOOD_HEADERS }), page({ headers: { "X-Content-Type-Options": "NoSniff" } })] },
  "cookie-no-samesite": { hit: [cookie("a=1; Secure"), cookie("a=1; SameSite=maybe")], miss: [cookie("a=1; SameSite=Lax"), cookie("a=1; samesite=strict"), cookie("a=1; SameSite=None; Secure")] },
  "cookie-not-secure": { hit: [cookie("a=1; HttpOnly")], miss: [cookie("a=1; secure"), cookie("a=secret=1; Path=/; Secure")] },
  "cookie-readable": { hit: [cookie("theme=dark")], miss: [cookie("theme=dark; HttpOnly"), cookie("sessionid=1"), cookie("XSRF-TOKEN=1")] },
  "cookie-session-readable": { hit: [cookie("PHPSESSID=1"), cookie("connect.sid=1; Secure"), cookie("auth_token=1")], miss: [cookie("PHPSESSID=1; HttpOnly"), cookie("theme=dark"), cookie("csrf_token=1")] },
  "csp-missing": { hit: [page({})], miss: [page({ headers: GOOD_HEADERS }), page({ body: `<meta http-equiv="content-security-policy" content="default-src 'self'">` })] },
  "csp-weak": {
    hit: [
      page({ headers: { "Content-Security-Policy": "script-src 'self' 'unsafe-inline'" } }), page({ headers: { "Content-Security-Policy": "default-src *" } }),
      page({ headers: { "Content-Security-Policy": "default-src 'self'; script-src https: 'self'" } }), page({ headers: { "Content-Security-Policy": "script-src data:" } }),
    ],
    miss: [
      page({ headers: GOOD_HEADERS }), page({ headers: { "Content-Security-Policy": "script-src 'nonce-abc' 'unsafe-inline'" } }),
      page({ headers: { "Content-Security-Policy": "default-src * 'unsafe-inline'; script-src 'self'" } }),
      page({ headers: { "Content-Security-Policy": "script-src https://cdn.example.com; style-src 'unsafe-inline'" } }),
    ],
  },
  "form-over-http": { hit: [form(`<form action="http://example.com/x">`), form("<form>", "http://example.com/")], miss: [form(`<form action="/x">`), form("<form>")] },
  "hsts-missing": { hit: [page({})], miss: [page({ headers: GOOD_HEADERS })] },
  "hsts-short": { hit: [page({ headers: { "Strict-Transport-Security": "max-age=300" } }), page({ headers: { "Strict-Transport-Security": "max-age=0" } })], miss: [page({ headers: GOOD_HEADERS }), page({ headers: { "Strict-Transport-Security": `max-age="15552000"` } })] },
  "http-no-redirect": { hit: [{ url: "http://example.com/", answered: true, upgrades: false, status: 200 }], miss: [{ url: "", answered: true, upgrades: true, status: 301 }, { url: "", answered: false, upgrades: false }] },
  "https-unavailable": { hit: [tls({ available: false, problem: "refused" })], miss: [tls({})] },
  "mixed-content-active": { hit: [resource(`<script src="http://example.com/a.js">`), resource(`<link rel=stylesheet href="http://x.example/a.css">`), resource(`<iframe src="http://x.example/">`)], miss: [resource(`<script src="//example.com/a.js">`), resource(`<img src="http://example.com/a.png">`)] },
  "mixed-content-passive": { hit: [resource(`<img src="http://example.com/a.png">`), resource(`<video src="http://example.com/a.mp4">`)], miss: [resource(`<img src="/a.png">`), resource(`<script src="http://example.com/a.js">`)] },
  "permissions-policy-missing": { hit: [page({})], miss: [page({ headers: GOOD_HEADERS })] },
  "referrer-policy": { hit: [page({}), page({ headers: { "Referrer-Policy": "unsafe-url" } }), page({ headers: { "Referrer-Policy": "no-referrer, unsafe-url" } }), page({ headers: { "Referrer-Policy": "no-referrer-when-downgrade" } })], miss: [page({ headers: GOOD_HEADERS }), page({ headers: { "Referrer-Policy": "unsafe-url, strict-origin-when-cross-origin" } })] },
  "security-txt-missing": { hit: [text("", { status: 404 }), html("<h1>Home</h1>"), text("Contact:")], miss: [text("# hi\nContact: mailto:a@example.com\nExpires: 2030-01-01T00:00:00Z")] },
  "sri-missing": { hit: [resource(`<script src="https://cdn.example.net/a.js">`)], miss: [resource(`<script src="https://cdn.example.net/a.js" integrity="sha384-x">`), resource(`<script src="/a.js">`), resource(`<script src="https://static.example.com/a.js">`), resource(`<script src="https://example.com/a.js">`, "https://www.example.com/")] },
  "tls-certificate-expired": { hit: [tls({ expired: true, "days-left": undefined, trusted: undefined })], miss: [tls({})] },
  "tls-certificate-expiring": { hit: [tls({ "days-left": 5 }), tls({ "days-left": 0 })], miss: [tls({}), tls({ "days-left": 3, "lifetime-days": 6 })] },
  "tls-certificate-untrusted": { hit: [tls({ trusted: false, problem: "it is self-signed" })], miss: [tls({})] },
  "tls-legacy-version": { hit: [{ url: "", accepted: true, protocol: "TLSv1" }], miss: [{ url: "", accepted: false, protocol: "" }] },
  "tls-no-modern-version": { hit: [tls({ protocol: "TLSv1.1" })], miss: [tls({}), tls({ protocol: "TLSv1.2" })] },
  "version-in-headers": { hit: [page({ headers: { Server: "Apache/2.4.1 (Ubuntu)" } }), page({ headers: { "X-Powered-By": "PHP/8.1" } })], miss: [page({ headers: GOOD_HEADERS }), page({ headers: { Via: "1.1 varnish", Server: "cloudflare" } })] },
  "version-in-html": { hit: [page({ body: `<meta name="generator" content="WordPress 6.4.2">` }), page({ body: "<!-- Powered by Drupal 9.1 -->" })], miss: [page({ body: `<meta name="generator" content="Hugo"><!-- 1.5 rem --><p>WordPress 6.4.2</p>` })] },

  // Active: files
  "exposed-env-file": { hit: [text("# settings\nDB_PASSWORD=x"), text("export API_KEY = 1")], miss: [html("<p>DB_PASSWORD=x"), text("DB_PASSWORD=x", { status: 403 }), text("Not found"), text("name=value")] },
  "exposed-git-repository": { hit: [text("ref: refs/heads/main\n"), text(`${"a1b2".repeat(10)}\n`)], miss: [html("<p>ref: refs/heads/main"), text("not found"), text("ref: refs/heads/main", { status: 404 })] },
  "exposed-svn-repository": { hit: [text("SQLite format 3\0", { status: 206 })], miss: [html("<p>SQLite format 3"), text("SQLite")] },
  "exposed-backup-archive": { hit: [text(Buffer.from("504b0304", "hex")), text(Buffer.from("1f8b0800", "hex"), { status: 206 })], miss: [html("<p>PK"), text(Buffer.from("504b0304", "hex"), { status: 404 }), text("PK")] },
  "exposed-database-dump": { hit: [text("-- MySQL dump 10.13"), text("CREATE TABLE `users` ("), text("DROP TABLE IF EXISTS users;")], miss: [html("<p>\n-- MySQL dump"), text("How to CREATE TABLE users")] },
  "exposed-config-backup": { hit: [text("<?php\ndefine('DB_PASSWORD', 'x');"), text(`<configuration><add connectionString="x"/>`)], miss: [text("<?php echo 1;"), text("DB_PASSWORD"), text("<?php DB_PASSWORD", { status: 404 })] },
  "exposed-credentials-file": { hit: [text("[default]\naws_secret_access_key = x"), text("admin:$apr1$x$y"), text("-----BEGIN RSA PRIVATE KEY-----\nx"), text("//registry.npmjs.org/:_authToken=x")], miss: [html("<p>aws_secret_access_key = x"), text("admin:hello"), text("registry=https://registry.npmjs.org/")] },
  "exposed-log-file": { hit: [text("[12-Jan-2026 09:14:02 UTC] PHP Warning:  x"), text("[2026-01-12 09:14:02] production.ERROR: x"), text("[Mon Jan 12 09:14:02.123 2026] [core:error] x")], miss: [html("<p>[12-Jan-2026 09:14:02 UTC] PHP Warning"), text("nothing here")] },
  "exposed-phpinfo": { hit: [html("<title>PHP 8.1.2 - phpinfo()</title><h1>PHP Version 8.1.2</h1>"), html("<title>phpinfo()</title>PHP Version 7.4")], miss: [html("<title>How to use phpinfo()</title>PHP Version 8.1"), html("")] },
  "exposed-server-status": { hit: [html("<h1>Apache Server Status for example.com</h1>")], miss: [html("<h1>All systems up</h1>")] },
  "exposed-ds-store": { hit: [text(Buffer.from("0000000142756431", "hex"))], miss: [text("Bud1"), html("")] },
  // Active: behaviour
  "directory-listing": { hit: [html("<title>Index of /files</title>"), html("<title>Directory listing for /</title>"), html("<a>[To Parent Directory]</a>")], miss: [html("<title>Index of our products</title>"), html("<title>Index of /files</title>", { status: 403 })] },
  "verbose-errors": {
    hit: [
      text("Traceback (most recent call last):\n  File", { status: 500 }), html("<b>Fatal error</b>: Uncaught Error in <b>/var/www/a.php</b> on line <b>3</b>", { status: 500 }),
      text("Error: x\n    at handler (/app/server.js:10:5)", { status: 500 }), text("\tat org.acme.app.Main.run(Main.java:12)", { status: 500 }),
      html("<h1>Server Error in '/' Application.</h1>", { status: 500 }), html("because you have <code>DEBUG = True</code>", { status: 404 }).url ? html("You're seeing this error because you have <code>DEBUG = True</code>", { status: 404 }) : {} as Facts,
    ],
    miss: [html("Traceback (most recent call last)"), html("Not found", { status: 404 }), text("Meet me at noon (12:30)", { status: 500 })],
  },
  "php-errors-in-page": { hit: [html("<b>Warning</b>:  Undefined variable $x in <b>/var/www/a.php</b> on line <b>3</b><br />")], miss: [html("&lt;b&gt;Warning&lt;/b&gt;: x in /a.php on line 3"), html("<b>Warning</b>: hot surface")] },
  "cors-any-origin": {
    hit: [{ ...replyFacts(reply({ headers: { "Access-Control-Allow-Origin": "https://siteaudit-r1.example", "Access-Control-Allow-Credentials": "true" } })), random: "r1" }],
    miss: [
      { ...replyFacts(reply({ headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true" } })), random: "r1" },
      { ...replyFacts(reply({ headers: { "Access-Control-Allow-Origin": "https://siteaudit-r1.example" } })), random: "r1" },
      { ...replyFacts(reply()), random: "r1" },
    ],
  },
  "reflected-input": { hit: [probe(`<p>xsa0123456789"<sa0123456789></p>`), probe("<SA0123456789>")], miss: [probe("<p>xsa0123456789&quot;&lt;sa0123456789&gt;"), probe("nothing"), { ...probe("<sa0123456789>"), html: false }] },
  "sql-error": { hit: [probe("You have an error in your SQL syntax"), probe(`near "'": syntax error`), probe("SQLSTATE[42000]"), probe("ORA-01756: quoted string")], miss: [probe("We sell SQL books"), probe("No results for x'")] },

  // DDoS readiness
  "cloudflare": { hit: [header("CF-Ray", "1"), header("Server", "cloudflare")], miss: [header("Server", "nginx")] },
  "fastly": { hit: [header("X-Served-By", "cache-cdg1234"), header("X-Fastly-Request-ID", "1")], miss: [header("X-Served-By", "web-1")] },
  "akamai": { hit: [header("Server", "AkamaiGHost"), header("X-Akamai-Transformed", "9"), header("Akamai-Cache-Status", "Hit")], miss: [header("Server", "nginx")] },
  "cloudfront": { hit: [header("X-Amz-Cf-Id", "1"), header("Via", "1.1 abc.cloudfront.net (CloudFront)")], miss: [header("Via", "1.1 varnish")] },
  "netlify": { hit: [header("Server", "Netlify"), header("X-NF-Request-ID", "1")], miss: [header("Server", "nginx")] },
  "vercel": { hit: [header("Server", "Vercel"), header("X-Vercel-Id", "1")], miss: [header("Server", "nginx")] },
  "azure-front-door": { hit: [header("X-Azure-Ref", "1")], miss: [header("Server", "nginx")] },
  "google-cloud": { hit: [header("Via", "1.1 google")], miss: [header("Via", "1.1 varnish")] },
  "imperva": { hit: [header("X-CDN", "Imperva"), header("X-Iinfo", "1"), header("Set-Cookie", "visid_incap_1=x")], miss: [header("X-CDN", "other")] },
  "sucuri": { hit: [header("X-Sucuri-ID", "1"), header("Server", "Sucuri/Cloudproxy")], miss: [header("Server", "nginx")] },
  "bunny": { hit: [header("Server", "BunnyCDN-DE1-1"), header("CDN-PullZone", "1")], miss: [header("Server", "nginx")] },
  "ddos-guard": { hit: [header("Server", "ddos-guard")], miss: [header("Server", "nginx")] },
  "keycdn": { hit: [header("Server", "keycdn-engine")], miss: [header("Server", "nginx")] },
  "caching-headers": { hit: [header("Cache-Control", "public, max-age=600"), header("Cache-Control", "max-age=0, s-maxage=60")], miss: [header("Cache-Control", "max-age=0"), header("Cache-Control", "private, max-age=600"), header("Cache-Control", "max-age=600", 404), replyFacts(reply())] },
  "cache-hit": { hit: [header("CF-Cache-Status", "HIT"), header("X-Cache", "Hit from cloudfront"), header("Cache-Status", `"Netlify Edge"; hit`), header("Age", "12")], miss: [header("X-Cache", "Miss from cloudfront"), header("Age", "0"), header("Cache-Status", `"Netlify Edge"; fwd=miss`)] },
  "compression": { hit: [header("Content-Encoding", "br"), header("Content-Encoding", "gzip")], miss: [header("Content-Encoding", "identity"), replyFacts(reply())] },
  "rate-limit-headers": { hit: [header("X-RateLimit-Limit", "100"), header("RateLimit-Policy", "100;w=60"), header("Retry-After", "5")], miss: [header("Server", "nginx")] },
  "response-time": { hit: [{ url: "", "median-ms": 80, samples: 3 }], miss: [{ url: "", "median-ms": 2400, samples: 3 }] },
};

describe("shipped rules", () => {
  it("each have samples", () => assert.deepEqual(Object.keys(SAMPLES).sort(), rules.map((rule) => rule.id).sort()));
  for (const [id, { hit, miss }] of Object.entries(SAMPLES)) {
    it(id, () => {
      const rule = ruleOf(id);
      hit.forEach((facts, i) => assert.ok(evaluate(rule, facts), `sample ${i + 1} must be reported`));
      miss.forEach((facts, i) => assert.equal(evaluate(rule, facts) ?? null, null, `sample ${i + 1} must not be reported`));
    });
  }
  it("show names of secrets, never values", () => {
    for (const [id, body] of [
      ["exposed-env-file", "DB_PASSWORD=hunter2\nAPI_KEY=hunter2"], ["exposed-config-backup", "<?php define('DB_PASSWORD', 'hunter2');"],
      ["exposed-credentials-file", "aws_secret_access_key = hunter2"], ["exposed-credentials-file", "admin:$apr1$hunter2"],
      ["exposed-log-file", "[12-Jan-2026 09:14:02 UTC] PHP Warning:  hunter2"],
    ] as const) assert.doesNotMatch(evaluate(ruleOf(id), text(body))?.evidence ?? assert.fail(id), /hunter2/);
  });
  it("only send GET-safe settings: active rules on files ask for small answers", () => {
    for (const rule of rules.filter((item) => item.on === "path" && item.id !== "verbose-errors")) assert.ok((rule.maxBytes ?? Infinity) <= 65_536, rule.id);
  });

  it("stay fast on hostile input of the maximum size", () => {
    // Text made of a pattern's own pieces is what makes a badly written pattern slow.
    const pieces = [" ", "\n", "a", "1", ".", "1.", "<", "'", "/", "a.", ": ", "\\", "A_", "at a", "<b>Warning</b>: ", "Warning: ", " in /", "at a.", "default-src ", "script-src ", "max-age=", "-- MySQL", "SQLSTATE[", `near "`, "hit ", "x-cache: ", "server: 1", "<title>"];
    const slow: string[] = [];
    for (const rule of rules) {
      for (const matcher of rule.matchers) {
        const size = matcher.part === "body" ? (rule.maxBytes ?? 1_048_576) : matcher.part.startsWith("header") ? 65_536 : 20_000;
        for (const pattern of matcher.regex ?? []) {
          for (const piece of pieces) {
            const input = piece.repeat(Math.ceil(size / piece.length)).slice(0, size);
            const startedAt = performance.now();
            for (const _ of input.matchAll(pattern)) break;
            const ms = performance.now() - startedAt;
            if (ms > 500) slow.push(`${rule.id} ${pattern} on ${JSON.stringify(piece)}: ${Math.round(ms)} ms`);
          }
        }
      }
    }
    assert.deepEqual(slow, []);
  });
});

const MINIMAL = { id: "demo-rule", scan: "passive", on: "page", name: "n", check: "c", severity: "low", confidence: "confirmed", why: "w", fix: "f", matchers: [{ part: "status", is: 200 }], evidence: "e" };
const rule = (changes: object) => toRule({ ...MINIMAL, ...changes }, "demo-rule.yaml");

describe("rule files", () => {
  it("accept a minimal rule", () => assert.equal(rule({}).match, "all"));
  const wrong: [string, object, RegExp][] = [
    ["an unknown key", { sevrity: "low" }, /unknown key "sevrity"/],
    ["an unknown matcher key", { matchers: [{ part: "status", equals: 200 }] }, /unknown key "equals"/],
    ["a wrong severity", { severity: "severe" }, /"severity" must be one of/],
    ["a subject of another scan", { on: "parameter" }, /"on" must be one of/],
    ["a missing text", { why: undefined }, /"why" must be text/],
    ["an id that differs from the file name", { id: "other" }, /must be named other\.yaml/],
    ["two operators in one matcher", { matchers: [{ part: "status", is: 1, above: 1 }] }, /exactly one of/],
    ["no matchers", { matchers: [] }, /at least one matcher/],
    ["a broken pattern", { matchers: [{ part: "body", regex: ["("] }] }, /matcher 1/],
    ["a path without a slash", { scan: "active", on: "path", paths: ["x"] }, /start with \//],
    ["paths on another subject", { paths: ["/x"] }, /only allowed there/],
    ["a stolen identity", { headers: { Cookie: "a=1" } }, /may not set/],
    ["words that are not a list", { matchers: [{ part: "body", words: "x" }] }, /must be a list/],
  ];
  for (const [name, changes, message] of wrong) it(`refuse ${name}`, () => assert.throws(() => rule(changes), message));
  it("are found in subfolders, and a broken one names its file", (t) => {
    const directory = mkdtempSync(join(tmpdir(), "siteaudit-rules-"));
    t.after(() => rmSync(directory, { recursive: true }));
    assert.throws(() => loadRules(directory), /missing/);
    writeFileSync(join(directory, "demo-rule.yaml"), JSON.stringify(MINIMAL));
    assert.equal(loadRules(directory).length, 1);
    writeFileSync(join(directory, "broken.yaml"), "id: broken\nscan: nope");
    assert.throws(() => loadRules(directory), /broken\.yaml: "scan"/);
  });
});

describe("matchers", () => {
  const facts: Facts = { url: "u", status: 200, body: "Hello World\nsecond line", "header.x": "1", marker: "world" };
  const matches = (matcher: object, more: object = {}) => evaluate(rule({ matchers: [matcher], ...more }), facts);
  for (const [matcher, expected] of [
    [{ part: "status", is: 200 }, true], [{ part: "status", is: "200" }, false], [{ part: "status", in: [200, 206] }, true], [{ part: "status", in: [404] }, false],
    [{ part: "status", above: 199 }, true], [{ part: "status", above: 200 }, false], [{ part: "status", below: 201 }, true], [{ part: "body", below: 5 }, false],
    [{ part: "header.x", exists: true }, true], [{ part: "header.y", exists: true }, false], [{ part: "header.y", exists: false }, true],
    [{ part: "body", words: ["nope", "hello"] }, true], [{ part: "body", words: ["nope"] }, false], [{ part: "body", words: ["{{marker}}"] }, true], [{ part: "body", words: ["{{missing}}"] }, false],
    [{ part: "body", regex: ["^second"] }, true], [{ part: "body", regex: ["^SECOND"] }, false], [{ part: "body", regex: ["^SECOND"], "ignore-case": true }, true],
    [{ part: "status", is: 200, not: true }, false], [{ part: "body", words: ["nope"], not: true }, true],
  ] as [object, boolean][]) it(`${JSON.stringify(matcher)} is ${expected}`, () => assert.equal(Boolean(matches(matcher)), expected));

  it("combine with all or any", () => {
    const matchers = [{ part: "status", is: 200 }, { part: "body", words: ["nope"] }];
    assert.equal(evaluate(rule({ matchers }), facts), null);
    assert.ok(evaluate(rule({ matchers, match: "any" }), facts));
  });
  it("treat a missing fact as unknown, not as passed", () => {
    assert.equal(matches({ part: "nothing", is: 1 }), undefined);
    assert.equal(matches({ part: "nothing", is: 1, not: true }), undefined);
  });
  it("fill the evidence, and show only the group named show", () => {
    assert.equal(matches({ part: "body", regex: ["Hello (?<show>\\w+)"] }, { evidence: "{{status}} {{match}} {{header.none}}" })?.evidence, "200 World (not set)");
    assert.equal(fill("{{a}}-{{b}}", { a: 1 }), "1-");
  });
  it("ignore text that a normal response already contains", () => {
    const quote = ruleOf("sql-error");
    const normal = probe("Tutorial: You have an error in your SQL syntax");
    const known = knownPatterns(quote, normal);
    assert.equal(known.length, 1);
    assert.equal(evaluate(quote, normal, known), null);
    assert.ok(evaluate(quote, probe("You have an error in your SQL syntax. SQLSTATE[42000]"), known));
  });
});
