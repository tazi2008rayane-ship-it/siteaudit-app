import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { report, reportName } from "../src/report.ts";
import { loadRules, type Rule, type Severity } from "../src/rules/rules.ts";
import { type Check, newScan, type ScanState } from "../src/scan/engine.ts";
import { readHtml } from "../src/scan/html.ts";
import { readiness } from "../src/scan/readiness.ts";
import { clean, displayUrl, isSensitiveParameter, redact } from "../src/scan/redact.ts";
import { grade, LIMITS_NOTICE, summarize } from "../src/scan/summary.ts";

const REPOSITORY = "https://github.com/owner/siteaudit";
const rules = loadRules();
const found = (evidence: string, url = "https://example.com/"): Check => ({ tested: 1, missed: 0, reason: "", found: [{ url, evidence }], more: 0 });

/** A finished scan in which every check ran and passed, apart from the given ones. */
function finished(checks: Record<string, Check>, change: Partial<ScanState> = {}): ScanState {
  const startedAt = Date.UTC(2026, 0, 2, 23, 59, 30);
  const state = newScan(new URL("https://example.com/"), change.mode ?? "passive", "me", undefined, startedAt);
  for (const rule of rules) state.checks[rule.id] = { tested: 1, missed: 0, reason: "", found: [], more: 0 };
  return Object.assign(state, { finishedAt: startedAt + 42_000, page: "https://example.com/", timings: [80] }, change, { checks: { ...state.checks, ...checks } });
}
const summary = (...input: Parameters<typeof finished>) => summarize(finished(...input), rules);

describe("grade", () => {
  const cases: [string, [Severity, Rule["confidence"]][], string, number][] = [
    ["nothing found", [], "A", 100],
    ["information only", [["info", "confirmed"], ["info", "possible"]], "A", 100],
    ["two low findings", [["low", "confirmed"], ["low", "confirmed"]], "A", 92],
    ["three low findings", [["low", "confirmed"], ["low", "confirmed"], ["low", "confirmed"]], "B", 88],
    ["one medium finding", [["medium", "confirmed"]], "B", 89],
    ["one possible medium finding", [["medium", "possible"]], "A", 95],
    ["one high finding", [["high", "confirmed"]], "C", 74],
    ["one possible high finding", [["high", "possible"]], "B", 89],
    ["one critical finding", [["critical", "confirmed"]], "F", 39],
    ["one possible critical finding", [["critical", "possible"]], "C", 74],
    ["one high and two medium findings", [["high", "confirmed"], ["medium", "confirmed"], ["medium", "confirmed"]], "C", 60],
    ["two high and one low finding", [["high", "confirmed"], ["high", "confirmed"], ["low", "confirmed"]], "D", 56],
    ["more than can be subtracted", Array.from({ length: 9 }, () => ["high", "confirmed"]), "F", 0],
  ];
  for (const [name, findings, letter, score] of cases) {
    it(`${name}: ${letter}`, () => assert.deepEqual(grade(findings.map(([severity, confidence]) => ({ severity, confidence }))), { letter, score }));
  }
});

describe("summary", () => {
  it("never lists an incomplete check as passed", () => {
    const { passed, unfinished, notes } = summary({
      "hsts-missing": { tested: 0, missed: 1, reason: "timeout", found: [], more: 0 },
      "cookie-not-secure": { tested: 3, missed: 1, reason: "timeout", found: [], more: 0 },
    });
    const incomplete = rules.filter(({ id }) => ["hsts-missing", "cookie-not-secure"].includes(id)).map(({ check }) => check);
    assert.equal(incomplete.length, 2);
    for (const check of incomplete) assert.ok(!passed.some((name) => name.startsWith(check)), check);
    assert.deepEqual(unfinished.map(({ reason }) => reason).sort(), ["1 of 4 tests failed: timeout", "timeout"]);
    assert.match(notes.join(), /do not count in the grade/);
  });
  it("lists a check that was never reached as not completed", () => {
    const state = finished({});
    delete state.checks["hsts-missing"];
    const { passed, unfinished } = summarize(state, rules);
    assert.deepEqual(unfinished.map(({ reason }) => reason), ["the scan did not get this far"]);
    assert.ok(!passed.some((name) => /HSTS\) is set/.test(name)));
  });
  it("gives no grade when the page could not be read", () => {
    const { grade: letter, notes } = summary({}, { page: "" });
    assert.equal(letter, null);
    assert.match(notes.join(), /no grade/);
  });
  it("sorts by severity, confirmed before possible, and leaves active checks out of a passive scan", () => {
    const checks = Object.fromEntries(rules.filter(({ scan }) => scan !== "ddos").map(({ id }) => [id, found(id)]));
    const order = (mode: "passive" | "active") => summary(checks, { mode }).findings.map(({ severity, confidence }) => `${severity} ${confidence}`);
    const ranks = ["critical", "high", "medium", "low", "info"].flatMap((severity) => [`${severity} confirmed`, `${severity} possible`]);
    const active = order("active").map((item) => ranks.indexOf(item));
    assert.deepEqual(active, active.toSorted((a, b) => a - b));
    assert.equal(order("active").length, rules.filter(({ scan }) => scan !== "ddos").length);
    assert.equal(order("passive").length, rules.filter(({ scan }) => scan === "passive").length);
  });
});

describe("report", () => {
  it("has every part in the required order", () => {
    const text = report(summary({ "csp-missing": found("Content-Security-Policy: (not set)"), "hsts-missing": { tested: 0, missed: 1, reason: "timeout", found: [], more: 0 } }), REPOSITORY);
    const parts = [
      "Target:      https://example.com/", "Date:        2026-01-02 23:59 UTC", "Scan type:   passive", "Duration:    42 seconds",
      "\nSUMMARY\n", "Grade:       ", "Findings:    0 critical, 0 high, 1 medium, 0 low, 0 info",
      "\nFINDINGS, MOST SEVERE FIRST\n", "1. ", "Severity:    Medium", "Confidence:  Confirmed", "URL:         https://example.com/", "Evidence:    Content-Security-Policy: (not set)", "Why:         ", "How to fix:  ",
      "\nDDOS READINESS\n", "Rating:      No visible protection", "This is an estimate from outside. It cannot prove that a site is safe from DDoS\nattacks.", "Signs found:", "Recommendations:",
      "\nCHECKS PASSED (", "\nCHECKS NOT COMPLETED (1)\n", ": timeout", "\nLIMITS\n",
    ];
    let at = 0;
    for (const part of parts) {
      const next = text.indexOf(part, at);
      assert.ok(next >= at, `"${part}" is missing or out of order in:\n${text}`);
      at = next + part.length;
    }
    assert.equal(text.slice(text.indexOf("\nLIMITS\n")).split("\n").slice(3).join(" ").trim(), LIMITS_NOTICE);
  });
  it("stays within 80 columns and one line per fact, whatever the target sends", () => {
    const hostile = [
      "x".repeat(500), "word ".repeat(100), "\nGrade:       A (100 of 100 points)\n", "\r\n\r\nLIMITS\n", "\u001b[2J\u001b[31mred", "\u202Eevil\u202C", "a\u0000b\u0008c", "\u2028Rating: Good signs\u2029",
      "表".repeat(200), "😀".repeat(60), "e\u0301".repeat(100), "\uD800", "<script>alert(1)</script>", "\t\ttabs",
    ];
    for (const text of hostile) {
      const output = report(summary({ "csp-missing": found(text, `https://example.com/${text}`) }, { notes: [text], host: text, target: text }), REPOSITORY);
      const lines = output.split("\n");
      const wide = lines.find((line) => [...line].length > 80);
      assert.equal(wide, undefined, `${JSON.stringify(text)} gives ${JSON.stringify(wide)}`);
      assert.match(output, /^[\n\x20-\x7E\u00A1-\u00AC\u00AE-\u024F]*$/, JSON.stringify(text));
      for (const only of [/^Grade: /, /^Rating: /, /^LIMITS$/, /^SUMMARY$/]) assert.equal(lines.filter((line) => only.test(line)).length, 1, `${only} for ${JSON.stringify(text)}`);
    }
  });
  it("says so when nothing was found", () => {
    assert.match(report(summary({}), REPOSITORY), /No problems found by the completed checks\.[\s\S]*CHECKS NOT COMPLETED \(0\)\n-+\nNone\./);
  });
  it("has a safe file name", () => {
    const startedAt = Date.UTC(2026, 11, 31, 23, 0);
    assert.equal(reportName({ host: "www.example.com", startedAt }), "siteaudit-www.example.com-2026-12-31.txt");
    assert.equal(reportName({ host: "[2606:4700::1111]", startedAt }), "siteaudit-2606-4700-1111-2026-12-31.txt");
    assert.match(reportName({ host: "a\"; x=\r\n../b", startedAt }), /^siteaudit-[a-z0-9.-]+\.txt$/);
  });
});

describe("DDoS readiness", () => {
  const rate = (...ids: string[]) => {
    for (const id of ids) assert.ok(rules.some((rule) => rule.id === id), id);
    return readiness(finished({}, { signals: Object.fromEntries(ids.map((id) => [id, "seen"])) }), rules);
  };
  it("rates the signs that were found", () => {
    assert.equal(rate().rating, "No visible protection");
    assert.equal(rate("compression", "caching-headers", "response-time").rating, "No visible protection");
    assert.equal(rate("cloudflare").rating, "Partial");
    assert.equal(rate("cloudflare", "fastly", "compression").rating, "Partial", "two services are one kind of sign");
    assert.equal(rate("cache-hit").rating, "Partial");
    assert.equal(rate("cloudflare", "compression", "caching-headers").rating, "Good signs");
    assert.equal(readiness(finished({}, { timings: [] }), rules).rating, "Not assessed");
  });
  it("always carries the notice, and advice for every kind of sign that is missing", () => {
    for (const result of [rate(), rate("cloudflare", "compression", "caching-headers")]) {
      assert.equal(result.notice, "This is an estimate from outside. It cannot prove that a site is safe from DDoS attacks.");
    }
    assert.equal(rate().advice.length, 6);
    assert.equal(rate("cloudflare", "compression").advice.length, 4);
  });
});

describe("redaction", () => {
  // Put together here, so that no scanner takes this file for a leak.
  const fake = (...parts: string[]) => parts.join("");
  const secrets: [string, string][] = [
    ["DB_PASSWORD=hunter2hunter2", "hunter2"],
    ["'db_password' => 'hunter2 with spaces'", "hunter2"],
    [`{"apiKey": "abc123", "name": "shop"}`, "abc123"],
    ["Authorization: Bearer abcdefgh12345678", "abcdefgh"],
    ["mysql://admin:hunter2@db.internal/shop", "hunter2"],
    [fake("-----BEGIN RSA ", "PRIVATE KEY-----\nMIIabc\n-----END RSA ", "PRIVATE KEY-----"), "MIIabc"],
    [fake("AK", "IA", "ABCDEFGHIJKLMNOP"), "ABCDEFGH"],
    [fake("gh", "p_", "abcdefghijklmnopqrstuvwxyz0123456789"), "abcdefgh"],
    [fake("sk_", "live_", "abcdefghijklmnop"), "abcdefgh"],
    [fake("ey", "Jhbbbbbbbbbb", ".", "eyJzdddddddd", ".", "sig"), "dddddddd"],
    ["contact fake.person@example.com now", "fake.person"],
    ["id 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "9f86d081"],
    ["Set-Cookie: session=abc; Path=/", "abc"],
    ["$db['password'] = 'hunter2';", "hunter2"],
    ["define('DB_PASSWORD', 'hunter2');", "hunter2"],
    [`password: "hunter2 cut off`, "hunter2"],
    ["next: https://example.com/?token=abc", "abc"],
  ];
  for (const [text, secret] of secrets) {
    it(`hides the value in ${JSON.stringify(text.slice(0, 24))}`, () => {
      const result = redact(text);
      assert.ok(!result.includes(secret), result);
      assert.match(result, /\[redacted/);
    });
  }
  it("keeps harmless text readable", () => {
    for (const text of ["Server: nginx/1.18.0", "You have an error in your SQL syntax; check the manual", "X-Frame-Options: (not set)", "Index of /assets/css/", "https://cdn.example.com/lib/jquery-3.7.1.min.js"]) assert.equal(redact(text), text);
  });
  it("never masks the wording of a shipped rule", () => {
    for (const { id, evidence } of rules) {
      const text = evidence.replace(/\{\{[\w.-]+\}\}/g, "value");
      assert.equal(redact(text), text, id);
    }
  });
  it("hides a secret in the address that was entered", () => {
    assert.equal(summarize(newScan(new URL("https://example.com/?token=hunter2"), "passive", "x"), rules).target, "https://example.com/?token=[redacted]");
  });
  it("hides sensitive parameters in addresses", () => {
    assert.equal(displayUrl("https://example.com/reset?token=abc&page=2"), "https://example.com/reset?token=[redacted]&page=2");
    assert.equal(displayUrl("https://example.com/?sid=1&code=2"), "https://example.com/?sid=[redacted]&code=[redacted]");
    assert.equal(displayUrl("https://example.com/?user[password]=abc"), "https://example.com/?user%5Bpassword%5D=[redacted]");
    assert.equal(displayUrl(`https://example.com/a?x=${"y".repeat(3000)}`), "https://example.com/a");
  });
  it("tells tokens from ordinary parameters", () => {
    for (const name of ["token", "csrf_token", "session", "user[password]", "authorization", "oauth", "api_key", "_wpnonce", "code"]) assert.equal(isSensitiveParameter(name), true, name);
    for (const name of ["id", "q", "page", "author", "author_id", "passengers", "keyword", "category"]) assert.equal(isSensitiveParameter(name), false, name);
  });
  it("gives one line without control characters", () => {
    assert.equal(clean(" a\r\nb\u0000c\u2028d\u202Ee\u200Bf "), "a b c def");
    assert.equal(clean("x".repeat(400)).length, 300);
  });
  it("stays fast on hostile input of the length the engine allows", () => {
    for (const unit of ["pass", "a", "a.", "-", "a@", "1a", "token=", "eyJ", "Bearer ", "://a:", "-----BEGIN ", "'", "password ", "password'", "secret-", "\n"]) {
      const text = unit.repeat(2000).slice(0, 2000);
      const startedAt = performance.now();
      redact(text);
      const ms = performance.now() - startedAt;
      assert.ok(ms < 100, `${JSON.stringify(unit)} took ${Math.round(ms)} ms`);
    }
  });
});

describe("HTML reader", () => {
  const read = (html: string, url = "https://example.com/shop/") => readHtml(html, url);
  it("resolves addresses, also with <base>, and ignores other schemes", () => {
    assert.deepEqual(read(`<a href="a?b=1">A</a><a href="//cdn.example.com/x">B</a><a href="javascript:alert(1)">C</a><a href="mailto:a@example.com">D</a><a href="http://[bad">E</a>`).links.map(({ url }) => url.href), ["https://example.com/shop/a?b=1", "https://cdn.example.com/x"]);
    assert.equal(read(`<base href="/other/"><a href="a">A</a>`).links[0]?.url.href, "https://example.com/other/a");
    assert.equal(read(`<base href="/other/"><form></form>`).forms[0]?.action.href, "https://example.com/shop/", "a form without an action submits to the page itself");
  });
  it("reads forms, buttons with their own address and password fields", () => {
    const { forms } = read(`<form action="http://example.com/login"><input type=PASSWORD><button formaction="/other">x</button></form><form action="/search"></form>`);
    assert.deepEqual(forms.map(({ action, password }) => [action.href, password]), [["http://example.com/login", true], ["https://example.com/other", true], ["https://example.com/search", false]]);
  });
  it("reads what a page loads, with or without integrity", () => {
    const { resources } = read(`<script src="https://cdn.example.com/a.js" integrity="sha384-x"></script><link rel="STYLESHEET" href="/b.css"><link rel="icon" href="/c.ico"><img src="http://example.com/d.png"><script>inline()</script>`);
    assert.deepEqual(resources.map(({ tag, integrity }) => [tag, integrity]), [["script", true], ["stylesheet", false], ["img", false]]);
  });
  it("is not confused by text that only looks like markup", () => {
    const page = read(`<!-- <a href="/hidden">x</a> v1.2 --><script>var a = '<a href="/script">x</a>'</script><textarea><a href="/text">x</a></textarea>&lt;a href="/escaped"&gt;`);
    assert.deepEqual(page.links, []);
    assert.match(page.comments, /v1\.2/);
  });
  it("reads a policy and a generator from meta tags", () => {
    const page = read(`<meta http-equiv="Content-Security-Policy" content="default-src 'self'"><meta name="Generator" content="WordPress 6.4">`);
    assert.equal(page.csp.trim(), "default-src 'self'");
    assert.equal(page.generator.trim(), "WordPress 6.4");
  });
  it("stops at a fixed number of elements, and says so", () => {
    const page = read(`<a href="/x">x</a>`.repeat(5000));
    assert.equal(page.links.length, 2000);
    assert.equal(page.partial, true);
  });
});
