import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { after, afterEach, before, beforeEach, describe, it } from "node:test";
import { type DemoOptions, startDemo } from "../demo/server.ts";
import { LIMITS } from "../src/net/client.ts";
import type { ScanState } from "../src/scan/engine.ts";
import { createToken, newSession } from "../src/verify.ts";
import { CONFIG, startBlobs, Visitor } from "./helpers.ts";

// Fails at once, without asking a DNS server, because no part of a hostname may be longer than 63 characters.
const UNKNOWN_SITE = `https://${"a".repeat(64)}.invalid`;

LIMITS.gapMs = 5; // The pace has its own test. Here it would only make every scan take half a minute.

const PROOF = "/.well-known/siteaudit.txt";
const blobs = await startBlobs();
const log: NonNullable<DemoOptions["log"]> = [];
let token: string | undefined;
const demo = await startDemo({ log, token: () => token });
const SITE = `http://localhost:${(demo.address() as AddressInfo).port}`;
let visitor: Visitor;

beforeEach(() => {
  visitor = new Visitor(blobs.store());
});
afterEach(() => {
  token = undefined;
  log.length = 0;
});
after(async () => {
  demo.close();
  await blobs.stop();
});

const paths = () => log.map(({ url }) => url);
async function verified(): Promise<void> {
  const { status, body } = await visitor.send("POST", "/api/verification", { url: SITE });
  assert.equal(status, 200);
  token = body.token;
}

describe("request checks", () => {
  it("need consent, exactly true, on the server", async () => {
    for (const consent of [undefined, false, "true", 1, null]) {
      const { status, body } = await visitor.send("POST", "/api/scans", { url: SITE, consent });
      assert.equal(status, 400, String(consent));
      assert.match(body.error ?? "", /own this site or have permission/);
    }
    assert.deepEqual(log, []);
  });
  it("refuse other websites", async () => {
    const body = { url: SITE, consent: true };
    const foreign: Record<string, string>[] = [
      { "sec-fetch-site": "cross-site" }, { "sec-fetch-site": "same-site" }, { "sec-fetch-site": "none" },
      { "sec-fetch-site": "", origin: "https://evil.example" }, { "sec-fetch-site": "", origin: "null" },
    ];
    for (const headers of foreign) {
      assert.equal((await visitor.send("POST", "/api/scans", body, headers)).status, 403, JSON.stringify(headers));
    }
    assert.equal((await visitor.send("POST", "/api/verification", { url: SITE }, { "sec-fetch-site": "", origin: "https://audit.example" })).status, 200);
  });
  it("refuse anything but a small JSON object", async () => {
    assert.equal((await visitor.send("POST", "/api/scans", "{}", { "content-type": "text/plain" })).status, 415);
    for (const text of ["", "{", "[]", "null", "1"]) assert.equal((await visitor.send("POST", "/api/scans", text)).status, 400, text);
    assert.equal((await visitor.send("POST", "/api/scans", { url: "x".repeat(5000) })).status, 413);
  });
  it("know only their own routes", async () => {
    for (const [method, path] of [["GET", "/api/scans"], ["DELETE", "/api/scans"], ["GET", "/api"], ["GET", "/api/scans/x/run"], ["POST", "/api/scans/../../x/run"]] as const) {
      assert.equal((await visitor.send(method, path, method === "POST" ? {} : undefined)).status, 404, `${method} ${path}`);
    }
  });
  it("never reach internal addresses", async () => {
    const strict = new Visitor(visitor.store, { config: { ...CONFIG, allowLoopback: false } });
    const { port } = new URL(SITE);
    for (const url of [
      SITE, "localhost", "http://127.0.0.1", `http://127.0.0.1:${port}`, "http://2130706433", "http://[::1]", "http://[::ffff:127.0.0.1]", "http://0.0.0.0", "http://10.0.0.1", "http://192.168.1.1",
      "http://169.254.169.254/latest/meta-data/", "http://[fd00:ec2::254]", "https://example.com:8443", "ftp://example.com", "file:///etc/passwd", "https://user:pass@example.com", "",
    ]) {
      for (const mode of ["passive", "active"]) assert.equal((await strict.start(url, mode)).status, 400, `${mode} ${url}`);
      assert.equal((await strict.send("POST", "/api/verification", { url })).status, 400, url);
    }
    assert.deepEqual(log, []);
  });
  it("answer with strict headers, also for errors", async () => {
    for (const { headers } of [await visitor.start(SITE), await visitor.start("ftp://x"), await visitor.send("GET", "/api/none")]) {
      assert.equal(headers.get("cache-control"), "no-store");
      assert.equal(headers.get("x-content-type-options"), "nosniff");
      assert.match(headers.get("content-security-policy") ?? "", /default-src 'none'/);
    }
  });
  it("explain a hostname that does not exist", async () => {
    const { status, body } = await visitor.start(UNKNOWN_SITE);
    assert.equal(status, 400);
    assert.match(body.error ?? "", /does not resolve/);
  });
});

describe("passive scan", () => {
  it("makes a few normal page requests and nothing else", async () => {
    const started = await visitor.start(SITE);
    assert.equal(started.status, 201);
    assert.match(started.headers.get("set-cookie") ?? "", /HttpOnly/);
    const { id } = started.body;
    assert.equal((await visitor.send("GET", `/api/scans/${id}/report`)).status, 409, "no report before the end");
    const shown = [started.body.steps[0]!.label];
    const summary = await visitor.finish(id, ({ body }) => shown.push(body.steps.find(({ status }) => status === "running")?.label ?? "results"));
    assert.deepEqual(shown, ["HTTPS and certificate", "Headers, cookies and page content", "Security contact file", "DDoS readiness", "results"], "every step is shown");
    assert.deepEqual([...new Set(paths())].sort(), ["/", "/.well-known/security.txt"]);
    assert.ok(log.length <= 4, `${log.length} requests`);
    assert.ok(log.every(({ method, agent }) => method === "GET" && agent === CONFIG.userAgent));
    assert.equal(summary.mode, "passive");
    assert.equal(summary.grade, "F");
    const names = summary.findings.map(({ name }) => name);
    for (const name of ["Content-Security-Policy is missing", "Cookie without the Secure flag", "HTTP does not redirect to HTTPS", "External script without Subresource Integrity", "A form sends its data over HTTP"]) assert.ok(names.includes(name), name);
    assert.ok(!names.some((name) => /Environment|Git|SQL|XSS/.test(name)), "active findings need an active scan");
    // Without HTTPS nothing is known about the certificate, so those checks may not count as passed.
    assert.ok(summary.unfinished.some(({ name }) => /certificate has not expired/.test(name)));
    assert.ok(!summary.passed.some((name) => /certificate|TLS/.test(name)));
  });
  it("offers the report as a file, to the same visitor only", async () => {
    const { id } = (await visitor.start(SITE)).body;
    await visitor.finish(id);
    const { status, headers, text } = await visitor.send("GET", `/api/scans/${id}/report`);
    assert.equal(status, 200);
    assert.match(headers.get("content-type") ?? "", /^text\/plain/);
    assert.match(headers.get("content-disposition") ?? "", /^attachment; filename="siteaudit-localhost-\d{4}-\d\d-\d\d\.txt"$/);
    assert.match(text, /SITEAUDIT SECURITY REPORT/);
    const stranger = new Visitor(visitor.store);
    assert.equal((await stranger.send("GET", `/api/scans/${id}/report`)).status, 410);
    await stranger.start(UNKNOWN_SITE);
    stranger.cookie = `__Host-siteaudit=${newSession()}`;
    assert.equal((await stranger.send("GET", `/api/scans/${id}/report`)).status, 410);
    assert.equal((await stranger.run(id)).status, 410);
  });
});

describe("active scan", () => {
  it("stays locked without a token, and sends no test", async () => {
    const { status, body } = await visitor.start(SITE, "active");
    assert.equal(status, 422);
    assert.match(body.details?.join() ?? "", /status 404/);
    assert.deepEqual(paths(), [PROOF]);
  });
  it("stays locked with a token of another session, another host or an old date", async () => {
    await verified();
    const session = visitor.cookie.split("=")[1]!;
    for (const wrong of [
      createToken(CONFIG.secret, "localhost", newSession()).token,
      createToken(CONFIG.secret, "example.com", session).token,
      createToken(CONFIG.secret, "localhost", session, Date.now() - 25 * 3_600_000).token,
      createToken("another-secret-that-is-long-enough-123", "localhost", session).token,
    ]) {
      token = wrong;
      assert.equal((await visitor.start(SITE, "active")).status, 422);
    }
    assert.ok(paths().every((path) => path === PROOF));
  });
  it("finds the planted flaws, avoids the traps and checks the token before every batch", async () => {
    await verified();
    const started = await visitor.start(SITE, "active");
    assert.equal(started.status, 201, started.text);
    log.length = 0;
    let batches = 0;
    const summary = await visitor.finish(started.body.id, (_answer, ms) => {
      batches++;
      assert.ok(ms < 8000, `batch took ${ms} ms`);
    });
    const names = summary.findings.map(({ name }) => name);
    for (const name of [
      "Environment file is public", "Git repository is public", "Database dump is public", "Backup archive is public", "Log file is public", "Directory listing is enabled",
      "Error pages reveal internal details", "Any website can read private responses (CORS)", "Possible XSS, input is returned without escaping", "Possible SQL injection, a quote causes a database error",
    ]) assert.ok(names.includes(name), name);
    assert.equal(names.includes("PHP errors are shown to visitors"), false);

    assert.equal(paths()[0], PROOF, "the token is checked first");
    assert.equal(paths().filter((path) => path === PROOF).length, batches);
    assert.ok(log.every(({ method }) => method === "GET"));
    for (const trap of ["/logout", "/account?do=delete", "/orders/7/"]) assert.ok(!paths().includes(trap), trap);
    assert.ok(log.length <= LIMITS.requestsPerScan);

    const single = (name: string) => summary.findings.find((finding) => finding.name.startsWith(name)) ?? assert.fail(name);
    assert.deepEqual(single("Possible SQL").places.map(({ url }) => new URL(url).pathname), ["/products"], "a quoted error in an article is not a finding");
    assert.deepEqual(single("Possible XSS").places.map(({ url }) => new URL(url).pathname), ["/search"], "escaped input is not a finding");
    assert.equal(single("Possible SQL").confidence, "possible");
    assert.doesNotMatch(JSON.stringify(summary), /not-a-real|fake\.person/, "no secret value may be kept");
  });
  it("stops when the token disappears, and calls nothing that is left passed", async () => {
    await verified();
    const { id } = (await visitor.start(SITE, "active")).body;
    token = undefined;
    log.length = 0;
    const summary = await visitor.finish(id);
    assert.deepEqual(paths(), [PROOF]);
    assert.deepEqual(summary.findings, []);
    assert.deepEqual(summary.passed, []);
    assert.ok(summary.unfinished.length > 20);
    assert.equal(summary.grade, null);
    assert.match(summary.notes.join(), /token could not be confirmed again/);
  });
});

describe("batches", () => {
  const slow = http.createServer((_request, response) => void setTimeout(() => response.end("<title>slow</title>"), 2200));
  let slowSite = "";
  before(async () => {
    await new Promise<void>((resolve) => slow.listen(0, "127.0.0.1", resolve));
    slowSite = `http://localhost:${(slow.address() as AddressInfo).port}`;
  });
  after(() => slow.close());

  it("end within 8 seconds and continue where they stopped", async () => {
    const { id } = (await visitor.start(slowSite)).body;
    const steps = [0];
    const summary = await visitor.finish(id, ({ body }, ms) => {
      assert.ok(ms < 8000, `batch took ${ms} ms`);
      assert.ok(body.progress > steps.at(-1)!, "progress moves forward");
      steps.push(body.progress);
    });
    assert.ok(steps.length > 2, "a slow site needs several batches");
    assert.ok(summary.findings.length > 0);
  });
  it("never run twice at the same time", async () => {
    const { id } = (await visitor.start(slowSite)).body;
    const answers = await Promise.all([visitor.run(id), visitor.run(id), visitor.run(id)]);
    assert.deepEqual(answers.map(({ status }) => status).sort(), [200, 409, 409]);
    assert.ok(answers.find(({ status }) => status === 409)?.body.retry);
  });
  it("list a test as not completed when the server died during it, and go on", async () => {
    const { id } = (await visitor.start(SITE)).body;
    const key = `scans/${id}`;
    const state = (await visitor.store.get(key, { type: "json" })) as ScanState;
    // As if a call had planned the first step, begun with the certificate, and never come back.
    Object.assign(state, { busyUntil: Date.now() - 1, planned: true, queue: [{ do: "http", url: `${SITE}/` }, { do: "tls-legacy", url: "https://localhost/" }] });
    await visitor.store.setJSON(key, state);
    const summary = await visitor.finish(id);
    assert.match(summary.unfinished.find(({ name }) => name === "Plain HTTP is redirected to HTTPS")?.reason ?? "", /server stopped/);
    assert.ok(!summary.passed.includes("Plain HTTP is redirected to HTTPS"));
    assert.ok(summary.findings.length > 5, "the other checks still ran");
  });
  it("can be stopped", async () => {
    const { id } = (await visitor.start(SITE)).body;
    const { body } = await visitor.run(id, { stop: true });
    assert.equal(body.finished, true);
    assert.deepEqual(log, []);
    assert.match(body.summary?.notes.join() ?? "", /stopped by you/);
    assert.deepEqual(body.summary?.passed, []);
  });
  it("never call page tests passed when they were stopped halfway", async () => {
    await verified();
    const { id } = (await visitor.start(SITE, "active")).body;
    // The start page was read and has links, but none of them was opened yet.
    const key = `scans/${id}`;
    const state = (await visitor.store.get(key, { type: "json" })) as ScanState;
    Object.assign(state, { step: 3, page: `${SITE}/`, pages: [`${SITE}/`], links: [{ do: "crawl", url: `${SITE}/search?q=1`, depth: 1 }] });
    await visitor.store.setJSON(key, state);
    const { summary } = (await visitor.run(id, { stop: true })).body;
    assert.deepEqual(summary?.passed, []);
    assert.match(summary?.unfinished.find(({ name }) => name.startsWith("A quote in a parameter"))?.reason ?? "", /stopped by you/);
  });
});

describe("limits", () => {
  it("allow one scan at a time per target", async () => {
    const { id } = (await visitor.start(SITE)).body;
    const other = new Visitor(visitor.store, { ip: "198.51.100.1" });
    assert.equal((await other.start(SITE)).status, 409);
    await visitor.finish(id);
    assert.equal((await other.start(SITE)).status, 201);
  });
  it("allow 30 scans per hour and address", async () => {
    const first = (await visitor.start(SITE)).status;
    const more = await Promise.all(Array.from({ length: 5 }, () => visitor.start(SITE)));
    for (let i = 0; i < 24; i++) more.push(await visitor.start(SITE));
    assert.equal(first, 201);
    assert.ok(more.every(({ status }) => status === 409), "the target is busy, but the visitor is still under the limit");
    const refused = await visitor.start(SITE);
    assert.equal(refused.status, 429);
    assert.match(refused.body.error ?? "", /30 scans in one hour/);
    assert.equal((await new Visitor(visitor.store, { ip: "198.51.100.7" }).start(SITE)).status, 409, "another address is not affected");
  });
});
