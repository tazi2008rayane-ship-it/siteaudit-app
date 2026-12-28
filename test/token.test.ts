import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { after, afterEach, before, describe, it } from "node:test";
import { Client } from "../src/net/client.ts";
import { checkToken, createToken, findProof, fingerprint, newSession, readSession, sessionCookie } from "../src/verify.ts";

const SECRET = "test-secret-that-is-long-enough-1234567890";
const HOST = "example.com";
const NOW = Date.UTC(2026, 0, 15, 12);
const HOUR = 3_600_000;

describe("verification token", () => {
  const session = newSession();
  const { token, expires } = createToken(SECRET, HOST, session, NOW);
  const check = (changes: { token?: string; secret?: string; host?: string; session?: string; now?: number } = {}) =>
    checkToken(changes.token ?? token, changes.secret ?? SECRET, changes.host ?? HOST, changes.session ?? session, changes.now ?? NOW);

  it("is an HMAC-SHA256 over hostname, session and expiry", () => {
    const expected = createHmac("sha256", SECRET).update(JSON.stringify([HOST, session, expires])).digest("hex");
    assert.equal(token, `siteaudit_${expires}_${expected}`);
    assert.ok(!token.includes(session));
  });
  it("is valid for 24 hours and not longer", () => {
    assert.equal(expires, NOW / 1000 + 24 * 3600);
    assert.equal(check(), "valid");
    assert.equal(check({ now: NOW + 24 * HOUR - 1000 }), "valid");
    assert.equal(check({ now: NOW + 24 * HOUR }), "expired");
  });
  it("accepts surrounding white space", () => assert.equal(check({ token: `  ${token}\n` }), "valid"));
  it("covers one exact hostname", () => {
    for (const host of ["www.example.com", "sub.example.com", "example.org", "xample.com", "example.com.evil.test", ""]) {
      assert.equal(check({ host }), "invalid", host);
    }
  });
  it("belongs to one session and one secret", () => {
    assert.equal(check({ session: newSession() }), "invalid");
    assert.equal(check({ secret: `${SECRET}x` }), "invalid");
  });
  it("cannot be extended or altered", () => {
    const [, , signature = ""] = token.split("_");
    const flipped = signature.replace(/^./, (digit) => (digit === "0" ? "1" : "0"));
    for (const bad of [
      `siteaudit_${expires + 3600}_${signature}`, `siteaudit_${expires}_${flipped}`, `siteaudit_${expires}_${signature.slice(1)}`,
      `siteaudit_${expires}_`, `siteaudit__${signature}`, `siteaudit_1e9_${signature}`, `x${token}`, `${token}0`, "siteaudit", "",
    ]) assert.equal(check({ token: bad }), "invalid", bad);
  });
  it("cannot shift text between hostname and session", () => {
    const shifted = createToken(SECRET, "a", "b\nc", NOW).token;
    assert.equal(checkToken(shifted, SECRET, "a\nb", "c", NOW), "invalid");
  });
});

describe("session", () => {
  it("is random and travels in a strict cookie", () => {
    const session = newSession();
    assert.match(session, /^[\w-]{43}$/);
    assert.notEqual(session, newSession());
    const cookie = sessionCookie(session);
    for (const part of ["__Host-siteaudit=", "; Secure", "; HttpOnly", "; SameSite=Strict", "; Path=/"]) assert.ok(cookie.includes(part), part);
    assert.equal(readSession(cookie.split(";")[0]!), session);
    assert.equal(readSession(`a=1; __Host-siteaudit=${session}; b=2`), session);
  });
  it("ignores cookies it did not issue", () => {
    for (const cookies of [null, "", "siteaudit=x", "__Host-siteaudit=short", `__Host-siteaudit=${"a".repeat(44)}`, `x__Host-siteaudit=${"a".repeat(43)}`]) {
      assert.equal(readSession(cookies), null, String(cookies));
    }
  });
  it("is stored only as a one-way label", () => {
    assert.notEqual(fingerprint(SECRET, "session", "x"), fingerprint(SECRET, "ip", "x"));
    assert.ok(!fingerprint(SECRET, "session", "visible").includes("visible"));
  });
});

describe("proof of ownership", () => {
  let files: Record<string, { status?: number; location?: string; body?: string }> = {};
  const asked: string[] = [];
  const server = http.createServer((req, res) => {
    asked.push(`${req.headers.host} ${req.url}`);
    const file = files[req.url ?? ""];
    res.writeHead(file?.status ?? (file ? 200 : 404), file?.location ? { location: file.location } : {}).end(file?.body);
  });
  let target: URL;
  const session = newSession();
  const check = (token: string) => checkToken(token, SECRET, "localhost", session);
  const token = () => createToken(SECRET, "localhost", session).token;
  const find = (options: { places?: Parameters<typeof findProof>[3] } = {}) =>
    findProof(new Client({ policy: { allowLoopback: true }, userAgent: "test", onlyHost: target.hostname }), target, check, options.places);

  before(async () => {
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    target = new URL(`http://localhost:${(server.address() as AddressInfo).port}/`);
  });
  after(() => server.close());
  afterEach(() => {
    files = {};
    asked.length = 0;
  });
  const PATH = "/.well-known/siteaudit.txt";

  it("finds the token in the file", async () => {
    files[PATH] = { body: `${token()}\n` };
    assert.deepEqual((await find()).proof, { method: "file", url: target.origin + PATH });
  });
  it("finds the token among older ones", async () => {
    files[PATH] = { body: `${createToken(SECRET, "localhost", newSession()).token}\n${token()}` };
    assert.ok((await find()).proof);
  });
  it("refuses a missing file, a foreign token and an expired token, and says why", async () => {
    let result = await find();
    assert.equal(result.proof, undefined);
    assert.equal(result.certain, true);
    assert.match(result.details.join(), /status 404/);
    files[PATH] = { body: createToken(SECRET, "localhost", newSession()).token };
    result = await find();
    assert.equal(result.proof, undefined);
    assert.match(result.details.join(), /does not contain your current token/);
    files[PATH] = { body: createToken(SECRET, "localhost", session, Date.now() - 25 * HOUR).token };
    result = await find();
    assert.equal(result.proof, undefined);
    assert.match(result.details.join(), /expired/);
  });
  it("refuses a token on an error page", async () => {
    files[PATH] = { status: 404, body: token() };
    assert.equal((await find()).proof, undefined);
  });
  it("follows a redirect on the same hostname and remembers the final address", async () => {
    files[PATH] = { status: 301, location: "/token.txt" };
    files["/token.txt"] = { body: token() };
    assert.deepEqual((await find()).proof, { method: "file", url: `${target.origin}/token.txt` });
  });
  it("does not follow a redirect to another hostname", async () => {
    // 127.0.0.1 is the same server here, but a different hostname, so it proves nothing about localhost.
    files[PATH] = { status: 302, location: `http://127.0.0.1:${target.port}/token.txt` };
    files["/token.txt"] = { body: token() };
    const result = await find();
    assert.equal(result.proof, undefined);
    assert.match(result.details.join(), /outside the verified hostname/);
    assert.deepEqual(asked, [`localhost:${target.port} ${PATH}`]);
  });
  it("does not treat an unreachable site as a missing token", async () => {
    const result = await find({ places: [{ method: "file", url: `http://localhost:1${PATH}` }] });
    assert.equal(result.proof, undefined);
    assert.equal(result.certain, false);
  });

  it("finds the token in a DNS TXT record of the exact hostname", async (t) => {
    const names: string[] = [];
    let answer: () => string[][] = () => [["v=spf1 -all"], [token().slice(0, 50), token().slice(50)]];
    t.mock.method(dns.Resolver.prototype, "resolveTxt", async (name: string) => {
      names.push(name);
      return answer();
    });
    assert.deepEqual((await find({ places: [{ method: "dns" }] })).proof, { method: "dns" });
    assert.deepEqual(names, ["_siteaudit.localhost"]);
    const fail = (code: string) => () => {
      throw Object.assign(new Error(code), { code });
    };
    answer = fail("ENOTFOUND");
    assert.equal((await find({ places: [{ method: "dns" }] })).certain, true);
    answer = fail("ETIMEOUT");
    assert.equal((await find({ places: [{ method: "dns" }] })).certain, false);
  });
});
