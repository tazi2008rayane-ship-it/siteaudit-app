import assert from "node:assert/strict";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { after, describe, it } from "node:test";
import { constants } from "node:crypto";
import { generate } from "selfsigned";
import { Client, LIMITS } from "../src/net/client.ts";
import type { Summary } from "../src/scan/summary.ts";
import { startBlobs, Visitor } from "./helpers.ts";

LIMITS.gapMs = 5;

const DAY = 86_400_000;
const blobs = await startBlobs();
const servers: http.Server[] = [];
after(async () => {
  for (const server of servers) {
    server.closeAllConnections();
    server.close();
  }
  await blobs.stop();
});

async function listen(server: http.Server | https.Server, scheme: string): Promise<string> {
  servers.push(server as http.Server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `${scheme}://localhost:${(server.address() as AddressInfo).port}`;
}

async function secureSite(handler: http.RequestListener, { from = -DAY, to = 90 * DAY, name = "localhost", ...options }: https.ServerOptions & { from?: number; to?: number; name?: string } = {}): Promise<string> {
  const { private: key, cert } = await generate([{ name: "commonName", value: name }], {
    notBeforeDate: new Date(Date.now() + from), notAfterDate: new Date(Date.now() + to), extensions: [{ name: "subjectAltName", altNames: [{ type: 2, value: name }] }],
  });
  return listen(https.createServer({ key, cert, ...options }, handler), "https");
}

async function scan(site: string, mode = "passive"): Promise<Summary> {
  const visitor = new Visitor(blobs.store());
  const { status, body, text } = await visitor.start(site, mode);
  assert.equal(status, 201, text);
  return visitor.finish(body.id, (_answer, ms) => assert.ok(ms < 8000, `batch took ${ms} ms`));
}

const found = ({ findings }: Summary, name: string) => findings.find((finding) => finding.name.includes(name));
const unfinished = ({ unfinished: list }: Summary, name: string) => list.find((item) => item.name.includes(name))?.reason ?? "";
const page: http.RequestListener = (_request, response) => void response.writeHead(200, { "content-type": "text/html" }).end("<h1>Hello</h1>");

describe("HTTPS checks", { concurrency: true }, () => {
  it("give a well configured page a clean list, apart from its test certificate", async () => {
    const site = await secureSite((_request, response) => void response.writeHead(200, {
      "content-type": "text/html", "strict-transport-security": "max-age=63072000", "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "permissions-policy": "camera=()", "set-cookie": "id=1; Secure; HttpOnly; SameSite=Lax",
    }).end(`<script src="/a.js"></script>`));
    const summary = await scan(site);
    assert.deepEqual(summary.findings.map(({ name }) => name), ["The TLS certificate is not trusted", "No security.txt file"]);
    assert.match(found(summary, "not trusted")?.places[0]?.evidence ?? "", /self-signed/);
    for (const check of ["TLS 1.0 and 1.1 are switched off", "The server supports TLS 1.2 or newer", "The TLS certificate has not expired", "Cookies use the Secure flag"]) assert.ok(summary.passed.includes(check), check);
  });

  it("report an expired certificate, and do not call it trusted", async () => {
    const summary = await scan(await secureSite(page, { from: -60 * DAY, to: -2 * DAY }));
    assert.match(found(summary, "certificate has expired")?.places[0]?.evidence ?? "", /expired on \d{4}-\d\d-\d\d/);
    assert.ok(!summary.passed.some((name) => /certificate/.test(name)), summary.passed.join());
  });

  it("report a certificate that expires soon", async () => {
    assert.match(found(await scan(await secureSite(page, { from: -80 * DAY, to: 5 * DAY })), "expires soon")?.places[0]?.evidence ?? "", /in [45] days/);
  });

  it("report old TLS versions and a server without modern ones", async () => {
    const old = { ciphers: "DEFAULT:@SECLEVEL=0", secureOptions: constants.SSL_OP_LEGACY_SERVER_CONNECT };
    const both = await scan(await secureSite(page, { ...old, minVersion: "TLSv1", maxVersion: "TLSv1.2" }));
    assert.ok(found(both, "Old TLS versions"));
    assert.equal(found(both, "does not support modern TLS"), undefined);
    const only = await scan(await secureSite(page, { ...old, minVersion: "TLSv1", maxVersion: "TLSv1.1" }));
    assert.ok(found(only, "does not support modern TLS"));
  });

  it("report mixed content, unsafe forms and external scripts", async () => {
    const summary = await scan(await secureSite((_request, response) => void response.writeHead(200, { "content-type": "text/html" }).end(`
      <script src="http://cdn.example.com/a.js"></script><img src="http://img.example.com/a.png"><img src="/ok.png">
      <form action="http://forms.example.com/"><input type="password"></form><iframe src="https://video.example.com/"></iframe>`)));
    assert.deepEqual(found(summary, "Scripts or frames")?.places.map(({ evidence }) => evidence), ["The HTTPS page loads a script from http://cdn.example.com/a.js"]);
    assert.equal(found(summary, "Images or media")?.places.length, 1);
    assert.match(found(summary, "form sends")?.places[0]?.evidence ?? "", /forms\.example\.com/);
    assert.ok(found(summary, "Subresource Integrity"));
  });
});

describe("difficult targets", { concurrency: true }, () => {
  it("that never answer end with checks not completed and no grade", async () => {
    const summary = await scan(await listen(http.createServer(() => {}), "http"));
    assert.equal(summary.grade, null);
    assert.deepEqual(summary.passed, []);
    assert.match(unfinished(summary, "Content-Security-Policy"), /no complete answer within 5 seconds/);
    assert.equal(summary.readiness.rating, "Not assessed");
  });

  it("that refuse the scanner are not given good marks", async () => {
    const summary = await scan(await listen(http.createServer((_request, response) => void response.writeHead(403).end("Blocked")), "http"));
    assert.equal(summary.grade, null);
    assert.match(unfinished(summary, "Strict-Transport-Security (HSTS)"), /status 403/);
    assert.match(unfinished(summary, "Plain HTTP is redirected"), /status 403/);
  });

  it("that ask for less traffic are left alone", async () => {
    let requests = 0;
    const site = await listen(http.createServer((request, response) => {
      requests++;
      response.writeHead(request.url === "/" ? 200 : 429, { "content-type": "text/html" }).end("<a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a><a href='/d'>d</a><a href='/e'>e</a>");
    }), "http");
    const state = await crawlOnly(site);
    assert.match(state.stopReason, /backed off/);
    assert.ok(requests <= 6, `${requests} requests`);
  });

  it("that hide endless pages are read up to the limits", async () => {
    const seen: string[] = [];
    const site = await listen(http.createServer((request, response) => {
      seen.push(request.url ?? "");
      const links = Array.from({ length: 60 }, (_, i) => `<a href="${request.url}${request.url?.endsWith("/") ? "" : "/"}p${i}">x</a>`).join("");
      response.writeHead(200, { "content-type": "text/html" }).end(links);
    }), "http");
    const state = await crawlOnly(site);
    assert.ok(state.pages.length <= 30, `${state.pages.length} pages`);
    assert.match(state.notes.join(), /read 30 pages and then reached a limit/);
  });

  it("that put secrets into addresses do not have them stored", async () => {
    const seen: string[] = [];
    const site = await listen(http.createServer((request, response) => {
      seen.push(request.url ?? "");
      if (request.url === "/forum") return void response.writeHead(302, { location: "/welcome?sid=hunter2&topic=1" }).end();
      response.writeHead(200, { "content-type": "text/html" }).end("<a href='/invite?token=hunter2&step=1'>Invitation</a><a href='/forum?sid=hunter2'>Forum</a>");
    }), "http");
    const state = await crawlOnly(`${site}/?token=hunter2`);
    assert.ok(seen.includes("/invite?step=1") && seen.includes("/forum"), "the pages themselves are still read");
    assert.ok(!seen.some((url) => /^\/(?:invite|forum).*hunter2/.test(url)), "a secret in a link is not sent");
    assert.ok(state.parameters.some(({ url }) => url.endsWith("/welcome?topic=1")), "a page behind a redirect is still tested");
    assert.doesNotMatch(JSON.stringify(state), /hunter2/);
    assert.deepEqual(state.notes, ["GET parameters whose names suggest a secret, such as token, were left out."]);
    const depth = Math.max(...state.pages.map((url) => new URL(url).pathname.split("/").filter(Boolean).length));
    assert.ok(depth <= 2, `depth ${depth}`);
    assert.ok(state.used <= LIMITS.requestsPerScan);
  });

  it("that list hundreds of delete links have none of them opened", async () => {
    const seen: string[] = [];
    const site = await listen(http.createServer((request, response) => {
      seen.push(request.url ?? "");
      const links = Array.from({ length: 300 }, (_, i) => `<a href="/item/${i}/x">Delete</a>`);
      // A harmless label elsewhere does not make the same address safe.
      const relabelled = [...links.slice(0, 50), ...links.slice(-5)].map((link) => link.replace("Delete", "Details"));
      response.writeHead(200, { "content-type": "text/html" }).end([...links, ...relabelled, "<a href='/about'>About</a>"].join(""));
    }), "http");
    await crawlOnly(site);
    assert.deepEqual(seen.filter((url) => /^\/item\/\d+\/x$/.test(url)), []);
    assert.ok(seen.includes("/about"), "links that are skipped do not use up the limit");
  });

  it("that are larger than the limits have the untested rest mentioned", async () => {
    const parameters = Array.from({ length: 20 }, (_, i) => `p${i}=1`).join("&");
    const links = Array.from({ length: 12 }, (_, i) => `<a href="/d${i}/page?${parameters}">x</a>`).join("");
    const deeper: Record<string, string> = { "/deep": "/deep/er", "/deep/er": "/deep/er/still" };
    const site = await listen(http.createServer((request, response) => {
      const next = deeper[request.url ?? ""];
      response.writeHead(200, { "content-type": "text/html" }).end(next ? `<a href="${next}">x</a>` : `${links}<a href="/deep">x</a>`);
    }), "http");
    assert.deepEqual((await crawlOnly(site)).notes, [
      "Only the first 15 GET parameters were tested.",
      "Pages more than 2 links away from the start page were not read.",
      "Only the first 10 folders were checked for directory listings.",
      "Only the first 5 pages were checked for cross-origin access.",
    ]);
  });

  it("that send a huge hostile page do not hold up the scan", async () => {
    // Each address differs and is made of words that the masking of secrets looks for.
    const body = Array.from({ length: 4000 }, (_, i) => `<script src="http://a.example/${"pass".repeat(50)}${i}"></script><a href="/${i}">x</a>`).join("");
    const startedAt = Date.now();
    const summary = await scan(await listen(http.createServer((_request, response) => void response.writeHead(200, { "content-type": "text/html" }).end(body)), "http"));
    assert.ok(Date.now() - startedAt < 6000, `${Date.now() - startedAt} ms`);
    assert.match(unfinished(summary, "External scripts"), /very large/);
  });
});

/** Runs the engine in active mode directly. The ownership check has its own tests in api.test.ts. */
async function crawlOnly(site: string) {
  const { newScan, runBatch, Scan } = await import("../src/scan/engine.ts");
  const { passiveSteps } = await import("../src/scan/passive.ts");
  const { activeSteps } = await import("../src/scan/active.ts");
  const state = newScan(new URL(site), "active", "test");
  while (!state.finishedAt) {
    const deadline = Date.now() + 7000;
    const client = new Client({ policy: { allowLoopback: true }, userAgent: "test", onlyHost: "localhost", used: state.used, lastAt: state.lastAt, deadline });
    await runBatch(new Scan(state, Visitor.rules, client), [...passiveSteps, ...activeSteps], deadline, async () => {});
  }
  return state;
}
