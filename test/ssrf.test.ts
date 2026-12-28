import assert from "node:assert/strict";
import dns from "node:dns/promises";
import http from "node:http";
import { syncBuiltinESMExports } from "node:module";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import zlib from "node:zlib";
import { isLoopbackAddress, isPublicAddress } from "../src/net/address.ts";
import { BlockedTarget, BudgetSpent, Client, LIMITS, OutOfTime, parseTarget, RequestFailed, resolveTarget } from "../src/net/client.ts";

const PUBLIC = { allowLoopback: false };
const LOCAL = { allowLoopback: true };

describe("address filter", () => {
  const refused = [
    // IPv4: private, loopback, link-local, carrier NAT, reserved, multicast, broadcast
    "0.0.0.0", "0.1.2.3", "10.0.0.1", "10.255.255.255", "100.64.0.1", "100.127.255.255", "127.0.0.1", "127.255.255.254",
    "169.254.0.1", "172.16.0.1", "172.31.255.255", "192.0.0.1", "192.0.2.1", "192.168.0.1", "192.168.255.255",
    "198.18.0.1", "198.19.255.255", "198.51.100.7", "203.0.113.9", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255",
    // Cloud metadata
    "169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192", "168.63.129.16", "fd00:ec2::254", "fd20:ce::254",
    // IPv6: loopback, unspecified, link-local, unique-local, site-local, multicast, documentation
    "::", "::1", "fe80::1", "fe80::1%eth0", "febf::1", "fc00::1", "fdff::1", "fec0::1", "ff02::1", "2001:db8::1", "3fff::1", "100::1",
    // IPv6 forms that carry an IPv4 address
    "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:8.8.8.8", "::127.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002:7f00:1::", "2001:0:4136:e378::1",
    // Not addresses
    "", "localhost", "1.2.3", "999.1.1.1",
  ];
  for (const ip of refused) it(`refuses ${ip || "an empty string"}`, () => assert.equal(isPublicAddress(ip), false));

  const allowed = [
    "1.1.1.1", "8.8.8.8", "9.255.255.255", "11.0.0.0", "93.184.216.34", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.1",
    "169.253.255.255", "169.255.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0", "223.255.255.255",
    "2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4007:80e::200e",
  ];
  for (const ip of allowed) it(`allows ${ip}`, () => assert.equal(isPublicAddress(ip), true));

  it("recognises loopback only", () => {
    for (const ip of ["127.0.0.1", "127.8.8.8", "::1"]) assert.equal(isLoopbackAddress(ip), true, ip);
    for (const ip of ["10.0.0.1", "169.254.169.254", "192.168.1.1", "::", "fe80::1", "1.1.1.1", "localhost"]) {
      assert.equal(isLoopbackAddress(ip), false, ip);
    }
  });
});

describe("URL policy", () => {
  it("adds https when no scheme is given", () => {
    assert.equal(parseTarget("example.com", PUBLIC).href, "https://example.com/");
    assert.equal(parseTarget("  example.com/shop?x=1#top ", PUBLIC).href, "https://example.com/shop?x=1");
  });
  it("normalises a trailing dot and upper case", () => {
    assert.equal(parseTarget("https://EXAMPLE.com./", PUBLIC).hostname, "example.com");
  });
  for (const input of [
    "", "   ", "ftp://example.com", "file:///etc/passwd", "gopher://example.com", "javascript:alert(1)", "data:text/html,x",
    "https://user:pass@example.com", "https://user@example.com", "http://example.com:8080", "https://example.com:22", "http://[::1", "https://",
    // Second names for the same site would each get a lock of their own.
    "https://example.com..", "https://example..com", "https://.example.com", "https://.",
    "a".repeat(3000),
  ]) {
    it(`refuses ${input.slice(0, 40) || "empty input"}`, () => assert.throws(() => parseTarget(input, PUBLIC), BlockedTarget));
  }
  it("allows only ports 80 and 443", () => {
    assert.equal(parseTarget("http://example.com:80/", PUBLIC).port, "");
    assert.equal(parseTarget("http://example.com:443/", PUBLIC).port, "443");
  });
  it("allows other ports for loopback names in local mode only", () => {
    assert.equal(parseTarget("http://localhost:4000", LOCAL).port, "4000");
    assert.throws(() => parseTarget("http://localhost:4000", PUBLIC), BlockedTarget);
    assert.throws(() => parseTarget("http://example.com:4000", LOCAL), BlockedTarget);
    assert.throws(() => parseTarget("http://10.0.0.1:4000", LOCAL), BlockedTarget);
  });
});

describe("DNS resolution", () => {
  const realLookup = dns.lookup;
  const answers = new Map<string, { address: string; family: number }[][]>();
  const asked: string[] = [];
  before(() => {
    dns.lookup = (async (host: string, options: { all?: boolean }) => {
      const queue = answers.get(host);
      if (!queue) return realLookup(host, options as { all: true });
      asked.push(host);
      return queue.length > 1 ? queue.shift() : queue[0];
    }) as typeof dns.lookup;
    syncBuiltinESMExports();
  });
  after(() => {
    dns.lookup = realLookup;
    syncBuiltinESMExports();
  });
  const v4 = (address: string) => ({ address, family: 4 });

  // The URL parser turns every one of these spellings into 127.0.0.1 or 169.254.169.254.
  for (const host of ["127.1", "2130706433", "0x7f000001", "0177.0.0.1", "0x7f.1", "①②⑦.0.0.1", "2852039166", "[::ffff:127.0.0.1]", "[::1]"]) {
    it(`refuses the disguised address ${host}`, async () => {
      const url = parseTarget(`http://${host}/`, PUBLIC);
      await assert.rejects(resolveTarget(url.hostname.replace(/^\[|\]$/g, ""), PUBLIC), BlockedTarget);
    });
  }
  it("refuses localhost", () => assert.rejects(resolveTarget("localhost", PUBLIC), BlockedTarget));
  it("refuses a name when any of its addresses is private", async () => {
    answers.set("mixed.test", [[v4("93.184.216.34"), v4("10.0.0.5")]]);
    await assert.rejects(resolveTarget("mixed.test", PUBLIC), BlockedTarget);
  });
  it("prefers IPv4", async () => {
    answers.set("dual.test", [[{ address: "2606:4700::1111", family: 6 }, v4("104.16.0.1")]]);
    assert.equal((await resolveTarget("dual.test", PUBLIC)).address, "104.16.0.1");
  });
  it("local mode still refuses private networks and metadata", async () => {
    for (const ip of ["10.0.0.1", "192.168.1.1", "169.254.169.254", "fd00:ec2::254"]) {
      await assert.rejects(resolveTarget(ip, LOCAL), BlockedTarget, ip);
    }
    assert.equal((await resolveTarget("127.0.0.1", LOCAL)).address, "127.0.0.1");
  });

  it("connects to the checked address when DNS changes its answer (rebinding)", async (t) => {
    const server = http.createServer((_req, res) => res.end("checked server")).listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    t.after(() => server.close());
    const { port } = server.address() as AddressInfo;
    // The first answer passes the filter. A second lookup would return the metadata service.
    answers.set("rebind.localhost", [[v4("127.0.0.1")], [v4("169.254.169.254")]]);
    asked.length = 0;
    const client = new Client({ policy: LOCAL, userAgent: "test" });
    const reply = await client.request(`http://rebind.localhost:${port}/`);
    assert.equal(reply.body.toString(), "checked server");
    assert.deepEqual(asked, ["rebind.localhost"], "the name must be resolved exactly once per request");
    // The next request resolves again, and the new answer is refused.
    await assert.rejects(client.request(`http://rebind.localhost:${port}/`), BlockedTarget);
  });
});

describe("HTTP client", () => {
  let origin = "";
  let other = "";
  const seen: { method?: string; url?: string; agent?: string }[] = [];
  const handler: http.RequestListener = (req, res) => {
    seen.push({ method: req.method, url: req.url, agent: req.headers["user-agent"] });
    const url = new URL(req.url ?? "/", origin);
    const redirect = (location: string) => res.writeHead(302, { location }).end();
    if (url.pathname === "/to-metadata") return redirect("http://169.254.169.254/latest/meta-data/");
    if (url.pathname === "/to-private") return redirect("http://10.0.0.1/");
    if (url.pathname === "/to-file") return redirect("file:///etc/passwd");
    if (url.pathname === "/to-other") return redirect(`${other}/landed`);
    if (url.pathname === "/loop") return redirect(`/loop?n=${Number(url.searchParams.get("n")) + 1}`);
    if (url.pathname === "/two") return redirect("/one");
    if (url.pathname === "/one") return redirect("/ok");
    if (url.pathname === "/big") return void res.end(Buffer.alloc(3 * 1024 * 1024, "a"));
    if (url.pathname === "/bomb") return void res.writeHead(200, { "content-encoding": "gzip" }).end(BOMB);
    if (url.pathname === "/gzip") return void res.writeHead(200, { "content-encoding": "gzip" }).end(zlib.gzipSync("hello gzip"));
    if (url.pathname === "/brotli") return void res.writeHead(200, { "content-encoding": "br" }).end(zlib.brotliCompressSync("hello brotli"));
    if (url.pathname === "/silent") return;
    if (url.pathname === "/drip") {
      const timer = setInterval(() => res.write("."), 200);
      return void res.on("close", () => clearInterval(timer));
    }
    if (url.pathname === "/cookies") return void res.writeHead(200, { "set-cookie": ["a=1", "b=2"] }).end();
    res.end("ok");
  };
  const BOMB = zlib.gzipSync(Buffer.alloc(50 * 1024 * 1024));
  const servers = [http.createServer(handler), http.createServer(handler)];
  before(async () => {
    const ports = await Promise.all(servers.map((server) => new Promise<number>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
    })));
    origin = `http://127.0.0.1:${ports[0]}`;
    other = `http://localhost:${ports[1]}`;
  });
  after(() => servers.forEach((server) => (server.closeAllConnections(), server.close())));
  const client = (options = {}) => new Client({ policy: LOCAL, userAgent: "SiteAudit/test (+https://github.com/example/repo)", ...options });

  it("identifies itself", async () => {
    await client().request(`${origin}/ok`);
    assert.match(seen.at(-1)?.agent ?? "", /^SiteAudit\/.*\+https:\/\/github\.com\//);
  });
  for (const path of ["/to-metadata", "/to-private", "/to-file"]) {
    it(`refuses the redirect ${path}`, () => assert.rejects(client().follow(`${origin}${path}`), BlockedTarget));
  }
  it("follows up to 3 redirects and then stops", async () => {
    const short = await client().follow(`${origin}/two`);
    assert.deepEqual(short.hops.map((hop) => hop.status), [302, 302, 200]);
    const long = await client().follow(`${origin}/loop?n=0`);
    assert.equal(long.hops.length, 1 + LIMITS.redirects);
    assert.match(long.stopped ?? "", /more than 3 redirects/);
  });
  it("never leaves the verified hostname", async () => {
    const pinnedHost = client({ onlyHost: "127.0.0.1" });
    const before = seen.length;
    const { hops, stopped } = await pinnedHost.follow(`${origin}/to-other`);
    assert.equal(hops.length, 1);
    assert.match(stopped ?? "", /outside the verified hostname/);
    await assert.rejects(pinnedHost.request(`${other}/ok`), BlockedTarget);
    assert.equal(seen.length, before + 1, "no request may reach the other hostname");
  });
  it("only sends GET, HEAD and OPTIONS", async () => {
    for (const method of ["POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]) {
      await assert.rejects(client().request(`${origin}/ok`, { method: method as "GET" }), BlockedTarget, method);
    }
  });
  it("stops reading at 1 MB", async () => {
    const reply = await client().request(`${origin}/big`);
    assert.equal(reply.body.length, LIMITS.bodyBytes);
    assert.equal(reply.truncated, true);
  });
  it("stops a compression bomb at 1 MB", async () => {
    const reply = await client().request(`${origin}/bomb`);
    assert.equal(reply.body.length, LIMITS.bodyBytes);
    assert.equal(reply.truncated, true);
  });
  it("decodes gzip and brotli", async () => {
    assert.equal((await client().request(`${origin}/gzip`)).body.toString(), "hello gzip");
    assert.equal((await client().request(`${origin}/brotli`)).body.toString(), "hello brotli");
  });
  it("keeps repeated headers apart", async () => {
    const reply = await client().request(`${origin}/cookies`);
    assert.deepEqual(reply.headers.filter(([name]) => name === "set-cookie").map(([, value]) => value), ["a=1", "b=2"]);
  });
  it("gives up after 5 seconds, also when bytes keep dripping", async () => {
    const start = Date.now();
    const results = await Promise.allSettled([client().request(`${origin}/silent`), client().request(`${origin}/drip`)]);
    for (const result of results) {
      assert.equal(result.status, "rejected");
      assert.ok(result.reason instanceof RequestFailed && result.reason.code === "TIMEOUT");
    }
    assert.ok(Date.now() - start < 5600, `took ${Date.now() - start} ms`);
  });
  it("keeps to 2 requests per second, also across batches", async () => {
    const first = client();
    const start = Date.now();
    for (let i = 0; i < 4; i++) await first.request(`${origin}/ok`);
    assert.ok(Date.now() - start >= 1490, `4 requests took ${Date.now() - start} ms`);
    const next = client({ used: first.used, lastAt: first.lastAt });
    const resumed = Date.now();
    await next.request(`${origin}/ok`);
    assert.ok(Date.now() - first.lastAt >= 490 && Date.now() - resumed >= 0);
    assert.equal(next.used, 5);
  });
  it("stops at 150 requests", async () => {
    const spent = client({ used: LIMITS.requestsPerScan });
    const before = seen.length;
    await assert.rejects(spent.request(`${origin}/ok`), BudgetSpent);
    assert.equal(seen.length, before);
  });
  it("reports a batch deadline differently from a slow target", async () => {
    await assert.rejects(client({ deadline: Date.now() + 600 }).request(`${origin}/silent`), OutOfTime);
    const last = client({ deadline: Date.now() + 600 });
    last.final = true;
    await assert.rejects(last.request(`${origin}/silent`), RequestFailed);
  });
  it("reports refused connections and unknown names", async () => {
    await assert.rejects(client().request("http://127.0.0.1:1/"), (error: RequestFailed) => error.code === "ECONNREFUSED");
    // A name with such a long part is refused without asking a DNS server.
    await assert.rejects(client().request(`http://${"a".repeat(64)}.invalid/`), (error: RequestFailed) => error.code === "ENOTFOUND");
  });
});
