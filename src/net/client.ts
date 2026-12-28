import { lookup } from "node:dns/promises";
import type { LookupAddress } from "node:dns";
import http from "node:http";
import https from "node:https";
import { isIP, type LookupFunction } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import tls from "node:tls";
import zlib from "node:zlib";
import { isLoopbackAddress, isPublicAddress } from "./address.ts";

export const LIMITS = {
  timeoutMs: 5000,
  bodyBytes: 1024 * 1024,
  gapMs: 510, // At most 2 requests per second, with a little room for timer jitter
  redirects: 3,
  requestsPerScan: 150,
};

const METHODS = ["GET", "HEAD", "OPTIONS"] as const;
const REDIRECTS = [301, 302, 303, 307, 308];

/** The address or URL is not one this scanner may contact. */
export class BlockedTarget extends Error {}
/** The target did not give a usable answer. Takes an error code, or a sentence that explains the problem. */
export class RequestFailed extends Error {
  readonly code: string;
  constructor(code: string) {
    super(describe(code));
    this.code = code;
  }
}
/** The current batch has no time left. The work is retried in the next batch. */
export class OutOfTime extends Error {}
/** The scan used all its requests. */
export class BudgetSpent extends Error {}

const DESCRIPTIONS: Record<string, string> = {
  TIMEOUT: "no complete answer within 5 seconds",
  ENOTFOUND: "the hostname does not resolve",
  ENODATA: "the hostname has no address",
  EAI_AGAIN: "the DNS lookup failed",
  ECONNREFUSED: "the connection was refused",
  ECONNRESET: "the connection was closed by the server",
  EHOSTUNREACH: "the server is unreachable",
  ENETUNREACH: "the server is unreachable",
  EPROTO: "the TLS handshake failed",
};

function describe(code: string): string {
  if (DESCRIPTIONS[code]) return DESCRIPTIONS[code];
  if (code.startsWith("ERR_SSL")) return "the TLS handshake failed";
  return /^[A-Z_\d]+$/.test(code) ? `the request failed (${code})` : code;
}

const codeOf = (error: unknown) => (error as NodeJS.ErrnoException)?.code ?? "UNKNOWN";

export interface Policy {
  /** Local development only: also allow loopback addresses, on any port. */
  allowLoopback: boolean;
}

const bareHost = (url: URL) => url.hostname.replace(/^\[|\]$/g, "");

function isLoopbackName(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost") || isLoopbackAddress(host);
}

/** Turns user input or a redirect into a URL the scanner may request, or throws BlockedTarget. */
export function parseTarget(input: string, policy: Policy): URL {
  const text = input.trim();
  if (!text || text.length > 2048) throw new BlockedTarget("Enter a web address, for example https://example.com");
  let url: URL;
  try {
    url = new URL(text.includes("://") ? text : `https://${text}`);
  } catch {
    throw new BlockedTarget("That is not a valid web address");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new BlockedTarget("Only http and https addresses can be scanned");
  }
  if (url.username || url.password) throw new BlockedTarget("Addresses that contain a username or password are not allowed");
  if (url.hostname.endsWith(".")) url.hostname = url.hostname.slice(0, -1);
  // An empty label, as in "example.com..", would be a second name for the same site.
  if (/^$|^\.|\.\.|\.$/.test(url.hostname)) throw new BlockedTarget("That is not a valid web address");
  const local = policy.allowLoopback && isLoopbackName(bareHost(url));
  if (!local && !["", "80", "443"].includes(url.port)) {
    throw new BlockedTarget("Only ports 80 and 443 can be scanned");
  }
  url.hash = "";
  return url;
}

/** Resolves a hostname and returns one checked address. A single disallowed address refuses the whole name. */
export async function resolveTarget(host: string, policy: Policy): Promise<LookupAddress> {
  const version = isIP(host);
  const addresses = version ? [{ address: host, family: version }] : await lookup(host, { all: true });
  for (const { address } of addresses) {
    if (isPublicAddress(address)) continue;
    if (policy.allowLoopback && isLoopbackAddress(address)) continue;
    throw new BlockedTarget(`The address of ${host} is private or reserved, so it cannot be scanned`);
  }
  // Netlify Functions have no IPv6 route by default, so IPv4 is preferred.
  const chosen = addresses.find((a) => a.family === 4) ?? addresses[0];
  if (!chosen) throw new RequestFailed("ENOTFOUND");
  return chosen;
}

export interface Reply {
  url: string;
  status: number;
  headers: [name: string, value: string][];
  body: Buffer;
  /** The body was longer than the size limit, or ended early. */
  truncated: boolean;
  /** Milliseconds from sending the request to the first byte of the answer. */
  ms: number;
}

export function headerValues(reply: Pick<Reply, "headers">, name: string): string[] {
  return reply.headers.filter(([key]) => key === name).map(([, value]) => value);
}

export function redirectOf(reply: Reply): URL | null {
  const location = headerValues(reply, "location")[0];
  if (!location || !REDIRECTS.includes(reply.status)) return null;
  return URL.parse(location, reply.url);
}

export interface TlsInfo {
  available: boolean;
  problem: string;
  trusted: boolean;
  protocol: string;
  issuer: string;
  validTo: string;
  daysLeft: number;
  lifetimeDays: number;
}

export interface RequestOptions {
  method?: (typeof METHODS)[number];
  headers?: Record<string, string>;
  maxBytes?: number;
  timeoutMs?: number;
}

export interface ClientOptions {
  policy: Policy;
  userAgent: string;
  /** Active scans: every request, redirects included, must stay on this hostname. */
  onlyHost?: string;
  /** Requests already sent by earlier batches of this scan. */
  used?: number;
  /** When the previous request was sent, so the pace also holds between batches. */
  lastAt?: number;
  /** Clock time at which this batch must be finished. */
  deadline?: number;
}

/**
 * The only way this app contacts a target. It checks every URL, resolves and checks the address,
 * connects to exactly that address, and enforces the pace, the request budget and the size limits.
 */
export class Client {
  used: number;
  lastAt: number;
  /** While true, running out of batch time counts as the target being too slow, not as "try again". */
  final = false;
  readonly #options: ClientOptions;

  constructor(options: ClientOptions) {
    this.#options = options;
    this.used = options.used ?? 0;
    this.lastAt = options.lastAt ?? 0;
  }

  async #slot(): Promise<void> {
    if (this.used >= LIMITS.requestsPerScan) throw new BudgetSpent("the scan reached its limit of 150 requests");
    // The slot is reserved before waiting, so requests that start together still go out one by one.
    const at = Math.max(Date.now(), this.lastAt + LIMITS.gapMs);
    if (at + 250 > (this.#options.deadline ?? Infinity)) throw new OutOfTime();
    this.used++;
    this.lastAt = at;
    await sleep(Math.max(0, at - Date.now()));
  }

  /** Runs `work` with a time limit that covers DNS, connection, headers and body together. */
  async #timed<T>(work: (signal: AbortSignal) => Promise<T>, wanted = LIMITS.timeoutMs): Promise<T> {
    const limit = Math.max(0, Math.min(wanted, (this.#options.deadline ?? Infinity) - Date.now()));
    const abort = new AbortController();
    const expired = Promise.withResolvers<never>();
    const timer = setTimeout(() => {
      const cutShort = limit < wanted && !this.final;
      expired.reject(cutShort ? new OutOfTime() : new RequestFailed("TIMEOUT"));
      abort.abort();
    }, limit);
    try {
      return await Promise.race([work(abort.signal), expired.promise]);
    } catch (error) {
      if (error instanceof BlockedTarget || error instanceof RequestFailed || error instanceof OutOfTime) throw error;
      throw new RequestFailed(codeOf(error));
    } finally {
      clearTimeout(timer);
      abort.abort();
    }
  }

  #check(target: string): URL {
    const url = parseTarget(target, this.#options.policy);
    if (this.#options.onlyHost && url.hostname !== this.#options.onlyHost) {
      throw new BlockedTarget(`${url.hostname} is outside the verified hostname`);
    }
    return url;
  }

  /** Tells whether a target could be scanned, without contacting it. */
  async check(target: string): Promise<URL> {
    const url = this.#check(target);
    await this.#timed(() => resolveTarget(bareHost(url), this.#options.policy));
    return url;
  }

  async request(target: string, options: RequestOptions = {}): Promise<Reply> {
    const url = this.#check(target);
    const method = options.method ?? "GET";
    if (!METHODS.includes(method)) throw new BlockedTarget("Only GET, HEAD and OPTIONS requests are allowed");
    await this.#slot();
    return this.#timed(async (signal) => {
      const address = await resolveTarget(bareHost(url), this.#options.policy);
      signal.throwIfAborted();
      return this.#send(url, address, method, options, signal);
    }, options.timeoutMs);
  }

  #send(url: URL, address: LookupAddress, method: string, options: RequestOptions, signal: AbortSignal): Promise<Reply> {
    const host = bareHost(url);
    const maxBytes = Math.min(options.maxBytes ?? LIMITS.bodyBytes, LIMITS.bodyBytes);
    const { promise, resolve, reject } = Promise.withResolvers<Reply>();
    const sentAt = Date.now();
    const request = (url.protocol === "https:" ? https : http).request({
      method,
      hostname: host,
      port: url.port || (url.protocol === "https:" ? 443 : 80),
      path: url.pathname + url.search,
      headers: {
        "User-Agent": this.#options.userAgent,
        Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Encoding": "gzip, br",
        ...options.headers,
      },
      agent: false,
      signal,
      lookup: pinned(address),
      servername: isIP(host) ? "" : host,
      // A broken certificate is something to report, not a reason to stop. No secrets are sent to targets.
      rejectUnauthorized: false,
      ...OLD_TLS,
      maxHeaderSize: 64 * 1024,
    });
    request.on("error", reject);
    request.on("socket", (socket) => socket.once("connect", () => this.#assertAllowed(socket.remoteAddress, request)));
    request.on("response", (response) => {
      const chunks: Buffer[] = [];
      const ms = Date.now() - sentAt;
      let size = 0;
      let done = false;
      const finish = (truncated: boolean) => {
        if (done) return;
        done = true;
        const headers: Reply["headers"] = [];
        for (let i = 0; i < response.rawHeaders.length; i += 2) {
          headers.push([response.rawHeaders[i]!.toLowerCase(), response.rawHeaders[i + 1]!]);
        }
        resolve({ url: url.href, status: response.statusCode ?? 0, headers, body: Buffer.concat(chunks), truncated, ms });
        request.destroy();
      };
      response.on("error", () => finish(true));
      const decoder = decoderFor(response, method);
      if (decoder) {
        // The size limit applies to what is received and to what it unpacks to, so a compression bomb stops early.
        let received = 0;
        response.on("data", (chunk: Buffer) => {
          received += chunk.length;
          if (received > maxBytes) finish(true);
        });
        decoder.on("error", () => finish(true));
      }
      const body = decoder ? response.pipe(decoder) : response;
      body.on("data", (chunk: Buffer) => {
        const room = maxBytes - size;
        chunks.push(chunk.subarray(0, room));
        size += Math.min(chunk.length, room);
        if (chunk.length > room) finish(true);
      });
      body.on("end", () => finish(false));
    });
    request.end();
    return promise;
  }

  #assertAllowed(remote: string | undefined, target: { destroy(error: Error): unknown }): void {
    const allowed = remote && (isPublicAddress(remote) || (this.#options.policy.allowLoopback && isLoopbackAddress(remote)));
    if (!allowed) target.destroy(new BlockedTarget("The connection reached an address that cannot be scanned"));
  }

  /** Follows at most 3 redirects. Each hop goes through every check again. */
  async follow(target: string, options: RequestOptions = {}): Promise<{ hops: Reply[]; stopped?: string }> {
    const hops: Reply[] = [];
    let next = target;
    for (;;) {
      const reply = await this.request(next, options);
      hops.push(reply);
      const location = redirectOf(reply);
      if (!location) return { hops };
      if (hops.length > LIMITS.redirects) return { hops, stopped: `more than ${LIMITS.redirects} redirects` };
      if (this.#options.onlyHost && location.hostname !== this.#options.onlyHost) {
        return { hops, stopped: `it redirects to ${location.hostname}, which is outside the verified hostname` };
      }
      next = location.href;
    }
  }

  /** One TLS handshake, without an HTTP request. `versions` narrows what the scanner offers. */
  async handshake(url: URL, versions: Pick<tls.ConnectionOptions, "maxVersion"> = {}): Promise<TlsInfo> {
    this.#check(url.href);
    await this.#slot();
    return this.#timed(async (signal) => {
      const host = bareHost(url);
      const { address } = await resolveTarget(host, this.#options.policy);
      signal.throwIfAborted();
      const { promise, resolve, reject } = Promise.withResolvers<TlsInfo>();
      const socket = tls.connect({
        host: address,
        port: Number(url.port || 443),
        servername: isIP(host) ? "" : host,
        rejectUnauthorized: false,
        ...OLD_TLS,
        ...versions,
      });
      signal.addEventListener("abort", () => socket.destroy());
      socket.once("connect", () => this.#assertAllowed(socket.remoteAddress, socket));
      socket.once("error", (error) => {
        if (error instanceof BlockedTarget) return reject(error);
        const code = codeOf(error);
        // These describe this computer's network or TLS library, so they say nothing about the target.
        if (/ENETUNREACH|EADDRNOTAVAIL|NO_PROTOCOLS_AVAILABLE|NO_CIPHERS_AVAILABLE/.test(code)) return reject(new RequestFailed(code));
        resolve({ ...NO_TLS, problem: describe(code) });
      });
      socket.once("close", () => resolve({ ...NO_TLS, problem: describe("ECONNRESET") }));
      socket.once("secureConnect", () => {
        const certificate = socket.getPeerCertificate();
        const from = Date.parse(certificate.valid_from);
        const to = Date.parse(certificate.valid_to);
        resolve({
          available: true,
          trusted: socket.authorized,
          // Node types this as Error, but it is the OpenSSL code as a string.
          problem: String(socket.authorizationError ?? ""),
          protocol: socket.getProtocol() ?? "",
          issuer: [certificate.issuer?.O ?? certificate.issuer?.CN ?? "unknown"].flat().join(", "),
          validTo: Number.isNaN(to) ? "" : new Date(to).toISOString().slice(0, 10),
          daysLeft: Math.floor((to - Date.now()) / 86_400_000),
          lifetimeDays: Math.round((to - from) / 86_400_000),
        });
        socket.destroy();
      });
      return promise;
    });
  }
}

const NO_TLS: TlsInfo = {
  available: false,
  problem: "",
  trusted: false,
  protocol: "",
  issuer: "",
  validTo: "",
  daysLeft: 0,
  lifetimeDays: 0,
};

// Node offers TLS 1.2 and newer by default. Old versions must be offered too, or they could not be detected.
const OLD_TLS: tls.ConnectionOptions = { minVersion: "TLSv1", ciphers: "DEFAULT:@SECLEVEL=0" };

function pinned({ address, family }: LookupAddress): LookupFunction {
  return (_host, options, callback) => {
    if (options.all) callback(null, [{ address, family }]);
    else callback(null, address, family);
  };
}

function decoderFor(response: http.IncomingMessage, method: string): zlib.Unzip | zlib.BrotliDecompress | null {
  if (method === "HEAD" || response.statusCode === 204 || response.statusCode === 304) return null;
  const encoding = response.headers["content-encoding"]?.trim().toLowerCase();
  if (encoding === "br") return zlib.createBrotliDecompress();
  return encoding === "gzip" || encoding === "x-gzip" || encoding === "deflate" ? zlib.createUnzip() : null;
}
