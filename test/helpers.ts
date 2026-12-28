import { getStore, type Store } from "@netlify/blobs";
import { BlobsServer } from "@netlify/blobs/server";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { handle } from "../src/api.ts";
import type { Config } from "../src/config.ts";
import { loadRules } from "../src/rules/rules.ts";
import type { Summary } from "../src/scan/summary.ts";
import { COOKIE } from "../src/verify.ts";

/**
 * Netlify documents conditional writes as atomic. Its local server checks and writes in two steps instead, so two
 * writes that arrive together can both win. Sending one request at a time gives the documented behaviour.
 */
let previous: Promise<unknown> = Promise.resolve();
const oneByOne: typeof fetch = (...request) => {
  const answer = previous.then(() => fetch(...request));
  previous = answer.catch(() => {});
  return answer;
};

/** Netlify's own local Blobs server, so the tests use the real storage client and its conditional writes. */
export async function startBlobs(): Promise<{ store: () => Store; stop: () => Promise<void> }> {
  const directory = mkdtempSync(join(tmpdir(), "siteaudit-blobs-"));
  const server = new BlobsServer({ directory, token: "test" });
  const { port } = await server.start();
  const address = `http://localhost:${port}`;
  let count = 0;
  return {
    /** A new, empty store. */
    store: () => getStore({ name: `test-${++count}`, siteID: "test", token: "test", edgeURL: address, uncachedEdgeURL: address, consistency: "strong", fetch: oneByOne }),
    stop: async () => {
      await server.stop();
      rmSync(directory, { recursive: true, force: true });
    },
  };
}

export const CONFIG: Config = {
  secret: "test-secret-that-is-long-enough-1234567890",
  repository: "https://github.com/owner/siteaudit",
  userAgent: "SiteAudit/1.0 (+https://github.com/owner/siteaudit)",
  allowLoopback: true,
};

export interface Answer {
  status: number;
  headers: Headers;
  text: string;
  body: {
    error?: string;
    details?: string[];
    retry?: boolean;
    id: string;
    finished: boolean;
    progress: number;
    steps: { label: string; status: string }[];
    summary?: Summary;
    token: string;
    host: string;
    file: string;
    record: string;
    expires: number;
  };
}

/** A browser that talks to the real request handler and keeps its cookie. */
export class Visitor {
  cookie = "";
  readonly store: Store;
  readonly config: Config;
  readonly ip: string;
  static readonly rules = loadRules();

  constructor(store: Store, { config = CONFIG, ip = "203.0.113.10" }: { config?: Config; ip?: string } = {}) {
    this.store = store;
    this.config = config;
    this.ip = ip;
  }

  async send(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Answer> {
    const request = new Request(`https://audit.example${path}`, {
      method,
      headers: { "sec-fetch-site": "same-origin", ...(body !== undefined && { "content-type": "application/json" }), ...(this.cookie && { cookie: this.cookie }), ...headers },
      body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    });
    const response = await handle(request, this.ip, { store: this.store, config: this.config, rules: Visitor.rules });
    const cookie = response.headers.get("set-cookie");
    if (cookie?.startsWith(COOKIE)) this.cookie = cookie.split(";")[0]!;
    const text = await response.text();
    return { status: response.status, headers: response.headers, text, body: text.startsWith("{") ? JSON.parse(text) : {} };
  }

  start(url: string, mode = "passive", consent: unknown = true): Promise<Answer> {
    return this.send("POST", "/api/scans", { url, mode, consent });
  }

  run(id: string, body: object = {}): Promise<Answer> {
    return this.send("POST", `/api/scans/${id}/run`, body);
  }

  /** Calls the next batch until the scan is finished, like the page does. */
  async finish(id: string, each: (answer: Answer, ms: number) => void = () => {}): Promise<Summary> {
    for (let batch = 0; batch < 100; batch++) {
      const startedAt = Date.now();
      const answer = await this.run(id);
      each(answer, Date.now() - startedAt);
      if (answer.status !== 200) throw new Error(`${answer.status} ${answer.text}`);
      if (answer.body.summary) return answer.body.summary;
    }
    throw new Error("the scan never finished");
  }
}
