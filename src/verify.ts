import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import { type Client, OutOfTime, RequestFailed } from "./net/client.ts";
import { reasonFor } from "./scan/engine.ts";

export const TOKEN_HOURS = 24;
export const PROOF_PATH = "/.well-known/siteaudit.txt";
export const PROOF_RECORD = "_siteaudit";
export const COOKIE = "__Host-siteaudit";
const COOKIE_SECONDS = 2 * TOKEN_HOURS * 3600; // Outlives the newest token.
const PROOF_TIMEOUT_MS = 2500;

/** Where the token was found. It is looked up again there before every active batch. */
export type Proof = { method: "file"; url: string } | { method: "dns" };

const hmac = (secret: string, text: string) => createHmac("sha256", secret).update(text).digest();

/** One-way label for a session or an address, so neither is stored. */
export const fingerprint = (secret: string, kind: string, value: string) => hmac(secret, `${kind}\n${value}`).toString("base64url").slice(0, 32);

/** Reads the session ID from the Cookie header. Anything that this app did not issue in this form is ignored. */
export function readSession(cookies: string | null): string | null {
  return new RegExp(`(?:^|;\\s*)${COOKIE}=([\\w-]{43})(?:;|$)`).exec(cookies ?? "")?.[1] ?? null;
}

export const newSession = () => randomBytes(32).toString("base64url");

export const sessionCookie = (session: string) =>
  `${COOKIE}=${session}; Path=/; Max-Age=${COOKIE_SECONDS}; Secure; HttpOnly; SameSite=Strict`;

const sign = (secret: string, host: string, session: string, expires: number) => hmac(secret, JSON.stringify([host, session, expires]));

/** HMAC-SHA256 over hostname, session and expiry. The expiry travels in the token so nothing has to be stored. */
export function createToken(secret: string, host: string, session: string, now = Date.now()): { token: string; expires: number } {
  const expires = Math.floor(now / 1000) + TOKEN_HOURS * 3600;
  return { token: `siteaudit_${expires}_${sign(secret, host, session, expires).toString("hex")}`, expires };
}

export function checkToken(token: string, secret: string, host: string, session: string, now = Date.now()): "valid" | "expired" | "invalid" {
  const match = /^siteaudit_(\d{1,12})_([0-9a-f]{64})$/.exec(token.trim());
  if (!match) return "invalid";
  const expires = Number(match[1]);
  if (!timingSafeEqual(Buffer.from(match[2]!, "hex"), sign(secret, host, session, expires))) return "invalid";
  return expires * 1000 > now ? "valid" : "expired";
}

export interface ProofResult {
  proof?: Proof;
  /** What was found at each place, for the user. */
  details: string[];
  /** The target answered, and the token was not there. False when nothing could be read. */
  certain: boolean;
}

/** Looks for a valid token on the target itself. `places` limits the search to where it was found before. */
export async function findProof(
  client: Client,
  target: URL,
  check: (token: string) => "valid" | "expired" | "invalid",
  places: Proof[] = proofPlaces(target),
): Promise<ProofResult> {
  const results = await Promise.all(places.map(async (place) => {
    const name = place.method === "file" ? place.url : `DNS TXT ${PROOF_RECORD}.${target.hostname}`;
    try {
      const found = place.method === "file" ? await readProofFile(client, place.url) : await readProofRecord(target.hostname);
      if (typeof found === "string") return { certain: true, detail: `${name}: ${found}` };
      const states = found.lines.map(check);
      if (states.includes("valid")) return { certain: true, proof: place.method === "file" ? { ...place, url: found.url } : place };
      return { certain: true, detail: `${name}: ${states.includes("expired") ? "the token has expired" : "it does not contain your current token"}` };
    } catch (error) {
      return { certain: false, detail: `${name}: ${error instanceof OutOfTime ? "no answer in time" : reasonFor(error)}` };
    }
  }));
  return {
    proof: results.find((result) => result.proof)?.proof,
    details: results.flatMap((result) => result.detail ?? []),
    certain: results.some((result) => result.certain),
  };
}

function proofPlaces(target: URL): Proof[] {
  const files = new Set([target.origin, `https://${target.hostname}`, `http://${target.hostname}`]);
  // A custom port means a local target, where only that address is meaningful.
  const origins = target.port ? [target.origin] : [...files].slice(0, 2);
  const places: Proof[] = origins.map((origin) => ({ method: "file", url: `${origin}${PROOF_PATH}` }));
  return isIP(target.hostname.replace(/^\[|\]$/g, "")) || target.port ? places : [{ method: "dns" }, ...places];
}

async function readProofFile(client: Client, url: string): Promise<{ url: string; lines: string[] } | string> {
  // The client only allows this one hostname, so a redirect elsewhere proves nothing.
  const { hops, stopped } = await client.follow(url, { maxBytes: 4096, timeoutMs: PROOF_TIMEOUT_MS });
  const reply = hops.at(-1)!;
  if (stopped) return stopped;
  if (reply.status !== 200) return `answered with status ${reply.status}`;
  return { url: reply.url, lines: reply.body.toString("utf8").split(/\s+/).filter(Boolean).slice(0, 20) };
}

async function readProofRecord(host: string): Promise<{ url: string; lines: string[] } | string> {
  const resolver = new Resolver({ timeout: PROOF_TIMEOUT_MS, tries: 1 });
  try {
    const records = await resolver.resolveTxt(`${PROOF_RECORD}.${host}`);
    return { url: "", lines: records.map((parts) => parts.join("").trim()).slice(0, 20) };
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException;
    if (code === "ENODATA" || code === "ENOTFOUND") return "no such record";
    throw new RequestFailed(`the DNS lookup failed (${code})`);
  }
}
