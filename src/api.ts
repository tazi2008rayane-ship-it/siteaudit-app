import type { Store } from "@netlify/blobs";
import type { Config } from "./config.ts";
import { BlockedTarget, Client, RequestFailed } from "./net/client.ts";
import { report, reportName } from "./report.ts";
import type { Rule } from "./rules/rules.ts";
import { activeSteps } from "./scan/active.ts";
import { type Mode, newScan, runBatch, Scan, type ScanState, skipJob, stepsFor } from "./scan/engine.ts";
import { passiveSteps } from "./scan/passive.ts";
import { readinessStep } from "./scan/readiness.ts";
import { summarize } from "./scan/summary.ts";
import { lock, networkOf, SavedScan, underLimit, unlock } from "./store.ts";
import { checkToken, createToken, findProof, fingerprint, newSession, PROOF_PATH, PROOF_RECORD, readSession, sessionCookie } from "./verify.ts";

const STEPS = [...passiveSteps, ...activeSteps, readinessStep];
/** Work stops this long after a call began, so that every call ends within 8 seconds. */
const BATCH_MS = 7000;
/** A call that has not cleared its mark after this time has died. */
const BUSY_MS = 12_000;
const MAX_SCAN_MS = 20 * 60_000;
const MAX_PROOF_MISSES = 3;
const STARTS_PER_HOUR = 30;
const HOUR = 3_600_000;

export interface Deps {
  store: Store;
  rules: Rule[];
  config: Config;
}

/**
 * An answer other than success. The message is shown to the visitor. Netlify's local server hides the messages
 * of 403 and 404 answers, because it then tries other addresses, so those that matter have another status.
 */
class Problem extends Error {
  readonly status: number;
  readonly extra: object;
  constructor(status: number, message: string, extra: object = {}) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

const HEADERS = {
  "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

export const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { ...HEADERS, "Content-Type": "application/json; charset=utf-8", ...headers } });

export async function handle(request: Request, ip: string, deps: Deps): Promise<Response> {
  const calledAt = Date.now();
  try {
    assertSameOrigin(request);
    const { pathname } = new URL(request.url);
    const [, id, action] = /^\/api\/scans\/([\w-]{1,80})\/(run|report)$/.exec(pathname) ?? [];
    if (request.method === "POST" && pathname === "/api/verification") return await verification(request, deps);
    if (request.method === "POST" && pathname === "/api/scans") return await start(request, ip, deps, calledAt);
    if (request.method === "POST" && id && action === "run") return await run(request, id, deps, calledAt);
    if (request.method === "GET" && id && action === "report") return await download(request, id, deps);
    return json({ error: "Not found" }, 404);
  } catch (error) {
    if (error instanceof Problem) return json({ error: error.message, ...error.extra }, error.status);
    if (error instanceof BlockedTarget || error instanceof RequestFailed) return json({ error: `${sentence(error.message)}.` }, 400);
    console.error("Unexpected error:", error);
    return json({ error: "Something went wrong on the server. Try again." }, 500);
  }
}

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

/** Another website must not be able to use a visitor's session. Browsers always send one of these headers. */
function assertSameOrigin(request: Request): void {
  const site = request.headers.get("sec-fetch-site");
  const origin = request.headers.get("origin");
  // "none" is a person opening the address directly, which only ever reads.
  const allowed = site ? site === "same-origin" || (site === "none" && request.method === "GET") : !origin || URL.parse(origin)?.host === new URL(request.url).host;
  if (!allowed) throw new Problem(403, "Requests from other websites are not allowed.");
}

async function readBody(request: Request): Promise<Record<string, unknown>> {
  if (!/^application\/json\b/i.test(request.headers.get("content-type") ?? "")) throw new Problem(415, "Send JSON.");
  const text = await request.text();
  if (text.length > 4096) throw new Problem(413, "The request is too large.");
  try {
    const body: unknown = JSON.parse(text);
    if (typeof body === "object" && body !== null && !Array.isArray(body)) return body as Record<string, unknown>;
  } catch {
    // Reported below, like any other text that is not a JSON object.
  }
  throw new Problem(400, "Send a JSON object.");
}

const clientFor = (config: Config, options: { onlyHost?: string; used?: number; lastAt?: number; deadline?: number } = {}) =>
  new Client({ policy: config, userAgent: config.userAgent, ...options });

/** Hands out the token and says where to put it. Nothing is stored: the token proves itself. */
async function verification(request: Request, { config }: Deps): Promise<Response> {
  const { url } = await readBody(request);
  const target = await clientFor(config).check(String(url ?? ""));
  const session = readSession(request.headers.get("cookie")) ?? newSession();
  const { token, expires } = createToken(config.secret, target.hostname, session);
  return json({
    host: target.hostname,
    token,
    expires: expires * 1000,
    file: `${target.origin}${PROOF_PATH}`,
    record: `${PROOF_RECORD}.${target.hostname}`,
  }, 200, { "Set-Cookie": sessionCookie(session) });
}

async function start(request: Request, ip: string, { store, config, rules }: Deps, calledAt: number): Promise<Response> {
  const body = await readBody(request);
  if (body.consent !== true) throw new Problem(400, "Confirm that you own this site or have permission to test it.");
  const mode: Mode = body.mode === "active" ? "active" : "passive";
  const target = await clientFor(config).check(String(body.url ?? ""));
  const visitor = fingerprint(config.secret, "ip", networkOf(ip));
  if (!(await underLimit(store, visitor, STARTS_PER_HOUR, HOUR))) {
    throw new Problem(429, `You have started ${STARTS_PER_HOUR} scans in one hour, which is the limit. Try again later.`);
  }
  const session = readSession(request.headers.get("cookie")) ?? newSession();
  const state = newScan(target, mode, fingerprint(config.secret, "session", session));
  const place = fingerprint(config.secret, "target", target.hostname);
  if (!(await lock(store, place, state.id))) throw new Problem(409, "Another scan of this site is running. Try again in a minute.");
  try {
    if (mode === "active") {
      const client = clientFor(config, { onlyHost: target.hostname, deadline: calledAt + BATCH_MS });
      const { proof, details } = await findProof(client, target, (token) => checkToken(token, config.secret, target.hostname, session));
      if (!proof) throw new Problem(422, "Your token was not found, so the active scan stays locked.", { details });
      Object.assign(state, { proof, used: client.used, lastAt: client.lastAt });
    }
    if (!(await new SavedScan(store, state).save())) throw new Error("A new scan could not be saved");
  } catch (error) {
    await unlock(store, place, state.id);
    throw error;
  }
  return json(progress(state, rules), 201, { "Set-Cookie": sessionCookie(session) });
}

/** Opens a scan for the session that started it. For everyone else it does not exist. */
async function openScan(request: Request, id: string, { store, config }: Deps): Promise<{ saved: SavedScan; session: string }> {
  const session = readSession(request.headers.get("cookie"));
  const saved = session && (await SavedScan.open(store, id));
  if (!session || !saved || saved.state.owner !== fingerprint(config.secret, "session", session)) {
    throw new Problem(410, "This scan does not exist or was deleted after 24 hours.");
  }
  return { saved, session };
}

/** Does the next few seconds of a scan. The page calls this until the scan is finished. */
async function run(request: Request, id: string, deps: Deps, calledAt: number): Promise<Response> {
  const { store, config, rules } = deps;
  const { stop } = await readBody(request);
  const { saved, session } = await openScan(request, id, deps);
  const { state } = saved;
  if (state.finishedAt) return json(progress(state, rules));

  const busy = new Problem(409, "This scan is still busy with the previous step.", { retry: true });
  if (state.busyUntil > Date.now()) throw busy;
  const died = state.busyUntil > 0;
  const save = async () => {
    if (!(await saved.save())) throw busy;
  };
  state.busyUntil = Date.now() + BUSY_MS;
  await save();
  const place = fingerprint(config.secret, "target", state.host);
  if (!(await lock(store, place, state.id))) {
    state.busyUntil = 0;
    await save();
    throw new Problem(409, "Another scan of this site is running. This one continues afterwards.", { retry: true });
  }

  const deadline = calledAt + BATCH_MS;
  const client = clientFor(config, { onlyHost: state.mode === "active" ? state.host : undefined, used: state.used, lastAt: state.lastAt, deadline });
  const scan = new Scan(state, rules, client);
  if (died) skipJob(scan, STEPS, "the server stopped in the middle of this test");
  if (stop === true) state.stopReason ||= "it was stopped by you";
  if (Date.now() - state.startedAt > MAX_SCAN_MS) state.stopReason ||= "it reached its limit of 20 minutes";

  if (state.stopReason || state.mode === "passive" || (await stillVerified(scan, session, config))) {
    await runBatch(scan, STEPS, deadline, save);
  }
  state.busyUntil = 0;
  await save();
  if (state.finishedAt) await unlock(store, place, state.id);
  return json(progress(state, rules));
}

/** Looks for the token on the target again. False when this call may not send any test. */
async function stillVerified({ state, client }: Scan, session: string, config: Config): Promise<boolean> {
  const check = (token: string) => checkToken(token, config.secret, state.host, session);
  const { proof, details, certain } = await findProof(client, new URL(state.target), check, state.proof ? [state.proof] : []);
  Object.assign(state, { used: client.used, lastAt: client.lastAt });
  if (proof) {
    state.proofMisses = 0;
    return true;
  }
  // A token that is gone ends the scan now. A site that did not answer gets two more chances.
  if (certain || ++state.proofMisses >= MAX_PROOF_MISSES) {
    state.stopReason = `the ownership token could not be confirmed again (${details.join("; ") || "no place to look"})`;
    return true; // With a stop reason set, the batch only marks what is left as not completed.
  }
  return false;
}

async function download(request: Request, id: string, deps: Deps): Promise<Response> {
  const { state } = (await openScan(request, id, deps)).saved;
  if (!state.finishedAt) throw new Problem(409, "This scan is not finished yet.");
  const summary = summarize(state, deps.rules);
  return new Response(report(summary, deps.config.repository), {
    headers: { ...HEADERS, "Content-Type": "text/plain; charset=utf-8", "Content-Disposition": `attachment; filename="${reportName(summary)}"` },
  });
}

/** What the page needs to show. Internal fields such as the owner and the queue stay on the server. */
function progress(state: ScanState, rules: Rule[]) {
  const steps = stepsFor(state.mode, STEPS);
  const finished = state.finishedAt > 0;
  const inStep = state.planned ? state.done / Math.max(1, state.done + state.queue.length) : 0;
  return {
    id: state.id,
    mode: state.mode,
    host: state.host,
    finished,
    progress: finished ? 1 : (state.step + inStep) / steps.length,
    steps: steps.map(({ label }, index) => ({ label, status: finished || index < state.step ? "done" : index === state.step ? "running" : "waiting" })),
    ...(finished && { summary: summarize(state, rules) }),
  };
}
