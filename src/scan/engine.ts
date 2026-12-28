import { randomBytes } from "node:crypto";
import {
  BlockedTarget,
  BudgetSpent,
  type Client,
  LIMITS,
  OutOfTime,
  redirectOf,
  type Reply,
  RequestFailed,
  type RequestOptions,
  type TlsInfo,
} from "../net/client.ts";
import { evaluate, type Facts, type Rule, type Subject } from "../rules/rules.ts";
import type { Proof } from "../verify.ts";
import { cookieFacts, replyFacts } from "./facts.ts";
import { clean, displayUrl, redact } from "./redact.ts";

export type Mode = "passive" | "active";

/** One unit of work. Each job sends at most one request, so a batch can stop between any two jobs. */
export interface Job {
  do: string;
  url: string;
  hop?: number;
  depth?: number;
  rule?: string;
  name?: string;
  known?: string[];
}

export interface Check {
  tested: number;
  /** Tests that could not be done. One is enough to keep the check from counting as passed. */
  missed: number;
  reason: string;
  found: { url: string; evidence: string }[];
  /** Further matches that are counted but not stored. */
  more: number;
}

/** Everything that must survive between function calls. Response bodies are never stored. */
export interface ScanState {
  /** Changes on every save, so two saves never have identical content and the same storage tag. */
  rev: number;
  id: string;
  owner: string;
  mode: Mode;
  target: string;
  host: string;
  proof?: Proof;
  proofMisses: number;
  startedAt: number;
  finishedAt: number;
  busyUntil: number;
  step: number;
  planned: boolean;
  queue: Job[];
  done: number;
  used: number;
  lastAt: number;
  refusals: number;
  stopReason: string;
  checks: Record<string, Check>;
  notes: string[];
  /** Whether the site answers on HTTPS. Null until that is known. */
  https: boolean | null;
  page: string;
  pages: string[];
  directories: string[];
  links: Job[];
  seen: string[];
  /** Addresses behind links such as "Delete". They are never requested, whatever other links call them. */
  unsafe: string[];
  parameters: { url: string; name: string; known: Record<string, string[]> }[];
  signals: Record<string, string>;
  timings: number[];
}

export function newScan(target: URL, mode: Mode, owner: string, proof?: Proof, now = Date.now()): ScanState {
  return {
    rev: 0,
    id: `${now.toString(36)}-${randomBytes(18).toString("base64url")}`,
    owner,
    mode,
    target: target.href,
    host: target.hostname,
    proof,
    proofMisses: 0,
    startedAt: now,
    finishedAt: 0,
    busyUntil: 0,
    step: 0,
    planned: false,
    queue: [],
    done: 0,
    used: 0,
    lastAt: 0,
    refusals: 0,
    stopReason: "",
    checks: {},
    notes: [],
    https: null,
    page: "",
    pages: [],
    directories: [],
    links: [],
    seen: [],
    unsafe: [],
    parameters: [],
    signals: {},
    timings: [],
  };
}

export interface Step {
  label: string;
  mode: Mode;
  /** The kinds of facts this step collects. They tie each rule to the step that decides it. */
  subjects: Subject[];
  plan(scan: Scan): Job[];
  /** Does one job. Returned jobs run next, before the rest of the queue. */
  work: Record<string, (scan: Scan, job: Job) => Promise<Job[] | void>>;
}

const MAX_STORED = 10;
const MAX_REFUSALS = 3;
// "Too many requests", "unavailable", and the errors gateways and CDNs give when the server behind them fails.
const OVERLOADED = [429, 502, 503, 504, 520, 521, 522, 523, 524];

/** Text from the target that is safe to store and show. Cut first, because masking long text is slow. */
const shown = (evidence: string, limit?: number) => clean(redact(evidence.slice(0, 2000)), limit);

/** One scan during one batch: the saved state plus the client and rules needed to continue it. */
export class Scan {
  readonly state: ScanState;
  readonly rules: Rule[];
  readonly client: Client;

  constructor(state: ScanState, rules: Rule[], client: Client) {
    this.state = state;
    this.rules = rulesFor(state.mode, rules);
    this.client = client;
  }

  on(subject: Subject): Rule[] {
    return this.rules.filter((rule) => rule.on === subject);
  }

  /** The target's address for a scheme. A custom port (local targets only) belongs to the scheme it was given with. */
  origin(scheme: "http" | "https"): string {
    const target = new URL(this.state.target);
    return target.protocol === `${scheme}:` ? target.origin : `${scheme}://${target.hostname}`;
  }

  handshake(url: string, versions?: Parameters<Client["handshake"]>[1]): Promise<TlsInfo> {
    this.#assertRunning();
    return this.client.handshake(new URL(url), versions);
  }

  #assertRunning(): void {
    if (this.state.stopReason) throw new BudgetSpent(this.state.stopReason);
  }

  async fetch(url: string, options?: RequestOptions): Promise<Reply> {
    this.#assertRunning();
    const reply = await this.client.request(url, options);
    this.#observe(reply);
    if (!OVERLOADED.includes(reply.status)) {
      this.state.refusals = 0;
      return reply;
    }
    // The target wants less traffic or is failing. Repeated answers like this end the scan instead of pushing on.
    if (++this.state.refusals >= MAX_REFUSALS) this.state.stopReason = `the site kept answering with status ${reply.status}, so the scan backed off`;
    throw new RequestFailed(`status ${reply.status}`);
  }

  /** The job for the next hop of a redirect, or null when the reply is final. Throws when it may not be followed. */
  nextHop(job: Job, reply: Reply): Job | null {
    const next = redirectOf(reply);
    if (!next) return null;
    if (this.state.mode === "active" && next.hostname !== this.state.host) {
      throw new RequestFailed(`it redirects to ${next.hostname}, which is outside the verified hostname`);
    }
    if ((job.hop ?? 0) >= LIMITS.redirects) throw new RequestFailed(`more than ${LIMITS.redirects} redirects`);
    // shortcut: if a batch ends here, this address is stored whole, even with a secret, until the next batch opens it.
    return { ...job, url: next.href, hop: (job.hop ?? 0) + 1 };
  }

  /** Judges what every response can show, whichever step asked for it. */
  #observe(reply: Reply): void {
    this.state.timings.push(reply.ms);
    const facts = replyFacts(reply);
    this.signal("response", facts);
    for (const cookie of cookieFacts(reply)) this.judge("cookie", cookie);
    for (const rule of this.rules) if (rule.watch) this.judgeRule(rule, facts);
  }

  /** Remembers the first response that shows each sign of DDoS readiness. */
  signal(subject: Subject, facts: Facts): void {
    for (const rule of this.on(subject)) {
      if (this.state.signals[rule.id]) continue;
      const result = evaluate(rule, facts);
      if (result) this.state.signals[rule.id] = shown(result.evidence, 120);
    }
  }

  judge(subject: Subject, facts: Facts, reason?: string): void {
    for (const rule of this.on(subject)) this.judgeRule(rule, facts, [], reason);
  }

  judgeRule(rule: Rule, facts: Facts, known: string[] = [], reason = "the needed data was not available"): void {
    const check = this.#check(rule);
    // An absent header, for example, cannot have a weak value. That it is absent is for another rule to judge.
    if (rule.needs && !facts[rule.needs]) return;
    const result = evaluate(rule, facts, known);
    if (result === undefined) return this.miss([rule], reason);
    check.tested++;
    if (!result) return;
    const found = { url: displayUrl(facts.url), evidence: shown(result.evidence) };
    // The same cookie, script or form usually appears on many pages. It is reported once.
    const shared = ["cookie", "form", "resource"].includes(rule.on);
    if (check.found.some((item) => item.evidence === found.evidence && (shared || item.url === found.url))) return;
    if (check.found.length < MAX_STORED) check.found.push(found);
    else check.more++;
  }

  miss(rules: Rule[] | Subject[], reason: string): void {
    for (const item of rules) {
      for (const rule of typeof item === "string" ? this.on(item) : [item]) {
        const check = this.#check(rule);
        check.missed++;
        check.reason = clean(reason, 200);
      }
    }
  }

  note(text: string): void {
    const note = clean(text);
    if (!this.state.notes.includes(note)) this.state.notes.push(note);
  }

  #check(rule: Rule): Check {
    return (this.state.checks[rule.id] ??= { tested: 0, missed: 0, reason: "", found: [], more: 0 });
  }
}

export const rulesFor = (mode: Mode, rules: Rule[]): Rule[] => rules.filter((rule) => rule.scan !== "active" || mode === "active");
export const stepsFor = (mode: Mode, steps: Step[]): Step[] => steps.filter((step) => step.mode === "passive" || mode === "active");

/**
 * Works through the scan until `deadline` or the end of a step, so that the page can show each step. Saves after
 * every job that sent a request. The save falls into the pause between two requests, so it costs no time, and a
 * crash loses at most one job.
 */
export async function runBatch(scan: Scan, allSteps: Step[], deadline: number, save: () => Promise<void>): Promise<void> {
  const { state, client } = scan;
  const steps = stepsFor(state.mode, allSteps);
  const usedAtStart = client.used;
  let first = true;
  for (;;) {
    const step = steps[state.step];
    if (!step) break;
    if (!state.planned) {
      state.queue = step.plan(scan);
      state.planned = true;
      state.done = 0;
    }
    const job = state.queue[0];
    if (!job) {
      state.step++;
      state.planned = false;
      if (client.used > usedAtStart && steps[state.step]) return;
      continue;
    }
    if (!first && Date.now() + timeNeeded(state) > deadline) return;
    // The first job of a batch had all the time a batch can offer, so running out now is the target's doing.
    client.final = first;
    const usedBefore = client.used;
    try {
      const next = await step.work[job.do]!(scan, job);
      state.queue.shift();
      if (next) state.queue.unshift(...next);
    } catch (error) {
      if (error instanceof OutOfTime) return;
      state.queue.shift();
      scan.miss(rulesOfJob(scan, step, job), reasonFor(error));
    } finally {
      state.used = client.used;
      state.lastAt = client.lastAt;
    }
    first = false;
    state.done++;
    if (client.used > usedBefore) await save();
  }
  state.finishedAt = Date.now();
}

/** Starts another job only when a target as slow as this one would probably finish it in time. */
function timeNeeded(state: ScanState): number {
  return Math.min(5000, LIMITS.gapMs + Math.max(500, 3 * (state.timings.at(-1) ?? 0)));
}

/** Gives up on the next job, after a function call that died while it was running. */
export function skipJob(scan: Scan, allSteps: Step[], reason: string): void {
  const step = stepsFor(scan.state.mode, allSteps)[scan.state.step];
  const job = scan.state.queue.shift();
  if (step && job) scan.miss(rulesOfJob(scan, step, job), reason);
}

/** A job's own rule, or every rule of the step when the job collects shared facts. */
function rulesOfJob(scan: Scan, step: Step, job: Job): Rule[] {
  if (job.rule) return scan.rules.filter((rule) => rule.id === job.rule);
  const subjects = step.subjects.includes(job.do as Subject) ? [job.do as Subject] : step.subjects;
  return subjects.flatMap((subject) => scan.on(subject));
}

export function reasonFor(error: unknown): string {
  if (error instanceof RequestFailed || error instanceof BudgetSpent || error instanceof BlockedTarget) return error.message;
  console.error("Unexpected error in a scan job:", error);
  return "an internal error occurred";
}
