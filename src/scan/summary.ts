import { type Rule, SEVERITIES, type Severity, type Subject } from "../rules/rules.ts";
import { type Mode, rulesFor, type ScanState } from "./engine.ts";
import { type Readiness, readiness } from "./readiness.ts";
import { displayUrl } from "./redact.ts";

export const LIMITS_NOTICE =
  "Automated scans miss business logic and access control flaws, so this does not replace a manual penetration test.";

export interface Finding extends Pick<Rule, "name" | "severity" | "confidence" | "why" | "fix" | "reference"> {
  places: { url: string; evidence: string }[];
  /** Places that were counted but not kept. */
  more: number;
}

export interface Summary {
  target: string;
  /** Where the page was found after redirects, without its path. Empty when it could not be read. */
  origin: string;
  host: string;
  mode: Mode;
  startedAt: number;
  seconds: number;
  /** A to F, or null when the page could not be read. */
  grade: string | null;
  score: number;
  counts: Record<Severity, number>;
  findings: Finding[];
  readiness: Readiness;
  passed: string[];
  unfinished: { name: string; reason: string }[];
  notes: string[];
  limits: string;
}

const COST: Record<Severity, number> = { critical: 40, high: 20, medium: 10, low: 4, info: 0 };
const LETTERS: [string, number][] = [["A", 90], ["B", 75], ["C", 60], ["D", 40]];
// The worst finding also limits the grade, so that many good settings cannot hide one serious flaw.
const CEILING = {
  confirmed: { critical: 39, high: 74, medium: 89, low: 100, info: 100 },
  possible: { critical: 74, high: 89, medium: 100, low: 100, info: 100 },
};

/** The formula is explained in the README. Keep the two in step. */
export function grade(findings: Pick<Finding, "severity" | "confidence">[]): { letter: string; score: number } {
  let score = 100;
  let ceiling = 100;
  for (const { severity, confidence } of findings) {
    score -= COST[severity] / (confidence === "possible" ? 2 : 1);
    ceiling = Math.min(ceiling, CEILING[confidence][severity]);
  }
  score = Math.max(0, Math.min(score, ceiling));
  return { score, letter: LETTERS.find(([, from]) => score >= from)?.[0] ?? "F" };
}

// It is normal that a site has none of these. Any other check without a result was never reached.
const OPTIONAL: Subject[] = ["cookie", "form", "resource", "directory", "crawled", "parameter"];

export function summarize(state: ScanState, allRules: Rule[]): Summary {
  const rules = rulesFor(state.mode, allRules);
  const findings: Finding[] = [];
  const passed: string[] = [];
  const unfinished: Summary["unfinished"] = [];
  for (const rule of rules) {
    if (rule.scan === "ddos") continue;
    const check = state.checks[rule.id];
    const { tested, missed, reason, found, more } = check ?? { tested: 0, missed: 0, reason: "", found: [], more: 0 };
    if (found.length) {
      const { name, severity, confidence, why, fix, reference } = rule;
      findings.push({ name, severity, confidence, why, fix, reference, places: found, more });
    }
    if (missed) unfinished.push({ name: rule.check, reason: tested ? `${missed} of ${tested + missed} tests failed: ${reason}` : reason });
    else if (!check && !OPTIONAL.includes(rule.on)) unfinished.push({ name: rule.check, reason: "the scan did not get this far" });
    else if (!found.length) passed.push(tested ? rule.check : `${rule.check} (nothing to test)`);
  }
  findings.sort((a, b) => rank(a) - rank(b));

  const notes = [...state.notes];
  if (state.stopReason) notes.push(`The scan ended early: ${state.stopReason}.`);
  if (!state.page) notes.push("The page could not be read, so there is no grade.");
  else if (unfinished.length) notes.push("Some checks were not completed. They do not count in the grade.");

  const { letter, score } = grade(findings);
  return {
    target: displayUrl(state.target),
    origin: state.page && new URL(state.page).origin,
    host: state.host,
    mode: state.mode,
    startedAt: state.startedAt,
    seconds: Math.max(1, Math.round((state.finishedAt - state.startedAt) / 1000)),
    grade: state.page ? letter : null,
    score,
    counts: Object.fromEntries(SEVERITIES.map((severity) => [severity, findings.filter((item) => item.severity === severity).length])) as Summary["counts"],
    findings,
    readiness: readiness(state, rules),
    passed,
    unfinished,
    notes,
    limits: LIMITS_NOTICE,
  };
}

const rank = ({ severity, confidence }: Finding) => SEVERITIES.indexOf(severity) * 2 + (confidence === "possible" ? 1 : 0);
