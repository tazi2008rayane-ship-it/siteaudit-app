import type { Rule, SignalGroup } from "../rules/rules.ts";
import type { ScanState, Step } from "./engine.ts";

export const READINESS_NOTICE = "This is an estimate from outside. It cannot prove that a site is safe from DDoS attacks.";

/** What to do when no sign of a kind was found. */
const ADVICE: Record<SignalGroup, string> = {
  protection: "Put a CDN or a DDoS protection service in front of the site. Several have free plans. Then let your server accept traffic from that service only.",
  "cache-hit": "Let a CDN or another cache answer repeated requests, so that they never reach your server.",
  "rate-limit": "Limit how many requests one visitor can send, above all for search, login and API addresses. Many sites do this without a visible header, so check your settings first.",
  caching: "Send Cache-Control with a max-age for pages and files that are the same for every visitor.",
  compression: "Turn on gzip or Brotli compression for text, so that each answer uses less bandwidth.",
  "response-time": "Find out why answers are slow. Slow pages are the easiest to overload.",
};

/** Sends no requests: it only looks at how quickly the site answered the ones the other steps needed. */
export const readinessStep: Step = {
  label: "DDoS readiness",
  mode: "passive",
  subjects: ["timing"],
  plan: (scan) => (scan.state.timings.length ? [{ do: "timing", url: scan.state.page || scan.state.target }] : []),
  work: {
    async timing(scan, job) {
      const sorted = scan.state.timings.toSorted((a, b) => a - b);
      scan.signal("timing", { url: job.url, "median-ms": sorted[Math.floor(sorted.length / 2)], samples: sorted.length });
    },
  },
};

export interface Readiness {
  rating: "Good signs" | "Partial" | "No visible protection" | "Not assessed";
  signs: { name: string; evidence: string }[];
  advice: string[];
  notice: string;
}

/**
 * Good signs: a protection service and at least two other signs. Partial: a protection service alone,
 * or answers from a cache or rate limiting, which also keep load away from the server.
 */
export function readiness(state: ScanState, rules: Rule[]): Readiness {
  const kinds = Object.keys(ADVICE) as SignalGroup[];
  const found = kinds.flatMap((kind) => rules.filter((rule) => rule.group === kind && state.signals[rule.id] !== undefined));
  const groups = new Set(found.map((rule) => rule.group));
  let rating: Readiness["rating"] = "No visible protection";
  if (!state.timings.length) rating = "Not assessed";
  else if (groups.has("protection") && groups.size >= 3) rating = "Good signs";
  else if (groups.has("protection") || groups.has("cache-hit") || groups.has("rate-limit")) rating = "Partial";
  return {
    rating,
    signs: found.map((rule) => ({ name: rule.name, evidence: state.signals[rule.id]! })),
    advice: rating === "Not assessed" ? [] : kinds.filter((kind) => !groups.has(kind)).map((kind) => ADVICE[kind]),
    notice: READINESS_NOTICE,
  };
}
