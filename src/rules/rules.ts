import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { parse } from "yaml";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** What a rule can examine, per kind of scan. The engine collects these; rules only judge them. */
const SUBJECTS = {
  passive: ["http", "tls", "tls-legacy", "page", "cookie", "form", "resource", "security-txt"],
  active: ["path", "directory", "crawled", "parameter"],
  ddos: ["response", "timing"],
} as const;
export type Subject = (typeof SUBJECTS)[keyof typeof SUBJECTS][number];
const GROUPS = ["protection", "caching", "cache-hit", "compression", "rate-limit", "response-time"] as const;
export type SignalGroup = (typeof GROUPS)[number];

type Value = string | number | boolean;
/** Everything known about one examined thing, as flat fields. Header fields are named `header.<name>`. */
export type Facts = { url: string } & Record<string, Value | undefined>;

export interface Matcher {
  part: string;
  exists?: boolean;
  is?: Value;
  in?: Value[];
  below?: number;
  above?: number;
  words?: string[];
  regex?: RegExp[];
  not?: boolean;
  /** Only count text that is missing from the normal response. */
  new?: boolean;
}

export interface Rule {
  id: string;
  scan: keyof typeof SUBJECTS;
  on: Subject;
  /** The finding's title. */
  name: string;
  /** What is true when the rule finds nothing. Used for passed and unfinished checks. */
  check: string;
  severity: Severity;
  confidence: "confirmed" | "possible";
  why: string;
  fix: string;
  reference: string;
  group?: SignalGroup;
  /** Part that must exist for the rule to apply. Without it there is nothing to test. */
  needs: string;
  paths: string[];
  headers: Record<string, string>;
  /** Value sent in a tested parameter. */
  value: string;
  maxBytes?: number;
  /** Also judge every other page the active scan receives. */
  watch: boolean;
  match: "all" | "any";
  matchers: Matcher[];
  evidence: string;
}

const OPERATORS = ["exists", "is", "in", "below", "above", "words", "regex"] as const;
const RULE_KEYS = [
  "id", "scan", "on", "name", "check", "severity", "confidence", "why", "fix", "reference", "group",
  "needs", "paths", "headers", "value", "max-bytes", "watch", "match", "matchers", "evidence",
];
const MATCHER_KEYS = ["part", ...OPERATORS, "not", "new", "ignore-case"];

/** Checks one parsed YAML document and returns a usable rule, or throws an error that says what to change. */
export function toRule(source: unknown, file: string): Rule {
  const fail = (message: string): never => {
    throw new Error(`${file}: ${message}`);
  };
  const isObject = (value: unknown): value is Record<string, unknown> =>
    typeof value === "object" && value !== null && !Array.isArray(value);
  if (!isObject(source)) return fail("the file must contain one rule");
  const raw = source;
  const unknown = Object.keys(raw).find((key) => !RULE_KEYS.includes(key));
  if (unknown) fail(`unknown key "${unknown}"`);
  const text = (key: string, required = true): string => {
    const value = raw[key];
    if (value === undefined && !required) return "";
    if (typeof value !== "string" || !value.trim()) return fail(`"${key}" must be text`);
    return value.trim();
  };
  const oneOf = <T extends string>(key: string, allowed: readonly T[]): T => {
    const value = raw[key];
    return allowed.includes(value as T) ? (value as T) : fail(`"${key}" must be one of: ${allowed.join(", ")}`);
  };

  const id = text("id");
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(id)) fail(`"id" may only contain lowercase letters, digits and dashes`);
  if (basename(file).replace(/\.yaml$/, "") !== id) fail(`the file must be named ${id}.yaml`);
  const scan = oneOf("scan", ["passive", "active", "ddos"] as const);
  const on = oneOf<Subject>("on", SUBJECTS[scan]);
  const signal = scan === "ddos";

  const paths = (raw.paths ?? []) as string[];
  if (!Array.isArray(paths) || paths.some((path) => typeof path !== "string" || !path.startsWith("/"))) {
    fail(`"paths" must be a list of paths that start with /`);
  }
  if ((on === "path") !== paths.length > 0) fail(`"paths" is needed for "on: path" and only allowed there`);
  const headers = (raw.headers ?? {}) as Record<string, string>;
  if (!isObject(headers) || Object.values(headers).some((value) => typeof value !== "string")) fail(`"headers" must map names to text`);
  if (Object.keys(headers).some((name) => /^(host|cookie|authorization|user-agent|content-length)$/i.test(name))) {
    fail("a rule may not set Host, Cookie, Authorization, User-Agent or Content-Length");
  }
  if ((on === "parameter") !== (raw.value !== undefined)) fail(`"value" is needed for "on: parameter" and only allowed there`);
  const maxBytes = raw["max-bytes"];
  if (maxBytes !== undefined && !(typeof maxBytes === "number" && maxBytes > 0)) fail(`"max-bytes" must be a positive number`);

  if (!Array.isArray(raw.matchers) || !raw.matchers.length) fail(`"matchers" must list at least one matcher`);
  const matchers = (raw.matchers as unknown[]).map((item, index): Matcher => {
    const where = `matcher ${index + 1}`;
    if (!isObject(item)) return fail(`${where} must be a set of keys`);
    const extra = Object.keys(item).find((key) => !MATCHER_KEYS.includes(key));
    if (extra) fail(`${where}: unknown key "${extra}"`);
    if (typeof item.part !== "string") fail(`${where}: "part" must name what to look at`);
    const used = OPERATORS.filter((key) => item[key] !== undefined);
    if (used.length !== 1) fail(`${where}: use exactly one of ${OPERATORS.join(", ")}`);
    for (const key of ["in", "words", "regex"]) {
      if (item[key] !== undefined && (!Array.isArray(item[key]) || !item[key].length)) fail(`${where}: "${key}" must be a list`);
    }
    if (item.new && !item.words && !item.regex) fail(`${where}: "new" only works with words or regex`);
    if (item.new && on !== "parameter") fail(`${where}: "new" only works with "on: parameter"`);
    const { "ignore-case": ignoreCase, regex, ...rest } = item;
    try {
      const compiled = (regex as string[] | undefined)?.map((pattern) => new RegExp(pattern, ignoreCase ? "gim" : "gm"));
      return { ...(rest as unknown as Matcher), ...(compiled && { regex: compiled }) };
    } catch (error) {
      return fail(`${where}: ${(error as Error).message}`);
    }
  });

  return {
    id,
    scan,
    on,
    name: text("name"),
    check: text("check", !signal),
    severity: signal ? "info" : oneOf("severity", SEVERITIES),
    confidence: signal ? "confirmed" : oneOf("confidence", ["confirmed", "possible"] as const),
    why: text("why", !signal),
    fix: text("fix", !signal),
    reference: text("reference", false),
    group: signal ? oneOf("group", GROUPS) : undefined,
    needs: text("needs", false),
    paths,
    headers,
    value: raw.value === undefined ? "" : text("value"),
    maxBytes: maxBytes as number | undefined,
    watch: raw.watch === true,
    match: raw.match === undefined ? "all" : oneOf("match", ["all", "any"] as const),
    matchers,
    evidence: text("evidence"),
  };
}

export function loadRules(directory = findTemplates()): Rule[] {
  const files = readdirSync(directory, { recursive: true, encoding: "utf8" }).filter((file) => file.endsWith(".yaml")).sort();
  const rules = files.map((file) => toRule(parse(readFileSync(join(directory, file), "utf8")), file));
  const ids = new Set(rules.map((rule) => rule.id));
  if (!rules.length || ids.size !== rules.length) throw new Error(`${directory}: rules are missing or two share an id`);
  return rules;
}

function findTemplates(): string {
  // Netlify copies the folder next to the bundled function, whose root is LAMBDA_TASK_ROOT.
  const roots = [process.env.LAMBDA_TASK_ROOT, process.cwd()].filter((root) => root !== undefined);
  const found = roots.map((root) => join(root, "templates")).find((path) => existsSync(path));
  if (!found) throw new Error(`No templates folder in ${roots.join(" or ")}`);
  return found;
}

/** Replaces {{name}} placeholders. */
export function fill(template: string, values: Record<string, Value | undefined>, missing = ""): string {
  return template.replace(/\{\{([\w.-]+)\}\}/g, (_, name: string) => String(values[name] ?? missing));
}

/** Text a matcher found: whole matches, or only the group named "show" when a pattern has one. */
function find(matcher: Matcher, value: string, facts: Facts, known: string[]): string[] {
  const found: string[] = [];
  for (const word of matcher.words ?? []) {
    const wanted = fill(word, facts);
    if (!known.includes(word) && wanted && value.toLowerCase().includes(wanted.toLowerCase())) found.push(wanted);
  }
  for (const pattern of matcher.regex ?? []) {
    if (known.includes(pattern.source)) continue;
    for (const match of value.matchAll(pattern)) {
      found.push(match.groups ? (match.groups.show ?? "") : match[0]);
      if (found.length >= 5) return found;
    }
  }
  return found;
}

/**
 * Judges one set of facts. Returns the evidence when the rule matches, null when it does not,
 * and undefined when a needed fact was never collected, so the check cannot count as passed.
 */
export function evaluate(rule: Rule, facts: Facts, known: string[] = []): { evidence: string } | null | undefined {
  const shown: string[] = [];
  let unknown = false;
  const holds = (matcher: Matcher): boolean => {
    const value = facts[matcher.part];
    if (value === undefined && !matcher.part.startsWith("header.") && matcher.exists === undefined) {
      unknown = true;
      return false;
    }
    let result: boolean;
    if (matcher.exists !== undefined) result = (value !== undefined && value !== "") === matcher.exists;
    else if (matcher.is !== undefined) result = value === matcher.is;
    else if (matcher.in) result = matcher.in.includes(value as Value);
    else if (matcher.below !== undefined) result = typeof value === "number" && value < matcher.below;
    else if (matcher.above !== undefined) result = typeof value === "number" && value > matcher.above;
    else {
      const found = find(matcher, String(value ?? ""), facts, matcher.new ? known : []);
      if (!matcher.not) shown.push(...found);
      result = found.length > 0;
    }
    return result !== (matcher.not === true);
  };
  const results = rule.matchers.map(holds);
  if (rule.match === "any" ? results.some(Boolean) : results.every(Boolean)) {
    return { evidence: fill(rule.evidence, { ...facts, match: [...new Set(shown)].join(", ") }, "(not set)") };
  }
  return unknown ? undefined : null;
}

/** The "new" patterns a normal response already contains. They prove nothing when they show up again later. */
export function knownPatterns(rule: Rule, facts: Facts): string[] {
  const known: string[] = [];
  for (const matcher of rule.matchers) {
    if (!matcher.new) continue;
    const value = String(facts[matcher.part] ?? "");
    for (const word of matcher.words ?? []) if (find({ part: "", words: [word] }, value, facts, []).length) known.push(word);
    for (const regex of matcher.regex ?? []) if (find({ part: "", regex: [regex] }, value, facts, []).length) known.push(regex.source);
  }
  return known;
}
