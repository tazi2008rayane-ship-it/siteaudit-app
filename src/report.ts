import { SEVERITIES } from "./rules/rules.ts";
import type { Summary } from "./scan/summary.ts";

const WIDTH = 80;
const LABEL = 13;

/**
 * One line of plain text. Text from the target cannot start a line of its own, move the cursor or change the
 * reading direction. Characters that may not be one column wide are written as their code, to keep the layout.
 */
function plain(text: string): string {
  return text.replace(/\s+/g, " ").trim().replace(/[^\x20-\x7E\u00A1-\u00AC\u00AE-\u024F]/gu, (character) =>
    `\\u{${character.codePointAt(0)!.toString(16).toUpperCase()}}`);
}

/** Wraps at 80 columns. Words that are too long for a line, such as addresses, are split. */
function wrap(text: string, first = "", rest = " ".repeat(first.length)): string[] {
  const lines: string[] = [];
  let line = first;
  let empty = true;
  for (let word of plain(text).split(" ")) {
    if (!empty && line.length + 1 + word.length > WIDTH) {
      lines.push(line);
      line = rest;
      empty = true;
    }
    if (!empty) line += " ";
    while (line.length + word.length > WIDTH) {
      const room = WIDTH - line.length;
      lines.push(line + word.slice(0, room));
      word = word.slice(room);
      line = rest;
    }
    line += word;
    empty = false;
  }
  return [...lines, line.trimEnd()];
}

const field = (label: string, value: string, indent = "") => wrap(value, `${indent}${`${label}:`.padEnd(LABEL)}`);
const heading = (title: string) => ["", "", title, "-".repeat(WIDTH)];
const bullets = (items: string[], none: string) => (items.length ? items.flatMap((item) => wrap(item, "- ")) : [none]);
const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

export function reportName({ host, startedAt }: Pick<Summary, "host" | "startedAt">): string {
  return `siteaudit-${host.replace(/[^a-z0-9.-]+/gi, "-").replace(/^-|-$/g, "")}-${new Date(startedAt).toISOString().slice(0, 10)}.txt`;
}

export function report(summary: Summary, repository: string): string {
  const { findings, readiness, passed, unfinished } = summary;
  const time = `${new Date(summary.startedAt).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  const lines = [
    "=".repeat(WIDTH),
    "SITEAUDIT SECURITY REPORT",
    "=".repeat(WIDTH),
    ...field("Target", summary.target),
    ...field("Date", time),
    ...field("Scan type", summary.mode),
    ...field("Duration", `${summary.seconds} ${summary.seconds === 1 ? "second" : "seconds"}`),
    ...field("Scanner", repository),

    ...heading("SUMMARY"),
    ...field("Grade", summary.grade ? `${summary.grade} (${summary.score} of 100 points)` : "none"),
    ...field("Findings", SEVERITIES.map((severity) => `${summary.counts[severity]} ${severity}`).join(", ")),
    ...(summary.notes.length ? ["", ...bullets(summary.notes, "")] : []),

    ...heading("FINDINGS, MOST SEVERE FIRST"),
    ...(findings.length ? [] : ["No problems found by the completed checks."]),
    ...findings.flatMap((finding, index) => [
      ...(index ? [""] : []),
      ...wrap(finding.name, `${index + 1}. `),
      ...field("Severity", capital(finding.severity), "   "),
      ...field("Confidence", capital(finding.confidence), "   "),
      ...finding.places.flatMap((place) => [...field("URL", place.url, "   "), ...field("Evidence", place.evidence, "   ")]),
      ...(finding.more ? field("Also", `${finding.more} more places`, "   ") : []),
      ...field("Why", finding.why, "   "),
      ...field("How to fix", finding.fix, "   "),
      ...(finding.reference ? field("Read more", finding.reference, "   ") : []),
    ]),

    ...heading("DDOS READINESS"),
    ...field("Rating", readiness.rating),
    ...wrap(readiness.notice),
    "",
    "Signs found:",
    ...bullets(readiness.signs.map(({ name, evidence }) => `${name}: ${evidence}`), "None."),
    ...(readiness.advice.length ? ["", "Recommendations:", ...bullets(readiness.advice, "")] : []),

    ...heading(`CHECKS PASSED (${passed.length})`),
    ...bullets(passed, "None."),
    ...heading(`CHECKS NOT COMPLETED (${unfinished.length})`),
    ...bullets(unfinished.map(({ name, reason }) => `${name}: ${reason}`), "None."),

    ...heading("LIMITS"),
    ...wrap(summary.limits),
  ];
  return `${lines.join("\n")}\n`;
}
