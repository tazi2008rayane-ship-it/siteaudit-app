import { randomBytes } from "node:crypto";
import { redirectOf, RequestFailed } from "../net/client.ts";
import { type Facts, fill, type Subject } from "../rules/rules.ts";
import { collect, CRAWL, hasHeaders, isSafeLink, judgeContent } from "./crawl.ts";
import type { Job, Scan, Step } from "./engine.ts";
import { isHtml, replyFacts } from "./facts.ts";
import { readHtml } from "./html.ts";

const CRAWL_REQUESTS = 40;
const CROSS_ORIGIN_PAGES = 5;
const random = () => randomBytes(5).toString("hex");

/** The first `limit` items. When there are more, the report has to say so. */
function first<T>(scan: Scan, limit: number, items: T[], what: string): T[] {
  if (items.length > limit) scan.note(`Only the first ${limit} ${what}.`);
  return items.slice(0, limit);
}

/** Without a single readable page there is nothing to build these tests on, which is not the same as passing them. */
function needsPages(scan: Scan, subject: Subject, plan: () => Job[]): Job[] {
  if (scan.state.pages.length) return plan();
  scan.miss([subject], "no page on this hostname could be read");
  return [];
}

export const activeSteps: Step[] = [
  {
    label: "Finding pages on this hostname",
    mode: "active",
    // Later steps build on these pages, so a page that cannot be read leaves their checks incomplete too.
    subjects: ["cookie", "form", "resource", "directory", "crawled", "parameter"],
    plan: (scan) => scan.state.links.splice(0),
    work: {
      async crawl(scan, job) {
        const { state } = scan;
        if (state.unsafe.includes(job.url)) return;
        // Past the last limit, not every link that must not be opened could be remembered.
        if (state.pages.length >= CRAWL.pages || state.done >= CRAWL_REQUESTS || state.unsafe.length >= CRAWL.unsafe) {
          scan.note(`The scan read ${state.pages.length} pages and then reached a limit. Other pages were not tested.`);
          state.queue.length = 1; // Only this job is left, and it ends here.
          return;
        }
        const reply = await scan.fetch(job.url);
        const redirect = redirectOf(reply);
        if (redirect && redirect.hostname !== state.host) return; // A link to another site, which is not part of the scan.
        const hop = scan.nextHop(job, reply);
        if (hop) return state.seen.includes(hop.url) || !isSafeLink(new URL(hop.url)) ? undefined : [hop];
        if (reply.status !== 200) return;
        // Other content, such as JSON, has no links but can still have flaws.
        const page = readHtml(isHtml(reply) ? reply.body.toString("utf8") : "", reply.url);
        judgeContent(scan, reply, page);
        collect(scan, reply, page, job.depth ?? 0);
        // New links go to the end of the queue, so pages near the start page are read first.
        state.queue.push(...state.links.splice(0));
      },
    },
  },
  {
    label: "Exposed files and error pages",
    mode: "active",
    subjects: ["path"],
    plan: (scan) => scan.on("path").flatMap((rule) => rule.paths.map((path) => ({
      do: "path",
      rule: rule.id,
      url: new URL(fill(path, { host: scan.state.host, random: random() }), scan.state.page || scan.state.target).href,
    }))),
    work: {
      async path(scan, job) {
        const rule = ruleOf(scan, job);
        const reply = await scan.fetch(job.url, { headers: rule.headers, maxBytes: rule.maxBytes });
        // A site that refuses its own start page may be blocking the scanner, so a refusal here proves nothing.
        if (!scan.state.page && [401, 403].includes(reply.status)) throw new RequestFailed(`status ${reply.status}`);
        scan.judgeRule(rule, replyFacts(reply));
      },
    },
  },
  {
    label: "Directory listings",
    mode: "active",
    subjects: ["directory"],
    plan: (scan) => needsPages(scan, "directory", () => {
      const untested = scan.state.directories.filter((url) => !scan.state.pages.includes(url) && !scan.state.unsafe.includes(url));
      return first(scan, CRAWL.directories, untested, "folders were checked for directory listings").map((url) => ({ do: "directory", url }));
    }),
    work: {
      async directory(scan, job) {
        scan.judge("directory", replyFacts(await scan.fetch(job.url)));
      },
    },
  },
  {
    label: "Cross-origin access",
    mode: "active",
    subjects: ["crawled"],
    plan: (scan) => needsPages(scan, "crawled", () => {
      const isApi = (url: string) => /api|graphql|json|rest/i.test(new URL(url).pathname);
      const pages = scan.state.pages.filter((url) => !scan.state.unsafe.includes(url)).toSorted((a, b) => Number(isApi(b)) - Number(isApi(a)));
      const chosen = first(scan, CROSS_ORIGIN_PAGES, pages, "pages were checked for cross-origin access");
      return scan.on("crawled").filter(hasHeaders).flatMap((rule) => chosen.map((url) => ({ do: "crawled", rule: rule.id, url })));
    }),
    work: {
      async crawled(scan, job) {
        const rule = ruleOf(scan, job);
        const values = { random: random() };
        const headers = Object.fromEntries(Object.entries(rule.headers).map(([name, value]) => [name, fill(value, values)]));
        scan.judgeRule(rule, { ...replyFacts(await scan.fetch(job.url, { headers })), ...values });
      },
    },
  },
  {
    label: "Input handling",
    mode: "active",
    subjects: ["parameter"],
    plan: (scan) => needsPages(scan, "parameter", () => scan.state.parameters
      .filter(({ url }) => !scan.state.unsafe.includes(url))
      .flatMap(({ url, name, known }) =>
        scan.on("parameter").map((rule) => ({ do: "parameter", rule: rule.id, url, name, known: known[rule.id] })))),
    work: {
      async parameter(scan, job) {
        const rule = ruleOf(scan, job);
        const url = new URL(job.url);
        const name = job.name!;
        const values: Facts = { url: job.url, parameter: name, original: url.searchParams.get(name) ?? "", marker: `sa${random()}` };
        url.searchParams.set(name, fill(rule.value, values));
        scan.judgeRule(rule, { ...values, ...replyFacts(await scan.fetch(url.href)) }, job.known);
      },
    },
  },
];

const ruleOf = (scan: Scan, job: Job) => scan.rules.find((rule) => rule.id === job.rule)!;
