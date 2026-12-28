import type { Reply } from "../net/client.ts";
import { knownPatterns, type Rule } from "../rules/rules.ts";
import type { Job, Scan } from "./engine.ts";
import { formFacts, replyFacts, resourceFacts } from "./facts.ts";
import type { Page } from "./html.ts";
import { dropSecrets } from "./redact.ts";

export const CRAWL = { pages: 30, depth: 2, directories: 10, parameters: 15, variants: 3, unsafe: 1000 };
const MAX_URL = 500;

// Following these links could log someone out, delete something or change an order. The words are matched
// in the address and in the link's own text, in the languages such links most often use.
const UNSAFE_LINK =
  /(?:log|sign)[-_\s]?(?:out|off)\b|(?:^|[^a-z])(?:delete|remove|destroy|erase|purge|drop|unsubscribe|deactivate|disable|uninstall|revoke|cancel|reset|terminate)|add[-_\s]?to[-_\s]?(?:cart|basket)|checkout|d[eé]connexion|supprimer|effacer|d[eé]sabonner|cerrar[-_\s]?sesi[oó]n|eliminar|borrar|abmelden|l[oö]schen/i;
// Downloads are never pages, and following them only spends requests.
const NOT_A_PAGE =
  /\.(?:jpe?g|png|gif|webp|avif|svg|ico|bmp|css|m?js|map|json|xml|txt|csv|pdf|docx?|xlsx?|pptx?|zip|gz|tgz|bz2|7z|rar|tar|exe|dmg|apk|iso|mp[34]|webm|ogg|wav|mov|avi|woff2?|ttf|otf|eot)$/i;

export const hasHeaders = (rule: Rule) => Object.keys(rule.headers).length > 0;

export function isSafeLink(url: URL, text = ""): boolean {
  let address = url.pathname + url.search;
  try {
    address = decodeURIComponent(address);
  } catch {
    // Not valid percent-encoding. The raw text is checked instead.
  }
  return !UNSAFE_LINK.test(address) && !UNSAFE_LINK.test(text);
}

/** Judges what a page loads and where its forms go. */
export function judgeContent(scan: Scan, reply: Reply, page: Page): void {
  for (const facts of formFacts(reply.url, page)) scan.judge("form", facts);
  for (const facts of resourceFacts(reply.url, page)) scan.judge("resource", facts, "the page was not loaded over HTTPS");
  if (reply.truncated || page.partial) scan.miss(["form", "resource"], "a page is very large, so only its first part was examined");
}

/** Remembers what later active steps need from a page: links, directories and GET parameters. */
export function collect(scan: Scan, reply: Reply, page: Page, depth: number): void {
  const { state } = scan;
  // Secrets in addresses are neither stored nor sent again, because opening a link with a one-time token could use it up.
  const withoutSecrets = (url: URL) => {
    if (dropSecrets(url)) scan.note("GET parameters whose names suggest a secret, such as token, were left out.");
    return url;
  };
  const here = withoutSecrets(new URL(reply.url));
  if (state.pages.includes(here.href)) return;
  state.pages.push(here.href);
  if (!state.seen.includes(here.href)) state.seen.push(here.href);
  const facts = replyFacts(reply);
  if (here.pathname.endsWith("/")) scan.judge("directory", facts);
  // Rules that send no header of their own need no second request.
  for (const rule of scan.on("crawled")) if (!hasHeaders(rule)) scan.judgeRule(rule, facts);

  for (const name of new Set(here.searchParams.keys())) {
    const taken = state.parameters.some((item) => item.name === name && new URL(item.url).pathname === here.pathname);
    if (taken) continue;
    if (state.parameters.length >= CRAWL.parameters) {
      scan.note(`Only the first ${CRAWL.parameters} GET parameters were tested.`);
      continue;
    }
    const known = Object.fromEntries(scan.on("parameter").map((rule) => [rule.id, knownPatterns(rule, facts)]));
    state.parameters.push({ url: here.href, name, known });
  }

  // Both schemes serve the same pages, so everything is read over the scheme of the page itself.
  const local = (url: URL) => withoutSecrets(new URL(url.pathname + url.search, here.origin));
  const usable = (url: URL) => url.href.length <= MAX_URL && url.hostname === state.host
    && url.port === new URL(scan.origin(url.protocol === "https:" ? "https" : "http")).port;
  const links: URL[] = [];
  for (const { url, text } of page.links) {
    if (!usable(url)) continue;
    const address = local(url);
    if (isSafeLink(url, text)) links.push(address);
    else if (!state.unsafe.includes(address.href)) state.unsafe.push(address.href);
  }
  for (const url of [here, ...page.resources.map((item) => item.url), ...links]) {
    if (!usable(url)) continue;
    const parts = url.pathname.split("/").slice(1, -1);
    for (let i = parts.length; i > 0; i--) {
      const directory = `${here.origin}/${parts.slice(0, i).join("/")}/`;
      if (state.directories.length < 50 && !state.directories.includes(directory) && isSafeLink(new URL(directory))) state.directories.push(directory);
    }
  }

  for (const target of links) {
    if (NOT_A_PAGE.test(target.pathname) || state.seen.includes(target.href) || state.unsafe.includes(target.href)) continue;
    if (depth >= CRAWL.depth) {
      scan.note(`Pages more than ${CRAWL.depth} links away from the start page were not read.`);
      return;
    }
    // Pages that differ only in parameter values, such as ?id=1 to ?id=500, are sampled.
    const shape = `${target.pathname}?${[...new Set(target.searchParams.keys())].sort().join("&")}`;
    const variants = state.seen.filter((item) => item === shape).length;
    if (variants >= CRAWL.variants || state.seen.length > 400) continue;
    state.seen.push(target.href, shape);
    state.links.push({ do: "crawl", url: target.href, depth: depth + 1 } satisfies Job);
  }
}
