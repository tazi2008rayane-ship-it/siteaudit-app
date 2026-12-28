import { headerValues, type Reply } from "../net/client.ts";
import type { Facts } from "../rules/rules.ts";
import { ACTIVE_TAGS, type Page } from "./html.ts";
import { displayUrl } from "./redact.ts";

const scheme = (url: URL | string) => new URL(url).protocol.slice(0, -1);

export function isHtml(reply: Reply): boolean {
  const type = headerValues(reply, "content-type")[0];
  return type ? /html/i.test(type) : /<(!doctype|html|head|body)\b/i.test(reply.body.subarray(0, 1024).toString());
}

/** Any HTTP response as flat facts. */
export function replyFacts(reply: Reply): Facts {
  const facts: Facts = {
    url: reply.url,
    status: reply.status,
    html: isHtml(reply),
    body: reply.body.toString("utf8"),
    bytes: reply.body.subarray(0, 64).toString("hex"),
    headers: reply.headers.map(([name, value]) => `${name}: ${value}`).join("\n"),
  };
  for (const [name] of reply.headers) facts[`header.${name}`] ??= headerValues(reply, name).join("\n");
  return facts;
}

export function pageFacts(reply: Reply, page: Page): Facts {
  const facts = replyFacts(reply);
  const hsts = String(facts["header.strict-transport-security"] ?? "");
  return {
    ...facts,
    csp: [...headerValues(reply, "content-security-policy"), page.csp].join("\n").trim().slice(0, 20_000),
    "hsts-max-age": Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts)?.[1] ?? 0),
    generator: page.generator.trim(),
    comments: page.comments.trim(),
  };
}

export function cookieFacts(reply: Reply): Facts[] {
  return headerValues(reply, "set-cookie").flatMap((line) => {
    const [pair = "", ...rest] = line.split(";");
    const attributes = new Map(rest.map((part) => {
      const [name = "", ...value] = part.split("=");
      return [name.trim().toLowerCase(), value.join("=").trim()] as const;
    }));
    const separator = pair.indexOf("=");
    const name = pair.slice(0, separator < 0 ? pair.length : separator).trim();
    const maxAge = attributes.get("max-age");
    const removal = maxAge ? Number(maxAge) <= 0 : Date.parse(attributes.get("expires") ?? "") < Date.now();
    if (!name || removal) return [];
    return [{
      url: reply.url,
      name,
      secure: attributes.has("secure"),
      "http-only": attributes.has("httponly"),
      "same-site": attributes.get("samesite")?.toLowerCase() ?? "",
      session: /sess|sid\b|auth|token|jwt|login|remember/i.test(name) && !/csrf|xsrf/i.test(name),
      csrf: /csrf|xsrf/i.test(name),
    }];
  });
}

export function formFacts(pageUrl: string, page: Page): Facts[] {
  return page.forms.map(({ action, password }) => ({
    url: pageUrl,
    action: displayUrl(action.href),
    scheme: scheme(action),
    password,
  }));
}

export function resourceFacts(pageUrl: string, page: Page): Facts[] {
  const site = new URL(pageUrl).hostname.replace(/^www\./, "");
  return page.resources.map(({ url, tag, integrity }) => ({
    url: pageUrl,
    src: displayUrl(url.href),
    tag,
    // Undefined on a page without HTTPS, where the question does not arise.
    mixed: scheme(pageUrl) === "https" ? scheme(url) === "http" : undefined,
    external: url.hostname !== site && !url.hostname.endsWith(`.${site}`),
    active: ACTIVE_TAGS.includes(tag),
    integrity,
  }));
}
