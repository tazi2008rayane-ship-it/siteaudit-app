import { Parser } from "htmlparser2";

export interface Page {
  links: { url: URL; text: string }[];
  forms: { action: URL; password: boolean }[];
  resources: { url: URL; tag: string; integrity: boolean }[];
  generator: string;
  comments: string;
  /** Content Security Policy given in a <meta> tag. */
  csp: string;
  /** The page holds more elements than are examined. */
  partial: boolean;
}

const MAX_ITEMS = 2000;
const MAX_TEXT = 20_000;

// Attribute that makes each element load something. Elements a browser runs or embeds come first.
export const ACTIVE_TAGS = ["script", "iframe", "frame", "stylesheet", "object", "embed"];
const LOADS: Record<string, string> = {
  script: "src",
  iframe: "src",
  frame: "src",
  object: "data",
  embed: "src",
  img: "src",
  audio: "src",
  video: "src",
  source: "src",
  track: "src",
};

/** Reads links, forms, loaded resources and metadata from HTML. Never runs or loads anything. */
export function readHtml(html: string, pageUrl: string): Page {
  const links: { href: string; text: string }[] = [];
  const forms: { action: string; password: boolean }[] = [];
  const resources: { src: string; tag: string; integrity: boolean }[] = [];
  const result = { generator: "", comments: "", csp: "", partial: false };
  const add = <T>(list: T[], item: T): T => {
    if (list.length < MAX_ITEMS) list.push(item);
    else result.partial = true;
    return item;
  };
  let base = pageUrl;
  let link: { href: string; text: string } | null = null;
  let form: { action: string; password: boolean } | null = null;

  const parser = new Parser({
    onopentag(tag, attributes) {
      const get = (name: string) => attributes[name]?.trim() ?? "";
      if (tag === "base" && get("href") && base === pageUrl) base = URL.parse(get("href"), pageUrl)?.href ?? pageUrl;
      if (tag === "a" || tag === "area") {
        // The label and method matter: they reveal links such as "Delete" that must not be followed.
        link = { href: get("href"), text: [get("title"), get("aria-label"), get("data-method"), get("data-confirm"), get("onclick")].join(" ") };
        if (link.href) add(links, link);
      }
      if (tag === "form") form = add(forms, { action: get("action"), password: false });
      if (tag === "input" && get("type").toLowerCase() === "password" && form) form.password = true;
      if ((tag === "button" || tag === "input") && attributes.formaction !== undefined) {
        add(forms, { action: get("formaction"), password: form?.password ?? false });
      }
      if (tag === "link" && /\bstylesheet\b/i.test(get("rel")) && get("href")) {
        add(resources, { src: get("href"), tag: "stylesheet", integrity: Boolean(get("integrity")) });
      }
      const attribute = LOADS[tag];
      if (attribute && get(attribute)) {
        add(resources, { src: get(attribute), tag, integrity: Boolean(get("integrity")) });
        if (tag === "iframe" || tag === "frame") add(links, { href: get("src"), text: "" });
      }
      if (tag === "meta") {
        const content = `${get("content").slice(0, MAX_TEXT)}\n`;
        if (get("name").toLowerCase() === "generator" && !result.generator) result.generator = content;
        if (get("http-equiv").toLowerCase() === "content-security-policy" && result.csp.length < MAX_TEXT) result.csp += content;
      }
    },
    ontext(text) {
      if (link && link.text.length < 200) link.text += text;
    },
    onclosetag(tag) {
      if (tag === "a") link = null;
      if (tag === "form") form = null;
    },
    oncomment(text) {
      if (result.comments.length < MAX_TEXT) result.comments += `${text.slice(0, 2000)}\n`;
    },
  });
  parser.end(html);

  const web = (value: string): URL | null => {
    const url = URL.parse(value, base);
    return url && (url.protocol === "http:" || url.protocol === "https:") ? url : null;
  };
  return {
    ...result,
    links: links.flatMap(({ href, text }) => {
      const url = web(href);
      return url ? [{ url, text }] : [];
    }),
    // A form without an action submits to the page itself, not to <base>.
    forms: forms.flatMap(({ action, password }) => {
      const url = action ? web(action) : URL.parse(pageUrl);
      return url ? [{ action: url, password }] : [];
    }),
    resources: resources.flatMap(({ src, ...rest }) => {
      const url = web(src);
      return url ? [{ url, ...rest }] : [];
    }),
  };
}
