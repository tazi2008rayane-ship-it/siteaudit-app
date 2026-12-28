const SENSITIVE_WORD = "(?:pass(?!eng|age)|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth(?!or(?!i))|session|cookie|jwt|signature)";

const PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[redacted private key]"],
  [/(:\/\/)[^\s/@:]*:[^\s/@]+@/g, "$1[redacted]@"],
  [/\b(?:Bearer|Basic)\s+[\w.~+/=-]{8,}/gi, "[redacted credentials]"],
  // name=value, "name": "value", ['name'] = 'value' and define('name', 'value'). Each name is looked at once, from its
  // start, so that text made of endless sensitive words cannot make this slow.
  [
    new RegExp(`(?<![\\w.-])((?=[\\w.-]*${SENSITIVE_WORD})[\\w.-]+(?:["'\\]]*\\s*(?:=>|[=:])|["']\\s*,)\\s*)(?!\\[redacted)("[^"]*(?:"|$)|'[^']*(?:'|$)|[^\\s,;&)}]+)`, "gi"),
    "$1[redacted]",
  ],
  [/\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?/g, "[redacted token]"],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, "[redacted key]"],
  [/\b(?:gh[pousr]_|github_pat_|glpat-|xox[abeoprs]-|sk_live_|rk_live_|sk-|AIza|SG\.|npm_)[\w-]{12,}/g, "[redacted key]"],
  [/(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g, "[redacted email]"],
  [/(?<![\w/+=-])(?=[\w+/=-]*\d)(?=[\w+/=-]*[a-z])[\w+/=-]{32,}(?![\w/+=-])/gi, "[redacted]"],
];

/** Masks secrets in text taken from a target. Names stay readable, values do not. */
export function redact(text: string): string {
  return PATTERNS.reduce((result, [pattern, replacement]) => result.replace(pattern, replacement), text);
}

/** One safe line: no control characters, no text-direction tricks, limited length. */
export function clean(text: string, limit = 300): string {
  const line = text
    .replace(/[\p{Cc}\p{Zl}\p{Zp}\s]+/gu, " ")
    .replace(/[\p{Cf}\p{Co}\p{Cs}\p{Cn}]/gu, "")
    .trim();
  return line.length > limit ? `${line.slice(0, limit - 3).trimEnd()}...` : line;
}

const SENSITIVE_PARAMETER = new RegExp(`${SENSITIVE_WORD}|^(?:sid|key|sig|code|state|email|hash)$`, "i");

/** A URL that is safe to show: values of sensitive parameters are hidden. */
export function displayUrl(input: string): string {
  const url = URL.parse(input);
  if (!url) return clean(redact(input.slice(0, 2000)));
  if (input.length > 2048) return clean(`${url.origin}${url.pathname}`, 500);
  for (const name of new Set(url.searchParams.keys())) {
    if (SENSITIVE_PARAMETER.test(name)) url.searchParams.set(name, "[redacted]");
  }
  return clean(url.href.replaceAll("%5Bredacted%5D", "[redacted]"), 500);
}

/** Parameters that carry tokens. Changing them would only break the request. */
export function isSensitiveParameter(name: string): boolean {
  return SENSITIVE_PARAMETER.test(name) || /csrf|xsrf|nonce/i.test(name);
}

/** Removes parameters that carry tokens from an address. Returns whether there were any. */
export function dropSecrets(url: URL): boolean {
  const names = [...new Set(url.searchParams.keys())].filter(isSensitiveParameter);
  for (const name of names) url.searchParams.delete(name);
  return names.length > 0;
}
