/**
 * A deliberately vulnerable shop to try SiteAudit on. Everything in it is fake.
 * It only listens on this computer (127.0.0.1). Never put it on the internet.
 */
import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";

/** Paste your verification token into this file to unlock the active scan of the demo. */
const TOKEN_FILE = new URL("./siteaudit.txt", import.meta.url);

const PRODUCTS = ["Canvas backpack", "Steel bottle", "Wool socks", "Desk lamp", "Rain jacket"];

const layout = (title: string, content: string) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${title} | Demo shop</title>
  <meta name="generator" content="DemoCMS 2.3.1">
  <link rel="stylesheet" href="/assets/css/site.css">
  <script src="https://cdn.example.com/widgets/1.2/widget.js"></script>
</head>
<body>
  <!-- Built with WordPress 5.2.1 -->
  <nav>
    <a href="/">Home</a> <a href="/products?id=1">Products</a> <a href="/search?q=socks">Search</a>
    <a href="/blog/">Blog</a> <a href="/api/profile">My data</a> <a href="/login">Log in</a>
    <a href="/logout">Log out</a> <a href="/account?do=delete">Close account</a> <a href="/orders/7/">Cancel order</a>
    <a href="https://www.example.com/">Partner site</a>
  </nav>
  <main><h1>${title}</h1>${content}</main>
</body>
</html>`;

const html = (status: number, body: string) => ({ status, type: "text/html; charset=utf-8", body });
const text = (status: number, body: string | Buffer) => ({ status, type: "text/plain", body });
const escape = (value: string) => value.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);

const FILES: Record<string, string | Buffer> = {
  "/.env": "APP_ENV=production\nDB_PASSWORD=not-a-real-password-1234\nPAYMENT_API_KEY=not-a-real-key-5678\n",
  "/.git/HEAD": "ref: refs/heads/main\n",
  "/backup.sql": "-- MySQL dump 10.13  Distrib 8.0.36\nCREATE TABLE `customers` (`id` int, `email` text);\nINSERT INTO `customers` VALUES (1,'fake.person@example.com');\n",
  "/backup.zip": Buffer.concat([Buffer.from("504b0304", "hex"), Buffer.from(" not a real archive")]),
  "/error_log": "[12-Jan-2026 09:14:02 UTC] PHP Warning:  Undefined variable $cart in /var/www/shop/cart.php on line 12\n",
  "/assets/css/site.css": "body { font: 1rem/1.5 sans-serif; margin: 2rem; }",
};

const savedToken = () => (existsSync(TOKEN_FILE) ? readFileSync(TOKEN_FILE, "utf8") : undefined);

interface Answer {
  status: number;
  type: string;
  body: string | Buffer;
  headers?: Record<string, string>;
}

function respond(url: URL, origin: string | undefined, token: string | undefined): Answer {
  const path = decodeURIComponent(url.pathname); // Throws on broken encoding, which shows a stack trace below.
  const file = FILES[path];
  if (file !== undefined) return text(200, file);
  switch (path) {
    case "/":
      return html(200, layout("Welcome", `<ul>${PRODUCTS.map((name, i) => `<li><a href="/products?id=${i + 1}">${name}</a></li>`).join("")}</ul>
        <form action="http://forms.example.com/newsletter" method="post"><input type="email" name="email" aria-label="Email"><button>Subscribe</button></form>`));
    case "/products": {
      const id = url.searchParams.get("id") ?? "";
      if (id.includes("'")) {
        return html(500, layout("Error", `You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${escape(id)}' at line 1`));
      }
      return html(200, layout(PRODUCTS[Number(id) - 1] ?? "Unknown product", "<p>In stock.</p>"));
    }
    case "/search":
      return html(200, layout("Search", `<p>Results for ${url.searchParams.get("q") ?? ""}</p>`)); // The input is not escaped.
    case "/blog/":
      return html(200, layout("Blog", `<a href="/blog/post?page=2">How we debug</a>`));
    case "/blog/post":
      // Safe on purpose: the input is escaped, and the error is quoted in an article. Neither may be reported.
      return html(200, layout("How we debug", `<p>Page ${escape(url.searchParams.get("page") ?? "")}</p>
        <pre>Traceback (most recent call last): You have an error in your SQL syntax</pre>`));
    case "/assets/":
    case "/assets/css/":
      return html(200, `<html><head><title>Index of ${path}</title></head><body><h1>Index of ${path}</h1><a href="../">../</a></body></html>`);
    case "/api/profile":
      return {
        status: 200,
        type: "application/json",
        body: JSON.stringify({ name: "Fake Person", plan: "demo" }),
        headers: origin ? { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true" } : {},
      };
    case "/login":
      return html(200, layout("Log in", `<form method="post"><input name="user" aria-label="User"><input type="password" name="password" aria-label="Password"><button>Log in</button></form>`));
    case "/.well-known/siteaudit.txt":
      return token ? text(200, token) : html(404, layout("Not found", ""));
    default:
      return html(404, layout("Not found", "<p>This page does not exist.</p>"));
  }
}

export interface DemoOptions {
  port?: number;
  token?: () => string | undefined;
  /** Every request is listed here, so tests can prove what the scanner did and did not ask for. */
  log?: { method: string; url: string; agent: string; at: number }[];
}

export function startDemo({ port = 0, token = savedToken, log = [] }: DemoOptions = {}): Promise<http.Server> {
  const server = http.createServer((request, response) => {
    log.push({ method: request.method ?? "", url: request.url ?? "", agent: request.headers["user-agent"] ?? "", at: Date.now() });
    response.setHeader("Server", "DemoShop/1.4.2");
    response.setHeader("X-Powered-By", "PHP/7.4.3");
    response.setHeader("Set-Cookie", ["session=fake-session; Path=/", "theme=light; Path=/; SameSite=Lax"]);
    try {
      const { status, type, body, headers } = respond(new URL(request.url ?? "/", "http://localhost"), request.headers.origin, token());
      response.writeHead(status, { "Content-Type": type, ...headers }).end(request.method === "HEAD" ? undefined : body);
    } catch (error) {
      response.writeHead(500, { "Content-Type": "text/plain" }).end((error as Error).stack);
    }
  });
  return new Promise((resolve, reject) => server.once("error", reject).listen(port, "127.0.0.1", () => resolve(server)));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = await startDemo({ port: Number(process.env.DEMO_PORT ?? 4000) });
  const { port } = server.address() as AddressInfo;
  console.log(`Vulnerable demo shop: http://localhost:${port}
To unlock the active scan, save your token in ${fileURLToPath(TOKEN_FILE)}
Press Ctrl+C to stop.`);
}
