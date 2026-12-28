import { getStore } from "@netlify/blobs";
import type { Config, Context } from "@netlify/functions";
import { handle, json } from "../../src/api.ts";
import { loadConfig, NotConfigured } from "../../src/config.ts";
import { loadRules, type Rule } from "../../src/rules/rules.ts";

let rules: Rule[] | undefined; // Kept between calls that reach the same instance.

export default async (request: Request, context: Context): Promise<Response> => {
  try {
    const config = loadConfig(process.env, context.deploy?.context);
    rules ??= loadRules();
    return await handle(request, context.ip, { config, rules, store: getStore({ name: "siteaudit", consistency: "strong" }) });
  } catch (error) {
    console.error(error);
    return json({ error: error instanceof NotConfigured ? `This app is not set up yet. ${error.message}` : "Something went wrong on the server." }, 503);
  }
};

export const config: Config = {
  path: "/api/*",
  // Stops floods before they cost function time. The hourly limit per visitor is in src/api.ts.
  rateLimit: { windowLimit: 120, windowSize: 60, aggregateBy: ["ip", "domain"] },
};
