import { readFileSync } from "node:fs";
import { join } from "node:path";

export interface Config {
  secret: string;
  repository: string;
  userAgent: string;
  /** Local development only: also scan this computer. */
  allowLoopback: boolean;
}

/** The person who deployed the app has to change a setting. The message is safe to show. */
export class NotConfigured extends Error {}

/** `deployContext` comes from Netlify's request context, which a visitor cannot influence. */
export function loadConfig(env: NodeJS.ProcessEnv, deployContext: string | undefined): Config {
  const secret = env.VERIFY_SECRET ?? "";
  if (secret.length < 32) throw new NotConfigured("VERIFY_SECRET is missing or shorter than 32 characters. See the README.");
  const repository = env.REPO_URL || builtFrom(env);
  if (!/^https:\/\/[\w.-]+\/[\w./-]+$/.test(repository)) throw new NotConfigured("REPO_URL must be the https address of the public repository. See the README.");
  return {
    secret,
    repository,
    userAgent: `SiteAudit/1.0 (+${repository})`,
    // All three must agree. Netlify sets NETLIFY_DEV only in its local server, and only there is the context "dev".
    allowLoopback: env.ALLOW_LOCAL_TARGETS === "true" && env.NETLIFY_DEV === "true" && deployContext === "dev",
  };
}

/** Netlify knows the repository during the build only, so the build script saves it. */
function builtFrom(env: NodeJS.ProcessEnv): string {
  try {
    return String(JSON.parse(readFileSync(join(env.LAMBDA_TASK_ROOT ?? process.cwd(), "build-info.json"), "utf8")).repository ?? "");
  } catch {
    return "";
  }
}
