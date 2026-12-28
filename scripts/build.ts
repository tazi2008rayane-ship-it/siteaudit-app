/** Runs before every deploy: a broken rule stops the build, and the repository address is saved for the User-Agent. */
import { writeFileSync } from "node:fs";
import { loadRules } from "../src/rules/rules.ts";

const repository = process.env.REPO_URL || process.env.REPOSITORY_URL || "";
writeFileSync("build-info.json", JSON.stringify({ repository: repository.replace(/\.git$/, "") }));
console.log(`${loadRules().length} rules are valid. Repository: ${repository || "unknown, so set REPO_URL"}`);
