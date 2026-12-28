import { getStore } from "@netlify/blobs";
import type { Config } from "@netlify/functions";
import { cleanUp } from "../../src/store.ts";

export default async (): Promise<void> => {
  const deleted = await cleanUp(getStore({ name: "siteaudit", consistency: "strong" }));
  console.log(`Deleted ${deleted} expired entries`);
};

export const config: Config = { schedule: "@daily" };
