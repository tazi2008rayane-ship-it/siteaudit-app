import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { loadConfig, NotConfigured } from "../src/config.ts";
import { newScan } from "../src/scan/engine.ts";
import { cleanUp, KEEP_MS, lock, networkOf, SavedScan, underLimit, unlock } from "../src/store.ts";
import { startBlobs } from "./helpers.ts";

const HOUR = 3_600_000;
const NOW = Date.UTC(2026, 0, 15, 12, 30);
const blobs = await startBlobs();
after(() => blobs.stop());

describe("rate limit", () => {
  it("counts across separate calls and starts again in the next window", async () => {
    const store = blobs.store();
    for (let i = 0; i < 3; i++) assert.equal(await underLimit(store, "me", 3, HOUR, NOW), true);
    assert.equal(await underLimit(store, "me", 3, HOUR, NOW), false);
    assert.equal(await underLimit(store, "me", 3, HOUR, NOW + HOUR / 2 - 1), false);
    assert.equal(await underLimit(store, "you", 3, HOUR, NOW), true);
    assert.equal(await underLimit(store, "me", 3, HOUR, NOW + HOUR / 2), true);
  });
  it("cannot be beaten by many calls at once", async () => {
    const store = blobs.store();
    const allowed = async (calls: number) => (await Promise.all(Array.from({ length: calls }, () => underLimit(store, "me", 10, HOUR, NOW)))).filter(Boolean).length;
    let total = 0;
    for (let i = 0; i < 6; i++) total += await allowed(10);
    assert.equal(total, 10);
  });
  it("counts IPv6 visitors per network", () => {
    assert.equal(networkOf("203.0.113.9"), "203.0.113.9");
    assert.equal(networkOf("::ffff:203.0.113.9"), "203.0.113.9");
    assert.equal(networkOf("2001:db8:1:2:aaaa::1"), networkOf("2001:0db8:0001:0002:bbbb:cccc:dddd:eeee"));
    assert.equal(networkOf("2001:db8::1"), "2001:db8:0:0");
    assert.notEqual(networkOf("2001:db8:1:2::1"), networkOf("2001:db8:1:3::1"));
    for (const bad of ["", "nonsense", "1.2.3"]) assert.equal(networkOf(bad), "unknown");
  });
});

describe("lock", () => {
  it("belongs to one scan until it is released or runs out", async () => {
    const store = blobs.store();
    assert.equal(await lock(store, "site", "scan-a", NOW), true);
    assert.equal(await lock(store, "site", "scan-b", NOW), false);
    assert.equal(await lock(store, "other-site", "scan-b", NOW), true);
    assert.equal(await lock(store, "site", "scan-a", NOW + 30_000), true, "its owner may renew it");
    assert.equal(await lock(store, "site", "scan-b", NOW + 80_000), false, "the renewal counts");
    assert.equal(await lock(store, "site", "scan-b", NOW + 91_000), true, "it runs out when the owner is gone");
    await unlock(store, "site", "scan-a");
    assert.equal(await lock(store, "site", "scan-c", NOW + 92_000), false, "only the owner can release it");
    await unlock(store, "site", "scan-b");
    assert.equal(await lock(store, "site", "scan-c", NOW + 92_000), true);
  });
  it("goes to exactly one of many scans that ask at once", async () => {
    const store = blobs.store();
    const got = await Promise.all(Array.from({ length: 10 }, (_, i) => lock(store, "site", `scan-${i}`, NOW)));
    assert.equal(got.filter(Boolean).length, 1);
  });
});

describe("saved scans", () => {
  it("refuse a save based on an old version", async () => {
    const store = blobs.store();
    const state = newScan(new URL("https://example.com/"), "passive", "me", undefined, NOW);
    assert.equal(await new SavedScan(store, state).save(), true);
    const first = (await SavedScan.open(store, state.id, NOW))!;
    const second = (await SavedScan.open(store, state.id, NOW))!;
    assert.equal(await first.save(), true);
    assert.equal(await first.save(), true, "its own later saves are fine");
    assert.equal(await second.save(), false);
  });
  it("cannot be opened after 24 hours, and are deleted with everything else that expired", async () => {
    const store = blobs.store();
    const old = newScan(new URL("https://example.com/"), "passive", "me", undefined, NOW - KEEP_MS - 1);
    const recent = newScan(new URL("https://example.com/"), "passive", "me", undefined, NOW - HOUR);
    for (const state of [old, recent]) await new SavedScan(store, state).save();
    assert.equal(await SavedScan.open(store, old.id, NOW), null);
    assert.ok(await SavedScan.open(store, recent.id, NOW));
    await underLimit(store, "me", 3, HOUR, NOW - 2 * HOUR);
    await underLimit(store, "me", 3, HOUR, NOW);
    await lock(store, "abandoned", "a", NOW - HOUR);
    await lock(store, "active", "b", NOW);
    assert.equal(await cleanUp(store, NOW), 3);
    const left = (await store.list()).blobs.map(({ key }) => key.split("/")[0]).sort();
    assert.deepEqual(left, ["locks", "rate", "scans"]);
    assert.equal(await cleanUp(store, NOW), 0);
  });
});

describe("configuration", () => {
  const env = { VERIFY_SECRET: "x".repeat(32), REPO_URL: "https://github.com/owner/siteaudit" };
  it("identifies the scanner with a link to the repository", () => {
    assert.equal(loadConfig(env, "production").userAgent, "SiteAudit/1.0 (+https://github.com/owner/siteaudit)");
  });
  it("refuses to run without a strong secret or a repository", () => {
    for (const change of [{ VERIFY_SECRET: undefined }, { VERIFY_SECRET: "short" }, { REPO_URL: "javascript:alert(1)" }, { REPO_URL: "https://github.com/a b" }]) {
      assert.throws(() => loadConfig({ ...env, ...change }, "production"), NotConfigured);
    }
  });
  it("uses the repository that the build saved", (t) => {
    const directory = mkdtempSync(join(tmpdir(), "siteaudit-config-"));
    t.after(() => rmSync(directory, { recursive: true }));
    const deployed = { VERIFY_SECRET: env.VERIFY_SECRET, LAMBDA_TASK_ROOT: directory };
    assert.throws(() => loadConfig(deployed, "production"), NotConfigured);
    writeFileSync(join(directory, "build-info.json"), JSON.stringify({ repository: "https://github.com/someone/fork" }));
    assert.equal(loadConfig(deployed, "production").repository, "https://github.com/someone/fork");
  });
  it("ignores ALLOW_LOCAL_TARGETS outside Netlify Dev", () => {
    const local = { ...env, ALLOW_LOCAL_TARGETS: "true", NETLIFY_DEV: "true" };
    assert.equal(loadConfig(local, "dev").allowLoopback, true);
    for (const context of ["production", "deploy-preview", "branch-deploy", "", undefined]) assert.equal(loadConfig(local, context).allowLoopback, false, String(context));
    assert.equal(loadConfig({ ...local, NETLIFY_DEV: undefined }, "dev").allowLoopback, false);
    assert.equal(loadConfig({ ...local, ALLOW_LOCAL_TARGETS: "false" }, "dev").allowLoopback, false);
    assert.equal(loadConfig({ ...local, ALLOW_LOCAL_TARGETS: undefined }, "dev").allowLoopback, false);
  });
});
