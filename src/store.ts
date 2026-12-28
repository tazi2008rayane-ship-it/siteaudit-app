import type { Store } from "@netlify/blobs";
import { isIP } from "node:net";
import type { ScanState } from "./scan/engine.ts";
import { TOKEN_HOURS } from "./verify.ts";

export const KEEP_MS = TOKEN_HOURS * 3_600_000;
const LOCK_MS = 60_000;

/** Reads a value together with its version tag, which a later write uses to detect changes made in between. */
async function read<T>(store: Store, key: string): Promise<{ data: T; etag: string } | null> {
  const entry = await store.getWithMetadata(key, { type: "json" });
  return entry ? { data: entry.data as T, etag: entry.etag ?? "" } : null;
}

/** Writes only if nobody else wrote since `etag` was read (or created the key). Returns the new tag, or null. */
async function write(store: Store, key: string, value: unknown, etag?: string): Promise<string | null> {
  const result = await store.setJSON(key, value, etag ? { onlyIfMatch: etag } : { onlyIfNew: true });
  return result.modified ? (result.etag ?? null) : null;
}

/** People get a whole block of IPv6 addresses, so those are counted per /64 block. */
export function networkOf(ip: string): string {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)?.[1];
  if (mapped) return mapped;
  if (isIP(ip) !== 6) return isIP(ip) ? ip : "unknown";
  const [start = [], end] = ip.split("::").map((part) => part.split(":").filter(Boolean));
  const groups = end ? [...start, ...Array(Math.max(0, 8 - start.length - end.length)).fill("0"), ...end] : start;
  return groups.slice(0, 4).map((group) => parseInt(group, 16).toString(16)).join(":");
}

/** Counts one use in a fixed time window. False when the limit is reached, or when the counter cannot be updated. */
export async function underLimit(store: Store, who: string, limit: number, windowMs: number, now = Date.now()): Promise<boolean> {
  const key = `rate/${Math.ceil((now + 1) / windowMs) * windowMs}/${who}`;
  for (let attempt = 0; attempt < 5; attempt++) {
    const saved = await read<{ count: number }>(store, key);
    const count = saved?.data.count ?? 0;
    if (count >= limit) return false;
    if (await write(store, key, { count: count + 1 }, saved?.etag)) return true;
  }
  return false;
}

interface Lock {
  scan: string;
  until: number;
}

/** Takes or renews the right to contact a target. It ends by itself when a visitor closes the page mid-scan. */
export async function lock(store: Store, target: string, scan: string, now = Date.now()): Promise<boolean> {
  const key = `locks/${target}`;
  const saved = await read<Lock>(store, key);
  if (saved && saved.data.scan !== scan && saved.data.until > now) return false;
  return (await write(store, key, { scan, until: now + LOCK_MS } satisfies Lock, saved?.etag)) !== null;
}

export async function unlock(store: Store, target: string, scan: string): Promise<void> {
  const saved = await read<Lock>(store, `locks/${target}`);
  if (saved?.data.scan === scan) await write(store, `locks/${target}`, { scan, until: 0 } satisfies Lock, saved.etag);
}

/** A scan that is open in this function call. Saving fails when another call changed it in the meantime. */
export class SavedScan {
  readonly state: ScanState;
  readonly #store: Store;
  #etag: string | undefined;

  constructor(store: Store, state: ScanState, etag?: string) {
    this.#store = store;
    this.state = state;
    this.#etag = etag;
  }

  static async open(store: Store, id: string, now = Date.now()): Promise<SavedScan | null> {
    const saved = await read<ScanState>(store, `scans/${id}`);
    return saved && saved.data.startedAt + KEEP_MS > now ? new SavedScan(store, saved.data, saved.etag) : null;
  }

  async save(): Promise<boolean> {
    this.state.rev++;
    const etag = await write(this.#store, `scans/${this.state.id}`, this.state, this.#etag);
    if (etag) this.#etag = etag;
    return etag !== null;
  }
}

/** Deletes everything that has expired. Runs on a schedule. */
export async function cleanUp(store: Store, now = Date.now()): Promise<number> {
  const { blobs } = await store.list();
  const expired: string[] = [];
  for (const { key } of blobs) {
    const [kind, name = ""] = key.split("/");
    if (kind === "rate" && Number(name) < now) expired.push(key);
    // Scan IDs start with the time the scan began.
    if (kind === "scans" && parseInt(name, 36) + KEEP_MS < now) expired.push(key);
    if (kind === "locks" && ((await read<Lock>(store, key))?.data.until ?? 0) < now) expired.push(key);
  }
  for (let i = 0; i < expired.length; i += 20) await Promise.all(expired.slice(i, i + 20).map((key) => store.delete(key)));
  return expired.length;
}
