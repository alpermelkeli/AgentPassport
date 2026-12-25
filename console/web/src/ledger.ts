/** Checks the audit ledger in the browser, so that nobody has to take the server's word for it. */

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export interface LedgerEntry {
  seq: number;
  time: string;
  type: string;
  subject: { task?: string; passport?: string; principal?: string };
  details: { [key: string]: Json };
}

/** An entry about someone else arrives without its content. */
export interface LedgerItem {
  seq: number;
  prev: string;
  hash: string;
  entry: LedgerEntry | null;
}

/** RFC 8785 canonical JSON. */
export function canonical(value: Json): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const members = Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key]!)}`);
    return `{${members.join(",")}}`;
  }
  return JSON.stringify(value);
}

const encoder = new TextEncoder();

async function entryHash(prev: string, entry: LedgerEntry): Promise<string> {
  const before = Uint8Array.from(prev.match(/../g) ?? [], (byte) => parseInt(byte, 16));
  const content = encoder.encode(canonical(entry as unknown as Json));
  const both = new Uint8Array(before.length + content.length);
  both.set(before);
  both.set(content, before.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", both));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export interface ChainResult {
  /** Entries whose hash we calculated ourselves. */
  recalculated: number;
  /** Entries of other people, where only the links could be checked. */
  linkedOnly: number;
  brokenAt: number | null;
}

export async function verifyChain(items: LedgerItem[]): Promise<ChainResult> {
  const result: ChainResult = { recalculated: 0, linkedOnly: 0, brokenAt: null };
  let previous: LedgerItem | undefined;
  for (const item of items) {
    const linked = !previous || (item.prev === previous.hash && item.seq === previous.seq + 1);
    const matches = !item.entry || (item.entry.seq === item.seq && (await entryHash(item.prev, item.entry)) === item.hash);
    if (!linked || !matches) return { ...result, brokenAt: item.seq };
    if (item.entry) result.recalculated++;
    else result.linkedOnly++;
    previous = item;
  }
  return result;
}

export type CheckpointResult = "valid" | "mismatch" | "unknown";

function base64Url(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
}

/** Compares the ledger with the last state the passport authority signed. "unknown" if this browser cannot check it. */
export async function verifyCheckpoint(jws: string, keys: JsonWebKey[], items: LedgerItem[]): Promise<CheckpointResult> {
  const [header, payload, signature] = jws.split(".");
  if (!header || !payload || !signature) return "mismatch";
  const { alg, kid, typ } = JSON.parse(new TextDecoder().decode(base64Url(header)));
  const jwk = keys.find((key) => (key as { kid?: string }).kid === kid);
  if (alg !== "EdDSA" || typ !== "kya-checkpoint+jwt" || !jwk) return "mismatch";
  let signed: boolean;
  try {
    const key = await crypto.subtle.importKey("jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, "Ed25519", false, ["verify"]);
    signed = await crypto.subtle.verify("Ed25519", key, base64Url(signature), encoder.encode(`${header}.${payload}`));
  } catch {
    return "unknown";
  }
  const checkpoint = JSON.parse(new TextDecoder().decode(base64Url(payload)));
  return signed && items.find((item) => item.seq === checkpoint.seq)?.hash === checkpoint.hash ? "valid" : "mismatch";
}
