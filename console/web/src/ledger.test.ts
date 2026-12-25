import { describe, expect, it } from "vitest";
import fixture from "../../../testvectors/ledger.json";
import { canonical, verifyChain, verifyCheckpoint, type LedgerItem } from "./ledger";
import { revealHidden, timeLeft } from "./text";

/** Written by the Java stand-in, so this compares two implementations of the chain. */
const items = (): LedgerItem[] => structuredClone(fixture.items) as unknown as LedgerItem[];
const keys = fixture.keys as JsonWebKey[];

describe("hash chain", () => {
  it("accepts an untouched ledger", async () => {
    expect(await verifyChain(items())).toEqual({ recalculated: fixture.items.length, linkedOnly: 0, brokenAt: null });
    expect(await verifyCheckpoint(fixture.checkpoint, keys, items())).toBe("valid");
  });

  it("accepts hidden entries but still checks their links", async () => {
    const list = items();
    list[1]!.entry = null;
    expect(await verifyChain(list)).toEqual({ recalculated: list.length - 1, linkedOnly: 1, brokenAt: null });
    list[1]!.hash = "0".repeat(64);
    expect((await verifyChain(list)).brokenAt).toBe(3);
  });

  it("finds a changed, a removed and a swapped entry", async () => {
    const changed = items();
    changed[1]!.entry!.type = "request.allowed";
    expect((await verifyChain(changed)).brokenAt).toBe(2);
    expect((await verifyChain(items().toSpliced(1, 1))).brokenAt).toBe(3);
    const [first, second, ...rest] = items();
    expect((await verifyChain([second!, first!, ...rest])).brokenAt).toBe(1);
  });

  it("finds a ledger that was rewritten completely, or cut off at the end", async () => {
    const rewritten = items();
    rewritten.at(-1)!.hash = "0".repeat(64);
    expect(await verifyCheckpoint(fixture.checkpoint, keys, rewritten)).toBe("mismatch");
    expect(await verifyCheckpoint(fixture.checkpoint, keys, items().slice(0, -1))).toBe("mismatch");
    const [header, , signature] = fixture.checkpoint.split(".");
    const forged = btoa(JSON.stringify({ seq: 1, hash: items()[0]!.hash })).replaceAll("=", "");
    expect(await verifyCheckpoint(`${header}.${forged}.${signature}`, keys, items())).toBe("mismatch");
  });
});

it("writes canonical JSON", () => {
  expect(canonical({ b: [1, true, null], a: { d: "ş\n\"", c: "" } })).toBe('{"a":{"c":"","d":"ş\\n\\""},"b":[1,true,null]}');
});

it("reveals characters that could deceive the reader", () => {
  expect(revealHidden("450\u202E054\u200B TRY\u0000")).toBe("450⟨U+202E⟩054⟨U+200B⟩ TRY⟨U+0000⟩");
  expect(revealHidden("Çay, ğüş\nline")).toBe("Çay, ğüş\nline");
});

it("shows the time left", () => {
  expect([timeLeft(7_260_000, 0), timeLeft(61_000, 0), timeLeft(500, 0), timeLeft(0, 5)]).toEqual(["2 h 1 min", "1 min 1 s", "0 s", "0 s"]);
});
