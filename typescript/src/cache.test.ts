import { describe, expect, it } from "vitest";
import { EntitlementsChecker } from "./index.js";

// Mirrors the unexported MAX_INTERN_KEY_LEN in index.ts.
const MAX_INTERN_KEY_LEN = 512;

// White-box tests for the intern cache bounds. Patterns can be caller-supplied,
// so the cache is bounded by entry count AND key length. Private members are
// reached with bracket access, which TypeScript permits for tests.

const overLength = (): string => "pages:" + "a".repeat(MAX_INTERN_KEY_LEN) + ":read";

describe("intern cache bounds", () => {
  it("does not intern an over-length pattern, and it still verifies", () => {
    const checker = new EntitlementsChecker([], "bearer", false);
    const long = overLength();
    expect(long.length).toBeGreaterThan(MAX_INTERN_KEY_LEN);

    const held = { bearer: [long] };
    expect(checker.verifyEntitlements(held, [{ bearer: [long] }])).toBe(true);
    expect(checker.verifyEntitlements(held, [{ bearer: ["pages:other:read"] }])).toBe(false);
    expect(checker.verifyEntitlements({ bearer: ["pages::read"] }, [{ bearer: [long] }])).toBe(true);
    expect(checker["cache"].has(long)).toBe(false);
  });

  it("interns a pattern of exactly MAX_INTERN_KEY_LEN", () => {
    const checker = new EntitlementsChecker([], "bearer", false);
    const s = "pages:" + "a".repeat(MAX_INTERN_KEY_LEN - "pages::read".length) + ":read";
    expect(s.length).toBe(MAX_INTERN_KEY_LEN);
    checker.verifyEntitlements({ bearer: [s] }, [{ bearer: [s] }]);
    expect(checker["cache"].has(s)).toBe(true);
  });

  it("keeps a full cache at capacity and still verifies misses", () => {
    const checker = new EntitlementsChecker([], "bearer", false);
    checker["cacheCap"] = 8;
    for (let i = 0; i < 8; i++) {
      const s = `pages:p${i}:read`;
      checker.verifyEntitlements({ bearer: [s] }, [{ bearer: [s] }]);
    }
    expect(checker["cache"].size).toBe(8);

    const fresh = "pages:fresh:write";
    const held = { bearer: [fresh] };
    expect(checker.verifyEntitlements(held, [{ bearer: [fresh] }])).toBe(true);
    expect(checker.verifyEntitlements(held, [{ bearer: ["pages:fresh:read"] }])).toBe(false);
    expect(checker["cache"].size).toBe(8);
    expect(checker["cache"].has(fresh)).toBe(false);
  });
});
