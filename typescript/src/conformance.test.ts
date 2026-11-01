// Runs conformance/contextual.json, the normative cross-port vector file
// (SPEC.md, Conformance). Every port runs every row.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  EntitlementsChecker,
  InvalidBoundValueError,
  InvalidEntitlementError,
  InvalidResourceNameError,
  UnboundPlaceholderError,
  WildcardRequirementError,
  compact,
  encodeResourceName,
  isCanonicalResourceName,
  validateEntitlement,
  validateRequirement,
  verifyAttenuation,
} from "./index.js";

interface Vectors {
  match: { name: string; held: string[]; requirement: string; strict: boolean; expect: boolean }[];
  dominates: { name: string; held: string; requested: string; expect: boolean }[];
  compact: { name: string; input: string[]; expect: string[] }[];
  bind: {
    name: string;
    requirement: string;
    binding: Record<string, string>;
    strict: boolean;
    expect?: string;
    error?: string;
  }[];
  wildcard_requirements: { name: string; requirements: string[]; expect: string[] }[];
  validate: { name: string; input: string; entitlement: string | null; requirement: string | null }[];
  encode: { input: string; expect?: string; error?: boolean }[];
  canonical: { input: string; expect: boolean }[];
  verify_resource: {
    name: string;
    resource: string;
    resource_name: string;
    verb: string;
    held: string[];
    strict: boolean;
    expect: boolean;
  }[];
}

const vectors = JSON.parse(
  readFileSync(new URL("../../conformance/contextual.json", import.meta.url), "utf8"),
) as Vectors;

const checker = (strict: boolean) => new EntitlementsChecker([], "bearer", false).withStrictRequirements(strict);

describe("conformance: match", () => {
  it.each(vectors.match)("$name", (row) => {
    const got = checker(row.strict).verifyEntitlements({ bearer: row.held }, [{ bearer: [row.requirement] }]);
    expect(got).toBe(row.expect);
  });
});

describe("conformance: dominates", () => {
  it.each(vectors.dominates)("$name", (row) => {
    expect(verifyAttenuation([row.held], [row.requested]) === null).toBe(row.expect);
  });
});

describe("conformance: compact", () => {
  it.each(vectors.compact)("$name", (row) => {
    expect(compact(row.input)).toEqual(row.expect);
  });
});

function bindErrorCode(e: unknown): string {
  if (e instanceof UnboundPlaceholderError) return "unbound_placeholder";
  if (e instanceof InvalidBoundValueError) return "invalid_bound_value";
  if (e instanceof WildcardRequirementError) return "wildcard_requirement";
  throw e;
}

describe("conformance: bind", () => {
  it.each(vectors.bind)("$name", (row) => {
    const c = checker(row.strict);
    const run = () => c.bindRequirements(c.parseRequirements([{ bearer: [row.requirement] }]), row.binding);
    if (row.error !== undefined) {
      let code = "ok";
      try {
        run();
      } catch (e) {
        code = bindErrorCode(e);
      }
      expect(code).toBe(row.error);
      return;
    }
    expect(run().patterns[0]!["bearer"]![0]!.raw).toBe(row.expect);
  });
});

describe("conformance: wildcard_requirements", () => {
  it.each(vectors.wildcard_requirements)("$name", (row) => {
    expect(checker(false).wildcardRequirements([{ bearer: row.requirements }])).toEqual(row.expect);
  });
});

function reason(fn: (s: string) => void, s: string): string | null {
  try {
    fn(s);
    return null;
  } catch (e) {
    if (e instanceof InvalidEntitlementError) return e.reason;
    throw e;
  }
}

describe("conformance: validate", () => {
  it.each(vectors.validate)("$name", (row) => {
    expect(reason(validateEntitlement, row.input)).toBe(row.entitlement);
    expect(reason(validateRequirement, row.input)).toBe(row.requirement);
  });
});

describe("conformance: encode", () => {
  it.each(vectors.encode)("$input", (row) => {
    if (row.error) {
      expect(() => encodeResourceName(row.input)).toThrow(InvalidResourceNameError);
    } else {
      expect(encodeResourceName(row.input)).toBe(row.expect);
    }
  });

  it("refuses a lone surrogate instead of colliding with U+FFFD", () => {
    expect(() => encodeResourceName("\uD800")).toThrow(InvalidResourceNameError);
    expect(isCanonicalResourceName("\uD800")).toBe(false);
  });
});

describe("conformance: verify_resource", () => {
  it.each(vectors.verify_resource)("$name", (row) => {
    let got: boolean;
    try {
      got = checker(row.strict).verifyResourceEntitlements(
        row.resource,
        row.resource_name,
        { bearer: row.held },
        [],
        row.verb,
      );
    } catch {
      got = false;
    }
    expect(got).toBe(row.expect);
  });
});

describe("conformance: canonical", () => {
  it.each(vectors.canonical)("$input", (row) => {
    expect(isCanonicalResourceName(row.input)).toBe(row.expect);
  });
});
