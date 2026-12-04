/**
 * KDex Entitlements — TypeScript port of `kdex-entitlements/go/entitlements.go`.
 *
 * Pattern Forms:
 *   - Long Form:   <resource>:<resourceName>:<verb>
 *   - Medium Form: <resource>::<verb>                (means <resource>:*:<verb>)
 *   - Short Form:  <resource>:<verb>                 (means <resource>:*:<verb>)
 *   - Opaque Form: <resource>                        (not a wildcard, only matches exactly)
 *
 * Opaque form is intended to support JWT claims and HTTP-header-style requirements.
 *
 * Encoding: resourceName must not contain colons ':' since they would be
 * misinterpreted by the pattern splitting logic. The library does not encode
 * resourceNames - the same string is used on both sides of every match
 * comparison, so callers must use the same form when writing
 * entitlements/requirements as they pass to
 * verify{,Parsed}ResourceEntitlements / calculateResourceRequirements. If a
 * caller's natural resourceName carries a ':', encode it consistently
 * (e.g. `encodeURIComponent`) at the caller's boundary on both sides.
 */

/** Map of security scheme name → list of entitlement strings. */
export type Entitlements = Record<string, string[]>;

/**
 * Alternative security requirement sets (OR'd). Within each map, all schemes
 * and their associated scopes must be satisfied (AND'd).
 */
export type Requirements = Array<Record<string, string[]>>;

/**
 * Maps a requirement placeholder key to the concrete resourceName it stands
 * for, e.g. { vector_store_id: "vs_abc" }.
 */
export type Binding = Record<string, string>;

/**
 * A requirement declared a {placeholder} the binding does not resolve. An
 * unbound placeholder is an error, never a pass.
 */
export class UnboundPlaceholderError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnboundPlaceholderError";
  }
}

/**
 * Strict mode: a requirement's resourceName is a wildcard. Wildcards are
 * meaningful only on the held side; as a requirement the spelling is ambiguous.
 * Use a {placeholder} for the resource being addressed, or an opaque scope for
 * a context-less capability.
 */
export class WildcardRequirementError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WildcardRequirementError";
  }
}

/**
 * A placeholder was bound to "", "*", or a value containing ':'. "" and "*"
 * are the wildcard spelling, not a concrete resourceName: binding one would
 * silently widen the requirement to the whole resource class. A ':' would
 * re-split the bound pattern into the wrong shape when re-parsed — Rust and
 * Python have no pre-parsed type and must re-emit the bound pattern as a
 * string that gets re-parsed, so they are exposed to that hazard even though
 * this port and Go construct the pattern directly; rejecting the colon here
 * too is what keeps all four ports identical. A binder that could not resolve
 * a value must fail like an unbound placeholder rather than widen the gate or
 * diverge across ports.
 */
export class InvalidBoundValueError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidBoundValueError";
  }
}

/**
 * A stable, cross-port code naming why `validateEntitlement` rejected a
 * string. The values are a contract (SPEC.md, Validation) — callers may put
 * them in a 400 body — so never change one.
 */
export type InvalidEntitlementReason =
  | "empty"
  | "invalid_character"
  | "too_many_segments"
  | "invalid_context"
  | "empty_resource"
  | "empty_verb"
  | "placeholder"
  | "non_canonical_encoding";

/**
 * Thrown by `encodeResourceName` for a name with no canonical encoding: the
 * empty name, which would encode to the wildcard spelling, and a string that
 * is not well-formed Unicode (a lone surrogate), which has no UTF-8 form.
 */
export class InvalidResourceNameError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidResourceNameError";
  }
}

/** Thrown by `validateEntitlement`: the offending string and why. */
export class InvalidEntitlementError extends Error {
  constructor(
    readonly entitlement: string,
    readonly reason: InvalidEntitlementReason,
  ) {
    super(
      `invalid entitlement ${JSON.stringify(entitlement)}: ` +
        `${INVALID_ENTITLEMENT_DETAIL[reason]} (${reason})`,
    );
    this.name = "InvalidEntitlementError";
  }
}

const INVALID_ENTITLEMENT_DETAIL: Record<InvalidEntitlementReason, string> = {
  empty: "must not be empty",
  invalid_character: "must not contain whitespace or control characters",
  too_many_segments:
    "more than 3 ':'-separated segments outside the contextual form; percent-encode any ':' inside a name (see encodeResourceName)",
  invalid_context:
    "context must be <resource>:<name>@ with a non-empty resource and name; use * for any name",
  empty_resource: "resource must not be empty",
  empty_verb: "verb must not be empty",
  placeholder:
    "a {placeholder} resourceName is literal text in a held entitlement; " +
    "grant the concrete resourceName or a wildcard",
  non_canonical_encoding:
    "a name in a contextual entitlement must be canonically encoded; see encodeResourceName",
};

/** Cc (control), Cs (an unpaired surrogate: not well-formed Unicode), or the
 * Unicode White_Space property. */
const INVALID_ENTITLEMENT_CHAR = /[\p{Cc}\p{Cs}\p{White_Space}]/u;

/**
 * The binding key when resourceName has the form "{key}", else "". "{}" is a
 * literal resourceName, not a placeholder.
 */
function placeholderKey(resourceName: string): string {
  if (resourceName.length > 2 && resourceName.startsWith("{") && resourceName.endsWith("}")) {
    return resourceName.slice(1, -1);
  }
  return "";
}

/**
 * Whether a resourceName is a wildcard. Empty is the parsed form of both the
 * short (<resource>:<verb>) and medium (<resource>::<verb>) syntaxes.
 */
function isWildcardName(n: string): boolean {
  return n === "" || n === "*";
}

/**
 * One link of a contextual pattern's chain: the object its resource lives in
 * (SPEC.md, Contexts). Chains are ordered outermost first.
 */
interface PatternContext {
  resource: string;
  name: string;
  /** Binding key when name is "{key}", else "". Requirement-side only. */
  placeholder: string;
}

interface EntitlementPattern {
  raw: string;
  resource: string;
  resourceName: string;
  verb: string;
  isPattern: boolean;
  /** Binding key when resourceName is "{key}", else "". Requirement-side only. */
  placeholder: string;
  /** The context chain of a contextual pattern, outermost first; empty otherwise. */
  contexts: PatternContext[];
}

const NO_CONTEXTS: PatternContext[] = [];

/**
 * Recognizes the contextual form. `parts` is the string split on ':' and has
 * at least 4 entries. Returns the context chain and the pattern's own
 * resource, or null when some middle segment has no '@' (then the string stays
 * opaque). Each middle segment splits at its LAST '@': a resource never
 * contains '@', so a context name may.
 */
function splitContexts(parts: string[]): { contexts: PatternContext[]; resource: string } | null {
  const middles = parts.slice(1, -2);
  if (!middles.every((seg) => seg.includes("@"))) return null;
  const contexts: PatternContext[] = [];
  let ctxResource = parts[0]!;
  for (const seg of middles) {
    const at = seg.lastIndexOf("@");
    const name = seg.slice(0, at);
    contexts.push({ resource: ctxResource, name, placeholder: placeholderKey(name) });
    ctxResource = seg.slice(at + 1);
  }
  return { contexts, resource: ctxResource };
}

/**
 * Whether a held context chain covers a required one: held must be an ordered
 * subsequence of req, pair by pair (SPEC.md, Context coverage). A context-less
 * held grant covers every context; a contextual one never covers a
 * context-less requirement. A wildcard context name counts on the held side
 * only.
 */
function contextCovers(held: PatternContext[], req: PatternContext[]): boolean {
  let j = 0;
  for (const h of held) {
    while (j < req.length && !pairCovers(h, req[j]!)) {
      j++;
    }
    if (j === req.length) return false;
    j++;
  }
  return true;
}

/** A wildcard context name counts on the held side only. */
function pairCovers(h: PatternContext, r: PatternContext): boolean {
  return h.resource === r.resource && (isWildcardName(h.name) || h.name === r.name);
}

/** Whether the resourceName or any context name is a wildcard. */
function hasWildcardName(p: EntitlementPattern): boolean {
  return p.isPattern && (isWildcardName(p.resourceName) || p.contexts.some((c) => isWildcardName(c.name)));
}

/** Whether the resourceName or any context name is a {placeholder}. */
function hasPlaceholder(p: EntitlementPattern): boolean {
  return p.placeholder !== "" || p.contexts.some((c) => c.placeholder !== "");
}

/** Rebuilds a structured pattern's string, contexts included. */
function render(p: EntitlementPattern): string {
  const prefix = p.contexts.map((c) => `${c.resource}:${c.name}@`).join("");
  return `${prefix}${p.resource}:${p.resourceName}:${p.verb}`;
}

/** Parsed entitlements held for reuse across multiple verifications. */
export interface ParsedEntitlements {
  readonly patterns: Record<string, EntitlementPattern[]>;
}

/** Parsed requirements held for reuse across multiple verifications. */
export interface ParsedRequirements {
  readonly patterns: Array<Record<string, EntitlementPattern[]>>;
  /** Precomputed so bindRequirements can no-op on sets with no placeholder. */
  readonly hasPlaceholder: boolean;
}

const MAX_CACHE_SIZE = 10_000;
/**
 * Longest pattern, in UTF-16 code units (`string.length`), that is interned.
 * Go counts the same 512 in bytes, so a non-ASCII TS key can be up to three
 * times Go's byte size; memory stays bounded (10,000 keys x 512 units).
 * Patterns can be caller-supplied, so longer ones are parsed uncached and
 * cannot pin unbounded memory in the cache.
 */
const MAX_INTERN_KEY_LEN = 512;

function matches(ep: EntitlementPattern, req: EntitlementPattern): boolean {
  // Exact match is always the fastest path.
  if (ep.raw === req.raw) {
    return true;
  }

  // Opaque on either side only matches exactly (handled above).
  if (!ep.isPattern || !req.isPattern) {
    return false;
  }

  // Resource type must match.
  if (ep.resource !== req.resource) {
    return false;
  }

  // Verb must match (or entitlement provides "all").
  if (ep.verb !== "all" && ep.verb !== req.verb) {
    return false;
  }

  // Wildcard resource name on either side matches; otherwise resource names
  // must match exactly.
  const nameOK =
    ep.resourceName === "" ||
    ep.resourceName === "*" ||
    req.resourceName === "" ||
    req.resourceName === "*" ||
    ep.resourceName === req.resourceName;
  if (!nameOK) {
    return false;
  }

  // Context: the held chain must cover the required one. Unlike the
  // resourceName rule above, a wildcard counts on the held side only.
  return contextCovers(ep.contexts, req.contexts);
}

function opaque(s: string): EntitlementPattern {
  return { raw: s, resource: "", resourceName: "", verb: "", isPattern: false, placeholder: "", contexts: NO_CONTEXTS };
}

function parsePattern(s: string): EntitlementPattern {
  if (!s.includes(":")) {
    return opaque(s);
  }

  const parts = s.split(":");
  if (parts.length === 2) {
    // Short syntax <resource>:<verb> == <resource>:*:<verb>.
    return {
      raw: s,
      resource: parts[0]!,
      resourceName: "",
      verb: parts[1]!,
      isPattern: true,
      placeholder: "",
      contexts: NO_CONTEXTS,
    };
  } else if (parts.length === 3) {
    return {
      raw: s,
      resource: parts[0]!,
      resourceName: parts[1]!,
      verb: parts[2]!,
      isPattern: true,
      placeholder: placeholderKey(parts[1]!),
      contexts: NO_CONTEXTS,
    };
  }

  // Four or more segments: contextual when every middle segment carries an
  // '@', else too many colons → opaque, exactly as before contexts existed.
  const split = splitContexts(parts);
  if (split === null) {
    return opaque(s);
  }
  const n = parts.length;
  return {
    raw: s,
    resource: split.resource,
    resourceName: parts[n - 2]!,
    verb: parts[n - 1]!,
    isPattern: true,
    placeholder: placeholderKey(parts[n - 2]!),
    contexts: split.contexts,
  };
}

/**
 * Reports whether the held entitlement (`ep`) is equal to or BROADER than
 * the requested one (`req`) under the kdex-entitlements grammar. This is the
 * predicate for attenuation (minting a token that carries a subset of the
 * caller's authority). Unlike request-time matching (`matches`), a wildcard
 * resourceName is honored ONLY on the held side: a specific grant cannot
 * dominate a wildcard request, so a mint can never broaden authority.
 *
 * Opaque scopes (no ':') dominate only by exact match.
 */
function dominates(ep: EntitlementPattern, req: EntitlementPattern): boolean {
  if (ep.raw === req.raw) {
    return true;
  }

  // Opaque or malformed: only exact match (handled above) dominates.
  if (!ep.isPattern || !req.isPattern) {
    return false;
  }

  // Resource type must match.
  if (ep.resource !== req.resource) {
    return false;
  }

  // Verb: held "all" dominates any; otherwise verbs must match. A requested
  // "all" is NOT dominated by a specific held verb.
  if (ep.verb !== "all" && ep.verb !== req.verb) {
    return false;
  }

  // resourceName: a wildcard is honored ONLY on the held side.
  if (!isWildcardName(ep.resourceName) && ep.resourceName !== req.resourceName) {
    return false;
  }

  // Context: held must cover the requested chain.
  return contextCovers(ep.contexts, req.contexts);
}

/**
 * Returns `null` when every requested entitlement is dominated by at least
 * one held entitlement. Otherwise returns the first requested entitlement
 * that no held entitlement dominates.
 */
export function verifyAttenuation(held: string[], requested: string[]): string | null {
  const heldPatterns = held.map((s) => parsePattern(s));
  for (const req of requested) {
    const reqPattern = parsePattern(req);
    const dominated = heldPatterns.some((h) => dominates(h, reqPattern));
    if (!dominated) {
      return req;
    }
  }
  return null;
}

/**
 * Returns the subset of `entitlements` with every entry removed that is
 * strictly dominated by another entry, or that is an exact / equivalent-form
 * duplicate (e.g. "pages:read", "pages::read", "pages:*:read" collapse to the
 * first-seen one). The result grants exactly the same authority as the input;
 * survivors keep their original strings and their first-seen order.
 *
 * Built purely on `dominates`, so it can never drift from attenuation. Opaque
 * and malformed scopes collapse only by exact equality.
 */
export function compact(entitlements: string[]): string[] {
  const patterns = entitlements.map((s) => parsePattern(s));
  const survivors: string[] = [];
  const survivorPatterns: EntitlementPattern[] = [];
  for (let i = 0; i < patterns.length; i++) {
    const ep = patterns[i]!;
    // (1) Drop if some OTHER entry strictly dominates it.
    let strictlyDominated = false;
    for (let j = 0; j < patterns.length; j++) {
      if (i === j) continue;
      const op = patterns[j]!;
      if (dominates(op, ep) && !dominates(ep, op)) {
        strictlyDominated = true;
        break;
      }
    }
    if (strictlyDominated) continue;
    // (2) Maximal; keep unless an equivalent survivor already present.
    const dup = survivorPatterns.some((sp) => dominates(sp, ep) && dominates(ep, sp));
    if (!dup) {
      survivors.push(entitlements[i]!);
      survivorPatterns.push(ep);
    }
  }
  return survivors;
}

/**
 * Throws InvalidEntitlementError unless `s` is a well-formed HELD entitlement:
 * an opaque scope (no ':'), <resource>:<verb>,
 * <resource>:<resourceName>:<verb>, or the contextual form. Reports the first
 * failed check, in this order: empty; a control (Cc) or White_Space character,
 * or an unpaired surrogate; more than 3 segments and not contextual; an invalid
 * context; an empty resource; an empty verb; a {placeholder} resourceName or
 * context name; a non-canonical name in a
 * contextual form. An empty resourceName stays legal ("apitokens::mint"), as
 * do wildcards and the verb "all". Strings of at most 3 segments get no new
 * rejections in 0.7.0.
 *
 * Verification parses leniently on purpose: a malformed string becomes an
 * opaque scope or a pattern that never matches. This is the strict
 * counterpart for a writer that accepts entitlements from a person or from
 * configuration and must reject them before they are stored.
 *
 * A held {placeholder} is rejected because it is literal text on the held
 * side: it grants nothing a caller can address, and against a caller that
 * skipped bindRequirements it would literally match the unbound requirement.
 */
export function validateEntitlement(s: string): void {
  validate(s, false);
}

/**
 * validateEntitlement for a REQUIREMENT string: the same checks, in the same
 * order, with the same reason codes, except that a {placeholder} resourceName
 * or context name is legal -- on the requirement side it is the hole
 * bindRequirements fills.
 * Use it to check a requirement declared in configuration before relying on it.
 */
export function validateRequirement(s: string): void {
  validate(s, true);
}

function validate(s: string, allowPlaceholder: boolean): void {
  const invalid = (reason: InvalidEntitlementReason) => new InvalidEntitlementError(s, reason);

  if (s === "") throw invalid("empty");
  if (INVALID_ENTITLEMENT_CHAR.test(s)) throw invalid("invalid_character");

  if (!s.includes(":")) return;
  const parts = s.split(":");
  if (parts.length > 3) {
    const split = splitContexts(parts);
    if (split === null) throw invalid("too_many_segments");
    const reason = validateContextual(parts, split.contexts, split.resource, allowPlaceholder);
    if (reason !== null) throw invalid(reason);
    return;
  }
  if (parts[0] === "") throw invalid("empty_resource");
  if (parts[parts.length - 1] === "") throw invalid("empty_verb");
  if (!allowPlaceholder && parts.length === 3 && placeholderKey(parts[1]!) !== "") {
    throw invalid("placeholder");
  }
}

/** Checks 4-8 of SPEC.md, Validation, on a contextual string. */
function validateContextual(
  parts: string[],
  contexts: PatternContext[],
  resource: string,
  allowPlaceholder: boolean,
): InvalidEntitlementReason | null {
  if (parts[0] === "" || parts[0]!.includes("@")) return "invalid_context";
  if (contexts.some((c, i) => c.name === "" || (i > 0 && c.resource === ""))) return "invalid_context";
  if (resource === "") return "empty_resource";
  const n = parts.length;
  const resourceName = parts[n - 2]!;
  if (parts[n - 1] === "") return "empty_verb";
  if (!allowPlaceholder && (placeholderKey(resourceName) !== "" || contexts.some((c) => c.placeholder !== ""))) {
    return "placeholder";
  }
  const isPlaceholder = (name: string) => allowPlaceholder && placeholderKey(name) !== "";
  if (!isWildcardName(resourceName) && !isPlaceholder(resourceName) && !isCanonicalResourceName(resourceName)) {
    return "non_canonical_encoding";
  }
  if (contexts.some((c) => c.name !== "*" && !isPlaceholder(c.name) && !isCanonicalResourceName(c.name))) {
    return "non_canonical_encoding";
  }
  return null;
}

const HEX = "0123456789ABCDEF";

/** In a /u regex a paired surrogate is one code point, so only a lone one matches. */
const LONE_SURROGATE = /\p{Cs}/u;

/** The canonical must-encode byte set: controls and space, '%', ':', '{', '}', DEL, and every non-ASCII byte. */
function mustEncode(b: number): boolean {
  return b <= 0x20 || b === 0x25 || b === 0x3a || b === 0x7b || b === 0x7d || b >= 0x7f;
}

function encodeBytes(bytes: Uint8Array | number[]): string {
  let out = "";
  for (const b of bytes) {
    out += mustEncode(b) ? `%${HEX[b >> 4]}${HEX[b & 0x0f]}` : String.fromCharCode(b);
  }
  return out;
}

/**
 * Returns the canonical encoding of a resourceName or context name (SPEC.md,
 * Encoding): each must-encode byte of the name's UTF-8 form becomes %XX with
 * upper-case hex, and every other byte, including '/', '@' and '*', stays raw.
 * A name that is exactly "*" encodes as "%2A", so a literal can never become a
 * wildcard. Throws InvalidResourceNameError for the empty name and for a
 * string that is not well-formed Unicode.
 *
 * The library never decodes a name: matching compares bytes, so every writer
 * of a grant or requirement must produce this form.
 */
export function encodeResourceName(name: string): string {
  if (name === "") throw new InvalidResourceNameError("resource name must be non-empty");
  if (LONE_SURROGATE.test(name)) {
    throw new InvalidResourceNameError(`resource name ${JSON.stringify(name)} is not well-formed Unicode`);
  }
  if (name === "*") return "%2A";
  return encodeBytes(new TextEncoder().encode(name));
}

/**
 * Whether `s` is exactly what `encodeResourceName` produces for some name: it
 * percent-decodes cleanly to a non-empty, well-formed UTF-8 name and re-encodes
 * to itself. A wildcard ("*" or "") is not a name, so it is not canonical;
 * "%2A" is.
 */
export function isCanonicalResourceName(s: string): boolean {
  const raw = new TextEncoder().encode(s);
  const decoded: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] !== 0x25) {
      decoded.push(raw[i]!);
      continue;
    }
    const pair = String.fromCharCode(raw[i + 1] ?? 0, raw[i + 2] ?? 0);
    if (!/^[0-9a-fA-F]{2}$/.test(pair)) return false;
    decoded.push(parseInt(pair, 16));
    i += 2;
  }
  try {
    return encodeResourceName(new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(decoded))) === s;
  } catch {
    return false;
  }
}

function isAnonymousCallerPatterns(
  patterns: Record<string, EntitlementPattern[]>,
): boolean {
  const schemes = Object.keys(patterns);
  if (schemes.length === 0) return true;
  for (const k of schemes) {
    if ((patterns[k]?.length ?? 0) > 0) return false;
  }
  return true;
}

/**
 * Validates the parts of an identity requirement and returns it. The identity
 * is assembled as "<resource>:<resourceName>:<verb>", so a ':' in any part
 * would re-split it into another shape: before 0.7.0 an opaque string that
 * matched nothing, and since then possibly a contextual pattern on a different
 * resource type ("files" + "a@secrets:prod" reads as secrets:prod in context
 * files:a). Such a part is rejected, as an empty resource or resourceName
 * always was.
 */
function identityRequirement(resource: string, resourceName: string, verb: string | undefined): string {
  if (resource === "" || resourceName === "") {
    throw new Error("resource and resourceName must not be empty");
  }
  const effectiveVerb = verb && verb !== "" ? verb : "read";
  if (resource.includes(":") || resourceName.includes(":") || effectiveVerb.includes(":")) {
    throw new Error("resource, resourceName and verb must not contain ':'; encode the name with encodeResourceName");
  }
  return `${resource}:${resourceName}:${effectiveVerb}`;
}

export class EntitlementsChecker {
  readonly defaultScheme: string;
  readonly grantReadyByDefault: boolean;
  private readonly anonymousPatterns: EntitlementPattern[];
  private basePatterns: EntitlementPattern[] = [];
  private strictRequirements = false;
  private readonly cache = new Map<string, EntitlementPattern>();
  /** MAX_CACHE_SIZE; lowered by tests only. */
  private cacheCap = MAX_CACHE_SIZE;

  constructor(
    anonymousEntitlements: readonly string[] | undefined,
    defaultScheme: string,
    grantReadyByDefault: boolean,
  ) {
    this.defaultScheme = defaultScheme === "" ? "bearer" : defaultScheme;
    this.grantReadyByDefault = grantReadyByDefault;
    this.anonymousPatterns = (anonymousEntitlements ?? []).map((s) =>
      this.parsePattern(s),
    );
  }

  /**
   * Sets the base entitlements: patterns that apply to every caller
   * (authenticated or anonymous) under the default scheme. Unlike the
   * constructor's `anonymousEntitlements` (which apply only when the
   * caller's entitlements map is empty), base entitlements form a floor
   * of grants that every request receives.
   *
   * Replaces any previously set base entitlements. Returns `this` for
   * chaining. Intended for use during construction; not safe for
   * concurrent mutation with verify calls in flight.
   */
  withBaseEntitlements(patterns: readonly string[]): this {
    this.basePatterns = patterns.map((s) => this.parsePattern(s));
    return this;
  }

  /**
   * Rejects wildcard resourceNames on the requirement side. Never affects
   * entitlements, where wildcards remain meaningful.
   *
   * When enabled, bindRequirements throws WildcardRequirementError (the loud
   * path) and verification treats both a wildcard requirement and an unbound
   * placeholder as unsatisfiable (a fail-closed backstop for callers that skip
   * binding).
   *
   * Defaults to false; a future major version will default it to true.
   */
  withStrictRequirements(strict: boolean): EntitlementsChecker {
    this.strictRequirements = strict;
    return this;
  }

  /**
   * The requirement strings whose resourceName is a wildcard — the spellings
   * strict mode rejects outright. De-duplicated, first-seen order.
   *
   * It is a migration inventory, not a complete strict-mode pre-flight:
   * strict also rejects an unbound placeholder at verification time, which
   * this query does not report (a placeholder is the migration's
   * destination, not a target). An empty result means no requirement still
   * uses a wildcard spelling.
   *
   * It is a pure query so a caller may log, count, or fail in its own idiom.
   * Use it to inventory what remains to migrate before enabling
   * withStrictRequirements.
   */
  wildcardRequirements(reqs: Requirements): string[] {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const set of reqs) {
      for (const list of Object.values(set)) {
        for (const s of list) {
          const p = this.parsePattern(s);
          if (!hasWildcardName(p)) continue;
          if (seen.has(s)) continue;
          seen.add(s);
          out.push(s);
        }
      }
    }
    return out;
  }

  /**
   * Substitutes every {placeholder} resourceName in `reqs` with its value from
   * `binding` and returns the rewritten requirements. Sets containing no
   * placeholder are returned unchanged (identity).
   *
   * @throws {UnboundPlaceholderError} a placeholder has no entry in `binding` —
   *   an unbound placeholder is a configuration error, never a pass. Keys that
   *   match no placeholder are ignored, so a caller may pass a superset.
   * @throws {WildcardRequirementError} strict mode, wildcard requirement.
   */
  bindRequirements(reqs: ParsedRequirements, binding: Binding): ParsedRequirements {
    if (this.strictRequirements) {
      for (const set of reqs.patterns) {
        for (const list of Object.values(set)) {
          for (const p of list) {
            if (hasWildcardName(p)) {
              throw new WildcardRequirementError(
                `wildcard resourceName is not allowed in requirement "${p.raw}"`,
              );
            }
          }
        }
      }
    }

    if (!reqs.hasPlaceholder) {
      return reqs;
    }

    const bound = reqs.patterns.map((set) => {
      const newSet: Record<string, EntitlementPattern[]> = {};
      for (const [scheme, list] of Object.entries(set)) {
        newSet[scheme] = list.map((p) => {
          if (!hasPlaceholder(p)) return p;
          const bindName = (name: string, key: string): string => {
            if (key === "") return name;
            const v = binding[key];
            if (v === undefined) {
              throw new UnboundPlaceholderError(`unbound placeholder "${key}" in requirement "${p.raw}"`);
            }
            // "" and "*" are the wildcard spelling, not concrete names: binding
            // one would widen the requirement to the whole class. A ':' is
            // rejected too: although this port constructs the pattern directly
            // below rather than re-parsing it, Rust and Python have no
            // pre-parsed type and must re-emit the bound pattern as a string
            // that gets re-parsed — a value containing ':' would re-split into
            // the wrong shape there and become opaque. Rejecting the colon here
            // as well is what keeps all four ports identical. Fail like an
            // unbound placeholder in every case.
            if (isWildcardName(v) || v.includes(":") || placeholderKey(v) !== "") {
              throw new InvalidBoundValueError(
                `bound value must not be empty, a wildcard, or contain ':': "${key}" bound to "${v}" in requirement "${p.raw}"`,
              );
            }
            return v;
          };
          // Construct directly rather than re-parsing: a bound value containing
          // ':' would otherwise be re-split into the wrong shape.
          const np: EntitlementPattern = {
            raw: "",
            resource: p.resource,
            resourceName: bindName(p.resourceName, p.placeholder),
            verb: p.verb,
            isPattern: true,
            placeholder: "",
            contexts: p.contexts.map((c) => ({
              resource: c.resource,
              name: bindName(c.name, c.placeholder),
              placeholder: "",
            })),
          };
          np.raw = render(np);
          return np;
        });
      }
      return newSet;
    });

    return { patterns: bound, hasPlaceholder: false };
  }

  /**
   * Calculate the requirements for a specific resource instance.
   * Adds an identity requirement (default verb `read`).
   */
  calculateResourceRequirements(
    resource: string,
    resourceName: string,
    requirements: Requirements,
    verb?: string,
  ): Requirements {
    const identity = identityRequirement(resource, resourceName, verb);

    if (requirements.length === 0) {
      return [{ [this.defaultScheme]: [identity] }];
    }

    return requirements.map((req) => {
      const next: Record<string, string[]> = {};
      for (const [scheme, list] of Object.entries(req)) {
        next[scheme] = [...list];
      }
      next[this.defaultScheme] = [...(next[this.defaultScheme] ?? []), identity];
      return next;
    });
  }

  /** Pre-parse an `Entitlements` map for reuse. */
  parseEntitlements(entitlements: Entitlements): ParsedEntitlements {
    const patterns: Record<string, EntitlementPattern[]> = {};
    for (const [scheme, list] of Object.entries(entitlements)) {
      patterns[scheme] = list.map((s) => this.parsePattern(s));
    }
    return { patterns };
  }

  /** Pre-parse a `Requirements` array for reuse. */
  parseRequirements(requirements: Requirements): ParsedRequirements {
    let anyPlaceholder = false;
    const patterns = requirements.map((req) => {
      const next: Record<string, EntitlementPattern[]> = {};
      for (const [scheme, list] of Object.entries(req)) {
        next[scheme] = list.map((s) => {
          const p = this.parsePattern(s);
          if (hasPlaceholder(p)) {
            anyPlaceholder = true;
          }
          return p;
        });
      }
      return next;
    });
    return { patterns, hasPlaceholder: anyPlaceholder };
  }

  /**
   * Returns true iff at least one of the alternative requirement sets
   * (OR'd) is fully satisfied by the user's entitlements.
   */
  verifyEntitlements(
    entitlements: Entitlements,
    requirements: Requirements,
  ): boolean {
    if (requirements.length === 0) {
      return true;
    }
    return this.verifyParsedEntitlements(
      this.parseEntitlements(entitlements),
      this.parseRequirements(requirements),
    );
  }

  /** Verify pre-parsed entitlements + requirements. */
  verifyParsedEntitlements(
    entitlements: ParsedEntitlements,
    requirements: ParsedRequirements,
  ): boolean {
    if (requirements.patterns.length === 0) {
      return true;
    }
    const isAnonymous = isAnonymousCallerPatterns(entitlements.patterns);
    for (const requirement of requirements.patterns) {
      if (this.satisfiesAndRequirements(entitlements.patterns, requirement, isAnonymous)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Verify entitlements for a specific resource instance. Automatically adds
   * an identity requirement (default verb `read`).
   */
  verifyResourceEntitlements(
    resource: string,
    resourceName: string,
    entitlements: Entitlements,
    requirements: Requirements,
    verb?: string,
  ): boolean {
    identityRequirement(resource, resourceName, verb);
    return this.verifyResourceParsedEntitlements(
      resource,
      resourceName,
      this.parseEntitlements(entitlements),
      this.parseRequirements(requirements),
      verb,
    );
  }

  /** Pre-parsed counterpart of `verifyResourceEntitlements`. */
  verifyResourceParsedEntitlements(
    resource: string,
    resourceName: string,
    entitlements: ParsedEntitlements,
    requirements: ParsedRequirements,
    verb?: string,
  ): boolean {
    const parsedIdentity = this.parsePattern(identityRequirement(resource, resourceName, verb));

    const list = entitlements.patterns[this.defaultScheme] ?? [];
    const isAnonymous = isAnonymousCallerPatterns(entitlements.patterns);
    const hasIdentity =
      this.grantReadyByDefault ||
      this.hasParsedEntitlement(list, this.defaultScheme, parsedIdentity, isAnonymous);
    if (!hasIdentity) {
      return false;
    }

    if (requirements.patterns.length === 0) {
      return true;
    }
    return this.verifyParsedEntitlements(entitlements, requirements);
  }

  private hasParsedEntitlement(
    entitlementList: EntitlementPattern[],
    scheme: string,
    requirement: EntitlementPattern,
    isAnonymousCaller: boolean,
  ): boolean {
    // Strict backstop for callers that skip bindRequirements: a wildcard
    // requirement is an illegal spelling and an unbound placeholder was never
    // resolved. Both are unsatisfiable rather than silently admitted — a held
    // wildcard would match either.
    if (
      this.strictRequirements &&
      requirement.isPattern &&
      (hasPlaceholder(requirement) || hasWildcardName(requirement))
    ) {
      return false;
    }

    for (const e of entitlementList) {
      if (matches(e, requirement)) return true;
    }

    if (scheme === this.defaultScheme) {
      for (const e of this.basePatterns) {
        if (matches(e, requirement)) return true;
      }
      if (isAnonymousCaller) {
        for (const e of this.anonymousPatterns) {
          if (matches(e, requirement)) return true;
        }
      }
    }

    return false;
  }

  private parsePattern(s: string): EntitlementPattern {
    // Interning is bounded by key length as well as entry count: an
    // over-length key is parsed uncached.
    if (s.length > MAX_INTERN_KEY_LEN) {
      return parsePattern(s);
    }

    const cached = this.cache.get(s);
    if (cached !== undefined) {
      return cached;
    }

    const p = parsePattern(s);

    if (this.cache.size < this.cacheCap) {
      this.cache.set(s, p);
    }
    return p;
  }

  private satisfiesAndRequirements(
    entitlements: Record<string, EntitlementPattern[]>,
    requirement: Record<string, EntitlementPattern[]>,
    isAnonymousCaller: boolean,
  ): boolean {
    for (const [scheme, requirementList] of Object.entries(requirement)) {
      const userHas = scheme in entitlements;
      const hasFallback =
        scheme === this.defaultScheme &&
        (this.basePatterns.length > 0 ||
          (isAnonymousCaller && this.anonymousPatterns.length > 0));
      if (!userHas && !hasFallback) return false;

      if (!this.satisfiesRequirement(entitlements, scheme, requirementList, isAnonymousCaller)) {
        return false;
      }
    }
    return true;
  }

  private satisfiesRequirement(
    entitlements: Record<string, EntitlementPattern[]>,
    scheme: string,
    requirement: EntitlementPattern[],
    isAnonymousCaller: boolean,
  ): boolean {
    const list = entitlements[scheme] ?? [];
    for (const r of requirement) {
      if (!this.hasParsedEntitlement(list, scheme, r, isAnonymousCaller)) {
        return false;
      }
    }
    return true;
  }
}
